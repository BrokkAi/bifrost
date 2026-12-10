//! The callable-applicability vocabulary: what shape a call site has, and why
//! a candidate callable was applicable or not (issue #1478).
//!
//! Today a resolver checks arity, argument-list shape, named arguments, and
//! generic arity, then discards every losing overload. These enums are the
//! typed values that discard becomes: a [`CallKind`] and per-list
//! [`ArgumentListKind`]s for the ordered call shape, a [`CallShapeCoverage`]
//! stating how much of that shape the analyzer could actually see, an
//! [`ApplicabilityVerdict`] with a typed [`CallableRejectionReason`] per
//! candidate, and a [`SelectionResolution`] for the whole site.
//!
//! Two rules from the issue's contract are load-bearing here. First, candidate
//! order is never a semantic tie breaker: several equally applicable winners
//! stay [`SelectionResolution::Ambiguous`], and zero applicable winners stay
//! [`SelectionResolution::Unresolved`]. Second, a macro- or
//! configuration-derived argument list the analyzer cannot read is preserved
//! as incomplete evidence ([`CallShapeCoverage::UnknownMacroDerived`] or
//! [`CallShapeCoverage::UnknownDynamic`]), so an exact-cardinality assertion
//! over it can never be silently clean.

use super::occurrences::labelled_enum;
use super::spec::BindingCandidateVerdict;
use crate::hash::{HashMap, HashSet};
use serde::{Deserialize, Serialize};
use std::fmt;

labelled_enum! {
    /// The role a call-shaped occurrence plays at its site.
    ///
    /// - `Function`: a bare callable application (`f(x)`).
    /// - `Method`: a receiver-qualified application (`r.f(x)`).
    /// - `Constructor`: an instance-creating application (`new T(x)`, `T(x)`
    ///   where the language routes it to a constructor, implicit struct
    ///   construction), and a constructor-chaining application (Java
    ///   `this(...)`, `super(...)` and `outer.super(...)`; C# `: base(...)`
    ///   and `: this(...)`).
    /// - `Extractor`: a pattern-position application (`case T(x)`, an unapply).
    /// - `Infix`: an infix application whose operator token names the callable
    ///   (`a op b` in Scala or Kotlin).
    /// - `Operator`: a symbolic operator application resolved to a declared
    ///   operator callable (`a + b` routed to `operator+`/`plus`).
    /// - `MethodValue`: a reference to a callable without applying it (a
    ///   method value, eta-expansion, or method reference such as `T::f`).
    CallKind, ALL_CALL_KINDS {
        Function => "function",
        Method => "method",
        Constructor => "constructor",
        Extractor => "extractor",
        Infix => "infix",
        Operator => "operator",
        MethodValue => "method_value",
    }
}

labelled_enum! {
    /// How a call site's callee name relates to the token the lowering
    /// recorded as its name.
    ///
    /// Most calls write their callee: the recorded name token is the whole
    /// callee name. A Ruby attribute writer (`r.attr = v`) calls `attr=` and
    /// writes only `attr`; a Ruby element reference (`r[i]`) calls `[]` and an
    /// element assignment (`r[i] = v`) calls `[]=`, writing only brackets. The
    /// grammar node says which form it is, so the callee name is derived from
    /// this fact and the recorded token rather than from re-read source text.
    ///
    /// - `Written`: the recorded name token is the callee name.
    /// - `AttributeWriter`: the recorded name token followed by `=`.
    /// - `ElementReference`: `[]`; the recorded token is the opening bracket.
    /// - `ElementAssignment`: `[]=`; the recorded token is the opening bracket.
    CalleeSpelling, ALL_CALLEE_SPELLINGS {
        Written => "written",
        AttributeWriter => "attribute_writer",
        ElementReference => "element_reference",
        ElementAssignment => "element_assignment",
    }
}

impl CalleeSpelling {
    /// The callee name this spelling denotes, given the recorded name token.
    pub fn callee_name(self, recorded: &str) -> String {
        match self {
            Self::Written => recorded.to_owned(),
            Self::AttributeWriter => format!("{recorded}="),
            Self::ElementReference => "[]".to_owned(),
            Self::ElementAssignment => "[]=".to_owned(),
        }
    }

    /// The recorded token a spelled callee `name` is written with, when some
    /// spelling derives `name` from a different token: `attr` for `attr=`
    /// and `[` for `[]` or `[]=`. Source prefilters use it, because the
    /// derived name itself never appears in the source.
    pub fn recorded_token_of(name: &str) -> Option<&str> {
        match name {
            "[]" | "[]=" => Some("["),
            _ => name.strip_suffix('=').filter(|token| !token.is_empty()),
        }
    }
}

labelled_enum! {
    /// What kind of argument-list group one parenthesized (or implicit) list
    /// is. A call site owns an ordered sequence of groups: a Java call has one
    /// `Ordinary` group, a curried Scala call has several, a Scala contextual
    /// call ends with a `Contextual` group, and a Ruby or Kotlin trailing
    /// block is a `Block` group.
    ///
    /// - `Ordinary`: positional value arguments.
    /// - `TypeArguments`: explicit generic/type arguments (`f<Int>(x)`).
    /// - `Named`: a group whose arguments are matched by parameter name, not
    ///   position (`f(width: 3)`).
    /// - `Contextual`: an implicit/contextual group the compiler may fill
    ///   (`(using ctx)`).
    /// - `Block`: a trailing block/lambda group supplied outside the
    ///   parentheses.
    /// - `ReceiverBound`: the bound-receiver group of a method value or
    ///   extension application, occupying an argument position.
    /// - `VariadicPack`: a group that expands a pack into the parameter list
    ///   (`f(*args)`, `f(xs: _*)`).
    ArgumentListKind, ALL_ARGUMENT_LIST_KINDS {
        Ordinary => "ordinary",
        TypeArguments => "type_arguments",
        Named => "named",
        Contextual => "contextual",
        Block => "block",
        ReceiverBound => "receiver_bound",
        VariadicPack => "variadic_pack",
    }
}

labelled_enum! {
    /// How much of the call shape the analyzer could actually see.
    ///
    /// - `Exact`: every group and argument is read from source structure.
    /// - `ExactMacroDerived`: the language adapter read a macro token tree
    ///   and recorded the complete argument shape implied by its lowering.
    /// - `AdmittedCandidateMacro`: the selected procedure realizes every
    ///   candidate and supplies the complete runtime actuals.
    /// - `CandidateMacroDerived`: supported syntax awaiting package identity
    ///   admission; operands have no executable argument shape yet.
    /// - `Partial`: some groups or arguments are known, but the shape is not
    ///   complete (for example, one argument's structure is unreadable).
    /// - `UnknownMacroDerived`: the argument list is produced by a macro or
    ///   generated expansion the analyzer does not expand.
    /// - `UnknownDynamic`: the argument list is assembled dynamically
    ///   (splatted from a runtime value, configuration-derived) and has no
    ///   static shape.
    CallShapeCoverage, ALL_CALL_SHAPE_COVERAGES {
        Exact => "exact",
        Partial => "partial",
        UnknownMacroDerived => "unknown_macro_derived",
        UnknownDynamic => "unknown_dynamic",
        ExactMacroDerived => "exact_macro_derived",
        CandidateMacroDerived => "candidate_macro_derived",
        AdmittedCandidateMacro => "admitted_candidate_macro",
    }
}

impl CallShapeCoverage {
    /// Whether the complete ordered argument shape is available to shared
    /// call-shape and binding algorithms.
    pub const fn is_exact(self) -> bool {
        matches!(
            self,
            Self::Exact | Self::ExactMacroDerived | Self::AdmittedCandidateMacro
        )
    }
}

labelled_enum! {
    /// Whether one candidate callable accepts the complete ordered call shape.
    ///
    /// `Unknown` is never equal to `Applicable`: a resolver that cannot decide
    /// (unknown shape, unsupported language capability) says so, and an exact
    /// assertion over it becomes unreliable rather than clean.
    ///
    /// `LessSpecific` is an applicable candidate that another applicable
    /// candidate of the same phase is strictly more specific than (JLS
    /// 15.12.2.5). It accepts the call but cannot be chosen, so it is neither
    /// counted as an applicable winner nor as a rejection of the call shape.
    ApplicabilityVerdict, ALL_APPLICABILITY_VERDICTS {
        Applicable => "applicable",
        Inapplicable => "inapplicable",
        Unknown => "unknown",
        LessSpecific => "less_specific",
    }
}

labelled_enum! {
    /// The Java method-invocation phase (JLS 15.12.2.2 to 15.12.2.4) whose
    /// test decided a candidate's verdict.
    ///
    /// - `Strict`: identity and widening conversions only.
    /// - `Loose`: strict conversions plus boxing and unboxing.
    /// - `VariableArity`: loose conversions with a variable arity method's
    ///   trailing arguments expanded into its repeated parameter.
    ///
    /// A later phase runs only when no candidate is applicable in an earlier
    /// one. A fixed-arity candidate rejected for its arity fails potential
    /// applicability (JLS 15.12.2.1) before any phase and records none.
    InvocationPhase, ALL_INVOCATION_PHASES {
        Strict => "strict",
        Loose => "loose",
        VariableArity => "variable_arity",
    }
}

labelled_enum! {
    /// The conversion a candidate's first failing argument would need to reach
    /// its formal parameter type (JLS 5.3). None of these is permitted in a
    /// strict invocation context.
    ///
    /// - `NarrowingPrimitive`: a numeric argument whose formal is not wider
    ///   (JLS 5.1.3, including the widening-and-narrowing `byte` to `char` of
    ///   JLS 5.1.4). No invocation context permits it.
    /// - `Boxing`: a primitive argument with a reference formal (JLS 5.1.7).
    ///   Only a loose invocation context permits it.
    /// - `NoPrimitiveConversion`: `boolean` and a numeric type. No conversion
    ///   relates them.
    /// - `NoWideningReference`: a reference formal outside the argument type's
    ///   complete supertype closure, so no widening reference conversion
    ///   exists (JLS 5.1.5).
    ArgumentConversion, ALL_ARGUMENT_CONVERSIONS {
        NarrowingPrimitive => "narrowing_primitive",
        Boxing => "boxing",
        NoPrimitiveConversion => "no_primitive_conversion",
        NoWideningReference => "no_widening_reference",
    }
}

/// The first argument that keeps a candidate from being applicable in its
/// deciding phase, and the conversion that argument would need.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FailingArgument {
    /// The zero-based ordinal of the argument in the call's ordered shape.
    pub ordinal: u32,
    pub conversion: ArgumentConversion,
}

labelled_enum! {
    /// Why a candidate callable was inapplicable to the call shape. Each
    /// variant names a check a resolver already performs today and throws
    /// away.
    ///
    /// These are the callable-axis counterparts of
    /// [`super::resolution::RejectionReason`], which names the scope,
    /// namespace, and visibility checks shared by all reference resolution.
    /// The two axes stay separate enums so each stays exhaustive for its
    /// domain.
    CallableRejectionReason, ALL_CALLABLE_REJECTION_REASONS {
        ArityBelowRequired => "arity_below_required",
        ArityAboveTotal => "arity_above_total",
        ListShapeMismatch => "list_shape_mismatch",
        UnknownNamedArgument => "unknown_named_argument",
        MissingRequiredArgument => "missing_required_argument",
        TypeArgumentArityMismatch => "type_argument_arity_mismatch",
        ReceiverContractMismatch => "receiver_contract_mismatch",
        CallKindMismatch => "call_kind_mismatch",
        ShapeUnknown => "shape_unknown",
        PrimitiveTypeMismatch => "primitive_type_mismatch",
        LessSpecificPrimitiveOverload => "less_specific_primitive_overload",
        LessSpecificOverload => "less_specific_overload",
        RequiresBoxing => "requires_boxing",
        ArgumentTypeMismatch => "argument_type_mismatch",
    }
}

labelled_enum! {
    /// The outcome of overload selection for one call site, computed from the
    /// applicability verdicts alone. Candidate order must never influence it.
    ///
    /// - `ResolvedUnique`: exactly one applicable candidate in the winning
    ///   precedence tier.
    /// - `Ambiguous`: more than one equally applicable winner; all are
    ///   retained.
    /// - `Unresolved`: zero applicable candidates; all rejections are
    ///   retained.
    /// - `UnknownShape`: the call shape is not `Exact`, so no candidate has a
    ///   decidable verdict and the selection is incomplete evidence.
    SelectionResolution, ALL_SELECTION_RESOLUTIONS {
        ResolvedUnique => "resolved_unique",
        Ambiguous => "ambiguous",
        Unresolved => "unresolved",
        UnknownShape => "unknown_shape",
    }
}

labelled_enum! {
    /// The receiver contract a callable declares: what, if anything, must be
    /// bound in receiver position for the callable to apply.
    ///
    /// - `None`: a free function or static-like callable with no receiver.
    /// - `Instance`: an ordinary instance method requiring a receiver of the
    ///   owning type.
    /// - `StaticOrCompanion`: owner-qualified but not instance-bound (a
    ///   static method, companion-object member, or class method).
    /// - `Extension`: an extension callable whose receiver is its first bound
    ///   argument.
    ReceiverContract, ALL_RECEIVER_CONTRACTS {
        None => "none",
        Instance => "instance",
        StaticOrCompanion => "static_or_companion",
        Extension => "extension",
    }
}

labelled_enum! {
    /// How much of one callable's declared shape the persisted signature
    /// contract actually holds (issue #1478, Milestone 2).
    ///
    /// The declaration side of overload selection is read from the
    /// `SignatureMetadata`/`CallableArity` facts the analyzer already
    /// persists. Not every language records every fact, and a missing fact
    /// must never read as a proven zero.
    ///
    /// - `Exact`: the language published an arity, so the required and total
    ///   counts and the repeated flag are the adapter's own answer.
    /// - `ArityUnrecorded`: signature metadata exists but records no arity.
    ///   Parameter evidence may still exist; an exact-arity assertion over
    ///   such a signature must not come out clean.
    /// - `Unrecorded`: the analyzer publishes no signature metadata at all for
    ///   the declaration. This is the mandatory row that keeps an empty
    ///   relation from reading as a proven-empty signature.
    SignatureCoverage, ALL_SIGNATURE_COVERAGES {
        Exact => "exact",
        ArityUnrecorded => "arity_unrecorded",
        Unrecorded => "unrecorded",
    }
}

labelled_enum! {
    /// What a declaration is, as the declaration-side counterpart of a call
    /// site's [`CallKind`]. A policy joins the two to ask whether a
    /// constructor call reached a constructor, or whether a method value
    /// referenced a method.
    ///
    /// The categories are the analyzer's own coarse unit classification plus
    /// the persisted constructor flag and structural ownership: a callable
    /// with a structural owner is a `Method`, one without is a `Function`.
    DeclarationRole, ALL_DECLARATION_ROLES {
        Function => "function",
        Method => "method",
        Constructor => "constructor",
        Field => "field",
        Class => "class",
        Module => "module",
        Macro => "macro",
        FileScope => "file_scope",
    }
}

labelled_enum! {
    /// Where the code invoked by a Rust call is supplied.
    CalleeProvenance, ALL_CALLEE_PROVENANCES {
        CallerSupplied => "caller_supplied",
        LocalClosure => "local_closure",
        Declared => "declared",
        Unknown => "unknown",
    }
}

labelled_enum! {
    /// The written type shape that establishes callee provenance.
    CalleeTypeShape, ALL_CALLEE_TYPE_SHAPES {
        FnBoundGeneric => "fn_bound_generic",
        TraitBoundGeneric => "trait_bound_generic",
        DynTrait => "dyn_trait",
        ImplTrait => "impl_trait",
        FnPointer => "fn_pointer",
        Nominal => "nominal",
        Unknown => "unknown",
    }
}

/// The formal that supplies a callee. Ordinals exclude the receiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalleeSupplier {
    Parameter(u32),
    ClosureParameter(u32),
    Receiver,
}

impl CalleeSupplier {
    pub const fn code(self) -> u8 {
        match self {
            Self::Parameter(_) => 0,
            Self::ClosureParameter(_) => 1,
            Self::Receiver => 2,
        }
    }
    pub const fn ordinal(self) -> Option<u32> {
        match self {
            Self::Parameter(n) | Self::ClosureParameter(n) => Some(n),
            Self::Receiver => None,
        }
    }
    pub const fn from_parts(kind: u8, ordinal: Option<u32>) -> Option<Self> {
        match (kind, ordinal) {
            (0, Some(n)) => Some(Self::Parameter(n)),
            (1, Some(n)) => Some(Self::ClosureParameter(n)),
            (2, None) => Some(Self::Receiver),
            _ => None,
        }
    }
}

impl fmt::Display for CalleeSupplier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parameter(n) => write!(f, "parameter {n}"),
            Self::ClosureParameter(n) => write!(f, "closure_parameter {n}"),
            Self::Receiver => f.write_str("receiver"),
        }
    }
}

/// Blob-local syntax evidence. No resolution or active model participates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalleeProvenanceFact {
    pub provenance: CalleeProvenance,
    pub supplier: Option<CalleeSupplier>,
    pub shape: CalleeTypeShape,
    pub bounds: Vec<String>,
}

/// What one language's structural lowering says about a call site beyond the
/// receiver and argument roles the shared fact arena already records.
///
/// The shared arena models one positional group, one named group, a receiver
/// and a callee. That is enough to say `Function` versus `Method` and nothing
/// else, so every refinement here comes from the grammar node itself: a Java
/// `object_creation_expression` is a constructor call, a Scala
/// `infix_expression` is an infix application, and a Scala `call_expression`
/// whose own function is another `call_expression` continues that call's
/// argument-list sequence rather than starting a new call site.
///
/// Every field is a refinement of an honest baseline, never a replacement for
/// missing structure. A language that says nothing keeps the baseline: kind
/// from receiver presence, [`CallShapeCoverage::Exact`] coverage, and one
/// call site per call node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallSiteFacts {
    /// Producer proof that method lookup uses the written callee name.
    /// Rust certifies only valid method-call syntax in the primary parse tree;
    /// reparsed macro operands and other languages leave this false. This is
    /// independent of call kind and argument coverage.
    pub callee_name_fixed_by_method_syntax: bool,
    pub callee_provenance: Option<CalleeProvenanceFact>,
    /// The refined call kind. `None` keeps the receiver-derived baseline.
    pub call_kind: Option<CallKind>,
    /// How much of this site's argument structure the lowering could read.
    pub coverage: CallShapeCoverage,
    /// Whether this call's argument list continues the argument-list sequence
    /// of the call in its own callee position, as a Scala curried application
    /// `f(a)(b)` does. False everywhere the outer application applies the
    /// *result* of the inner one, which is what `f(a)(b)` means in JavaScript.
    pub continues_callee_groups: bool,
    /// How the callee name follows from the recorded name token.
    pub callee_spelling: CalleeSpelling,
}

impl CallSiteFacts {
    /// The baseline: kind from receiver presence, readable arguments, one
    /// site per call node. Chain [`CallSiteFacts::continuing`] off this to
    /// refine only the argument-list sequence.
    pub const fn unrefined() -> Self {
        Self::of_coverage(CallShapeCoverage::Exact)
    }

    /// A site whose kind the grammar names exactly, with readable arguments.
    pub const fn of_kind(call_kind: CallKind) -> Self {
        Self {
            call_kind: Some(call_kind),
            coverage: CallShapeCoverage::Exact,
            continues_callee_groups: false,
            callee_provenance: None,
            callee_spelling: CalleeSpelling::Written,
            callee_name_fixed_by_method_syntax: false,
        }
    }

    /// A site whose kind stays at the receiver-derived baseline but whose
    /// argument structure the lowering could only partly (or not at all) read.
    pub const fn of_coverage(coverage: CallShapeCoverage) -> Self {
        Self {
            call_kind: None,
            coverage,
            continues_callee_groups: false,
            callee_provenance: None,
            callee_spelling: CalleeSpelling::Written,
            callee_name_fixed_by_method_syntax: false,
        }
    }

    /// Mark this application as one more argument list of the call in its
    /// callee position.
    pub const fn continuing(mut self) -> Self {
        self.continues_callee_groups = true;
        self
    }

    /// Mark this site's callee name as derived from its recorded token.
    pub const fn spelled(mut self, callee_spelling: CalleeSpelling) -> Self {
        self.callee_spelling = callee_spelling;
        self
    }
}

/// Per-file knowledge a language spec gathers once, before any call site is
/// classified, because the answer for one call lives elsewhere in the file.
///
/// It carries two axes. C and C++ record the callee names whose argument list
/// is produced by a macro this analyzer does not expand — `FOO(a, b)` where
/// `FOO` is a function-like macro has a source argument count that is not the
/// called callable's arity, and the answer is the set of function-like macro
/// definitions in the translation unit. Ruby records the start bytes of the
/// bare identifier nodes that are zero-argument call sites — whether `x` reads
/// a local variable or calls a method depends on the assignments and
/// parameters lexically before it in the enclosing callable. Both are one
/// scan of the tree rather than one scan per node.
#[derive(Debug, Default, Clone)]
pub struct CallSiteContext {
    primary_method_calls: HashSet<usize>,
    macro_derived_callees: HashSet<String>,
    identifier_call_starts: HashSet<usize>,
    binding_candidate_verdicts: HashMap<usize, BindingCandidateVerdict>,
    binding_candidates_open: bool,
    test_attribute_scopes: HashMap<usize, bool>,
    test_attributes_open: bool,
}

impl CallSiteContext {
    pub fn with_primary_method_calls(mut self, calls: HashSet<usize>) -> Self {
        self.primary_method_calls = calls;
        self
    }

    pub fn is_primary_method_call(&self, node_id: usize) -> bool {
        self.primary_method_calls.contains(&node_id)
    }

    pub fn with_macro_derived_callees(names: HashSet<String>) -> Self {
        Self {
            macro_derived_callees: names,
            ..Self::default()
        }
    }

    pub fn with_identifier_call_starts(starts: HashSet<usize>) -> Self {
        Self {
            identifier_call_starts: starts,
            ..Self::default()
        }
    }

    /// Whether a call to `callee` expands a macro, so its source argument list
    /// is not the callable's argument list.
    pub fn is_macro_derived_callee(&self, callee: &str) -> bool {
        self.macro_derived_callees.contains(callee)
    }

    /// Whether the identifier node starting at `start_byte` is a call site.
    pub fn is_identifier_call_at(&self, start_byte: usize) -> bool {
        self.identifier_call_starts.contains(&start_byte)
    }

    /// File-local binder classification shared by structural extraction.
    /// Other adapters leave this empty and keep their existing per-node path.
    pub fn with_binding_candidate_verdicts(
        verdicts: HashMap<usize, BindingCandidateVerdict>,
    ) -> Self {
        Self {
            binding_candidate_verdicts: verdicts,
            ..Self::default()
        }
    }

    /// A Rust preparation work limit was reached. Preserve syntax facts but
    /// make every unresolved binder classification explicitly Open.
    pub fn with_open_binding_candidates() -> Self {
        Self {
            binding_candidates_open: true,
            test_attributes_open: true,
            ..Self::default()
        }
    }

    pub fn with_test_attribute_scopes(mut self, scopes: HashMap<usize, bool>) -> Self {
        self.test_attribute_scopes = scopes;
        self
    }

    pub fn test_attribute_scope_unshadowed(&self, node_id: usize) -> bool {
        !self.test_attributes_open
            && self.test_attribute_scopes.get(&node_id).copied() == Some(true)
    }

    pub fn test_attribute_scope_scans(&self) -> usize {
        self.test_attribute_scopes.len()
    }

    pub fn binding_candidate_verdict_at(
        &self,
        syntax_id: usize,
    ) -> Option<BindingCandidateVerdict> {
        self.binding_candidate_verdicts
            .get(&syntax_id)
            .copied()
            .or(self
                .binding_candidates_open
                .then_some(BindingCandidateVerdict::Open))
    }
}

#[test]
fn callable_vocabularies_are_unique_and_round_trip() {
    super::assert_vocabulary_round_trip!(ALL_CALL_KINDS, CallKind);
    super::assert_vocabulary_round_trip!(ALL_CALLEE_PROVENANCES, CalleeProvenance);
    super::assert_vocabulary_round_trip!(ALL_CALLEE_TYPE_SHAPES, CalleeTypeShape);
    super::assert_vocabulary_round_trip!(ALL_ARGUMENT_LIST_KINDS, ArgumentListKind);
    super::assert_vocabulary_round_trip!(ALL_CALL_SHAPE_COVERAGES, CallShapeCoverage);
    super::assert_vocabulary_round_trip!(ALL_APPLICABILITY_VERDICTS, ApplicabilityVerdict);
    super::assert_vocabulary_round_trip!(ALL_INVOCATION_PHASES, InvocationPhase);
    super::assert_vocabulary_round_trip!(ALL_ARGUMENT_CONVERSIONS, ArgumentConversion);
    super::assert_vocabulary_round_trip!(ALL_CALLABLE_REJECTION_REASONS, CallableRejectionReason);
    super::assert_vocabulary_round_trip!(ALL_SELECTION_RESOLUTIONS, SelectionResolution);
    super::assert_vocabulary_round_trip!(ALL_RECEIVER_CONTRACTS, ReceiverContract);
    super::assert_vocabulary_round_trip!(ALL_SIGNATURE_COVERAGES, SignatureCoverage);
    super::assert_vocabulary_round_trip!(ALL_DECLARATION_ROLES, DeclarationRole);

    assert!(CallKind::from_label("not_a_kind").is_none());
    assert!(CallableRejectionReason::from_label("not_a_reason").is_none());
}
