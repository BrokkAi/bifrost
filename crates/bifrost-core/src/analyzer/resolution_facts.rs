//! Immutable, file-local inputs to compositional name and type resolution.
//!
//! A language walk produces these rows from the syntax tree it is already
//! traversing and carries them in [`ParsedFile`](super::parsed_file::ParsedFile).
//! They deliberately stop before binding a reference to a declaration: that
//! answer depends on the selected workspace revision, while every row here is
//! a function of this file's bytes alone. The analyzer store can therefore
//! persist the rows by blob identity and compose them for any worktree later.
//!
//! IDs are dense only within one file. They make the relations compact and
//! avoid repeating source spans or spellings without creating a Rust-side
//! arena whose lifetime escapes the parse operation.

use super::model::{CodeUnit, ProcedureKind};
use super::source_facts::SourceOccurrenceId;
use super::structural::occurrences::labelled_enum;
use super::structural::resolution::{DeclaredVisibility, HoistingClass};
use crate::analyzer::dense_id::define_dense_id;
use crate::analyzer::type_layers::{LayerChange, TypeLayers};
use crate::hash::HashSet;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::hash::BuildHasher;

pub fn dense_ordinal(index: usize, relation: &str) -> u32 {
    u32::try_from(index).unwrap_or_else(|_| panic!("{relation} count exceeds u32"))
}

/// Return the active scope from a producer's nonempty scope stack.
#[inline]
pub fn current_scope_id(scopes: &[ResolutionScopeId], empty_message: &str) -> ResolutionScopeId {
    *scopes.last().expect(empty_message)
}

macro_rules! resolution_id {
    ($name:ident) => {
        define_dense_id! {
            #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
            pub struct $name {
                new: pub,
                get: pub,
                index: pub,
                try_from_index: pub,
            }
        }
    };
}

resolution_id!(ResolutionNameId);
resolution_id!(ResolutionScopeId);
resolution_id!(ResolutionSiteId);
resolution_id!(ResolutionTypeSlotId);
resolution_id!(ResolutionTypeRelationId);
resolution_id!(ResolutionJvmAliasId);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionNameFact {
    pub id: ResolutionNameId,
    pub spelling: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionScopeKind {
    CompilationUnit,
    Package,
    TypeBody,
    Executable,
    Initializer,
    Block,
    /// A file-local import block nested within a language package.
    File,
}

/// Whether a scope continues the lexical chain its parent offers.
///
/// Most scopes do: a block sees the names its enclosing block declared, a
/// method body sees its type's members. Some languages have a scope that is a
/// new root for name lookup even though it is written inside another scope.
/// Rust's module is one: a path's first segment is looked up in the current
/// module's own items and then the preludes, never in an ancestor module, so
/// `mod inner { fn f(_: OuterType) {} }` does not compile without a `use`.
///
/// The property belongs to the scope because only the language that emitted it
/// knows it. The lowering reads the flag and nothing else; it never asks which
/// language produced the fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionScopeInheritance {
    /// Names visible in the parent scope are visible here.
    Lexical,
    /// Name lookup stops at this scope. Its own declarations and imports are
    /// visible; the parent's are not.
    Root,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionScopeFact {
    pub id: ResolutionScopeId,
    pub parent: Option<ResolutionScopeId>,
    pub owner: Option<ResolutionSiteId>,
    pub kind: ResolutionScopeKind,
    pub inheritance: ResolutionScopeInheritance,
    pub start_byte: usize,
    pub end_byte: usize,
}

/// A semantic lookup continuation overriding syntax containment.
/// Missing rows retain the containment parent; an explicit None stops lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionScopeContinuationFact {
    pub scope: ResolutionScopeId,
    pub parent: Option<ResolutionScopeId>,
}

/// Walk a validated, file-local scope chain without recursive stack growth.
pub fn find_scope_in_chain(
    start: Option<ResolutionScopeId>,
    mut parent: impl FnMut(ResolutionScopeId) -> Option<ResolutionScopeId>,
    mut eligible: impl FnMut(ResolutionScopeId) -> bool,
) -> Option<ResolutionScopeId> {
    let mut cursor = start;
    while let Some(scope) = cursor {
        if eligible(scope) {
            return Some(scope);
        }
        cursor = parent(scope);
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolutionBindingLookup {
    WholeScope,
    Ordered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionBindingSlotFact {
    pub declaration: ResolutionSiteId,
    pub lookup: ResolutionBindingLookup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolutionBindingEventKind {
    Parameter,
    Assign,
    Augment,
    Delete,
    Annotation,
    Import,
    Function,
    Class,
    Iteration,
    With,
    Exception,
    Pattern,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionBindingEventFact {
    pub ordinal: u32,
    pub slot: ResolutionSiteId,
    pub target: ResolutionSiteId,
    pub kind: ResolutionBindingEventKind,
    pub value: Option<ResolutionTypeSlotId>,
    pub authored_declaration: Option<ResolutionSiteId>,
    /// Direct structured value source; a possible alias, never a binding proof.
    pub source_reference: Option<ResolutionSiteId>,
}

/// Evaluation phase for a binding occurrence, not its source inventory ordinal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionBindingEventTimingFact {
    pub event: u32,
    pub execution_scope: ResolutionScopeId,
    pub entry_byte: usize,
    pub commit_byte: usize,
    pub commit_phase: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolutionBindingObservationKind {
    Immediate,
    Deferred,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionBindingObservationFact {
    pub reference: ResolutionSiteId,
    pub execution_scope: ResolutionScopeId,
    pub point_byte: usize,
    pub kind: ResolutionBindingObservationKind,
}

/// Syntax only; an attribute/name is a typing constant only after binding proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PythonNativePredicateKind {
    Name,
    Attribute,
    True,
    False,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PythonNativePredicateFact {
    pub predicate: ResolutionSiteId,
    pub kind: PythonNativePredicateKind,
    pub operand: Option<ResolutionSiteId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolutionBindingDirectiveKind {
    Global,
    Nonlocal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionBindingDirectiveFact {
    pub reference: ResolutionSiteId,
    pub kind: ResolutionBindingDirectiveKind,
    pub target: Option<ResolutionSiteId>,
}

labelled_enum! {
    ResolutionSiteKind, ALL_RESOLUTION_SITE_KINDS {
        PackageDeclaration => "package_declaration",
        ImportDeclaration => "import_declaration",
        ModuleDeclaration => "module_declaration",
        MacroDeclaration => "macro_declaration",
        TypeAliasDeclaration => "type_alias_declaration",
        TypeDeclaration => "type_declaration",
        CallableDeclaration => "callable_declaration",
        ConstructorDeclaration => "constructor_declaration",
        ValueDeclaration => "value_declaration",
        Initializer => "initializer",
        TypeReference => "type_reference",
        ValueReference => "value_reference",
        CallableReference => "callable_reference",
        ConstructorReference => "constructor_reference",
        MemberReference => "member_reference",
        ModuleReference => "module_reference",
        MacroReference => "macro_reference",
        Call => "call",
        /// A source pattern that may request an extractor invocation.
        Pattern => "pattern",
        Literal => "literal",
        UnsupportedRoute => "unsupported_route",
        UnsupportedDeclaration => "unsupported_declaration",
        UnsupportedExpression => "unsupported_expression",
        /// A reference the producer writes for its own lowering, not one a
        /// user wrote (a trait's `Self` lower bound names the trait). It is
        /// resolved like any reference but publishes no range, so no point
        /// or usage row stands for it.
        SyntheticReference => "synthetic_reference",
        UnaryExpression => "unary_expression",
        /// An identifier key in an elided Go composite literal. The shared
        /// engine chooses lexical expression lookup for map/sequence owners
        /// and qualified field lookup for a struct owner.
        CompositeLiteralKeyReference => "composite_literal_key_reference",
        BinaryExpression => "binary_expression",
        ConditionalExpression => "conditional_expression",
        /// A stable import qualifier whose head is looked up lexically before
        /// the import continues through a package or a projected value type.
        ImportQualifierReference => "import_qualifier_reference",
        /// A lexical binding site with no declaration or reference occurrence.
        AliasBinding => "alias_binding",
        // Append-only: persisted site-kind codes are positions in this list.
        BindingSlotDeclaration => "binding_slot_declaration",
        /// A member reference implied by source syntax whose anchor range
        /// does NOT spell the member's name. It is resolved as a member
        /// reference, published with the anchor's real range, reported by
        /// usage projection, never returned by point lookup, and never
        /// edited by rename. It is the callee of exactly one call fact and
        /// denotes an implied method invocation, never a constructor, field
        /// access, type reference, inheritance or super call.
        ConventionReference => "convention_reference",
    }
}

impl ResolutionSiteKind {
    /// Whether this site kind can carry the given receiver origin.
    pub const fn permits_receiver_origin(
        self,
        origin: Option<ResolutionCallableReceiverOrigin>,
    ) -> bool {
        !matches!(
            (self, origin),
            (
                Self::ConventionReference,
                Some(ResolutionCallableReceiverOrigin::Super)
            )
        )
    }

    /// Both authored variables and canonical name slots carry value properties.
    pub const fn is_value_declaration(self) -> bool {
        matches!(self, Self::ValueDeclaration | Self::BindingSlotDeclaration)
    }
}

/// One positioned semantic site. Identifier rows point at the site rather
/// than duplicating its range; expression-only sites have no identifier row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionSiteFact {
    pub id: ResolutionSiteId,
    pub scope: ResolutionScopeId,
    pub kind: ResolutionSiteKind,
    pub start_byte: usize,
    pub end_byte: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionIdentifierRole {
    Declaration,
    Reference,
    /// A binding route only; never a declaration or reference occurrence.
    Alias,
}

impl ResolutionIdentifierRole {
    /// Whether this identifier publishes a semantic reference site.
    pub const fn publishes_semantic_reference(self) -> bool {
        matches!(self, Self::Reference)
    }
}

labelled_enum! {
    ResolutionNamespace, ALL_RESOLUTION_NAMESPACES {
        Type => "type",
        Value => "value",
        Callable => "callable",
        // Constructor declarations and constructor-call sites. Constructors use
        // the source type name, but they do not participate in ordinary type or
        // method lookup.
        Constructor => "constructor",
        // Macro lookup is independent of Rust's type and value domains.
        Macro => "macro",
        // A declaration that participates only in compile-time constant lookup.
        Constant => "constant",
        // A grammar-level ambiguous name whose classification depends on the
        // selected bindings (for example a Java receiver can be a value or a
        // static type qualifier).
        TypeOrValue => "type_or_value",
        // A file-scoped imported package binding, never a nominal type or value.
        Package => "package",
    }
}

impl ResolutionNamespace {
    /// Stable canonical-hash spelling. This predates the persisted SQL label
    /// for the grammar-ambiguous namespace and therefore remains distinct.
    pub const fn identity_label(self) -> &'static str {
        match self {
            Self::TypeOrValue => "type-or-value",
            _ => self.label(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PositionedIdentifierFact {
    pub site: ResolutionSiteId,
    pub name: ResolutionNameId,
    pub role: ResolutionIdentifierRole,
    pub namespace: ResolutionNamespace,
    /// Type/value context for a qualified member lookup. `None` means lexical,
    /// package/module, or otherwise unqualified lookup.
    pub qualifier: Option<ResolutionTypeSlotId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionBinderKind {
    Type,
    Callable,
    Constructor,
    Field,
    Local,
    Parameter,
    Pattern,
    Import,
    /// Bind the same name to a canonical declaration in this fragment.
    Alias {
        target: ResolutionSiteId,
    },
    Macro,
}

/// The lexical interval in which one declaration participates in lookup.
/// For Alias, `declaration` identifies the alias site and its Alias identifier;
/// the target remains the only declaration and keeps its original scope.
/// Repeated facts for one declaration describe disjoint activation intervals,
/// in deterministic interval order. Interval zero retains its legacy identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionBinderFact {
    pub declaration: ResolutionSiteId,
    pub scope: ResolutionScopeId,
    pub kind: ResolutionBinderKind,
    pub hoisting: HoistingClass,
    pub activation_start: usize,
    pub activation_end: usize,
}

impl ResolutionBinderFact {
    pub fn scope_wide(
        declaration: ResolutionSiteId,
        kind: ResolutionBinderKind,
        scope: ResolutionScopeFact,
    ) -> Self {
        Self {
            declaration,
            scope: scope.id,
            kind,
            hoisting: HoistingClass::ScopeWide,
            activation_start: scope.start_byte,
            activation_end: scope.end_byte,
        }
    }
}

/// One pattern token that names a declaration before it declares one.
///
/// Rust decides this at name resolution: a bare identifier in a refutable
/// pattern is a path to a unit variant or a constant when one is visible, and
/// a fresh binding otherwise. The producer cannot know which, so it publishes
/// both halves at the same source range: an ordinary Value-namespace
/// reference at `reference`, and an ordinary binder whose declaration is
/// `declaration`.
///
/// This row is the producer's statement that the binder is the weaker of the
/// two. The lowering publishes the binder at a precedence that every enclosing
/// lexical route already beats, so a visible unit variant or constant wins and
/// the binder answers only when the outward lookup proves empty. An outward
/// lookup that proves nothing leaves the answer incomplete, which is the
/// honest report: neither half was decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionConditionalBinderFact {
    pub reference: ResolutionSiteId,
    pub declaration: ResolutionSiteId,
}

labelled_enum! {
    ResolutionTypeSlotRole, ALL_RESOLUTION_TYPE_SLOT_ROLES {
        TargetTypeIdentity => "target_type_identity",
        DeclaredValue => "declared_value",
    /// One value observed at a declaration's assignment boundary. This stays
    /// separate from `DeclaredValue`: Java assignments do not change the
    /// declaration's static type.
        AssignmentValue => "assignment_value",
    /// One value observed at a callable's return boundary. This stays
    /// separate from the callable's declared result type.
        ReturnValue => "return_value",
        Receiver => "receiver",
        Argument => "argument",
        CallResult => "call_result",
        ExpressionValue => "expression_value",
    /// One argument written with explicit spread/expansion syntax. Its type
    /// may be unknown independently of this proven application shape.
        SpreadArgument => "spread_argument",
    }
}

impl ResolutionTypeSlotRole {
    pub const fn is_call_argument(self) -> bool {
        matches!(self, Self::Argument | Self::SpreadArgument)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionTypeSlotFact {
    pub id: ResolutionTypeSlotId,
    pub site: ResolutionSiteId,
    pub role: ResolutionTypeSlotRole,
}

labelled_enum! {
    DeclarationTypeRole, ALL_DECLARATION_TYPE_ROLES {
        Value => "value",
        Parameter => "parameter",
        Return => "return",
        Identity => "identity",
        // Exact alias owner, before receiver payload projection or dereference.
        NominalIdentity => "nominal_identity",
        // The declared type of a callable's first result. A multi-value callable
        // has no single Return row, so a binder of its first result reads this.
        // Appended last: the persisted role code is this enum's index.
        CallableFirstResult => "callable_first_result",
        // Unordered observed runtime values of a local or pattern binder.
        // Appended to preserve every existing persisted role index.
        ObservedValue => "observed_value",
        // A bare reference to a callable that the language evaluates as a value.
        // Appended to preserve every existing persisted role index.
        EvaluatedValue => "evaluated_value",
    }
}

/// A declaration's value, producer-only until its first reader designs publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionDeclarationValueFact {
    pub declaration: ResolutionSiteId,
    pub output: ResolutionTypeSlotId,
    pub kind: ResolutionDeclarationValueKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolutionDeclarationValueKind {
    TypeObject,
    Callable,
}

/// A body return observation, producer-only until its first reader designs publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionCallableReturnFact {
    pub callable: ResolutionSiteId,
    pub return_site: ResolutionSiteId,
    pub value: ResolutionTypeSlotId,
}

/// The type-bearing slot attached to a declaration. The slot's value is
/// supplied by a projection or transfer row; this relation stores no target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeclarationTypeSlotFact {
    pub declaration: ResolutionSiteId,
    pub slot: ResolutionTypeSlotId,
    pub role: DeclarationTypeRole,
}

labelled_enum! {
    BindingProjectionKind, ALL_BINDING_PROJECTION_KINDS {
        TargetTypeIdentity => "target_type_identity",
        TargetDeclaredValueType => "target_declared_value_type",
        TargetCallableResultType => "target_callable_result_type",
        // Project the owning type of the constructor declaration selected for an
        // object-creation call. This makes construction depend on constructor
        // binding while retaining a separate type reference for navigation.
        TargetConstructorOwnerType => "target_constructor_owner_type",
        // Preserve both structured interpretations of an ambiguous qualifier;
        // the evaluator selects the one whose binding and use context agree.
        TargetTypeOrDeclaredValueType => "target_type_or_declared_value_type",
        // Project the declaration that owns the members a literal names, which
        // is the target itself whenever the target owns a member scope. An enum
        // struct variant is a constructor that owns its own fields, so the
        // constructor rule `TargetTypeIdentity` applies -- answer the enum for
        // `Enum::Variant` -- is exactly wrong for a struct literal's owner.
        TargetMemberOwnerType => "target_member_owner_type",
        // Follow alias owners without substituting a receiver-reachable payload.
        TargetNominalTypeIdentity => "target_nominal_type_identity",
        // A later result of a multi-value callable. It names the callee like the
        // first result does, but no declared type is published for it yet, so it
        // never takes the first result's type. Appended last: the persisted kind
        // code is this enum's index.
        TargetCallableLaterResultType => "target_callable_later_result_type",
        // Bind Java method/constructor references and C# member names while
        // invocation semantics are unmodeled. The reference namespace chooses
        // the member family. The ExpressionValue
        // output carries binding completion only, never the callable's return
        // type or an inferred functional-interface type. No CallFact is needed.
        // Append only: the persisted codec is this vocabulary's index. The
        // variant was renamed, but its persisted label and serde name stay the
        // original `non_invoking_member_reference`.
        #[serde(rename = "non_invoking_member_reference")]
        BindingOnlyMemberReference => "non_invoking_member_reference",
        // A Scala term written without an argument list. This records the
        // source selection shape only: binding, evaluation, implicit
        // application, and eta conversion remain separate obligations.
        // Append only: the persisted codec is this vocabulary's index.
        BareTermBinding => "bare_term_binding",
        // The same binding shape where the Scala AST proves that the use has
        // no expected type. Only this narrower marker permits non-application
        // specificity; its position is source evidence, not a type guess.
        BareTermBindingNoExpectedType => "bare_term_binding_no_expected_type",
    }
}

impl BindingProjectionKind {
    pub const fn is_bare_term_binding(self) -> bool {
        matches!(
            self,
            Self::BareTermBinding | Self::BareTermBindingNoExpectedType
        )
    }

    /// A projection from a callable reference to one of its call results. The
    /// first and the later results share this shape; only the first result's
    /// declared type is published as a first-result declaration.
    pub const fn is_callable_result(self) -> bool {
        matches!(
            self,
            Self::TargetCallableResultType | Self::TargetCallableLaterResultType
        )
    }
}

/// Copy a property of whichever declaration the reference eventually binds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BindingProjectionFact {
    pub reference: ResolutionSiteId,
    pub output: ResolutionTypeSlotId,
    pub kind: BindingProjectionKind,
}

impl BindingProjectionFact {
    pub const fn target_type_identity(
        reference: ResolutionSiteId,
        output: ResolutionTypeSlotId,
    ) -> Self {
        Self {
            reference,
            output,
            kind: BindingProjectionKind::TargetTypeIdentity,
        }
    }

    pub const fn target_declared_value_type(
        reference: ResolutionSiteId,
        output: ResolutionTypeSlotId,
    ) -> Self {
        Self {
            reference,
            output,
            kind: BindingProjectionKind::TargetDeclaredValueType,
        }
    }
}

labelled_enum! {
    ResolutionTypeTransferKind, ALL_RESOLUTION_TYPE_TRANSFER_KINDS {
        TypeIdentity => "type_identity",
        /// Independently declared type surfaces form one producer with several
        /// inputs. Its values are their union and completion includes every
        /// input. This does not represent ambiguous lexical alternatives.
        TypeUnion => "type_union",
        /// An alias can retain reference or pointer qualifiers around its
        /// target without turning that type object into a runtime value.
        TypeAlias => "type_alias",
        DeclaredType => "declared_type",
        Initialization => "initialization",
        /// Select one component type from a resolved structural container.
        ComponentElement => "component_element",
        ComponentKey => "component_key",
        ComponentValue => "component_value",
        /// Discharge the one unproven indirection layer that the `Option` and
        /// `Result` payload encoding adds, at a `?`, `.unwrap()` or
        /// `.expect(..)` site. The output is a call result, so the zero-delta
        /// `Initialization` transfer carries it into a binding unchanged.
        Unwrap => "unwrap",
        Assignment => "assignment",
        /// Construct a runtime value from its type. Calls publish CallResult;
        /// literal expressions publish ExpressionValue without inventing a call.
        Construction => "construction",
        Receiver => "receiver",
        Argument => "argument",
        Return => "return",
        UnaryIndirection => "unary_indirection",
        /// Construct a pointer or reference value from a runtime operand.
        /// Validated tuples distinguish ordinary addressable/runtime-only
        /// pointers from a borrowed runtime reference that adds a reference
        /// indirection while converting the operand to a non-addressable value.
        AddressOf => "address_of",
        /// Apply a proven surrounding type to an expression whose language
        /// syntax takes its type from context, such as Go's untyped nil.
        Contextual => "contextual",
        /// Carry an operand's proven type into a unary or binary expression
        /// whose result type is determined by that operand.
        ExpressionResult => "expression_result",
        /// Combine runtime operand types through the language's numeric rule.
        NumericPromotion => "numeric_promotion",
        /// A proven String operand decides concatenation; otherwise promote.
        StringConcatenation => "string_concatenation",
        /// Unordered union of observed runtime values from an initializer and
        /// local writes. All inputs contribute values and completion; this is
        /// one producer and does not apply type-union trait-bound semantics.
        ValueJoin => "value_join",
        // Append kinds: declaration ordinals are persisted vocabulary codes.
        /// Select the value of an indexing expression, with language-owned
        /// component selection and result addressability.
        ComponentIndex => "component_index",
        /// Select the second result of a comma-ok indexing expression.
        ComponentIndexOk => "component_index_ok",
        /// Select a sliced operand type or its constructed slice shape.
        ComponentSlice => "component_slice",
        /// Select the first result of comma-ok indexing, whose operand must
        /// support that two-result operation.
        ComponentCommaOkValue => "component_comma_ok_value",
        /// Validate an index/dimension operand under the language rule.
        /// Adds completion and validity to the output, never operand values.
        IndexOperand => "index_operand",
        /// Require conversion to the output's Element component under the
        /// language rule. Adds completion and validity, never operand values.
        ElementOperand => "element_operand",
        /// Project argument zero only when selected nominal identity proves a
        /// language wrapper; otherwise preserve the written head. Kinds are
        /// append-only because their ordinals are persisted vocabulary codes.
        ConditionalPayload => "conditional_payload",
        /// Rust default binding modes. A pattern binder takes a component of
        /// the matched value; when the matched value is itself a reference,
        /// the binder takes that component behind one more reference layer.
        /// This is the component row: its input is the component and its
        /// layer change is empty. The evaluator derives the reference layer
        /// and its mutability from the matched value. Every component row is paired with
        /// one `BindingModeScrutinee` row into the same output. Kinds are
        /// append-only because their ordinals are persisted vocabulary codes.
        BindingMode => "binding_mode",
        /// Name the matched value of a `BindingMode` output. Its solved
        /// reference indirection decides whether the component's reference
        /// layer applies, and it adds the matched value's completion to the
        /// output, never the matched value itself (delta 0, `ToNoValue`). Like
        /// `IndexOperand` and `ElementOperand` it is a completion-carrying
        /// input that is not a value producer, but it is not an operand gate:
        /// `is_operand_gate` selects rows that the language operand-gate
        /// evaluator checks against an already computed output, whereas this
        /// row is read by the binding-mode evaluator before the output has a
        /// value.
        BindingModeScrutinee => "binding_mode_scrutinee",
        /// The value a Rust `for` loop binds. The output is the iteration
        /// source's `IntoIterator::Item`: the language certifies the source's
        /// type from selected identity evidence and names the written type
        /// argument (or the standard trait's `Item` binding) that supplies it.
        /// A source whose identity is not certified contributes no value, so a
        /// locally shadowed container or trait stays fail-closed. Kinds are
        /// append-only because their ordinals are persisted vocabulary codes.
        IterationElement => "iteration_element",
        /// The item `.iter()` yields from a certified standard container: the
        /// container's element behind one more reference layer.
        IteratorReferenceItem => "iterator_reference_item",
        /// The first element of the two-element item `.iter()` yields from a
        /// certified standard map container.
        IteratorTupleItemFirst => "iterator_tuple_item_first",
        /// The second element of the two-element item `.iter()` yields from a
        /// certified standard map container.
        IteratorTupleItemSecond => "iterator_tuple_item_second",
        /// The payload `Option::map` hands its closure from a certified
        /// standard `Option`.
        IteratorOptionPayload => "iterator_option_payload",
        /// The payload `Option::as_ref()` hands a later `Option::map`/`map_or`
        /// closure from a certified standard `Option`, behind one reference
        /// layer the borrow adds.
        IteratorOptionRefPayload => "iterator_option_ref_payload",
        /// The element of a homogeneous sequence literal. Every source value
        /// must share one type identity and one pointer/reference shape, so a
        /// heterogeneous or valueless literal contributes no element. Array
        /// literals are language syntax, not standard-library identities, so
        /// this row needs no external boundary.
        SequenceLiteralElement => "sequence_literal_element",
        /// The `Item = Ty` associated-type binding written on a trait bound.
        /// Its output is the bounded type's frontier, and only a certified
        /// standard iteration trait's binding supplies an iteration element.
        TraitBoundItem => "trait_bound_item",
        /// The element `.into_iter()` yields from a sequence literal. Rust
        /// 2021 and later iterate an array literal by value; 2015 and 2018
        /// resolve the call through the array's reference, so the element is
        /// borrowed. The evaluation step decides from the crate edition, so an
        /// uncertified edition contributes no element.
        SequenceLiteralIntoIter => "sequence_literal_into_iter",
        /// A structural, value-free gate that names the adapter call a
        /// certification depends on. Its source is that call's `CallResult`
        /// slot; the row produces nothing and only lets the evaluation step
        /// refuse an element whose adapter selected a workspace member.
        IterationAdapterGate => "iteration_adapter_gate",
    }
}

impl ResolutionTypeTransferKind {
    /// The rows of a Rust default-binding-mode output: the component and the
    /// matched-value row the evaluator reads together.
    pub const fn is_binding_mode(self) -> bool {
        matches!(self, Self::BindingMode | Self::BindingModeScrutinee)
    }

    /// The rows that project a structural component (or an iteration element)
    /// instead of forwarding a value. The shared evaluator excludes them from
    /// ordinary value edges and reads each through its own step.
    pub const fn is_structural_projection(self) -> bool {
        self.component_kind().is_some() || self.is_iteration_item()
    }

    /// The rows the shared iteration step evaluates. A trait-bound item
    /// binding is a structural link the source walk reads, not an element row.
    pub const fn is_iteration_element_row(self) -> bool {
        self.is_iteration_item()
            && !matches!(self, Self::TraitBoundItem | Self::IterationAdapterGate)
    }

    /// A structural link that names evidence for another row and produces no
    /// value of its own.
    pub const fn is_iteration_evidence_link(self) -> bool {
        matches!(self, Self::TraitBoundItem | Self::IterationAdapterGate)
    }

    pub const fn is_iteration_item(self) -> bool {
        matches!(
            self,
            Self::IterationElement
                | Self::SequenceLiteralElement
                | Self::SequenceLiteralIntoIter
                | Self::IteratorReferenceItem
                | Self::IteratorTupleItemFirst
                | Self::IteratorTupleItemSecond
                | Self::IteratorOptionPayload
                | Self::IteratorOptionRefPayload
                | Self::TraitBoundItem
                | Self::IterationAdapterGate
        )
    }

    pub const fn is_operand_gate(self) -> bool {
        matches!(self, Self::IndexOperand | Self::ElementOperand)
    }

    pub const fn is_operand_promotion(self) -> bool {
        matches!(self, Self::NumericPromotion | Self::StringConcatenation)
    }

    pub const fn component_kind(self) -> Option<ResolutionTypeComponentKind> {
        match self {
            Self::ComponentElement => Some(ResolutionTypeComponentKind::Element),
            Self::ComponentKey => Some(ResolutionTypeComponentKind::Key),
            Self::ComponentValue
            | Self::ComponentIndex
            | Self::ComponentIndexOk
            | Self::ComponentCommaOkValue => Some(ResolutionTypeComponentKind::Value),
            Self::ComponentSlice => Some(ResolutionTypeComponentKind::Element),
            _ => None,
        }
    }
}

/// Explicit category/addressability transform for one typed-slot transfer.
///
/// This is producer-owned semantic data. Consumers must not reconstruct it
/// from `ResolutionTypeTransferKind`: language frontends know whether syntax
/// denotes a type object or a runtime value and whether that value is
/// addressable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionTypeTransferValueTransform {
    Preserve,
    ToRuntime {
        addressable: bool,
    },
    /// Produce a complete empty value set. Java `void` return declarations are
    /// the first producer: the type syntax is valid, but no runtime value may
    /// flow from a call.
    ToNoValue,
    /// Retain only type objects, preserving their category.
    TypeObjectOnly,
    /// Retain only runtime values and publish an addressable result.
    AddressableRuntimeOnly,
    /// Admit an addressable runtime operand and produce a non-addressable value.
    AddressableOperandOnly,
    /// Admit any runtime operand and produce a non-addressable value.
    RuntimeOnly,
    /// Admit a runtime operand and publish the type object of its static type.
    StaticTypeObject,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionTypeTransferFact {
    pub input: ResolutionTypeSlotId,
    pub output: ResolutionTypeSlotId,
    pub kind: ResolutionTypeTransferKind,
    /// The pointer and reference layers this transfer removes and adds, kept
    /// out of the common transfer-kind vocabulary.
    pub change: LayerChange,
    pub value_transform: ResolutionTypeTransferValueTransform,
}

impl std::fmt::Debug for ResolutionTypeTransferFact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolutionTypeTransferFact")
            .field("input", &self.input)
            .field("output", &self.output)
            .field("kind", &self.kind)
            .field("indirection_delta", &self.change.indirection_delta())
            .field(
                "reference_indirection_delta",
                &self.change.reference_delta(),
            )
            .field("value_transform", &self.value_transform)
            .finish()
    }
}

impl ResolutionTypeTransferFact {
    pub const fn new(
        input: ResolutionTypeSlotId,
        output: ResolutionTypeSlotId,
        kind: ResolutionTypeTransferKind,
        change: LayerChange,
        value_transform: ResolutionTypeTransferValueTransform,
    ) -> Self {
        Self {
            input,
            output,
            kind,
            change,
            value_transform,
        }
    }
}

labelled_enum! {
    ResolutionTypeComponentKind, ALL_RESOLUTION_TYPE_COMPONENT_KINDS {
        Element => "element",
        Key => "key",
        Value => "value",
    }
}

labelled_enum! {
    ResolutionTypeConstructorKind, ALL_RESOLUTION_TYPE_CONSTRUCTOR_KINDS {
        Sequence => "sequence",
        Map => "map",
        Channel => "channel",
        Slice => "slice",
        Array => "array",
        ChannelBoth => "channel_both",
        ChannelSend => "channel_send",
        ChannelReceive => "channel_receive",
    }
}

labelled_enum! {
    ResolutionBinaryOperator, ALL_RESOLUTION_BINARY_OPERATORS {
        Add => "add",
        Sub => "sub",
        Mul => "mul",
        Div => "div",
        Rem => "rem",
        BitAnd => "bit_and",
        BitOr => "bit_or",
        BitXor => "bit_xor",
        Shl => "shl",
        Shr => "shr",
    }
}

/// A runtime binary operation. Operand order is semantic; only the requesting
/// language provider can prove the result type from the two operand values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionBinaryOperationFact {
    pub output: ResolutionTypeSlotId,
    pub left: ResolutionTypeSlotId,
    pub right: ResolutionTypeSlotId,
    pub operator: ResolutionBinaryOperator,
}

/// A type constructor that produces its output after its element slot resolves.
/// The length preserves the written literal token and is present only for arrays.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResolutionTypeProductionFact {
    pub output: ResolutionTypeSlotId,
    pub element: ResolutionTypeSlotId,
    pub constructor: ResolutionTypeConstructorKind,
    pub length: Option<String>,
}

/// An uncertified macro result candidate. Identity and element agreement are
/// query-time obligations; source lowering never calls this a Vec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionMacroTypeCandidateFact {
    /// Source-local import visibility; grants no selected macro identity.
    pub lexical_import_shadow: bool,
    pub reference: ResolutionSiteId,
    pub site: ResolutionSiteId,
    pub output: ResolutionTypeSlotId,
    pub path: Vec<String>,
    pub elements: Vec<ResolutionTypeSlotId>,
}

/// A type written in a function shape, as a type-expression frontier plus the
/// reference layers written around it (`&T` is the identity slot of `T` with
/// one layer), the same split `ResolutionTypeArgumentFact` uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionFunctionShapeTypeFact {
    pub slot: ResolutionTypeSlotId,
    pub layers: TypeLayers,
}

/// The parenthesized function-family bound written on one type: the bound of a
/// type parameter (`F: FnMut(A) -> B`, inline or in a where clause) or of an
/// `impl Fn(A)` / `dyn Fn(A)` type.
///
/// This is syntax, not authority. `trait_head` is the identity slot of the
/// bound's written trait path; a consumer treats the shape as a function
/// family only when that slot resolves to the standard `Fn`, `FnMut` or
/// `FnOnce` trait, so a user trait that happens to be named `Fn` never
/// qualifies. The parameter and result slots are ordinary declared-type
/// lowerings, so an unresolved `A`, `B` or `Self::Item` keeps its own gaps.
///
/// An owner carries at most one shape. Two function-family bounds on one owner
/// publish none, and a bound that is not written as a parenthesized function
/// trait (a supertrait that implies `Fn`, a bare `fn(A)` pointer) publishes
/// none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionFunctionShapeFact {
    /// The identity slot of the bounded type parameter, `impl` type or `dyn` type.
    pub owner: ResolutionTypeSlotId,
    /// The identity slot of the bound's written trait path.
    pub trait_head: ResolutionTypeSlotId,
    /// The written parameter types, in source order.
    pub parameters: Vec<ResolutionFunctionShapeTypeFact>,
    /// The written `-> T`; absent when the bound writes no result.
    pub result: Option<ResolutionFunctionShapeTypeFact>,
}

/// One identifier binder of a closure's parameter list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionClosureBinderFact {
    /// The binder's value-declaration site; `slot` is a declared-value slot of it.
    pub declaration: ResolutionSiteId,
    pub slot: ResolutionTypeSlotId,
    /// Whether the parameter is written `|x: T|`. The annotation is the
    /// binder's type; an unannotated binder carries an `InferredType` gap on
    /// its declaration site instead.
    pub annotated: bool,
}

/// A closure expression written as a call argument, with the slots a
/// contextual signature fills. A closure is not a declaration: it owns no
/// definition, catalog node or callable signature, and only the evaluator
/// step that reads a formal's function shape reads these rows.
///
/// `value` is the closure's own expression value slot, the input of the
/// argument's `Argument` transfer. It stays untyped, so argument applicability
/// is unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionClosureLiteralFact {
    pub value: ResolutionTypeSlotId,
    /// True only when every parameter is an identifier binder, so that
    /// `parameters` is the closure's whole parameter list in order. A
    /// destructuring pattern, `_`, a macro or malformed syntax makes it false
    /// and publishes no binder: nothing may be filled from an incomplete row.
    pub complete: bool,
    pub parameters: Vec<ResolutionClosureBinderFact>,
    /// The declared-value slot of an explicit `-> T`.
    pub result: Option<ResolutionTypeSlotId>,
    /// One `ReturnValue` slot per value-producing exit: the body's tail and
    /// each `return expr` that belongs to this closure.
    pub returns: Vec<ResolutionTypeSlotId>,
}

/// One edge from a structural type syntax slot to a component type syntax
/// slot. A map has separate key and value rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionTypeComponentFact {
    pub container: ResolutionTypeSlotId,
    pub constructor: ResolutionTypeConstructorKind,
    pub kind: ResolutionTypeComponentKind,
    pub component: ResolutionTypeSlotId,
}

/// One positional type argument written on a declared type syntax node.
///
/// Unlike structural container components, generic arguments are ordered and
/// can have any arity. `owner` is the nominal identity slot for `Box` in
/// `Box<Foo>`; `argument` is the declared identity slot for `Foo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionDeclaredTypeArgumentFact {
    pub owner: ResolutionTypeSlotId,
    pub ordinal: u32,
    pub argument: ResolutionTypeSlotId,
}

/// One ordered type argument in a generic type application. The application
/// slot is the resolved identity of the generic head; the argument slot and
/// written indirection remain structured type-expression facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionTypeArgumentFact {
    pub application: ResolutionTypeSlotId,
    pub ordinal: u32,
    pub argument: ResolutionTypeSlotId,
    pub layers: TypeLayers,
}

/// One generic type alias formal and its target type expression. The target
/// slot is repeated per formal, making the alias -> formal -> target relation
/// directly queryable without an opaque payload. Ordered nested target
/// arguments are represented by `ResolutionTypeArgumentFact` rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionGenericTypeAliasParameterFact {
    pub alias: ResolutionSiteId,
    pub ordinal: u32,
    pub parameter: ResolutionSiteId,
    pub target: ResolutionTypeSlotId,
    pub layers: TypeLayers,
}

/// One positional formal parameter of a generic type, alias, or callable
/// declaration. Receiver formals are owned by their method and map by
/// position to the generic receiver base's formals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionGenericFormalFact {
    pub owner: ResolutionSiteId,
    pub ordinal: u32,
    pub parameter: ResolutionSiteId,
}

/// The default type of a generic formal. Its arguments are ordinary type argument rows on default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionGenericFormalDefaultFact {
    pub owner: ResolutionSiteId,
    pub ordinal: u32,
    pub default: ResolutionTypeSlotId,
}

labelled_enum! {
    IntrinsicTypeKind, ALL_INTRINSIC_TYPE_KINDS {
        Primitive => "primitive",
        LanguageBuiltin => "language_builtin",
        /// A slice of a primitive element, such as Rust `[u8]`.
        Slice => "slice",
        /// An array of a primitive element with a literal length, such as
        /// Rust `[u8; 4]`.
        Array => "array",
        /// A structural container whose identity is its type syntax slot.
        Structural => "structural",
        /// A selected external owner named by this spelling (its FQN), not a
        /// language built-in. Selected external owners of every owner language
        /// read this kind; it is operation-local and never persisted.
        ExternalOwner => "external_owner",
    }
}

/// A type known from syntax alone, such as Java `int` or a string literal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IntrinsicTypeSeedFact {
    pub output: ResolutionTypeSlotId,
    pub name: ResolutionNameId,
    pub kind: IntrinsicTypeKind,
    pub indirection: u8,
}

impl IntrinsicTypeSeedFact {
    pub const fn direct(
        output: ResolutionTypeSlotId,
        name: ResolutionNameId,
        kind: IntrinsicTypeKind,
    ) -> Self {
        Self {
            output,
            name,
            kind,
            indirection: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResolutionCallFact {
    pub call: ResolutionSiteId,
    pub callee: ResolutionSiteId,
    /// The dispatch receiver for an ordinary member call, or the explicit
    /// enclosing-instance expression for a qualified inner-class construction.
    pub receiver: Option<ResolutionTypeSlotId>,
    pub result: ResolutionTypeSlotId,
    /// Additional result slots for a multi-result call, in result order after
    /// `result` (which is ordinal zero). A producer emits these only when the
    /// syntax consumes more than the first result, such as `a, b := pair()`.
    pub extra_result_slots: Vec<ResolutionTypeSlotId>,
    /// Explicit invocation type arguments written at this call site. Inferred
    /// type arguments are not counted here.
    pub explicit_type_argument_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionCallArgumentFact {
    pub call: ResolutionSiteId,
    /// Position of this argument list in a curried application.
    pub list_ordinal: u32,
    /// Position within the complete call's arguments. It remains dense across
    /// lists for existing typed-call consumers.
    pub ordinal: u32,
    pub value: ResolutionTypeSlotId,
    /// Source name in a named argument, if this language supports one.
    pub label: Option<ResolutionNameId>,
}

/// One positioned name written as a named-argument label. Resolution uses the
/// call's selected callable and its parameter labels; the producer does not
/// bind the spelling independently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionNamedArgumentLabelFact {
    pub call: ResolutionSiteId,
    pub reference: ResolutionSiteId,
    pub label: ResolutionNameId,
}

/// One argument list applied to a call. It is explicit even when empty, so
/// `f()` and `f()(x)` retain their source list boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionCallArgumentListFact {
    pub call: ResolutionSiteId,
    pub list_ordinal: u32,
}

/// One explicit type or const argument a call writes (Rust's turbofish,
/// `make::<Square>()`), in source order with lifetime arguments skipped, so
/// `ordinal` is the position among the callee's non-lifetime generic
/// parameters. `value` holds a value of the argument's type: a result the
/// callee declares as that type parameter takes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionCallTypeArgumentFact {
    pub call: ResolutionSiteId,
    pub ordinal: u32,
    pub value: ResolutionTypeSlotId,
}

/// The type segment of a call's path that writes `call_owner_type_arguments`
/// (`Wrapper::<Square>` in `Wrapper::<Square>::make()`): `identity` is the
/// identity slot of the segment's type reference. The arguments are the
/// type's own only when the segment names that type directly; through an
/// alias they are the alias's, in its order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionCallOwnerTypeSegmentFact {
    pub call: ResolutionSiteId,
    pub identity: ResolutionTypeSlotId,
}

/// The type a call's context expects its result to have: a `let` annotation
/// over a call initializer (`let value: Square = make();`). `value` holds a
/// value of that type. Where the callee's result is a type parameter and no
/// argument decides it, the expected type is the result, as Rust infers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionCallExpectedResultFact {
    pub call: ResolutionSiteId,
    pub value: ResolutionTypeSlotId,
}

labelled_enum! {
    /// The source-syntax route that supplied a callable or field reference's receiver.
    ///
    /// This intentionally stops before classifying an explicit expression as a
    /// type qualifier or a runtime value. That classification depends on selected
    /// bindings; the producer can only state whether source omitted the receiver,
    /// named the current instance, selected a superclass receiver, or supplied
    /// some other structured expression.
    ResolutionCallableReceiverOrigin, ALL_RESOLUTION_CALLABLE_RECEIVER_ORIGINS {
        Implicit => "implicit",
        CurrentInstance => "current_instance",
        Super => "super",
        ExplicitExpression => "explicit_expression",
    }
}

impl ResolutionCallableReceiverOrigin {
    /// Receiver identity belongs to a terminal callable or field reference.
    /// Value namespaces may carry it only on a member reference, never on a
    /// standalone value, declaration, type, or import reference. A
    /// convention reference resolves as a member reference in the callable
    /// namespace, so it carries receiver identity there like one.
    pub const fn is_reference_valid(
        self,
        namespace: ResolutionNamespace,
        kind: ResolutionSiteKind,
        unqualified: bool,
    ) -> bool {
        let terminal = match namespace {
            ResolutionNamespace::Callable => matches!(
                kind,
                ResolutionSiteKind::CallableReference
                    | ResolutionSiteKind::MemberReference
                    | ResolutionSiteKind::ConventionReference
            ),
            ResolutionNamespace::Value | ResolutionNamespace::TypeOrValue => {
                matches!(kind, ResolutionSiteKind::MemberReference)
            }
            _ => false,
        };
        terminal
            && kind.permits_receiver_origin(Some(self))
            && self.is_reference_qualification_valid(unqualified)
    }

    /// Whether a source reference's qualification agrees with its receiver
    /// origin. Producers represent a current-instance receiver in either a
    /// separate receiver slot or a qualifier slot.
    pub const fn is_reference_qualification_valid(self, unqualified: bool) -> bool {
        match self {
            Self::Implicit => unqualified,
            Self::CurrentInstance => true,
            Self::Super | Self::ExplicitExpression => !unqualified,
        }
    }
}

/// One receiver-origin row for a positioned callable or value member reference.
/// Value namespaces carry this evidence only on MemberReference sites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionCallableReceiverOriginFact {
    pub reference: ResolutionSiteId,
    pub origin: ResolutionCallableReceiverOrigin,
}

/// One positional result type in a callable signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionCallableResultTypeFact {
    pub ordinal: u32,
    pub value_type: ResolutionTypeSlotId,
}

/// One callable declaration's signature header.
///
/// This row exists independently of parameter rows so a zero-parameter
/// callable still records whether it declares type parameters.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResolutionCallableSignatureFact {
    pub callable: ResolutionSiteId,
    pub type_parameter_count: u32,
    /// The declaration's result type slots, in source result order. This may
    /// also describe a value declaration whose declared type is a function
    /// type; in that case the call reference binds the value declaration and
    /// projects these result slots.
    pub result_types: Vec<ResolutionCallableResultTypeFact>,
}

/// One ordinary parameter of a callable, in declaration order.
///
/// `parameter` is the parameter's value-declaration site. It carries the
/// declaration identifier of the name the parameter binds, and `value_type`
/// its declaration-type property. A wildcard parameter (Rust `_`) binds
/// nothing, so its site carries no identifier and its slot no declaration-type
/// property.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionCallableParameterFact {
    pub callable: ResolutionSiteId,
    /// Position of this parameter list in a curried declaration.
    pub list_ordinal: u32,
    /// Position within the complete callable's parameters. It remains dense
    /// across lists for existing typed-call consumers.
    pub ordinal: u32,
    pub parameter: ResolutionSiteId,
    pub value_type: ResolutionTypeSlotId,
    pub repeated: bool,
}

/// One declared parameter list, including an explicitly empty list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionCallableParameterListFact {
    pub callable: ResolutionSiteId,
    pub list_ordinal: u32,
    /// Whether this list is supplied contextually unless source provides it.
    pub contextual: bool,
}

/// A source parameter's label and default availability. These semantics are
/// shared by named-argument and curried-call binding after target selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionCallableParameterSemanticsFact {
    pub callable: ResolutionSiteId,
    pub parameter: ResolutionSiteId,
    pub list_ordinal: u32,
    pub ordinal: u32,
    pub label: ResolutionNameId,
    pub has_default: bool,
}

/// The declared receiver type of an extension callable. This is distinct
/// from a receiver written at a call site and from a member callable's
/// implicit dispatch receiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionExtensionReceiverFact {
    pub callable: ResolutionSiteId,
    pub receiver_type: ResolutionTypeSlotId,
}

labelled_enum! {
    /// How a method takes its receiver, where the language writes it and the
    /// form is one of these three. Method-call lookup probes the forms in an
    /// order, so two same-named methods of one type taking their receiver the
    /// same way are probed at the same step.
    ResolutionCallableReceiverForm, ALL_RESOLUTION_CALLABLE_RECEIVER_FORMS {
        Value => "value",
        Reference => "reference",
        MutableReference => "mutable_reference",
    }
}

/// The receiver form of one method that declares its receiver in one of the
/// standard forms. A method with no row takes no receiver, or takes it in a
/// form (`self: Box<Self>`) outside the vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionCallableReceiverFact {
    pub callable: ResolutionSiteId,
    pub form: ResolutionCallableReceiverForm,
}

/// A callable whose result type is one of its own type parameters: the
/// parameter's position among the callable's non-lifetime generic parameters
/// and the result's layers over it. A call's explicit type argument at that
/// position decides the result when no value argument does
/// (`ResolutionCallableResultBindingFact`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionCallableResultTypeParameterFact {
    pub callable: ResolutionSiteId,
    pub position: u32,
    pub layers: TypeLayers,
}

/// One ordinary parameter whose argument decides a callable's result type.
///
/// The callable's result type is one of its own type parameters, and this
/// parameter's declared type is that same type parameter behind layers: for
/// `fn pick<T>(value: &T) -> T`, the result is the argument at ordinal 0 with
/// one reference layer removed. The change is the result's layers minus the
/// parameter's. A call's argument at `parameter_ordinal` therefore gives the
/// call's result type directly, with no inference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionCallableResultBindingFact {
    pub callable: ResolutionSiteId,
    pub parameter_ordinal: u32,
    pub change: LayerChange,
}

labelled_enum! {
    ResolutionMemberKind, ALL_RESOLUTION_MEMBER_KINDS {
        NestedType => "nested_type",
        Method => "method",
        Constructor => "constructor",
        Field => "field",
        AssociatedType => "associated_type",
    }
}

labelled_enum! {
    ResolutionMemberAccess, ALL_RESOLUTION_MEMBER_ACCESSES {
        Instance => "instance",
        Type => "type",
    }
}

labelled_enum! {
    /// Which qualifier value categories may select a member.
    ///
    /// Declaration access and qualifier compatibility are distinct. Java static
    /// members belong to the type namespace but may also be selected through a
    /// runtime expression, while languages such as Go have different rules.
    ResolutionMemberQualifierCompatibility, ALL_RESOLUTION_MEMBER_QUALIFIER_COMPATIBILITIES {
        RuntimeOnly => "runtime_only",
        TypeOnly => "type_only",
        RuntimeOrType => "runtime_or_type",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionMemberOwnerFact {
    pub member: ResolutionSiteId,
    pub owner: ResolutionSiteId,
    pub kind: ResolutionMemberKind,
    pub access: ResolutionMemberAccess,
    pub qualifier_compatibility: ResolutionMemberQualifierCompatibility,
}

labelled_enum! {
    /// Why a producer could not certify a source owner's member-type inventory.
    MemberTypesOpenReason, ALL_MEMBER_TYPES_OPEN_REASONS {
        /// An ERROR or MISSING node, or a declaration with a parse error, lies
        /// in the owner's type body.
        Malformed => "malformed",
        /// A type declaration without a spelled name emitted no member row.
        UnnamedTypeDeclaration => "unnamed_type_declaration",
        /// A named type declaration in the owner's type body published no
        /// member-type row for this owner.
        MemberRowMissing => "member_row_missing",
        /// A node kind the producer's census does not classify lies in the
        /// owner's type body.
        UnrecognizedForm => "unrecognized_form",
        /// A Kotlin `typealias` nested in a type body, which the lowerer binds
        /// without a member-owner row.
        NestedTypeAliasWithoutMemberRow => "nested_type_alias_without_member_row",
        /// A type declaration inside a Kotlin enum-entry body, which the
        /// lowerer keeps in the enum's own scope.
        EnumEntryBodyDeclaration => "enum_entry_body_declaration",
        /// A Scala `export` clause, which can forward type members that are
        /// not member-owner rows of this owner.
        ExportClause => "export_clause",
    }
}

/// A producer's claim about one source type owner's declared member types.
///
/// `Complete` says that every type the language makes a member of this owner
/// through its own type body is published as a `NestedType` or associated-type
/// member-owner row for this owner. `Open` names the first reason the producer
/// cannot say so. An owner with no claim is Unknown, and no reader may treat it
/// as complete (#9546).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MemberTypesCoverage {
    Complete,
    Open(MemberTypesOpenReason),
}

impl MemberTypesCoverage {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Open(_) => "open",
        }
    }

    pub const fn open_reason(self) -> Option<MemberTypesOpenReason> {
        match self {
            Self::Complete => None,
            Self::Open(reason) => Some(reason),
        }
    }

    /// Decode the persisted pair of columns. `None` means the pair is not a
    /// value this type can encode, which a reader reports as a corrupt row.
    pub fn from_columns(coverage: &str, open_reason: Option<&str>) -> Option<Self> {
        match (coverage, open_reason) {
            ("complete", None) => Some(Self::Complete),
            ("open", Some(reason)) => MemberTypesOpenReason::from_label(reason).map(Self::Open),
            _ => None,
        }
    }
}

/// The member-type coverage claim for one type declaration with a type body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionMemberTypeCoverageFact {
    pub owner: ResolutionSiteId,
    pub coverage: MemberTypesCoverage,
}

/// Producer authority for a definition to bind one lookup namespace with the
/// declared hoisting behavior.
///
/// Most definitions need no row: their positioned identifier, site kind, and
/// binder kind agree under the language-neutral rules. A producer emits this
/// row for a genuinely additional namespace or when its source language uses
/// a common declaration shape with different namespace or hoisting semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionAdditionalDefinitionNamespaceFact {
    pub declaration: ResolutionSiteId,
    pub namespace: ResolutionNamespace,
    pub hoisting: HoistingClass,
}

/// Preparation-only association between a resolution definition and the
/// parser's exact declaration. Combined blob preparation translates the
/// declaration to its content-local `unit_key`; no mounted identity persists.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResolutionDefinitionUnitFact {
    pub declaration: ResolutionSiteId,
    pub unit: CodeUnit,
}

/// A producer-selected name for blob candidate membership. Consumers confirm
/// ownership from the candidate blob's own rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionNameLookupKind {
    EmbeddedType,
    InterfaceMethod,
    SupertypeName,
    AliasTarget,
    UnderlyingTypeName,
}

/// The positioned identifier carrying a candidate lookup name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionNameLookupFact {
    pub site: ResolutionSiteId,
    pub kind: ResolutionNameLookupKind,
}

/// A member whose owner is a pending type lookup rather than a local type
/// declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionDeferredMemberOwnerFact {
    pub member: ResolutionSiteId,
    pub owner_type: ResolutionTypeSlotId,
    pub kind: ResolutionMemberKind,
    pub access: ResolutionMemberAccess,
    pub qualifier_compatibility: ResolutionMemberQualifierCompatibility,
}

labelled_enum! {
    ResolutionDeclaredTypeRelationKind, ALL_RESOLUTION_DECLARED_TYPE_RELATION_KINDS {
        InherentImplementation => "inherent_implementation",
        TraitImplementation => "trait_implementation",
        TraitBound => "trait_bound",
        Supertrait => "supertrait",
        UnderlyingType => "underlying_type",
    }
}

/// One typed relation. Inherent implementations have no target; underlying
/// type declarations name their typed syntax slot without a positioned name
/// reference. Other relations retain their positioned target reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionDeclaredTypeRelationFact {
    pub id: ResolutionTypeRelationId,
    pub subject: ResolutionTypeSlotId,
    pub kind: ResolutionDeclaredTypeRelationKind,
    pub target_reference: Option<ResolutionSiteId>,
    pub target: Option<ResolutionTypeSlotId>,
}

/// One declaration contributed by a declared type relation, in source order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionRelationMemberFact {
    pub relation: ResolutionTypeRelationId,
    pub ordinal: u32,
    pub member: ResolutionSiteId,
    pub kind: ResolutionMemberKind,
}

labelled_enum! {
    ResolutionEngineRuleKind, ALL_RESOLUTION_ENGINE_RULE_KINDS {
        ArgumentIndependentBinding => "argument_independent_binding",
        DefaultConstruction => "default_construction",
        DirectOwnerExactPrimitiveDominance => "direct_owner_exact_primitive_dominance",
        /// This reference's owner does not have a closed member surface, so a
        /// hierarchy walk that reaches no declaring owner has proved nothing.
        ///
        /// Rust sets it for a qualified member lookup: a blanket impl, a trait
        /// bound, a `Deref` chain, or a trait from a crate this workspace does
        /// not index can each supply a member the owner's indexed impls never
        /// mention. A language whose member surface is closed sets nothing and
        /// keeps its proved absences, which is why this is the producer's
        /// statement and not a rule the language-neutral engine applies.
        OpenMemberSurface => "open_member_surface",
        /// The fully replayed, matched item macro cannot introduce members.
        /// Its unexpanded lexical declarations remain a live frontier.
        ClosedMacroMemberSurface => "closed_macro_member_surface",
        /// When lookup leaves this call several candidate declarations, a
        /// candidate whose parameters the call's arguments cannot reach under
        /// Rust's coercions is not the call's target.
        ///
        /// Rust sets it beside `ArgumentIndependentBinding` on a call whose
        /// argument list is exactly represented. A Rust call binds by lookup,
        /// not by overloading, but lookup can leave several impls of one
        /// generic trait for one type, and the argument types choose among
        /// them. The rules compare only intrinsic types -- primitives, and
        /// slices and arrays of them -- because they implement no `Deref` and
        /// unsize only from an array to a slice; a nominal or generic type can
        /// deref or instantiate to anything. The rules are Rust's, which is
        /// why this is the producer's statement.
        ArgumentCoercionFilter => "argument_coercion_filter",
        /// A Scala infix argument list may be adapted to a single tuple or Unit
        /// argument. Stored rule codes are positions in this list, so new
        /// rules are appended.
        ScalaInfixArgumentAdaptation => "scala_infix_argument_adaptation",
    }
}

/// Producer-owned permission for one site to use a narrow engine theorem.
///
/// The site is a call for the rules that govern call binding and a reference
/// for the rules that govern a lookup. It was a call for every rule until the
/// open-member-surface rule, whose subject -- `Host::ITEM` -- is a constant
/// read and has no call of its own. A closed-macro-member-surface proof
/// names the unexpanded item invocation instead of a lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionEngineRuleEligibilityFact {
    pub site: ResolutionSiteId,
    pub rule: ResolutionEngineRuleKind,
}

/// The declaration that contains one positioned reference occurrence.
///
/// This is source-containment metadata for usage and graph projection. It is
/// deliberately independent of [`ResolutionSiteFact::scope`]: a declaration
/// header can be looked up in an enclosing lexical scope while still belonging
/// to the declaration whose signature contains it.
/// `owner == None` explicitly states that the reference is not contained by a
/// declaration; absence of this row would instead make ownership unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionReferenceOwnerFact {
    pub reference: ResolutionSiteId,
    pub owner: Option<ResolutionSiteId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolutionReferenceExecutionDisposition {
    Callable,
    NonExecutable,
    Unknown,
}

impl ResolutionReferenceExecutionDisposition {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Callable => "callable",
            Self::NonExecutable => "non_executable",
            Self::Unknown => "unknown",
        }
    }
}

/// Execution frame at one ordinary positioned reference site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionReferenceExecutionContextFact {
    pub reference: ResolutionSiteId,
    pub disposition: ResolutionReferenceExecutionDisposition,
    pub procedure_kind: Option<ProcedureKind>,
    pub initializer_is_static: Option<bool>,
    pub callable_site: Option<ResolutionSiteId>,
}

labelled_enum! {
    ResolutionSupertypeKind, ALL_RESOLUTION_SUPERTYPE_KINDS {
        Superclass => "superclass",
        Interface => "interface",
        GoInterfaceElement => "go_interface_element",
        /// The superclass a Java class has without writing one: the absolute
        /// `java.lang.Object` route the producer supplies for every ordinary
        /// class that declares no `extends`. Consumers that know what Object
        /// declares (JLS 4.3.2: methods only) can seal member-type and field
        /// walks across this edge even while the route is unindexed.
        ImplicitSuperclass => "implicit_superclass",
        /// A Scala self-type constraint used for member inheritance inside its
        /// owning template, but not as a nominal subtype relation.
        SelfType => "self_type",
        /// A language-defined member lookup root for an interface without
        /// direct superinterfaces. Only the public instance method signatures
        /// admitted by the JVM language rules participate in lookup. This edge
        /// confers neither nominal subtype proof nor protected members.
        ImplicitInterfaceMembers => "implicit_interface_members",
        /// An authored nominal parent whose class/interface role requires the
        /// selected target declaration. Never use this raw role for ordering.
        AuthoredNominalParent => "authored_nominal_parent",
    }
}

/// One declared subtype relation. Both the positioned reference and its type
/// slot are retained so lexical binding and typed hierarchy traversal consume
/// the same source occurrence without resolving its target in the file walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionSupertypeFact {
    pub subtype: ResolutionSiteId,
    /// Written parent order; synthetic implicit parents use zero.
    pub parent_ordinal: u32,
    pub supertype_reference: ResolutionSiteId,
    pub supertype_slot: ResolutionTypeSlotId,
    pub kind: ResolutionSupertypeKind,
}

labelled_enum! {
    ResolutionConstructionRequirementKind, ALL_RESOLUTION_CONSTRUCTION_REQUIREMENT_KINDS {
        EnclosingInstance => "enclosing_instance",
    }
}

/// A requirement that is specific to constructing a type, rather than to
/// looking up the nested type's name. For example, a non-static Java member
/// class is type-qualified as `Outer.Inner`, but constructing it requires an
/// instance of `Outer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionConstructionRequirementFact {
    pub constructed_type: ResolutionSiteId,
    pub required_owner: ResolutionSiteId,
    pub kind: ResolutionConstructionRequirementKind,
}

/// One source package route attached at `root_scope`. A file may publish
/// several routes for nested or braced package clauses; each route has its own
/// scope, declaration, and ordered segment rows. An unnamed package has no
/// declaration and no segment rows. `placement_gap_site` identifies the
/// source endpoint for an [`ResolutionGapKind::UnsupportedPlacementBoundary`]
/// when the producer reports an unresolved placement boundary; producers that
/// fully model source placement can leave that gap absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionPackageFact {
    pub root_scope: ResolutionScopeId,
    pub declaration: Option<ResolutionSiteId>,
    pub placement_gap_site: ResolutionSiteId,
}

labelled_enum! {
    ResolutionGoPackageImportKind, ALL_GO_PACKAGE_IMPORT_KINDS {
        Named => "named",
        Blank => "blank",
    }
}

/// One source-owned Go package import declaration. Default package spelling
/// remains selected-context authority; an explicit alias stays in source imports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionGoPackageImportFact {
    pub import_site: ResolutionSiteId,
    pub file_scope: ResolutionScopeId,
    pub kind: ResolutionGoPackageImportKind,
}

/// One package-name segment in source order. Ordinals are dense within the
/// package route's `root_scope`; names remain target-independent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionPackageSegmentFact {
    pub root_scope: ResolutionScopeId,
    pub ordinal: u32,
    pub name: ResolutionNameId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionImportRouteKind {
    SingleType,
    TypeOnDemand,
    SingleStatic,
    StaticOnDemand,
    Named,
    Star,
}

/// One supported import route. This records only source-owned route syntax;
/// selecting a declaration target remains a revision-dependent operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionImportRouteFact {
    pub site: ResolutionSiteId,
    pub root_scope: ResolutionScopeId,
    pub kind: ResolutionImportRouteKind,
    /// The one name introduced by a single-name import. On-demand imports bind
    /// names only when a reference demands them, so they have no source-owned
    /// bound name.
    pub bound_name: Option<ResolutionNameId>,
}

/// One import-route segment in source order. Ordinals are dense within the
/// import site. For a single-name route the final segment is the bound type or
/// static member. For an on-demand route the asterisk is not a segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionImportRouteSegmentFact {
    pub import_site: ResolutionSiteId,
    pub ordinal: u32,
    pub name: ResolutionNameId,
}

/// One source-owned route that can carry exact lookup demands to the
/// universal root. The route records syntax only; selected workspace context
/// remains responsible for choosing its destination root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionRootImportAnchor {
    /// Resolve the first route segment using the language's contextual import
    /// rules for the selected source unit.
    Lexical,
    /// Resolve a syntactically absolute route using the selected source unit's
    /// language-version rules.
    Absolute,
    /// Resolve the first structured segment in the C# alias declaration space.
    AliasQualified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionRootImportFact {
    pub site: ResolutionSiteId,
    pub root_scope: ResolutionScopeId,
    pub anchor: ResolutionRootImportAnchor,
    /// The byte from which the import is in effect, through the end of its
    /// root scope. `None` means the import is in effect across the whole
    /// scope, as a Rust `use` or a Java import is. A language whose imports
    /// bind only the names written after them (Scala) gives the position the
    /// import takes effect at; lowering starts the import's route at that
    /// position's checkpoint in the scope timeline.
    pub position: Option<usize>,
}

/// A source-owned extern alias declaration, separate from ordinary binders.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionExternAliasFact {
    pub site: ResolutionSiteId,
    pub scope: ResolutionScopeId,
    pub name: ResolutionNameId,
}

/// Exact source-owned root lookup purpose; this is not a nominal edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolutionImplicitRootCandidateFact {
    pub definition: ResolutionSiteId,
    pub reference: ResolutionSiteId,
    pub frontier: ResolutionTypeSlotId,
}

/// Authored declaration modifiers, independent of root selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolutionDeclarationModifierFact {
    pub definition: ResolutionSiteId,
    pub partial: bool,
}

/// Source evidence only: identity remains unresolved until selected-compilation
/// attribute resolution. Keep all assembly attributes, including aliases whose
/// written terminal name cannot identify InternalsVisibleTo locally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionCSharpFriendAttributeFact {
    pub site: ResolutionSiteId,
    pub scope: ResolutionScopeId,
    pub name_segments: Vec<String>,
    pub argument: Option<String>,
    pub parse_state: CSharpFriendArgumentState,
    pub friend_name: Option<String>,
    pub has_public_key: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CSharpFriendArgumentState {
    Complete,
    NonConstant,
    InvalidDisplayName,
}

impl CSharpFriendArgumentState {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::NonConstant => "non_constant",
            Self::InvalidDisplayName => "invalid_display_name",
        }
    }
}

/// A source import visible throughout the caller's own compilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionCompilationImportFact {
    pub import_site: ResolutionSiteId,
}

/// One source-order segment of a root import route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionRootImportSegmentFact {
    pub import_site: ResolutionSiteId,
    pub position: u32,
    pub name: ResolutionNameId,
}

/// One direct root-qualified reference. The terminal name and effective
/// namespace come from the positioned identifier at `reference`. A language
/// producer may retain `TypeOrValue` when the route head is grammatically
/// ambiguous. These rows carry the source-owned route that precedes that
/// terminal and whether a head owns a later route continuation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionRootReferenceFact {
    pub reference: ResolutionSiteId,
    pub root_scope: ResolutionScopeId,
    pub anchor: ResolutionRootImportAnchor,
    /// Positioned lexical reference for the first segment. Rust continues
    /// from a Type prefix; Go classifies its package/value prefix; Java uses a
    /// Type prefix to guard package interpretation against lexical shadowing.
    /// The site supplies lexical scope and namespace. Explicit root anchors
    /// leave this absent.
    pub prefix_reference: Option<ResolutionSiteId>,
    /// This reference is an owner whose selected route continues through a
    /// later segment. Producers set this on a TypeOrValue route head or a
    /// projection owner; it is route shape, independent of the language
    /// consuming the path.
    pub owner_continued: bool,
}

/// Whether a Rust root can be shadowed by an item, import, or item macro in its lexical scope chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RustRootLexicalShadowFact {
    pub reference: ResolutionSiteId,
    pub lexically_shadowable: bool,
}

/// One source-order segment of a direct root-qualified reference route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionRootReferenceSegmentFact {
    pub reference: ResolutionSiteId,
    pub position: u32,
    pub name: ResolutionNameId,
}

/// Emit each positioned path token with the root route preceding it. Languages
/// select tokens, namespaces and anchors; shared code owns prefix enumeration.
/// Returning `None` reuses an already emitted token (for shared import leaves).
pub fn emit_positioned_root_prefixes<State, Token>(
    state: &mut State,
    tokens: &[Token],
    names: &[ResolutionNameId],
    root_scope: ResolutionScopeId,
    anchor: ResolutionRootImportAnchor,
    mut reference: impl FnMut(&mut State, &Token, usize) -> Option<ResolutionSiteId>,
    facts: impl Fn(&mut State) -> &mut FileResolutionFacts,
) {
    assert_eq!(tokens.len(), names.len(), "one name per positioned token");
    for (ordinal, token) in tokens.iter().enumerate() {
        let Some(reference) = reference(state, token, ordinal) else {
            continue;
        };
        facts(state).push_root_reference(
            ResolutionRootReferenceFact {
                reference,
                root_scope,
                anchor,
                prefix_reference: None,
                owner_continued: false,
            },
            names[..ordinal].iter().copied(),
        );
    }
}

/// One exact name and effective namespace that a root import may expose.
///
/// Keeping demands explicit lets a producer enforce language visibility rules
/// before an open route reaches the shared root. It also avoids treating a
/// partially supported import form as authority for unobserved names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionRootImportDemandFact {
    pub import_site: ResolutionSiteId,
    pub namespace: ResolutionNamespace,
    pub name: ResolutionNameId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionRootImportKind {
    Named,
    Glob,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionRootImportKindFact {
    pub import_site: ResolutionSiteId,
    pub kind: ResolutionRootImportKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionRootImportDemandTarget {
    NamedReference(ResolutionSiteId),
    SameNameGlob,
}

/// Wildcard demand candidates deduplicated on insertion, so buffering
/// scales with distinct demands rather than import/reference pairs.
///
/// Deduplication covers only these candidates; the caller owns every row for
/// their import sites. Publish with
/// [`FileResolutionFacts::extend_unique_same_name_glob_demands`].
#[derive(Debug, Default)]
pub struct SameNameGlobDemands {
    seen: HashSet<ResolutionRootImportDemandFact>,
    demands: Vec<ResolutionRootImportDemandFact>,
}

impl SameNameGlobDemands {
    /// Keep `demand` unless an earlier candidate was identical.
    pub fn insert(&mut self, demand: ResolutionRootImportDemandFact) {
        if self.seen.insert(demand) {
            self.demands.push(demand);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionRootImportDemandTargetFact {
    pub import_site: ResolutionSiteId,
    pub namespace: ResolutionNamespace,
    pub name: ResolutionNameId,
    pub target: ResolutionRootImportDemandTarget,
}

labelled_enum! {
    /// Source form of an import selector that changes the local name or
    /// introduces names from a package/object star route.
    ResolutionImportSelectorKind, ALL_RESOLUTION_IMPORT_SELECTOR_KINDS {
        Named => "named",
        Star => "star",
        ReceiverMember => "receiver_member",
    }
}

/// The imported source name and the name visible in the importing file.
/// Either name is absent for a selector form that has no single bound leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionImportSelectorFact {
    pub site: ResolutionSiteId,
    pub kind: ResolutionImportSelectorKind,
    pub source_name: Option<ResolutionNameId>,
    pub local_name: Option<ResolutionNameId>,
}

labelled_enum! {
    /// Relationship that makes an object or companion reachable through its
    /// enclosing declaration. This is source identity metadata, not a
    /// compiler-generated declaration.
    ResolutionSingletonRelationKind, ALL_RESOLUTION_SINGLETON_RELATION_KINDS {
        Object => "object",
        Companion => "companion",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionSingletonRelationFact {
    pub declaration: ResolutionSiteId,
    pub enclosing_type: Option<ResolutionSiteId>,
    pub kind: ResolutionSingletonRelationKind,
}

labelled_enum! {
    /// Whether the parsed source alone proves that a JVM alias is emitted.
    /// Compiler-option-dependent aliases remain explicit but incomplete.
    ResolutionJvmAliasStatus, ALL_RESOLUTION_JVM_ALIAS_STATUSES {
        SourceProven => "source_proven",
        CompilerModeDependent => "compiler_mode_dependent",
    }
}

labelled_enum! {
    /// The JVM member surface reached by one source-derived alias.
    ResolutionJvmAliasKind, ALL_RESOLUTION_JVM_ALIAS_KINDS {
        Field => "field",
        Getter => "getter",
        Setter => "setter",
        Method => "method",
        Constructor => "constructor",
        CompanionObject => "companion_object",
        SingletonInstance => "singleton_instance",
    }
}

/// One JVM spelling projected back to the exact authored declaration.
/// `owner_segments` contains the binary owner components in order, including
/// package segments. It is kept in child rows so SQL can inspect each part.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionJvmAliasFact {
    pub id: ResolutionJvmAliasId,
    pub declaration: ResolutionSiteId,
    pub member_name: ResolutionNameId,
    pub kind: ResolutionJvmAliasKind,
    pub is_static: bool,
    pub parameter_count: u32,
    pub status: ResolutionJvmAliasStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionJvmAliasOwnerSegmentFact {
    pub alias: ResolutionJvmAliasId,
    pub ordinal: u32,
    pub name: ResolutionNameId,
}

/// One declaration that may be reached from a selected root attachment.
///
/// The declaration and its lookup namespace are content-owned. The package,
/// module, or include route that makes the root reachable is selected-context
/// authority and is deliberately absent. `root_scope` is the content scope at
/// which selected context attaches the declaration; for Rust this can be an
/// inline-module scope rather than the file's compilation-unit scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionRootExportFact {
    pub root_scope: ResolutionScopeId,
    pub declaration: ResolutionSiteId,
    pub namespace: ResolutionNamespace,
}

/// A declaration reachable only through selected membership in the same package.
/// This is separate from public root exports: private declarations never acquire
/// external import visibility by appearing here. Namespace is one effective
/// definition namespace, never a grammar union such as TypeOrValue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionPackageMemberFact {
    pub root_scope: ResolutionScopeId,
    pub declaration: ResolutionSiteId,
    pub namespace: ResolutionNamespace,
}

/// An unqualified lookup that may continue from its lexical package scope to
/// sibling source members. The positioned identifier owns its spelling and
/// requested namespace; nearer lexical bindings retain their normal precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionPackageReferenceFact {
    pub reference: ResolutionSiteId,
    pub root_scope: ResolutionScopeId,
}

/// Exact lexical package visibility at a positioned reference occurrence.
/// An empty list is affirmative; absence of this fact is unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionLexicalPackageContextFact {
    pub reference: ResolutionSiteId,
    pub prefixes: Vec<String>,
}

/// One member that a Scala package object re-exports at its package route.
/// Both declarations retain their source identities; this row only states the
/// selected package route through which the member is also visible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionPackageObjectExportFact {
    pub package_object: ResolutionSiteId,
    pub package_scope: ResolutionScopeId,
    pub member: ResolutionSiteId,
}

labelled_enum! {
    /// Source-level operation attached to a call or extractor pattern.
    ResolutionInvocationRole, ALL_RESOLUTION_INVOCATION_ROLES {
        Direct => "direct",
        Apply => "apply",
        Unapply => "unapply",
        UnapplySeq => "unapply_seq",
    }
}

/// One invocation request. `site` is a call node for `Direct`/`Apply` and the
/// head reference of the pattern for `Unapply`/`UnapplySeq` (the reference a
/// reader resolves to the extractor, as a call's callee is resolved); receiver
/// and result slots preserve the typed edges consumed by a shared invocation
/// reader. The row carries no argument count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionInvocationRoleFact {
    pub site: ResolutionSiteId,
    pub role: ResolutionInvocationRole,
    pub receiver: Option<ResolutionTypeSlotId>,
    pub result: Option<ResolutionTypeSlotId>,
}

labelled_enum! {
    ResolutionGapKind, ALL_RESOLUTION_GAP_KINDS {
        UnsupportedTypeSyntax => "unsupported_type_syntax",
        UnsupportedExpression => "unsupported_expression",
        UnsupportedRoute => "unsupported_route",
        UnsupportedScopeOrBinder => "unsupported_scope_or_binder",
        AmbiguousQualifiedType => "ambiguous_qualified_type",
        InferredType => "inferred_type",
        PostfixArrayDimensions => "postfix_array_dimensions",
        AmbiguousNumericLiteral => "ambiguous_numeric_literal",
    /// An ordinary source class has no explicit constructor declaration and is
    /// eligible for the current exact zero-argument direct-construction proof.
    /// This is a conservative proof marker, not a complete inventory of JLS
    /// constructor existence and not an affirmative synthetic declaration.
    /// Abstract classes also receive default constructors, but do not publish
    /// this marker until direct instantiability is represented separately from
    /// superclass-constructor invocation. Records do not publish this marker.
    ///
    /// A Rust unit struct publishes it too: `struct Square;` has no written
    /// constructor, and its value item `Square` is its one zero-argument
    /// construction, so a value read that binds it is an instance of it.
        ImplicitConstructor => "implicit_constructor",
    /// An explicit supertype reference was preserved, or the type has an
    /// implicit language root, but member lookup through that hierarchy is not
    /// yet implemented by the typed evaluator.
        UnsupportedHierarchyTraversal => "unsupported_hierarchy_traversal",
    /// The declaration has a non-public effective visibility whose
    /// accessibility depends on selected package, owner, or hierarchy facts.
    /// This is declaration-local evidence, not a blanket claim that the
    /// owner's member inventory is incomplete.
        UnsupportedVisibility => "unsupported_visibility",
    /// An unqualified value or callable reference occurs where the producer
    /// cannot yet prove that an implicit instance receiver is legal. This is
    /// reference-local evidence; it does not make the surrounding declaration
    /// inventory incomplete.
        UnsupportedImplicitReceiver => "unsupported_implicit_receiver",
    /// A structured call was retained, but arity, conversions, overloads, and
    /// other candidate-applicability rules have not been evaluated. This is
    /// local to the callee reference and does not make symbol inventory
    /// incomplete.
        UnsupportedCallApplicability => "unsupported_call_applicability",
    /// The file-local scope graph has not been attached to its selected
    /// package, module, or default-package placement. The gap belongs to the
    /// actual root scope endpoint and leaves file-local bindings usable.
        UnsupportedPlacementBoundary => "unsupported_placement_boundary",
        MalformedSyntax => "malformed_syntax",
    /// The producer skipped an associated-item or implementation surface.
    /// Such a surface may omit member declarations and references, but it
    /// cannot introduce an ordinary free lexical binder into the surrounding
    /// scope. Lowering therefore keeps broad enumeration and reverse
    /// candidate inventory incomplete without poisoning unrelated lexical
    /// point resolution.
        UnsupportedMemberScope => "unsupported_member_scope",
    /// A retained declaration carries a predicate that selection must decide.
    /// Its source inventory is complete; this is only an activation obligation.
        UnprovenActivation => "unproven_activation",
    /// The item carries an attribute whose expansion this producer does not
    /// model, such as a Rust `derive` or one of its helper attributes.
    ///
    /// Deliberately not a reference-enumeration gap. Nothing authored was
    /// skipped: the item is walked in full and every reference written in it
    /// is enumerated, so the file's authored reference set is still the whole
    /// set. What is missing is the surface the expansion would add, and this
    /// names it, so a reader asking what Bifrost does not cover at this item
    /// is answered by a row positioned on the item instead of by a blanket
    /// claim that the file's references are incomplete.
        GeneratedItemSurface => "generated_item_surface",
    /// A call argument is a macro invocation whose expansion this producer
    /// does not replay as a value, so the argument's type is unknown. Local to
    /// the argument: the call and its callee stay exactly represented, and the
    /// invocation's own gap still covers what it expands to.
        MacroArgument => "macro_argument",
    /// An item-position invocation of a visible `macro_rules!` that is not a
    /// proven passthrough and not proven to declare nothing: its rules write
    /// tokens no row holds (tract's `from_i!` writes impls from a `ty`).
    ///
    /// The expansion can add items to its module and impls to any type the
    /// module declares, and it can shadow a glob or prelude binding or bind an
    /// unbound name. It cannot rebind a name an explicit import or a local
    /// declaration already binds, which would be a duplicate definition. The
    /// lowering reaches exactly those surfaces instead of the whole scope.
        UnexpandedItemMacro => "unexpanded_item_macro",
    /// An item-position invocation of a visible `macro_rules!` whose rules
    /// write nothing but `impl` blocks (tract's `impl_datum_type!`). Its
    /// expansion binds no name in its module, so it leaves the module's
    /// export inventory and bare lookups alone; it can still add members to
    /// the types its scope declares, which is the only surface it opens.
        UnexpandedImplMacro => "unexpanded_impl_macro",
    /// The expression was fully traversed, but its resulting type or value is not modeled.
    /// References and binders below this site are retained, so this is not an enumeration gap.
        UnsupportedExpressionType => "unsupported_expression_type",
    /// Structured C# compilation-unit evidence of an unevaluated file program.
        FileProgramEvidence => "file_program_evidence",
        CompilationImportsUnenumerated => "compilation_imports_unenumerated",
        UnsupportedLiteralReceiver => "unsupported_literal_receiver",
        UnknownMacroMeaning => "unknown_macro_meaning",
        UnsuffixedIntegerLiteral => "unsuffixed_integer_literal",
        UnsuffixedFloatLiteral => "unsuffixed_float_literal",
    /// A name-keyed reverse boundary: this file may reach a declaration spelled
    /// by the route's name through a syntactic convention the producer has no
    /// receiver slot for. Published only through [`ResolutionRouteGap::ConventionCall`].
        ConventionBoundary => "convention_boundary",
    }
}

impl ResolutionGapKind {
    /// Whether a gap of this kind is published through
    /// [`ResolutionRouteGap::ConventionCall`] and by no other route.
    pub const fn is_convention_call(self) -> bool {
        matches!(self, Self::ConventionBoundary)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResolutionGapFact {
    pub site: ResolutionSiteId,
    pub kind: ResolutionGapKind,
    route: Option<ResolutionRouteGap>,
}

/// The source-owned boundary an unsupported route leaves unknown. A route
/// must choose its obligation before shared lowering chooses its consumers.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ResolutionRouteGap {
    OmittedReference {
        scope: ResolutionScopeId,
        terminal: Option<ResolutionNameId>,
        namespace: Option<ResolutionNamespace>,
    },
    UnknownBinder {
        scope: ResolutionScopeId,
        name: Option<ResolutionNameId>,
        namespace: Option<ResolutionNamespace>,
        may_publish: bool,
    },
    UnknownPlacement,
    UnknownAlias {
        owner: ResolutionRouteOwner,
        binary_owner: ResolutionBinaryOwnerRoute,
        name: Option<ResolutionNameId>,
        kind: Option<ResolutionJvmAliasKind>,
    },
    /// A known binder exports this exact name, but its availability is unproved,
    /// for example because module initialization may not have reached it.
    /// This does not allow an unknown writer to bind other names in the scope.
    UnprovenExport {
        scope: ResolutionScopeId,
        name: ResolutionNameId,
        namespace: ResolutionNamespace,
    },
    /// The file may reference a declaration spelled `name` in `namespace`
    /// without any positioned reference to it. The gap has no lexical scope: it
    /// lowers to one name-keyed reverse candidate gap at the universal root and
    /// never to an enumeration gap, so only targets that can be spelled `name`
    /// are affected. Its gap kind says which targets the name reaches
    /// ([`ResolutionGapKind::is_convention_call`]).
    ConventionCall {
        name: ResolutionNameId,
        namespace: ResolutionNamespace,
    },
}

/// Binary ownership is supplied by the language producer, never inferred by
/// shared lowering from a source declaration's spelling.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ResolutionBinaryOwnerRoute {
    Exact(Vec<ResolutionNameId>),
    UnknownWithin {
        scope: ResolutionScopeId,
        prefix: Vec<ResolutionNameId>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolutionRouteOwner {
    Declaration(ResolutionSiteId),
    /// Access applicability is unknown at this exact source declaration,
    /// independently of the identity of its source binder or JVM aliases.
    DeclarationAccess(ResolutionSiteId),
    /// The binary facade is an owner even when its JVM name is unknown.
    JvmFacade {
        scope: ResolutionScopeId,
        name: Option<ResolutionNameId>,
    },
}

impl ResolutionGapFact {
    pub fn new(site: ResolutionSiteId, kind: ResolutionGapKind) -> Self {
        assert_ne!(
            kind,
            ResolutionGapKind::UnsupportedRoute,
            "route gaps require classified coordinates"
        );
        assert!(
            !kind.is_convention_call(),
            "convention call gaps require a name and namespace"
        );
        Self {
            site,
            kind,
            route: None,
        }
    }

    /// A name-keyed reverse boundary. `kind` must be one of the convention
    /// call kinds; it is the persisted origin and says what the name reaches.
    pub fn convention_call(
        site: ResolutionSiteId,
        kind: ResolutionGapKind,
        name: ResolutionNameId,
        namespace: ResolutionNamespace,
    ) -> Self {
        assert!(
            kind.is_convention_call(),
            "{kind:?} is not a convention call gap kind"
        );
        Self {
            site,
            kind,
            route: Some(ResolutionRouteGap::ConventionCall { name, namespace }),
        }
    }

    pub fn unsupported_route(site: ResolutionSiteId, route: ResolutionRouteGap) -> Self {
        assert!(
            !matches!(route, ResolutionRouteGap::ConventionCall { .. }),
            "a convention call gap names its own kind"
        );
        Self {
            site,
            kind: ResolutionGapKind::UnsupportedRoute,
            route: Some(route),
        }
    }

    pub fn route(&self) -> Option<ResolutionRouteGap> {
        self.route.clone()
    }
}

/// Producer-owned evidence that positioned reference enumeration is not
/// exhaustive at one semantic site.
///
/// This relation is deliberately separate from [`ResolutionGapFact`]. Most
/// resolution gaps describe binding, typing, applicability, or visibility for
/// occurrences that were already retained. A language producer publishes this
/// row only when it skipped syntax that can contain a reference occurrence or
/// otherwise omitted such an occurrence from [`FileResolutionFacts::identifiers`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionReferenceEnumerationGapFact {
    pub site: ResolutionSiteId,
    pub kind: ResolutionGapKind,
}

/// The effective source-language visibility of one supported declaration.
///
/// This remains file-local and target-independent: language defaults such as
/// an implicitly public Java interface member are applied by the producer,
/// while deciding whether a particular reference may access the declaration
/// remains a selected-revision operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionDeclarationVisibilityFact {
    pub declaration: ResolutionSiteId,
    pub visibility: DeclaredVisibility,
}

/// A declaration's explicit lexical access region, resolved by the producer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionDeclarationAccessBoundaryFact {
    pub declaration: ResolutionSiteId,
    pub boundary: crate::analyzer::source_facts::DeclarationAccessBoundary<ResolutionSiteId>,
}

/// A reference which structurally names an enclosing owner. It bypasses ordinary
/// name lookup, so an inner alias cannot capture an access qualifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolutionLexicalOwnerReferenceFact {
    pub reference: ResolutionSiteId,
    /// None records an invalid qualifier with no matching lexical owner. The
    /// producer supplies incomplete evidence; lowering never looks it up by name.
    pub declaration: Option<ResolutionSiteId>,
}

/// Producer-owned permission for one declaration to carry visibility facts.
///
/// This keeps source-language declaration-kind policy out of common lowering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionVisibilityEligibilityFact {
    pub declaration: ResolutionSiteId,
}

/// A structurally selected bare local write awaiting exact lexical attachment.
///
/// The target is an existing positioned LHS reference, never a member or index.
/// An unsupported RHS retains its empty, gap-bearing runtime value slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolutionLocalWriteFact {
    pub target: ResolutionSiteId,
    pub value: ResolutionTypeSlotId,
}

/// Source-owned Python import form. Absolute placement is selected-context authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PythonNativeImportForm {
    Module,
    From,
    Star,
}

/// Surviving statically evaluated package search directory, relative to its initializer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PythonPackagePathExtensionFact {
    pub ordinal: u32,
    pub directory: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PythonNativeImportFact {
    pub import_site: ResolutionSiteId,
    pub form: PythonNativeImportForm,
    pub relative_level: u32,
    pub module_segment_count: u32,
    pub binding_event: Option<u32>,
}

/// One positioned Python import module token, independent of binding demands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PythonImportModuleOperandFact {
    pub reference_site: ResolutionSiteId,
    pub import_site: ResolutionSiteId,
    pub prefix_len: u32,
}

/// One source-observed write to a module registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PythonModuleRegistryWriteFact {
    pub registry_reference: ResolutionSiteId,
    pub key_reference: ResolutionSiteId,
    pub value_reference: Option<ResolutionSiteId>,
    pub top_level: bool,
}

/// Python syntax only. Shared temporal selection must read guards through a
/// language hook, never match these kinds in shared algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PythonNativeGuardKind {
    IfTrue,
    IfFalse,
    TryBody,
    ExceptArm,
    TryElse,
    Finally,
    LoopBody,
    LoopElse,
    MatchArm,
    UnknownControl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PythonNativeGuardFact {
    pub id: u32,
    pub parent: Option<u32>,
    pub site: ResolutionSiteId,
    pub execution_scope: ResolutionScopeId,
    pub kind: PythonNativeGuardKind,
    pub arm_ordinal: u32,
    pub predicate: Option<ResolutionSiteId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PythonNativeSiteGuardFact {
    pub site: ResolutionSiteId,
    pub guard: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PythonNativeExportOperationKind {
    ReplaceList,
    ReplaceTuple,
    AugmentList,
    AugmentTuple,
    Extend,
    Append,
    Delete,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PythonNativeExportOperationFact {
    pub ordinal: u32,
    pub site: ResolutionSiteId,
    pub module_scope: ResolutionScopeId,
    pub kind: PythonNativeExportOperationKind,
    pub readable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PythonNativeExportMemberFact {
    pub operation_ordinal: u32,
    pub ordinal: u32,
    pub name: ResolutionNameId,
    pub literal_site: ResolutionSiteId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PythonNativeCuratedSurface {
    Absent,
    Listed,
    Unreadable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PythonNativeWildcardPolicy {
    PublicNames,
    Curated,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PythonNativeExportSurfaceFact {
    pub module_scope: ResolutionScopeId,
    pub curated: PythonNativeCuratedSurface,
    pub wildcard_policy: PythonNativeWildcardPolicy,
}

/// One source file's normalized, target-independent resolution rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PythonNativeParameterKind {
    PositionalOnly,
    PositionalOrKeyword,
    KeywordOnly,
    VarPositional,
    VarKeyword,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PythonNativeArgumentKind {
    Positional,
    Keyword,
    Star,
    DoubleStar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PythonNativeAnnotationMode {
    Eager,
    Deferred,
    Quoted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PythonNativeDecoratorRole {
    Property,
    ClassMethod,
    StaticMethod,
    PropertyGetter,
    PropertySetter,
    PropertyDeleter,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PythonNativeMemberRole {
    OrdinaryFunction,
    ClassMethodCandidate,
    StaticMethodCandidate,
    PropertyCandidate,
    DescriptorCandidate,
    OrdinaryValue,
    Unknown,
    /// A field that is annotated but never bound: `x: T` in a class body, or
    /// `self.x: T` in a method without a receiver write.
    AnnotationOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PythonNativeBaseKind {
    Plain,
    Star,
}

/// Python source observations; candidate roles require later identity proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PythonNativeParameterFact {
    pub callable: ResolutionSiteId,
    pub parameter: ResolutionSiteId,
    pub ordinal: u32,
    pub kind: PythonNativeParameterKind,
}

/// Python source observations; candidate roles require later identity proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PythonNativeCallArgumentFact {
    pub call: ResolutionSiteId,
    pub ordinal: u32,
    pub kind: PythonNativeArgumentKind,
}

/// Python source observations; candidate roles require later identity proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PythonNativeAnnotationFact {
    pub owner: ResolutionSiteId,
    pub syntax_site: ResolutionSiteId,
    pub type_slot: ResolutionTypeSlotId,
    pub mode: PythonNativeAnnotationMode,
}

/// Python source observations; candidate roles require later identity proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PythonNativeDecoratorFact {
    pub declaration: ResolutionSiteId,
    pub ordinal: u32,
    pub expression_site: ResolutionSiteId,
    pub value_slot: ResolutionTypeSlotId,
    pub role: PythonNativeDecoratorRole,
}

/// Python source observations; candidate roles require later identity proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PythonNativeMemberRoleFact {
    pub owner: ResolutionSiteId,
    pub member: ResolutionSiteId,
    pub kind: PythonNativeMemberRole,
    pub callable: Option<ResolutionSiteId>,
    pub receiver_parameter: Option<ResolutionSiteId>,
}

/// Python source observations; candidate roles require later identity proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PythonNativeClassFact {
    pub class: ResolutionSiteId,
    pub metaclass_expression: Option<ResolutionSiteId>,
    pub bases_complete: bool,
}

/// Python source observations; candidate roles require later identity proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PythonNativeBaseOperandFact {
    pub class: ResolutionSiteId,
    pub ordinal: u32,
    pub expression_site: ResolutionSiteId,
    pub slot: ResolutionTypeSlotId,
    pub kind: PythonNativeBaseKind,
}

/// Python source observations; candidate roles require later identity proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PythonNativeClassKeywordFact {
    pub class: ResolutionSiteId,
    pub ordinal: u32,
    pub expression_site: ResolutionSiteId,
    pub value: ResolutionTypeSlotId,
    pub name: Option<ResolutionNameId>,
}

/// Python source observations; candidate roles require later identity proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PythonNativeReceiverWriteFact {
    pub site: ResolutionSiteId,
    pub receiver: ResolutionTypeSlotId,
    pub value: Option<ResolutionTypeSlotId>,
}

/// Candidate syntax only. Selected binding authority is proved by consumers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PythonMemberForm {
    Getattr,
    Setattr,
    Delattr,
    DictWrite,
    DictUpdate,
    PatchObject,
    PatchPath,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PythonMemberEffect {
    Read,
    Write,
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PythonMemberNames {
    Exact(Vec<ResolutionNameId>),
    Prefix(ResolutionNameId),
    Any,
}

/// File-local dynamic member observation, not a resolved member declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonNativeMemberOperationFact {
    pub site: ResolutionSiteId,
    pub form: PythonMemberForm,
    pub effect: PythonMemberEffect,
    pub callee_reference: Option<ResolutionSiteId>,
    pub receiver_reference: Option<ResolutionSiteId>,
    pub receiver_slot: Option<ResolutionTypeSlotId>,
    pub name_site: ResolutionSiteId,
    pub names: PythonMemberNames,
}

/// Compiler context for a possible super call. The callee is never proven by syntax.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PythonNativeSuperContextFact {
    pub call: ResolutionSiteId,
    pub callee: ResolutionSiteId,
    pub callable: Option<ResolutionSiteId>,
    pub class_cell: Option<ResolutionSiteId>,
    pub first_parameter: Option<ResolutionSiteId>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileResolutionFacts {
    pub declaration_values: Vec<ResolutionDeclarationValueFact>,
    pub callable_returns: Vec<ResolutionCallableReturnFact>,
    pub python_parameters: Vec<PythonNativeParameterFact>,
    pub python_call_arguments: Vec<PythonNativeCallArgumentFact>,
    pub python_annotations: Vec<PythonNativeAnnotationFact>,
    pub python_decorators: Vec<PythonNativeDecoratorFact>,
    pub python_member_roles: Vec<PythonNativeMemberRoleFact>,
    pub python_classes: Vec<PythonNativeClassFact>,
    pub python_base_operands: Vec<PythonNativeBaseOperandFact>,
    pub python_class_keywords: Vec<PythonNativeClassKeywordFact>,
    pub python_receiver_writes: Vec<PythonNativeReceiverWriteFact>,
    pub python_member_operations: Vec<PythonNativeMemberOperationFact>,
    pub python_super_contexts: Vec<PythonNativeSuperContextFact>,

    pub names: Vec<ResolutionNameFact>,
    pub scopes: Vec<ResolutionScopeFact>,
    pub scope_continuations: Vec<ResolutionScopeContinuationFact>,
    pub binding_slots: Vec<ResolutionBindingSlotFact>,
    pub binding_events: Vec<ResolutionBindingEventFact>,
    pub binding_directives: Vec<ResolutionBindingDirectiveFact>,
    pub binding_event_timings: Vec<ResolutionBindingEventTimingFact>,
    pub binding_observations: Vec<ResolutionBindingObservationFact>,
    pub python_predicates: Vec<PythonNativePredicateFact>,
    pub python_imports: Vec<PythonNativeImportFact>,
    pub python_import_module_operands: Vec<PythonImportModuleOperandFact>,
    pub python_module_registry_writes: Vec<PythonModuleRegistryWriteFact>,
    pub python_package_path_extensions: Vec<PythonPackagePathExtensionFact>,
    pub python_guards: Vec<PythonNativeGuardFact>,
    pub python_site_guards: Vec<PythonNativeSiteGuardFact>,
    pub python_export_operations: Vec<PythonNativeExportOperationFact>,
    pub python_export_members: Vec<PythonNativeExportMemberFact>,
    pub python_export_surfaces: Vec<PythonNativeExportSurfaceFact>,
    pub sites: Vec<ResolutionSiteFact>,
    pub packages: Vec<ResolutionPackageFact>,
    pub package_segments: Vec<ResolutionPackageSegmentFact>,
    pub import_routes: Vec<ResolutionImportRouteFact>,
    pub import_route_segments: Vec<ResolutionImportRouteSegmentFact>,
    pub root_imports: Vec<ResolutionRootImportFact>,
    pub extern_aliases: Vec<ResolutionExternAliasFact>,
    pub implicit_root_candidates: Vec<ResolutionImplicitRootCandidateFact>,
    pub declaration_modifiers: Vec<ResolutionDeclarationModifierFact>,
    pub csharp_friend_attributes: Vec<ResolutionCSharpFriendAttributeFact>,
    pub compilation_imports: Vec<ResolutionCompilationImportFact>,
    pub root_import_segments: Vec<ResolutionRootImportSegmentFact>,
    pub root_import_demands: Vec<ResolutionRootImportDemandFact>,
    pub root_import_kinds: Vec<ResolutionRootImportKindFact>,
    pub root_import_demand_targets: Vec<ResolutionRootImportDemandTargetFact>,
    pub import_selectors: Vec<ResolutionImportSelectorFact>,
    pub root_references: Vec<ResolutionRootReferenceFact>,
    pub rust_root_lexical_shadows: Vec<RustRootLexicalShadowFact>,
    /// Qualified references whose own prefix is proved absent by the producer:
    /// their qualifier has independent reference authority and feeds the
    /// selected typed route, possibly through a non-owning name chain.
    pub typed_receiver_prefix_absences: Vec<ResolutionSiteId>,
    pub root_reference_segments: Vec<ResolutionRootReferenceSegmentFact>,
    pub root_exports: Vec<ResolutionRootExportFact>,
    pub package_members: Vec<ResolutionPackageMemberFact>,
    pub go_package_imports: Vec<ResolutionGoPackageImportFact>,
    pub package_references: Vec<ResolutionPackageReferenceFact>,
    pub lexical_package_contexts: Vec<ResolutionLexicalPackageContextFact>,
    pub package_object_exports: Vec<ResolutionPackageObjectExportFact>,
    pub invocation_roles: Vec<ResolutionInvocationRoleFact>,
    pub singleton_relations: Vec<ResolutionSingletonRelationFact>,
    pub jvm_aliases: Vec<ResolutionJvmAliasFact>,
    pub jvm_alias_owner_segments: Vec<ResolutionJvmAliasOwnerSegmentFact>,
    pub identifiers: Vec<PositionedIdentifierFact>,
    /// Producer scratch for [`FileResolutionFacts::name_unnamed_sites`], which
    /// empties it before the facts leave the parse. Never persisted.
    pub unnamed_sites: Vec<(
        ResolutionSiteId,
        ResolutionIdentifierRole,
        ResolutionNamespace,
        Option<ResolutionTypeSlotId>,
    )>,
    /// Reference sites whose source spelling must remain queryable even when
    /// no lexical path exists. Names and namespaces come from their positioned
    /// identifiers. This requests inventory, not a resolved target or export.
    pub reference_lookup_requests: Vec<ResolutionSiteId>,
    pub additional_definition_namespaces: Vec<ResolutionAdditionalDefinitionNamespaceFact>,
    pub definition_units: Vec<ResolutionDefinitionUnitFact>,
    pub binders: Vec<ResolutionBinderFact>,
    pub conditional_binders: Vec<ResolutionConditionalBinderFact>,
    pub type_slots: Vec<ResolutionTypeSlotFact>,
    pub declaration_type_slots: Vec<DeclarationTypeSlotFact>,
    pub binding_projections: Vec<BindingProjectionFact>,
    pub type_transfers: Vec<ResolutionTypeTransferFact>,
    pub local_writes: Vec<ResolutionLocalWriteFact>,
    pub type_components: Vec<ResolutionTypeComponentFact>,
    pub type_productions: Vec<ResolutionTypeProductionFact>,
    pub binary_operations: Vec<ResolutionBinaryOperationFact>,
    pub macro_type_candidates: Vec<ResolutionMacroTypeCandidateFact>,
    pub function_shapes: Vec<ResolutionFunctionShapeFact>,
    pub closure_literals: Vec<ResolutionClosureLiteralFact>,
    pub declared_type_arguments: Vec<ResolutionDeclaredTypeArgumentFact>,
    pub type_arguments: Vec<ResolutionTypeArgumentFact>,
    pub generic_type_alias_parameters: Vec<ResolutionGenericTypeAliasParameterFact>,
    pub generic_formals: Vec<ResolutionGenericFormalFact>,
    pub generic_formal_defaults: Vec<ResolutionGenericFormalDefaultFact>,
    pub intrinsic_type_seeds: Vec<IntrinsicTypeSeedFact>,
    pub calls: Vec<ResolutionCallFact>,
    pub call_argument_lists: Vec<ResolutionCallArgumentListFact>,
    pub call_arguments: Vec<ResolutionCallArgumentFact>,
    pub named_argument_labels: Vec<ResolutionNamedArgumentLabelFact>,
    pub call_type_arguments: Vec<ResolutionCallTypeArgumentFact>,
    /// The type arguments a call writes on the type segment of its path
    /// (`Wrapper::<Square>::make()`), in the same shape as
    /// `call_type_arguments`: `ordinal` is the position among the type's
    /// non-lifetime arguments, which an impl's target type names.
    pub call_owner_type_arguments: Vec<ResolutionCallTypeArgumentFact>,
    pub call_owner_type_segments: Vec<ResolutionCallOwnerTypeSegmentFact>,
    pub call_expected_results: Vec<ResolutionCallExpectedResultFact>,
    pub callable_receiver_origins: Vec<ResolutionCallableReceiverOriginFact>,
    pub callable_signatures: Vec<ResolutionCallableSignatureFact>,
    pub callable_parameters: Vec<ResolutionCallableParameterFact>,
    pub callable_parameter_lists: Vec<ResolutionCallableParameterListFact>,
    pub callable_parameter_semantics: Vec<ResolutionCallableParameterSemanticsFact>,
    pub extension_receivers: Vec<ResolutionExtensionReceiverFact>,
    pub callable_result_bindings: Vec<ResolutionCallableResultBindingFact>,
    pub callable_result_type_parameters: Vec<ResolutionCallableResultTypeParameterFact>,
    /// Callables whose result type is a type parameter of the enclosing impl,
    /// in the same shape as `callable_result_type_parameters`: `position` is
    /// where that parameter stands, bare, among the non-lifetime type
    /// arguments of the impl's target type (`impl<W> Wrapper<W>` puts `W` at
    /// 0). A call's type-segment argument at that position decides it.
    pub callable_result_owner_type_parameters: Vec<ResolutionCallableResultTypeParameterFact>,
    pub callable_receivers: Vec<ResolutionCallableReceiverFact>,
    pub member_owners: Vec<ResolutionMemberOwnerFact>,
    pub deferred_member_owners: Vec<ResolutionDeferredMemberOwnerFact>,
    /// Member-type coverage claims, one per certified source type owner.
    /// Only the Java, Kotlin and Scala producers write them; an owner with a
    /// type body and no claim is Unknown.
    pub member_type_coverage: Vec<ResolutionMemberTypeCoverageFact>,
    pub name_lookups: Vec<ResolutionNameLookupFact>,
    /// Module declarations reached through environment routes rather than a
    /// lexical binder. Python file modules use selected import providers.
    /// Rust module declarations can use a crate-level module walk, not
    /// a lexical binder: a `mod name;` a Rust macro capsule lowers from an
    /// item-macro invocation's arguments. The crate decides whether the
    /// invocation expands and mounts the module; the capsule only gives the
    /// declaration a definition and a root export, which a crate-row export
    /// lookup reaches when the crate declares the module. No lexical lookup
    /// reaches it, so the missing binder is not a lexical gap.
    pub route_owned_module_declarations: Vec<ResolutionSiteId>,
    /// References that spell a keyword the language binds implicitly rather
    /// than through any lexical scope (Rust's `Self`, bound by the enclosing
    /// `impl` or trait). They take no lexical route: the typed identity the
    /// producer publishes for them is their whole answer, and no binder,
    /// glob, prelude or unexpanded item macro of a scope can supply them.
    pub keyword_references: Vec<ResolutionSiteId>,
    pub declared_type_relations: Vec<ResolutionDeclaredTypeRelationFact>,
    pub relation_members: Vec<ResolutionRelationMemberFact>,
    pub engine_rule_eligibilities: Vec<ResolutionEngineRuleEligibilityFact>,
    pub reference_owners: Vec<ResolutionReferenceOwnerFact>,
    pub reference_execution_contexts: Vec<ResolutionReferenceExecutionContextFact>,
    pub visibility_eligibilities: Vec<ResolutionVisibilityEligibilityFact>,
    pub declaration_visibilities: Vec<ResolutionDeclarationVisibilityFact>,
    pub declaration_access_boundaries: Vec<ResolutionDeclarationAccessBoundaryFact>,
    pub lexical_owner_references: Vec<ResolutionLexicalOwnerReferenceFact>,
    pub supertypes: Vec<ResolutionSupertypeFact>,
    pub construction_requirements: Vec<ResolutionConstructionRequirementFact>,
    pub reference_enumeration_gaps: Vec<ResolutionReferenceEnumerationGapFact>,
    pub gaps: Vec<ResolutionGapFact>,
}

/// Collect source-owned package lookup requests while leaving scope,
/// namespace, and import rules to the language producer.
///
/// Only unqualified references that are not already owned by an explicit root
/// route can be package lookups. The caller decides which of those references
/// its language permits to search in the source package and supplies that
/// package's scope.
pub fn source_owned_package_references(
    facts: &FileResolutionFacts,
    mut package_scope_for: impl FnMut(
        &PositionedIdentifierFact,
        &ResolutionSiteFact,
    ) -> Option<ResolutionScopeId>,
) -> Vec<ResolutionPackageReferenceFact> {
    let rooted_references = facts
        .root_references
        .iter()
        .map(|reference| reference.reference)
        .collect::<HashSet<_>>();

    facts
        .identifiers
        .iter()
        .filter_map(|identifier| {
            if identifier.role != ResolutionIdentifierRole::Reference
                || identifier.qualifier.is_some()
                || rooted_references.contains(&identifier.site)
            {
                return None;
            }
            let site = &facts.sites[identifier.site.index()];
            package_scope_for(identifier, site).map(|root_scope| ResolutionPackageReferenceFact {
                reference: identifier.site,
                root_scope,
            })
        })
        .collect()
}

impl FileResolutionFacts {
    /// Publish one rooted route: `root`, then one segment row per name of the
    /// route that precedes its terminal, numbered densely in the given order.
    /// Producers own the grammar walk that finds the route's parts; this owns
    /// the row shape, so a route's segments always follow their root row.
    pub fn push_root_reference(
        &mut self,
        root: ResolutionRootReferenceFact,
        route: impl IntoIterator<Item = ResolutionNameId>,
    ) {
        let reference = root.reference;
        self.root_references.push(root);
        self.root_reference_segments
            .extend(route.into_iter().enumerate().map(|(position, name)| {
                ResolutionRootReferenceSegmentFact {
                    reference,
                    position: dense_ordinal(position, "root reference segment"),
                    name,
                }
            }));
    }

    /// Bare lexical demands can retain their source-owned package lookup.
    pub fn is_bare_lexical_root(&self, root: &ResolutionRootReferenceFact) -> bool {
        root.anchor == ResolutionRootImportAnchor::Lexical
            && root.prefix_reference.is_none()
            && !root.owner_continued
            && !self
                .root_reference_segments
                .iter()
                .any(|segment| segment.reference == root.reference)
    }

    /// Give an authored module its definition namespace and optional body scope.
    /// Languages supply the declaration's source identity, namespace, and scope
    /// construction; an external module declaration need not have a body here.
    pub fn define_module(
        &mut self,
        declaration: ResolutionSiteId,
        namespace: ResolutionNamespace,
        body: Option<ResolutionScopeId>,
    ) {
        assert_eq!(
            self.sites[declaration.index()].kind,
            ResolutionSiteKind::ModuleDeclaration
        );
        assert!(
            !self
                .additional_definition_namespaces
                .iter()
                .any(|fact| { fact.declaration == declaration && fact.namespace == namespace }),
            "one module definition namespace per declaration"
        );
        self.additional_definition_namespaces
            .push(ResolutionAdditionalDefinitionNamespaceFact {
                declaration,
                namespace,
                hoisting: HoistingClass::ScopeWide,
            });
        if let Some(body) = body {
            let scope = &mut self.scopes[body.index()];
            assert!(scope.owner.is_none(), "one authored owner per module body");
            scope.owner = Some(declaration);
        }
    }

    /// Record one positional type parameter owned by a generic declaration.
    pub fn add_generic_formal(
        &mut self,
        owner: ResolutionSiteId,
        ordinal: u32,
        parameter: ResolutionSiteId,
    ) {
        self.generic_formals.push(ResolutionGenericFormalFact {
            owner,
            ordinal,
            parameter,
        });
    }

    /// Append one site and assign its dense file-local ID.
    pub fn add_site(
        &mut self,
        scope: ResolutionScopeId,
        kind: ResolutionSiteKind,
        start_byte: usize,
        end_byte: usize,
    ) -> ResolutionSiteId {
        let id = ResolutionSiteId::try_from_index(self.sites.len())
            .expect("resolution site count exceeds u32");
        self.sites.push(ResolutionSiteFact {
            id,
            scope,
            kind,
            start_byte,
            end_byte,
        });
        id
    }

    /// Append a gap unless this file already contains the same fact.
    pub fn add_gap(&mut self, site: ResolutionSiteId, kind: ResolutionGapKind) {
        let gap = ResolutionGapFact::new(site, kind);
        if !self.gaps.contains(&gap) {
            self.gaps.push(gap);
        }
    }

    /// Record that `site` has no spelling: recovery put a zero-width token, or
    /// an empty quoted name, where the grammar wants an identifier. The caller
    /// also records the `MalformedSyntax` gap that leaves its scope open.
    pub fn add_unnamed_site(
        &mut self,
        site: ResolutionSiteId,
        role: ResolutionIdentifierRole,
        namespace: ResolutionNamespace,
        qualifier: Option<ResolutionTypeSlotId>,
    ) {
        self.unnamed_sites.push((site, role, namespace, qualifier));
    }

    /// Give an unnamed site that other rows rely on a name no source can spell.
    ///
    /// A binder, member, export or call needs an identifier. The placeholder
    /// keeps every such relation well formed, matches no reference, and leaves
    /// the site's gap to report the incompleteness. A site that no such row
    /// names stays without an identifier, as producers publish it today.
    ///
    /// Lowering reads a gap on a named declaration as uncertainty about that
    /// one name. A placeholder is not the name the source meant, so each named
    /// declaration also gets a gap on a site that declares nothing, which
    /// leaves every lookup through its scope open. `occurrences` is the source
    /// occurrence of each site, or empty for a producer that publishes none.
    pub fn name_unnamed_sites(&mut self, occurrences: &mut Vec<SourceOccurrenceId>) {
        let unnamed = std::mem::take(&mut self.unnamed_sites);
        if unnamed.is_empty() {
            return;
        }
        let required = self
            .binders
            .iter()
            .filter(|row| !matches!(row.kind, ResolutionBinderKind::Alias { .. }))
            .map(|row| row.declaration)
            .chain(
                self.member_owners
                    .iter()
                    .flat_map(|row| [row.member, row.owner]),
            )
            .chain(self.root_exports.iter().map(|row| row.declaration))
            .chain(self.package_members.iter().map(|row| row.declaration))
            .chain(
                self.additional_definition_namespaces
                    .iter()
                    .map(|row| row.declaration),
            )
            .chain(self.reference_owners.iter().map(|row| row.reference))
            .chain(self.calls.iter().map(|row| row.callee))
            .chain(self.binding_projections.iter().map(|row| row.reference))
            .chain(
                self.declaration_type_slots
                    .iter()
                    .map(|row| row.declaration),
            )
            .collect::<HashSet<_>>();
        for (site, role, namespace, qualifier) in unnamed {
            if !required.contains(&site) {
                continue;
            }
            let name = ResolutionNameId::try_from_index(self.names.len())
                .expect("resolution name count exceeds u32");
            self.names.push(ResolutionNameFact {
                id: name,
                // Scala and Kotlin quote almost any name, but never a line break.
                spelling: format!("<missing\n{site}>"),
            });
            self.identifiers.push(PositionedIdentifierFact {
                site,
                name,
                role,
                namespace,
                qualifier,
            });
            if role == ResolutionIdentifierRole::Declaration {
                let declaration = self.sites[site.index()];
                assert_eq!(declaration.id, site, "resolution site IDs are positional");
                let id = self.add_site(
                    declaration.scope,
                    ResolutionSiteKind::UnsupportedDeclaration,
                    declaration.start_byte,
                    declaration.end_byte,
                );
                if !occurrences.is_empty() {
                    occurrences.push(occurrences[site.index()]);
                    assert_eq!(occurrences.len(), self.sites.len());
                }
                self.gaps.push(ResolutionGapFact::new(
                    id,
                    ResolutionGapKind::MalformedSyntax,
                ));
            }
        }
    }

    /// Withdraw the repeated claim of every parameter that is not the last of
    /// its list, because typed lowering requires the last-in-list form. Some
    /// languages admit another position, and grammars also accept it in source
    /// that a compiler rejects. The gap says that the parameter's applicability
    /// is unproven. Producers call this after their last parameter row.
    pub fn repair_repeated_parameters(&mut self) {
        let mut last_ordinal = crate::hash::HashMap::<(ResolutionSiteId, u32), u32>::default();
        for parameter in &self.callable_parameters {
            let last = last_ordinal
                .entry((parameter.callable, parameter.list_ordinal))
                .or_insert(parameter.ordinal);
            *last = (*last).max(parameter.ordinal);
        }
        let mut unproven = Vec::new();
        for parameter in &mut self.callable_parameters {
            if parameter.repeated
                && last_ordinal[&(parameter.callable, parameter.list_ordinal)] != parameter.ordinal
            {
                parameter.repeated = false;
                unproven.push(parameter.parameter);
            }
        }
        for site in unproven {
            self.add_gap(site, ResolutionGapKind::UnsupportedCallApplicability);
        }
    }

    pub fn add_route_gap(&mut self, site: ResolutionSiteId, route: ResolutionRouteGap) {
        let gap = ResolutionGapFact::unsupported_route(site, route);
        if !self.gaps.contains(&gap) {
            self.gaps.push(gap);
        }
    }

    /// Append one name-keyed reverse boundary unless this file already holds it.
    pub fn add_convention_gap(
        &mut self,
        site: ResolutionSiteId,
        kind: ResolutionGapKind,
        name: ResolutionNameId,
        namespace: ResolutionNamespace,
    ) {
        let gap = ResolutionGapFact::convention_call(site, kind, name, namespace);
        if !self.gaps.contains(&gap) {
            self.gaps.push(gap);
        }
    }

    /// Append a reference-enumeration gap unless it is already present.
    pub fn add_reference_enumeration_gap(
        &mut self,
        site: ResolutionSiteId,
        kind: ResolutionGapKind,
    ) {
        let gap = ResolutionReferenceEnumerationGapFact { site, kind };
        if !self.reference_enumeration_gaps.contains(&gap) {
            self.reference_enumeration_gaps.push(gap);
        }
    }

    /// Look up one name in this file's dense name table.
    pub fn name(&self, id: ResolutionNameId) -> &str {
        let fact = &self.names[id.index()];
        assert_eq!(fact.id, id, "resolution name index matches its ID");
        &fact.spelling
    }

    /// Find positioned identifiers with one spelling, role, and namespace.
    pub fn identifiers_named<'a>(
        &'a self,
        spelling: &str,
        role: ResolutionIdentifierRole,
        namespace: ResolutionNamespace,
    ) -> Vec<&'a PositionedIdentifierFact> {
        self.identifiers
            .iter()
            .filter(|identifier| {
                self.name(identifier.name) == spelling
                    && identifier.role == role
                    && identifier.namespace == namespace
            })
            .collect()
    }

    /// Look up one lexical scope in this file's dense scope table.
    pub fn scope(&self, id: ResolutionScopeId) -> &ResolutionScopeFact {
        let fact = &self.scopes[id.index()];
        assert_eq!(fact.id, id, "resolution scope index matches its ID");
        fact
    }

    /// Look up one type slot in this file's dense type-slot table.
    pub fn type_slot(&self, id: ResolutionTypeSlotId) -> &ResolutionTypeSlotFact {
        let fact = &self.type_slots[id.index()];
        assert_eq!(fact.id, id, "resolution type-slot index matches its ID");
        fact
    }

    /// Intern an already-normalized spelling into this file's name table.
    ///
    /// An empty spelling is not a name: it arrives from a MISSING or zero-width
    /// token under parser error recovery, from empty backticks, or from an
    /// empty string literal. It returns `None` and the caller records the
    /// producer's missing-name gap.
    pub fn intern_name<S: BuildHasher>(
        &mut self,
        known_names: &mut HashMap<String, ResolutionNameId, S>,
        spelling: &str,
    ) -> Option<ResolutionNameId> {
        if spelling.is_empty() {
            return None;
        }
        if let Some(id) = known_names.get(spelling) {
            return Some(*id);
        }
        let id = ResolutionNameId::try_from_index(self.names.len())
            .expect("resolution name count exceeds u32");
        let spelling = spelling.to_owned();
        known_names.insert(spelling.clone(), id);
        self.names.push(ResolutionNameFact { id, spelling });
        Some(id)
    }

    /// Append the Cartesian product of root import sites and requested names.
    pub fn extend_root_import_demands(
        &mut self,
        import_sites: &[ResolutionSiteId],
        demands: &[(ResolutionNamespace, ResolutionNameId)],
    ) {
        self.root_import_demands
            .reserve(import_sites.len().saturating_mul(demands.len()));
        for &import_site in import_sites {
            for &(namespace, name) in demands {
                self.root_import_demands
                    .push(ResolutionRootImportDemandFact {
                        import_site,
                        namespace,
                        name,
                    });
            }
        }
    }

    /// Publish wildcard demands and their exact same-name provenance together.
    pub fn extend_same_name_glob_demands(
        &mut self,
        import_sites: &[ResolutionSiteId],
        demands: &[(ResolutionNamespace, ResolutionNameId)],
    ) {
        self.extend_root_import_demands(import_sites, demands);
        for &import_site in import_sites {
            for &(namespace, name) in demands {
                self.root_import_demand_targets
                    .push(ResolutionRootImportDemandTargetFact {
                        import_site,
                        namespace,
                        name,
                        target: ResolutionRootImportDemandTarget::SameNameGlob,
                    });
            }
        }
    }

    /// Publish distinct wildcard demands, in first-occurrence order, with
    /// their exact same-name provenance.
    pub fn extend_unique_same_name_glob_demands(&mut self, candidates: SameNameGlobDemands) {
        for demand in candidates.demands {
            self.root_import_demands.push(demand);
            self.root_import_demand_targets
                .push(ResolutionRootImportDemandTargetFact {
                    import_site: demand.import_site,
                    namespace: demand.namespace,
                    name: demand.name,
                    target: ResolutionRootImportDemandTarget::SameNameGlob,
                });
        }
    }

    /// Append a call with one result slot and no additional result slots.
    pub fn add_single_result_call(
        &mut self,
        call: ResolutionSiteId,
        callee: ResolutionSiteId,
        receiver: Option<ResolutionTypeSlotId>,
        result: ResolutionTypeSlotId,
        explicit_type_argument_count: u32,
    ) {
        self.calls.push(ResolutionCallFact {
            call,
            callee,
            receiver,
            result,
            extra_result_slots: Vec::new(),
            explicit_type_argument_count,
        });
    }

    /// Append one lexical child scope and assign its dense file-local ID.
    pub fn allocate_lexical_scope(
        &mut self,
        parent: ResolutionScopeId,
        owner: Option<ResolutionSiteId>,
        kind: ResolutionScopeKind,
        start_byte: usize,
        end_byte: usize,
    ) -> ResolutionScopeId {
        assert!(start_byte <= end_byte, "scope byte range is ordered");
        let id = ResolutionScopeId::try_from_index(self.scopes.len())
            .expect("resolution scope count exceeds u32");
        self.scopes.push(ResolutionScopeFact {
            id,
            parent: Some(parent),
            owner,
            kind,
            inheritance: ResolutionScopeInheritance::Lexical,
            start_byte,
            end_byte,
        });
        id
    }

    /// Append one type slot and assign its dense file-local ID.
    pub fn allocate_type_slot(
        &mut self,
        site: ResolutionSiteId,
        role: ResolutionTypeSlotRole,
    ) -> ResolutionTypeSlotId {
        let id = ResolutionTypeSlotId::try_from_index(self.type_slots.len())
            .expect("resolution type slot count exceeds u32");
        self.type_slots
            .push(ResolutionTypeSlotFact { id, site, role });
        id
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
            && self.declaration_values.is_empty()
            && self.callable_returns.is_empty()
            && self.python_parameters.is_empty()
            && self.python_call_arguments.is_empty()
            && self.python_annotations.is_empty()
            && self.python_decorators.is_empty()
            && self.python_member_roles.is_empty()
            && self.python_classes.is_empty()
            && self.python_base_operands.is_empty()
            && self.python_class_keywords.is_empty()
            && self.python_receiver_writes.is_empty()
            && self.python_member_operations.is_empty()
            && self.python_super_contexts.is_empty()
            && self.scopes.is_empty()
            && self.scope_continuations.is_empty()
            && self.binding_slots.is_empty()
            && self.binding_events.is_empty()
            && self.binding_directives.is_empty()
            && self.binding_event_timings.is_empty()
            && self.binding_observations.is_empty()
            && self.python_predicates.is_empty()
            && self.python_imports.is_empty()
            && self.python_import_module_operands.is_empty()
            && self.python_module_registry_writes.is_empty()
            && self.python_package_path_extensions.is_empty()
            && self.python_guards.is_empty()
            && self.python_site_guards.is_empty()
            && self.python_export_operations.is_empty()
            && self.python_export_members.is_empty()
            && self.python_export_surfaces.is_empty()
            && self.sites.is_empty()
            && self.packages.is_empty()
            && self.package_segments.is_empty()
            && self.import_routes.is_empty()
            && self.import_route_segments.is_empty()
            && self.root_imports.is_empty()
            && self.extern_aliases.is_empty()
            && self.implicit_root_candidates.is_empty()
            && self.declaration_modifiers.is_empty()
            && self.csharp_friend_attributes.is_empty()
            && self.compilation_imports.is_empty()
            && self.root_import_segments.is_empty()
            && self.root_import_demands.is_empty()
            && self.root_import_kinds.is_empty()
            && self.root_import_demand_targets.is_empty()
            && self.import_selectors.is_empty()
            && self.root_references.is_empty()
            && self.rust_root_lexical_shadows.is_empty()
            && self.typed_receiver_prefix_absences.is_empty()
            && self.root_reference_segments.is_empty()
            && self.root_exports.is_empty()
            && self.package_members.is_empty()
            && self.go_package_imports.is_empty()
            && self.package_references.is_empty()
            && self.lexical_package_contexts.is_empty()
            && self.package_object_exports.is_empty()
            && self.invocation_roles.is_empty()
            && self.singleton_relations.is_empty()
            && self.jvm_aliases.is_empty()
            && self.jvm_alias_owner_segments.is_empty()
            && self.identifiers.is_empty()
            && self.reference_lookup_requests.is_empty()
            && self.additional_definition_namespaces.is_empty()
            && self.definition_units.is_empty()
            && self.binders.is_empty()
            && self.conditional_binders.is_empty()
            && self.type_slots.is_empty()
            && self.declaration_type_slots.is_empty()
            && self.binding_projections.is_empty()
            && self.type_transfers.is_empty()
            && self.type_components.is_empty()
            && self.type_productions.is_empty()
            && self.binary_operations.is_empty()
            && self.declared_type_arguments.is_empty()
            && self.type_arguments.is_empty()
            && self.generic_type_alias_parameters.is_empty()
            && self.generic_formal_defaults.is_empty()
            && self.generic_formals.is_empty()
            && self.intrinsic_type_seeds.is_empty()
            && self.calls.is_empty()
            && self.call_argument_lists.is_empty()
            && self.call_arguments.is_empty()
            && self.named_argument_labels.is_empty()
            && self.call_type_arguments.is_empty()
            && self.call_owner_type_arguments.is_empty()
            && self.call_owner_type_segments.is_empty()
            && self.call_expected_results.is_empty()
            && self.callable_receiver_origins.is_empty()
            && self.callable_signatures.is_empty()
            && self.callable_parameters.is_empty()
            && self.callable_parameter_lists.is_empty()
            && self.callable_parameter_semantics.is_empty()
            && self.extension_receivers.is_empty()
            && self.callable_result_bindings.is_empty()
            && self.callable_result_type_parameters.is_empty()
            && self.callable_result_owner_type_parameters.is_empty()
            && self.callable_receivers.is_empty()
            && self.member_owners.is_empty()
            && self.deferred_member_owners.is_empty()
            && self.member_type_coverage.is_empty()
            && self.name_lookups.is_empty()
            && self.route_owned_module_declarations.is_empty()
            && self.keyword_references.is_empty()
            && self.declared_type_relations.is_empty()
            && self.relation_members.is_empty()
            && self.engine_rule_eligibilities.is_empty()
            && self.reference_owners.is_empty()
            && self.reference_execution_contexts.is_empty()
            && self.visibility_eligibilities.is_empty()
            && self.declaration_visibilities.is_empty()
            && self.declaration_access_boundaries.is_empty()
            && self.lexical_owner_references.is_empty()
            && self.supertypes.is_empty()
            && self.construction_requirements.is_empty()
            && self.reference_enumeration_gaps.is_empty()
            && self.gaps.is_empty()
    }

    /// Validate dense-table IDs, scope/site byte containment, and identifier
    /// reference ranges. Failures panic: these are producer invariants checked
    /// at construction, before language-specific validation. Only producers
    /// that already ran these generic checks may call this.
    pub fn validate_structure(&self) {
        for (index, name) in self.names.iter().enumerate() {
            assert_eq!(name.id.index(), index);
            assert!(!name.spelling.is_empty());
        }
        for (index, scope) in self.scopes.iter().enumerate() {
            assert_eq!(scope.id.index(), index);
            assert!(scope.start_byte <= scope.end_byte);
            if let Some(parent) = scope.parent {
                assert!(parent.index() < index);
                let parent = &self.scopes[parent.index()];
                assert!(
                    parent.start_byte <= scope.start_byte && scope.end_byte <= parent.end_byte,
                    "scope {:?} {:?} range {}..{} escapes parent {:?} {:?} range {}..{}",
                    scope.id,
                    scope.kind,
                    scope.start_byte,
                    scope.end_byte,
                    parent.id,
                    parent.kind,
                    parent.start_byte,
                    parent.end_byte,
                );
            } else {
                assert_eq!(index, 0, "only the compilation-unit scope is a root");
            }
        }
        for (index, site) in self.sites.iter().enumerate() {
            assert_eq!(site.id.index(), index);
            assert!(site.scope.index() < self.scopes.len());
            let scope = &self.scopes[site.scope.index()];
            assert!(scope.start_byte <= site.start_byte && site.end_byte <= scope.end_byte);
        }
        for identifier in &self.identifiers {
            assert!(identifier.site.index() < self.sites.len());
            assert!(identifier.name.index() < self.names.len());
            if let Some(qualifier) = identifier.qualifier {
                assert!(qualifier.index() < self.type_slots.len());
            }
            // A convention reference resolves as a member reference: its
            // identifier is a callable-namespace reference. Qualifier
            // presence varies by form (an unqualified value application
            // has none), so it is not asserted here.
            if self.sites[identifier.site.index()].kind == ResolutionSiteKind::ConventionReference {
                assert_eq!(
                    identifier.role,
                    ResolutionIdentifierRole::Reference,
                    "convention reference identifier must be a reference: {identifier:?}"
                );
                assert_eq!(
                    identifier.namespace,
                    ResolutionNamespace::Callable,
                    "convention reference identifier must be callable: {identifier:?}"
                );
            }
        }
        if self
            .sites
            .iter()
            .any(|site| site.kind == ResolutionSiteKind::ConventionReference)
        {
            let mut call_counts = vec![0_usize; self.sites.len()];
            for call in &self.calls {
                assert!(call.callee.index() < self.sites.len());
                call_counts[call.callee.index()] += 1;
            }
            for site in &self.sites {
                if site.kind == ResolutionSiteKind::ConventionReference {
                    assert_eq!(
                        call_counts[site.id.index()],
                        1,
                        "convention reference must be callee of exactly one call: {site:?}"
                    );
                }
            }
        }
        for fact in &self.callable_receiver_origins {
            if let Some(site) = self.sites.get(fact.reference.index()) {
                assert!(
                    site.kind.permits_receiver_origin(Some(fact.origin)),
                    "convention reference cannot have a super receiver: {fact:?}"
                );
            }
        }
        for (index, slot) in self.type_slots.iter().enumerate() {
            assert_eq!(slot.id.index(), index);
            assert!(slot.site.index() < self.sites.len());
        }
    }

    /// Validate package attachment rows at producer and readback boundaries.
    /// All indexes here live only for this one file's validation.
    pub fn validate_package_relations(&self) {
        use std::collections::{HashMap, HashSet};
        let identifiers = self
            .identifiers
            .iter()
            .map(|identifier| (identifier.site, identifier))
            .collect::<HashMap<_, _>>();
        let mut definitions = self
            .identifiers
            .iter()
            .filter(|identifier| identifier.role == ResolutionIdentifierRole::Declaration)
            .map(|identifier| (identifier.site, identifier.namespace))
            .collect::<HashSet<_>>();
        let mut context_sites = HashSet::new();
        for fact in &self.lexical_package_contexts {
            assert!(
                context_sites.insert(fact.reference),
                "duplicate reference package context"
            );
            assert_eq!(
                identifiers[&fact.reference].role,
                ResolutionIdentifierRole::Reference
            );
            assert!(fact.prefixes.iter().all(|prefix| {
                !prefix.is_empty() && prefix.split('.').all(|part| !part.is_empty())
            }));
        }
        definitions.extend(
            self.additional_definition_namespaces
                .iter()
                .map(|fact| (fact.declaration, fact.namespace)),
        );
        let binders = self
            .binders
            .iter()
            .map(|binder| (binder.declaration, binder.scope))
            .collect::<HashMap<_, _>>();
        let mut package_imports = HashSet::new();
        for import in &self.go_package_imports {
            assert!(
                package_imports.insert(import.import_site),
                "duplicate Go package import"
            );
            assert_eq!(
                self.scopes[import.file_scope.index()].kind,
                ResolutionScopeKind::File
            );
            let site = self.sites[import.import_site.index()];
            assert_eq!(site.scope, import.file_scope);
            assert_eq!(site.kind, ResolutionSiteKind::ImportDeclaration);
            assert!(
                self.root_imports
                    .iter()
                    .any(|route| route.site == import.import_site
                        && route.root_scope == import.file_scope)
            );
            assert!(
                self.root_import_kinds
                    .iter()
                    .any(|kind| kind.import_site == import.import_site
                        && kind.kind == ResolutionRootImportKind::Named)
            );
        }
        let mut members = HashSet::new();
        for member in &self.package_members {
            assert!(
                self.scopes[member.root_scope.index()].kind == ResolutionScopeKind::Package
                    || (self.scopes[member.root_scope.index()].kind
                        == ResolutionScopeKind::CompilationUnit
                        && self
                            .packages
                            .iter()
                            .any(|package| package.root_scope == member.root_scope)),
                "package relations require a concrete Package scope or an explicitly placed compilation unit"
            );
            assert_eq!(
                self.sites[member.declaration.index()].scope,
                member.root_scope
            );
            assert_eq!(binders.get(&member.declaration), Some(&member.root_scope));
            assert!(matches!(
                member.namespace,
                ResolutionNamespace::Type
                    | ResolutionNamespace::Value
                    | ResolutionNamespace::Callable
            ));
            assert!(definitions.contains(&(member.declaration, member.namespace)));
            assert!(identifiers[&member.declaration].qualifier.is_none());
            assert!(
                members.insert((member.declaration, member.namespace)),
                "duplicate package member"
            );
        }
        let qualified = self
            .root_references
            .iter()
            .filter(|root| !self.is_bare_lexical_root(root))
            .map(|fact| fact.reference)
            .collect::<HashSet<_>>();
        let explicit_receiver_calls = self
            .callable_receiver_origins
            .iter()
            .filter(|fact| fact.origin == ResolutionCallableReceiverOrigin::ExplicitExpression)
            .map(|fact| fact.reference)
            .collect::<HashSet<_>>();
        let mut references = HashSet::new();
        for reference in &self.package_references {
            assert!(
                self.scopes[reference.root_scope.index()].kind == ResolutionScopeKind::Package
                    || (self.scopes[reference.root_scope.index()].kind
                        == ResolutionScopeKind::CompilationUnit
                        && self
                            .packages
                            .iter()
                            .any(|package| package.root_scope == reference.root_scope)),
                "package relations require a concrete Package scope or an explicitly placed compilation unit"
            );
            let identifier = identifiers[&reference.reference];
            assert_eq!(identifier.role, ResolutionIdentifierRole::Reference);
            assert!(
                identifier.qualifier.is_none()
                    || (identifier.namespace == ResolutionNamespace::Callable
                        && explicit_receiver_calls.contains(&reference.reference)),
                "only explicit receiver callable names may have qualified package routes"
            );
            assert!(
                !qualified.contains(&reference.reference),
                "qualified terminal cannot demand a sibling package name"
            );
            assert!(
                references.insert(reference.reference),
                "duplicate package reference"
            );
            let mut scope = self.sites[reference.reference.index()].scope;
            while scope != reference.root_scope {
                let parent = self.scopes[scope.index()]
                    .parent
                    .expect("package reference must descend from its package scope");
                assert!(
                    parent.index() < scope.index(),
                    "scope parents precede descendants"
                );
                scope = parent;
            }
        }
    }

    /// Conservative heap bytes retained by these rows. This mirrors the
    /// analyzer cache's capacity-based accounting: row vectors charge their
    /// spare capacity, and interned spellings additionally charge their owned
    /// string buffers.
    pub fn estimated_retained_bytes(&self) -> usize {
        fn rows<T>(values: &Vec<T>) -> usize {
            values.capacity().saturating_mul(std::mem::size_of::<T>())
        }

        rows(&self.names)
            .saturating_add(
                self.names
                    .iter()
                    .map(|name| name.spelling.capacity())
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(rows(&self.declaration_values))
            .saturating_add(rows(&self.callable_returns))
            .saturating_add(rows(&self.python_parameters))
            .saturating_add(rows(&self.python_call_arguments))
            .saturating_add(rows(&self.python_annotations))
            .saturating_add(rows(&self.python_decorators))
            .saturating_add(rows(&self.python_member_roles))
            .saturating_add(rows(&self.python_classes))
            .saturating_add(rows(&self.python_base_operands))
            .saturating_add(rows(&self.python_class_keywords))
            .saturating_add(rows(&self.python_receiver_writes))
            .saturating_add(rows(&self.python_member_operations))
            .saturating_add(
                self.python_member_operations
                    .iter()
                    .map(|row| match &row.names {
                        PythonMemberNames::Exact(names) => rows(names),
                        _ => 0,
                    })
                    .sum::<usize>(),
            )
            .saturating_add(rows(&self.python_super_contexts))
            .saturating_add(rows(&self.scopes))
            .saturating_add(rows(&self.scope_continuations))
            .saturating_add(rows(&self.binding_slots))
            .saturating_add(rows(&self.binding_events))
            .saturating_add(rows(&self.binding_directives))
            .saturating_add(rows(&self.binding_event_timings))
            .saturating_add(rows(&self.binding_observations))
            .saturating_add(rows(&self.python_predicates))
            .saturating_add(rows(&self.python_imports))
            .saturating_add(rows(&self.python_import_module_operands))
            .saturating_add(rows(&self.python_module_registry_writes))
            .saturating_add(rows(&self.python_package_path_extensions))
            .saturating_add(
                self.python_package_path_extensions
                    .iter()
                    .map(|fact| fact.directory.capacity())
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(rows(&self.python_guards))
            .saturating_add(rows(&self.python_site_guards))
            .saturating_add(rows(&self.python_export_operations))
            .saturating_add(rows(&self.python_export_members))
            .saturating_add(rows(&self.python_export_surfaces))
            .saturating_add(rows(&self.sites))
            .saturating_add(rows(&self.packages))
            .saturating_add(rows(&self.package_segments))
            .saturating_add(rows(&self.import_routes))
            .saturating_add(rows(&self.import_route_segments))
            .saturating_add(rows(&self.root_imports))
            .saturating_add(rows(&self.extern_aliases))
            .saturating_add(rows(&self.implicit_root_candidates))
            .saturating_add(rows(&self.declaration_modifiers))
            .saturating_add(rows(&self.csharp_friend_attributes))
            .saturating_add(
                self.csharp_friend_attributes
                    .iter()
                    .map(|fact| {
                        rows(&fact.name_segments)
                            .saturating_add(
                                fact.name_segments
                                    .iter()
                                    .map(String::capacity)
                                    .fold(0usize, usize::saturating_add),
                            )
                            .saturating_add(fact.argument.as_ref().map_or(0, String::capacity))
                            .saturating_add(fact.friend_name.as_ref().map_or(0, String::capacity))
                    })
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(rows(&self.compilation_imports))
            .saturating_add(rows(&self.root_import_segments))
            .saturating_add(rows(&self.root_import_demands))
            .saturating_add(rows(&self.root_import_kinds))
            .saturating_add(rows(&self.root_import_demand_targets))
            .saturating_add(rows(&self.import_selectors))
            .saturating_add(rows(&self.root_references))
            .saturating_add(rows(&self.rust_root_lexical_shadows))
            .saturating_add(rows(&self.typed_receiver_prefix_absences))
            .saturating_add(rows(&self.root_reference_segments))
            .saturating_add(rows(&self.root_exports))
            .saturating_add(rows(&self.package_members))
            .saturating_add(rows(&self.go_package_imports))
            .saturating_add(rows(&self.package_references))
            .saturating_add(
                self.lexical_package_contexts
                    .iter()
                    .fold(0usize, |total, fact| {
                        total
                            .saturating_add(
                                std::mem::size_of::<ResolutionLexicalPackageContextFact>(),
                            )
                            .saturating_add(fact.prefixes.iter().map(String::len).sum::<usize>())
                    }),
            )
            .saturating_add(rows(&self.package_object_exports))
            .saturating_add(rows(&self.invocation_roles))
            .saturating_add(rows(&self.singleton_relations))
            .saturating_add(rows(&self.jvm_aliases))
            .saturating_add(rows(&self.jvm_alias_owner_segments))
            .saturating_add(rows(&self.identifiers))
            .saturating_add(rows(&self.reference_lookup_requests))
            .saturating_add(rows(&self.additional_definition_namespaces))
            .saturating_add(rows(&self.definition_units))
            .saturating_add(rows(&self.binders))
            .saturating_add(rows(&self.conditional_binders))
            .saturating_add(rows(&self.type_slots))
            .saturating_add(rows(&self.declaration_type_slots))
            .saturating_add(rows(&self.binding_projections))
            .saturating_add(rows(&self.type_transfers))
            .saturating_add(rows(&self.type_components))
            .saturating_add(rows(&self.type_productions))
            .saturating_add(rows(&self.binary_operations))
            .saturating_add(
                self.type_productions
                    .iter()
                    .filter_map(|row| row.length.as_ref())
                    .map(String::len)
                    .sum::<usize>(),
            )
            .saturating_add(rows(&self.declared_type_arguments))
            .saturating_add(rows(&self.type_arguments))
            .saturating_add(rows(&self.generic_type_alias_parameters))
            .saturating_add(rows(&self.generic_formal_defaults))
            .saturating_add(rows(&self.generic_formals))
            .saturating_add(rows(&self.intrinsic_type_seeds))
            .saturating_add(rows(&self.calls))
            .saturating_add(
                self.calls
                    .iter()
                    .map(|call| {
                        call.extra_result_slots
                            .capacity()
                            .saturating_mul(std::mem::size_of::<ResolutionTypeSlotId>())
                    })
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(rows(&self.call_argument_lists))
            .saturating_add(rows(&self.call_arguments))
            .saturating_add(rows(&self.named_argument_labels))
            .saturating_add(rows(&self.call_type_arguments))
            .saturating_add(rows(&self.call_owner_type_arguments))
            .saturating_add(rows(&self.call_owner_type_segments))
            .saturating_add(rows(&self.call_expected_results))
            .saturating_add(rows(&self.callable_receiver_origins))
            .saturating_add(rows(&self.callable_signatures))
            .saturating_add(
                self.callable_signatures
                    .iter()
                    .map(|signature| {
                        signature
                            .result_types
                            .capacity()
                            .saturating_mul(std::mem::size_of::<ResolutionCallableResultTypeFact>())
                    })
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(rows(&self.callable_parameters))
            .saturating_add(rows(&self.callable_parameter_lists))
            .saturating_add(rows(&self.callable_parameter_semantics))
            .saturating_add(rows(&self.extension_receivers))
            .saturating_add(rows(&self.callable_result_bindings))
            .saturating_add(rows(&self.callable_result_type_parameters))
            .saturating_add(rows(&self.callable_result_owner_type_parameters))
            .saturating_add(rows(&self.callable_receivers))
            .saturating_add(rows(&self.member_owners))
            .saturating_add(rows(&self.deferred_member_owners))
            .saturating_add(rows(&self.member_type_coverage))
            .saturating_add(rows(&self.name_lookups))
            .saturating_add(rows(&self.declared_type_relations))
            .saturating_add(rows(&self.relation_members))
            .saturating_add(rows(&self.engine_rule_eligibilities))
            .saturating_add(rows(&self.reference_owners))
            .saturating_add(rows(&self.reference_execution_contexts))
            .saturating_add(rows(&self.visibility_eligibilities))
            .saturating_add(rows(&self.declaration_visibilities))
            .saturating_add(rows(&self.declaration_access_boundaries))
            .saturating_add(
                self.declaration_access_boundaries
                    .iter()
                    .map(|fact| match &fact.boundary {
                        crate::analyzer::source_facts::DeclarationAccessBoundary::Package(
                            package,
                        ) => package.capacity(),
                        _ => 0,
                    })
                    .sum::<usize>(),
            )
            .saturating_add(rows(&self.lexical_owner_references))
            .saturating_add(rows(&self.supertypes))
            .saturating_add(rows(&self.construction_requirements))
            .saturating_add(rows(&self.reference_enumeration_gaps))
            .saturating_add(rows(&self.gaps))
    }
}

/// Publish an absolute synthetic type lookup without deciding any hierarchy role.
/// Language producers supply and validate their own root spelling and occurrence.
pub fn publish_absolute_synthetic_type_reference(
    facts: &mut FileResolutionFacts,
    owner: ResolutionSiteId,
    reference: ResolutionSiteId,
    name: ResolutionNameId,
    prefix: &[ResolutionNameId],
) -> ResolutionTypeSlotId {
    assert_eq!(
        facts.sites[reference.index()].kind,
        ResolutionSiteKind::SyntheticReference
    );
    facts.identifiers.push(PositionedIdentifierFact {
        site: reference,
        name,
        role: ResolutionIdentifierRole::Reference,
        namespace: ResolutionNamespace::Type,
        qualifier: None,
    });
    facts.reference_owners.push(ResolutionReferenceOwnerFact {
        reference,
        owner: Some(owner),
    });
    let slot = facts.allocate_type_slot(reference, ResolutionTypeSlotRole::TargetTypeIdentity);
    facts.binding_projections.push(BindingProjectionFact {
        reference,
        output: slot,
        kind: BindingProjectionKind::TargetTypeIdentity,
    });
    facts.push_root_reference(
        ResolutionRootReferenceFact {
            reference,
            root_scope: facts.scopes[0].id,
            anchor: ResolutionRootImportAnchor::Absolute,
            prefix_reference: None,
            owner_continued: false,
        },
        prefix.iter().copied(),
    );
    slot
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::structural::assert_vocabulary_round_trip;

    #[test]
    fn persisted_resolution_fact_vocabularies_are_unique_and_round_trip() {
        assert_vocabulary_round_trip!(ALL_RESOLUTION_SITE_KINDS, ResolutionSiteKind);
        assert_vocabulary_round_trip!(ALL_RESOLUTION_NAMESPACES, ResolutionNamespace);
        assert_vocabulary_round_trip!(
            ALL_RESOLUTION_IMPORT_SELECTOR_KINDS,
            ResolutionImportSelectorKind
        );
        assert_vocabulary_round_trip!(
            ALL_RESOLUTION_SINGLETON_RELATION_KINDS,
            ResolutionSingletonRelationKind
        );
        assert_vocabulary_round_trip!(ALL_RESOLUTION_INVOCATION_ROLES, ResolutionInvocationRole);
        assert_vocabulary_round_trip!(ALL_RESOLUTION_INVOCATION_ROLES, ResolutionInvocationRole);
        assert_vocabulary_round_trip!(ALL_RESOLUTION_JVM_ALIAS_STATUSES, ResolutionJvmAliasStatus);
        assert_vocabulary_round_trip!(ALL_RESOLUTION_JVM_ALIAS_KINDS, ResolutionJvmAliasKind);
        assert_vocabulary_round_trip!(ALL_RESOLUTION_TYPE_SLOT_ROLES, ResolutionTypeSlotRole);
        assert_vocabulary_round_trip!(ALL_DECLARATION_TYPE_ROLES, DeclarationTypeRole);
        assert_vocabulary_round_trip!(ALL_BINDING_PROJECTION_KINDS, BindingProjectionKind);
        assert_vocabulary_round_trip!(
            ALL_RESOLUTION_TYPE_TRANSFER_KINDS,
            ResolutionTypeTransferKind
        );
        assert_vocabulary_round_trip!(
            ALL_RESOLUTION_TYPE_COMPONENT_KINDS,
            ResolutionTypeComponentKind
        );
        assert_vocabulary_round_trip!(
            ALL_RESOLUTION_TYPE_CONSTRUCTOR_KINDS,
            ResolutionTypeConstructorKind
        );
        assert_vocabulary_round_trip!(ALL_INTRINSIC_TYPE_KINDS, IntrinsicTypeKind);
        assert_vocabulary_round_trip!(
            ALL_RESOLUTION_CALLABLE_RECEIVER_ORIGINS,
            ResolutionCallableReceiverOrigin
        );
        assert_vocabulary_round_trip!(ALL_RESOLUTION_MEMBER_KINDS, ResolutionMemberKind);
        assert_vocabulary_round_trip!(ALL_RESOLUTION_MEMBER_ACCESSES, ResolutionMemberAccess);
        assert_vocabulary_round_trip!(
            ALL_RESOLUTION_MEMBER_QUALIFIER_COMPATIBILITIES,
            ResolutionMemberQualifierCompatibility
        );
        assert_vocabulary_round_trip!(
            ALL_RESOLUTION_DECLARED_TYPE_RELATION_KINDS,
            ResolutionDeclaredTypeRelationKind
        );
        assert_vocabulary_round_trip!(ALL_RESOLUTION_ENGINE_RULE_KINDS, ResolutionEngineRuleKind);
        assert_vocabulary_round_trip!(
            ALL_RESOLUTION_CALLABLE_RECEIVER_FORMS,
            ResolutionCallableReceiverForm
        );
        assert_vocabulary_round_trip!(ALL_RESOLUTION_SUPERTYPE_KINDS, ResolutionSupertypeKind);
        assert_vocabulary_round_trip!(
            ALL_RESOLUTION_CONSTRUCTION_REQUIREMENT_KINDS,
            ResolutionConstructionRequirementKind
        );
        assert_vocabulary_round_trip!(ALL_RESOLUTION_GAP_KINDS, ResolutionGapKind);

        assert!(ResolutionNamespace::from_label("not_a_namespace").is_none());
    }

    /// Persisted site-kind codes are positions in `ALL_RESOLUTION_SITE_KINDS`,
    /// so the full order is pinned: an insert anywhere but the append point
    /// must fail here loudly instead of renumbering stored rows.
    #[test]
    fn resolution_site_kind_ordinals_are_pinned_append_only() {
        use crate::analyzer::structural::code::VocabularyCode;
        assert_eq!(ALL_RESOLUTION_SITE_KINDS.len(), 32);
        assert_eq!(
            ResolutionSiteKind::LABELS,
            [
                "package_declaration",
                "import_declaration",
                "module_declaration",
                "macro_declaration",
                "type_alias_declaration",
                "type_declaration",
                "callable_declaration",
                "constructor_declaration",
                "value_declaration",
                "initializer",
                "type_reference",
                "value_reference",
                "callable_reference",
                "constructor_reference",
                "member_reference",
                "module_reference",
                "macro_reference",
                "call",
                "pattern",
                "literal",
                "unsupported_route",
                "unsupported_declaration",
                "unsupported_expression",
                "synthetic_reference",
                "unary_expression",
                "composite_literal_key_reference",
                "binary_expression",
                "conditional_expression",
                "import_qualifier_reference",
                "alias_binding",
                "binding_slot_declaration",
                "convention_reference",
            ]
        );
        for (index, &kind) in ALL_RESOLUTION_SITE_KINDS.iter().enumerate() {
            assert_eq!(kind.code() as usize, index, "ordinal drift at {kind:?}");
            assert_eq!(ResolutionSiteKind::from_code(index as u8), Some(kind));
        }
        let convention = ResolutionSiteKind::ConventionReference;
        assert_eq!(convention.code(), 31);
        assert_eq!(ALL_RESOLUTION_SITE_KINDS[31], convention);
        assert_eq!(convention.label(), "convention_reference");
        assert_eq!(
            ResolutionSiteKind::from_label("convention_reference"),
            Some(convention)
        );
        let json = serde_json::to_value(convention).expect("serialize convention kind");
        assert_eq!(
            json,
            serde_json::Value::String("convention_reference".to_owned())
        );
        let back: ResolutionSiteKind =
            serde_json::from_value(json).expect("deserialize convention kind");
        assert_eq!(back, convention);
    }

    #[test]
    fn receiver_origin_admission_changes_only_for_convention_super() {
        for &kind in ALL_RESOLUTION_SITE_KINDS {
            for &origin in ALL_RESOLUTION_CALLABLE_RECEIVER_ORIGINS {
                for &namespace in ALL_RESOLUTION_NAMESPACES {
                    for unqualified in [false, true] {
                        let old_terminal = match namespace {
                            ResolutionNamespace::Callable => matches!(
                                kind,
                                ResolutionSiteKind::CallableReference
                                    | ResolutionSiteKind::MemberReference
                                    | ResolutionSiteKind::ConventionReference
                            ),
                            ResolutionNamespace::Value | ResolutionNamespace::TypeOrValue => {
                                matches!(kind, ResolutionSiteKind::MemberReference)
                            }
                            _ => false,
                        };
                        let old =
                            old_terminal && origin.is_reference_qualification_valid(unqualified);
                        let new = origin.is_reference_valid(namespace, kind, unqualified);
                        if kind == ResolutionSiteKind::ConventionReference
                            && origin == ResolutionCallableReceiverOrigin::Super
                        {
                            assert!(!new, "{kind:?} {origin:?} {namespace:?} {unqualified}");
                        } else {
                            assert_eq!(new, old, "{kind:?} {origin:?} {namespace:?} {unqualified}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn convention_reference_receiver_origin_is_callable_only() {
        use ResolutionCallableReceiverOrigin as Origin;
        let convention = ResolutionSiteKind::ConventionReference;
        assert!(Origin::ExplicitExpression.is_reference_valid(
            ResolutionNamespace::Callable,
            convention,
            false
        ));
        assert!(Origin::Implicit.is_reference_valid(
            ResolutionNamespace::Callable,
            convention,
            true
        ));
        assert!(Origin::CurrentInstance.is_reference_valid(
            ResolutionNamespace::Callable,
            convention,
            false
        ));
        assert!(!Origin::Super.is_reference_valid(
            ResolutionNamespace::Callable,
            convention,
            false
        ));
        // Qualification must still agree with the origin.
        assert!(!Origin::Implicit.is_reference_valid(
            ResolutionNamespace::Callable,
            convention,
            false
        ));
        assert!(!Origin::ExplicitExpression.is_reference_valid(
            ResolutionNamespace::Callable,
            convention,
            true
        ));
        // The callable namespace is the only receiver-origin home.
        assert!(!Origin::ExplicitExpression.is_reference_valid(
            ResolutionNamespace::Value,
            convention,
            false
        ));
        assert!(!Origin::ExplicitExpression.is_reference_valid(
            ResolutionNamespace::TypeOrValue,
            convention,
            false
        ));
        assert!(!Origin::ExplicitExpression.is_reference_valid(
            ResolutionNamespace::Type,
            convention,
            false
        ));
    }

    fn convention_facts(
        role: ResolutionIdentifierRole,
        namespace: ResolutionNamespace,
    ) -> FileResolutionFacts {
        FileResolutionFacts {
            scopes: vec![ResolutionScopeFact {
                id: ResolutionScopeId::new(0),
                parent: None,
                owner: None,
                kind: ResolutionScopeKind::CompilationUnit,
                inheritance: ResolutionScopeInheritance::Lexical,
                start_byte: 0,
                end_byte: 100,
            }],
            sites: vec![ResolutionSiteFact {
                id: ResolutionSiteId::new(0),
                scope: ResolutionScopeId::new(0),
                kind: ResolutionSiteKind::ConventionReference,
                start_byte: 10,
                end_byte: 11,
            }],
            names: vec![ResolutionNameFact {
                id: ResolutionNameId::new(0),
                spelling: "plus".to_owned(),
            }],
            identifiers: vec![PositionedIdentifierFact {
                site: ResolutionSiteId::new(0),
                name: ResolutionNameId::new(0),
                role,
                namespace,
                qualifier: None,
            }],
            calls: vec![ResolutionCallFact {
                call: ResolutionSiteId::new(0),
                callee: ResolutionSiteId::new(0),
                receiver: None,
                result: ResolutionTypeSlotId::new(0),
                extra_result_slots: Vec::new(),
                explicit_type_argument_count: 0,
            }],
            ..FileResolutionFacts::default()
        }
    }

    #[test]
    fn convention_reference_identifier_shape_is_validated() {
        convention_facts(
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Callable,
        )
        .validate_structure();
    }

    #[test]
    #[should_panic(expected = "convention reference cannot have a super receiver")]
    fn convention_reference_rejects_super_receiver_in_structure() {
        let mut facts = convention_facts(
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Callable,
        );
        facts
            .callable_receiver_origins
            .push(ResolutionCallableReceiverOriginFact {
                reference: ResolutionSiteId::new(0),
                origin: ResolutionCallableReceiverOrigin::Super,
            });
        facts.validate_structure();
    }

    #[test]
    fn convention_reference_requires_exactly_one_call() {
        let mut facts = convention_facts(
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Callable,
        );
        facts.calls.clear();
        assert!(std::panic::catch_unwind(|| facts.validate_structure()).is_err());
        let mut facts = convention_facts(
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Callable,
        );
        facts.calls.push(facts.calls[0].clone());
        assert!(std::panic::catch_unwind(|| facts.validate_structure()).is_err());
    }

    #[test]
    #[should_panic(expected = "convention reference identifier must be callable")]
    fn convention_reference_value_identifier_is_rejected() {
        convention_facts(
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Value,
        )
        .validate_structure();
    }

    #[test]
    #[should_panic(expected = "convention reference identifier must be a reference")]
    fn convention_reference_declaration_identifier_is_rejected() {
        convention_facts(
            ResolutionIdentifierRole::Declaration,
            ResolutionNamespace::Callable,
        )
        .validate_structure();
    }

    /// Pins the shared publisher to the Scala and Rust loops it replaced: the
    /// Scala loop skipped rows already present in either vector, and the Rust
    /// loop kept a seen set and appended its demands after every target.
    #[test]
    fn unique_same_name_glob_demands_match_replaced_language_loops() {
        let demand = |site, namespace, name| ResolutionRootImportDemandFact {
            import_site: ResolutionSiteId::new(site),
            namespace,
            name: ResolutionNameId::new(name),
        };
        let same_name =
            |demand: ResolutionRootImportDemandFact| ResolutionRootImportDemandTargetFact {
                import_site: demand.import_site,
                namespace: demand.namespace,
                name: demand.name,
                target: ResolutionRootImportDemandTarget::SameNameGlob,
            };
        // A named import owns site 0; glob candidates use sites 1 and 2 and
        // repeat rows within and across reference iterations.
        let named = demand(0, ResolutionNamespace::Type, 7);
        let mut seeded = FileResolutionFacts::default();
        seeded.root_import_demands.push(named);
        seeded
            .root_import_demand_targets
            .push(ResolutionRootImportDemandTargetFact {
                import_site: named.import_site,
                namespace: named.namespace,
                name: named.name,
                target: ResolutionRootImportDemandTarget::NamedReference(ResolutionSiteId::new(3)),
            });
        let candidates = [
            demand(2, ResolutionNamespace::Value, 5),
            demand(1, ResolutionNamespace::Type, 7),
            demand(2, ResolutionNamespace::Value, 5),
            demand(1, ResolutionNamespace::Value, 7),
            demand(1, ResolutionNamespace::Type, 7),
            demand(2, ResolutionNamespace::Type, 5),
            demand(1, ResolutionNamespace::Value, 7),
        ];

        let mut shared = seeded.clone();
        let mut unique = SameNameGlobDemands::default();
        for candidate in candidates {
            unique.insert(candidate);
        }
        shared.extend_unique_same_name_glob_demands(unique);

        let mut scala = seeded.clone();
        for candidate in candidates {
            if !scala.root_import_demands.contains(&candidate) {
                scala.root_import_demands.push(candidate);
            }
            if !scala
                .root_import_demand_targets
                .contains(&same_name(candidate))
            {
                scala.root_import_demand_targets.push(same_name(candidate));
            }
        }
        let mut rust = seeded.clone();
        let mut seen = HashSet::default();
        let mut demands = Vec::new();
        for candidate in candidates {
            if seen.insert((candidate.import_site, candidate.namespace, candidate.name)) {
                demands.push(candidate);
                rust.root_import_demand_targets.push(same_name(candidate));
            }
        }
        rust.root_import_demands.extend(demands);

        let expected = [
            demand(2, ResolutionNamespace::Value, 5),
            demand(1, ResolutionNamespace::Type, 7),
            demand(1, ResolutionNamespace::Value, 7),
            demand(2, ResolutionNamespace::Type, 5),
        ];
        assert_eq!(shared.root_import_demands[..1], [named]);
        assert_eq!(shared.root_import_demands[1..], expected);
        assert_eq!(
            shared.root_import_demand_targets[1..],
            expected.map(same_name)
        );
        for replaced in [&scala, &rust] {
            assert_eq!(shared.root_import_demands, replaced.root_import_demands);
            assert_eq!(
                shared.root_import_demand_targets,
                replaced.root_import_demand_targets
            );
        }

        let mut empty = seeded.clone();
        empty.extend_unique_same_name_glob_demands(SameNameGlobDemands::default());
        assert_eq!(empty.root_import_demands, seeded.root_import_demands);
        assert_eq!(
            empty.root_import_demand_targets,
            seeded.root_import_demand_targets
        );
    }

    #[test]
    fn jvm_facts_participate_in_emptiness_and_retained_bytes() {
        let mut facts = FileResolutionFacts::default();
        let name = ResolutionNameId::new(0);
        let declaration = ResolutionSiteId::new(0);
        facts
            .call_argument_lists
            .push(ResolutionCallArgumentListFact {
                call: ResolutionSiteId::new(1),
                list_ordinal: 0,
            });
        facts.call_arguments.push(ResolutionCallArgumentFact {
            call: ResolutionSiteId::new(1),
            list_ordinal: 0,
            ordinal: 0,
            value: ResolutionTypeSlotId::new(1),
            label: Some(name),
        });
        facts
            .named_argument_labels
            .push(ResolutionNamedArgumentLabelFact {
                call: ResolutionSiteId::new(1),
                reference: ResolutionSiteId::new(3),
                label: name,
            });
        facts
            .callable_parameter_semantics
            .push(ResolutionCallableParameterSemanticsFact {
                callable: declaration,
                parameter: ResolutionSiteId::new(2),
                list_ordinal: 0,
                ordinal: 0,
                label: name,
                has_default: true,
            });
        facts
            .callable_parameter_lists
            .push(ResolutionCallableParameterListFact {
                callable: declaration,
                list_ordinal: 0,
                contextual: false,
            });
        facts
            .extension_receivers
            .push(ResolutionExtensionReceiverFact {
                callable: declaration,
                receiver_type: ResolutionTypeSlotId::new(0),
            });
        facts.import_selectors.push(ResolutionImportSelectorFact {
            site: ResolutionSiteId::new(3),
            kind: ResolutionImportSelectorKind::Named,
            source_name: Some(name),
            local_name: Some(ResolutionNameId::new(1)),
        });
        facts
            .singleton_relations
            .push(ResolutionSingletonRelationFact {
                declaration,
                enclosing_type: None,
                kind: ResolutionSingletonRelationKind::Object,
            });
        facts
            .package_object_exports
            .push(ResolutionPackageObjectExportFact {
                package_object: declaration,
                package_scope: ResolutionScopeId::new(0),
                member: ResolutionSiteId::new(4),
            });
        facts.invocation_roles.push(ResolutionInvocationRoleFact {
            site: ResolutionSiteId::new(1),
            role: ResolutionInvocationRole::Direct,
            receiver: None,
            result: Some(ResolutionTypeSlotId::new(2)),
        });
        facts.jvm_aliases.push(ResolutionJvmAliasFact {
            id: ResolutionJvmAliasId::new(0),
            declaration,
            member_name: name,
            kind: ResolutionJvmAliasKind::Field,
            is_static: true,
            parameter_count: 0,
            status: ResolutionJvmAliasStatus::SourceProven,
        });
        facts
            .jvm_alias_owner_segments
            .push(ResolutionJvmAliasOwnerSegmentFact {
                alias: ResolutionJvmAliasId::new(0),
                ordinal: 0,
                name,
            });

        assert!(!facts.is_empty());
        let expected = facts
            .call_argument_lists
            .capacity()
            .saturating_mul(std::mem::size_of::<ResolutionCallArgumentListFact>())
            .saturating_add(
                facts
                    .call_arguments
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ResolutionCallArgumentFact>()),
            )
            .saturating_add(
                facts
                    .named_argument_labels
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ResolutionNamedArgumentLabelFact>()),
            )
            .saturating_add(
                facts
                    .callable_parameter_lists
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ResolutionCallableParameterListFact>()),
            )
            .saturating_add(
                facts
                    .callable_parameter_semantics
                    .capacity()
                    .saturating_mul(
                        std::mem::size_of::<ResolutionCallableParameterSemanticsFact>(),
                    ),
            )
            .saturating_add(
                facts
                    .extension_receivers
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ResolutionExtensionReceiverFact>()),
            )
            .saturating_add(
                facts
                    .import_selectors
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ResolutionImportSelectorFact>()),
            )
            .saturating_add(
                facts
                    .singleton_relations
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ResolutionSingletonRelationFact>()),
            )
            .saturating_add(
                facts
                    .package_object_exports
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ResolutionPackageObjectExportFact>()),
            )
            .saturating_add(
                facts
                    .invocation_roles
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ResolutionInvocationRoleFact>()),
            )
            .saturating_add(
                facts
                    .jvm_aliases
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ResolutionJvmAliasFact>()),
            )
            .saturating_add(
                facts
                    .jvm_alias_owner_segments
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ResolutionJvmAliasOwnerSegmentFact>()),
            );
        assert_eq!(facts.estimated_retained_bytes(), expected);
    }

    #[test]
    fn root_route_facts_participate_in_emptiness_and_retained_bytes() {
        let mut facts = FileResolutionFacts::default();
        facts.root_imports.push(ResolutionRootImportFact {
            site: ResolutionSiteId::new(0),
            root_scope: ResolutionScopeId::new(0),
            anchor: ResolutionRootImportAnchor::Lexical,
            position: None,
        });
        facts
            .root_import_segments
            .push(ResolutionRootImportSegmentFact {
                import_site: ResolutionSiteId::new(0),
                position: 0,
                name: ResolutionNameId::new(0),
            });
        facts
            .root_import_demands
            .push(ResolutionRootImportDemandFact {
                import_site: ResolutionSiteId::new(0),
                namespace: ResolutionNamespace::Type,
                name: ResolutionNameId::new(1),
            });
        facts.root_exports.push(ResolutionRootExportFact {
            root_scope: ResolutionScopeId::new(0),
            declaration: ResolutionSiteId::new(1),
            namespace: ResolutionNamespace::Type,
        });
        facts.root_references.push(ResolutionRootReferenceFact {
            reference: ResolutionSiteId::new(2),
            root_scope: ResolutionScopeId::new(0),
            anchor: ResolutionRootImportAnchor::Absolute,
            prefix_reference: None,
            owner_continued: false,
        });
        facts
            .root_reference_segments
            .push(ResolutionRootReferenceSegmentFact {
                reference: ResolutionSiteId::new(2),
                position: 0,
                name: ResolutionNameId::new(2),
            });

        assert!(!facts.is_empty());
        let expected = facts
            .root_imports
            .capacity()
            .saturating_mul(std::mem::size_of::<ResolutionRootImportFact>())
            .saturating_add(
                facts
                    .root_import_segments
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ResolutionRootImportSegmentFact>()),
            )
            .saturating_add(
                facts
                    .root_import_demands
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ResolutionRootImportDemandFact>()),
            )
            .saturating_add(
                facts
                    .root_references
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ResolutionRootReferenceFact>()),
            )
            .saturating_add(
                facts
                    .root_reference_segments
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ResolutionRootReferenceSegmentFact>()),
            )
            .saturating_add(
                facts
                    .root_exports
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ResolutionRootExportFact>()),
            );
        assert_eq!(facts.estimated_retained_bytes(), expected);
    }

    #[test]
    fn push_root_reference_keeps_each_route_dense_and_after_its_root() {
        let mut facts = FileResolutionFacts::default();
        let root = |reference: u32, prefix_reference: Option<u32>| ResolutionRootReferenceFact {
            reference: ResolutionSiteId::new(reference),
            root_scope: ResolutionScopeId::new(0),
            anchor: ResolutionRootImportAnchor::Lexical,
            prefix_reference: prefix_reference.map(ResolutionSiteId::new),
            owner_continued: true,
        };
        let names = |ids: &[u32]| {
            ids.iter()
                .map(|&id| ResolutionNameId::new(id))
                .collect::<Vec<_>>()
        };
        // A multi-segment route keeps source order even when names repeat or
        // are not ascending; an empty route publishes only its root; a later
        // route restarts its positions at zero.
        facts.push_root_reference(root(4, Some(1)), names(&[7, 2, 7]));
        facts.push_root_reference(root(5, None), names(&[]));
        facts.push_root_reference(root(6, Some(4)), names(&[3]));

        assert_eq!(
            facts.root_references,
            vec![root(4, Some(1)), root(5, None), root(6, Some(4))]
        );
        let segment =
            |reference: u32, position: u32, name: u32| ResolutionRootReferenceSegmentFact {
                reference: ResolutionSiteId::new(reference),
                position,
                name: ResolutionNameId::new(name),
            };
        assert_eq!(
            facts.root_reference_segments,
            vec![
                segment(4, 0, 7),
                segment(4, 1, 2),
                segment(4, 2, 7),
                segment(6, 0, 3)
            ]
        );
    }
}
