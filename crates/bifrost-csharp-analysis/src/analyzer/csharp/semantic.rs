//! CSharp lowering into the language-neutral executable-semantics IR.
//!
//! This module deliberately interprets tree-sitter nodes and fields directly.
//! Graph construction, abrupt-completion routing, cleanup specialization, and
//! physical adjacency storage remain owned by the shared semantic substrate.
//!
//! Integral addition, subtraction and multiplication may overflow unless an
//! explicit unchecked context applies. Compilation properties are not known
//! yet: #7339 Milestone 2 (compiler properties in compilation facts) is where
//! a known unchecked compilation can disable these conservative checks.
//! Decimal arithmetic and division retain their own exception rules. Binary
//! result-type inference leaves native-width nint/nuint unknown.

use brokk_bifrost_core::analyzer::tree_walk::children_by_field_name;
use brokk_bifrost_semantic::analyzer::semantic::inventory::*;
use brokk_bifrost_semantic::analyzer::semantic::lowering::ShortCircuitKind;
use brokk_bifrost_semantic::analyzer::semantic::lowering::*;

use brokk_bifrost_semantic::analyzer::semantic::lowering::field_matches;

use brokk_bifrost_semantic::analyzer::semantic::lowering::schedule_sequential_work;

use brokk_bifrost_semantic::analyzer::semantic::lowering::schedule_short_circuit_condition;

use brokk_bifrost_semantic::analyzer::semantic::lowering::unique_map_value;
use tree_sitter::Node;

use brokk_bifrost_analysis::analyzer::lexical_definitions::formal_parameter_slots_for_owner;
use brokk_bifrost_analysis::analyzer::lexical_definitions::formal_parameter_slots_for_owner_with_nodes;
use brokk_bifrost_analysis::analyzer::semantic::cfg::{
    CleanupRegionId, CompletionKind, CompletionRequest, CompletionRoute, ProcedureCfgBuilder,
    ScopeBinding, ScopeFrameId,
};

use brokk_bifrost_semantic::analyzer::semantic::service::PrimaryDeclarationSemanticsLowerer;

use brokk_bifrost_semantic::analyzer::semantic::service::ProgramSemanticsLowerer;

use brokk_bifrost_semantic::analyzer::semantic::service::SemanticAdapterIdentity;

use brokk_bifrost_analysis::analyzer::semantic::service::primary_declarations::lower_with_primary_declarations;

use brokk_bifrost_analysis::analyzer::semantic::*;

use brokk_bifrost_analysis::analyzer::store::structural_vocabulary::{
    StructuralFormatIdentity, structural_format_identity,
};

use brokk_bifrost_analysis::analyzer::semantic::structural_identity::{
    StructuralNodeIndex, StructuralNodeIndexOutcome,
};

use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;

use brokk_bifrost_core::analyzer::tree_walk::WalkControl;

use brokk_bifrost_core::analyzer::tree_walk::{
    try_walk_named_tree_preorder, try_walk_named_tree_preorder_with_parent,
};

use brokk_bifrost_analysis::analyzer::tree_walk::call_arguments;

use crate::analyzer::CSharpAnalyzer;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::analyzer::parsed_file::{CSharpSemanticDeclarationKind, ParsedFile};
use brokk_bifrost_core::analyzer::tree_walk::ParentIndex;
use brokk_bifrost_core::analyzer::tree_walk::parent_if_field;
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_csharp::graph_support::csharp_enclosing_namespace_path;
use brokk_bifrost_csharp::namespace_regions::CSharpFileScopedNamespaces;
use brokk_bifrost_csharp::structural::first_argument_value;
use brokk_bifrost_csharp::syntax::{
    csharp_accessor_owner, csharp_has_modifier as has_modifier,
    csharp_is_member_variable_owner_kind, variable_declarator_initializer,
};

use brokk_bifrost_semantic::analyzer::semantic::lowering::{
    CompoundAssignment, CompoundAssignmentOperator, CompoundAssignmentTarget, CompoundOperation,
    compute_language_defined_compound_assignment,
};

#[derive(Debug, Clone, Copy)]
struct CSharpCompoundContext {
    operand: Option<CSharpTypeIdentity>,
    overflow_checks: bool,
}

const COMPOUND_OPERATORS: &[CompoundAssignmentOperator<CSharpCompoundContext>] = &[
    CompoundAssignmentOperator {
        compound: "+=",
        can_throw: compound_arithmetic_can_throw,
    },
    CompoundAssignmentOperator {
        compound: "-=",
        can_throw: compound_arithmetic_can_throw,
    },
    CompoundAssignmentOperator {
        compound: "*=",
        can_throw: compound_arithmetic_can_throw,
    },
    CompoundAssignmentOperator {
        compound: "/=",
        can_throw: compound_division_can_throw,
    },
    CompoundAssignmentOperator {
        compound: "%=",
        can_throw: compound_division_can_throw,
    },
    CompoundAssignmentOperator {
        compound: "<<=",
        can_throw: |_| false,
    },
    CompoundAssignmentOperator {
        compound: ">>=",
        can_throw: |_| false,
    },
    CompoundAssignmentOperator {
        compound: ">>>=",
        can_throw: |_| false,
    },
    CompoundAssignmentOperator {
        compound: "&=",
        can_throw: |_| false,
    },
    CompoundAssignmentOperator {
        compound: "|=",
        can_throw: |_| false,
    },
    CompoundAssignmentOperator {
        compound: "^=",
        can_throw: |_| false,
    },
];

fn compound_arithmetic_can_throw(context: CSharpCompoundContext) -> bool {
    use CSharpPredefinedType::*;
    match context.operand {
        Some(CSharpTypeIdentity::Predefined(Float | Double | Bool | String)) => false,
        Some(CSharpTypeIdentity::Predefined(Decimal)) => true,
        _ => context.overflow_checks,
    }
}

fn compound_division_can_throw(context: CSharpCompoundContext) -> bool {
    !matches!(
        context.operand,
        Some(CSharpTypeIdentity::Predefined(
            CSharpPredefinedType::Float | CSharpPredefinedType::Double
        ))
    )
}

/// The csharp adapter lever (#11570): `levers/csharp-adapter.tokens`. Add a line there
/// when a change alters the semantics this lowerer publishes for unchanged
/// source; see `.agents/docs/cache-identity-levers.md`.
fn adapter_version() -> &'static [u8] {
    brokk_bifrost_core::lever_label!("csharp-value-semantics", "csharp-adapter.tokens").as_bytes()
}

/// How many declared slots one value-type copy duplicates.
///
/// A copy is one bounded step of the lowering, not a traversal, so a type with
/// more slots than this keeps a typed decline rather than growing the graph.
const CSHARP_MAX_COPIED_SLOTS: usize = 32;

impl_program_semantics_provider!(CSharpAnalyzer, |analyzer| analyzer
    .inner
    .adapter()
    .semantic_lowerer());

#[derive(Clone, Copy)]
pub(crate) struct CSharpSemanticLowerer {
    trial: bool,
}

#[cfg(test)]
#[allow(non_upper_case_globals)]
pub(crate) const CSharpSemanticLowerer: CSharpSemanticLowerer =
    CSharpSemanticLowerer { trial: false };

static PLAIN_LOWERER: CSharpSemanticLowerer = CSharpSemanticLowerer { trial: false };
static TRIAL_LOWERER: CSharpSemanticLowerer = CSharpSemanticLowerer { trial: true };

impl CSharpSemanticLowerer {
    pub(crate) fn for_trial(
        trial: brokk_bifrost_core::analyzer::config::CSharpNativeTrial,
    ) -> Self {
        if trial.is_on() {
            TRIAL_LOWERER
        } else {
            PLAIN_LOWERER
        }
    }

    pub(crate) fn as_static(&self) -> &'static Self {
        if self.trial {
            &TRIAL_LOWERER
        } else {
            &PLAIN_LOWERER
        }
    }

    pub(crate) fn plain() -> &'static Self {
        &PLAIN_LOWERER
    }
}

fn csharp_identity_for_format(
    trial: bool,
    format: StructuralFormatIdentity,
) -> SemanticAdapterIdentity {
    let legacy = DependencyFingerprint::hash_bytes(b"no-intrafile-dependencies");
    SemanticAdapterIdentity::for_adapter(
        "csharp",
        adapter_version(),
        if trial {
            b"csharp-intrafile-execution-defaults-v1-native-trial".as_slice()
        } else {
            b"csharp-intrafile-execution-defaults-v1".as_slice()
        },
        format.dependency_fingerprint_with_legacy(
            b"bifrost.csharp-semantic.structural-facts-dependency.v1",
            legacy,
        ),
    )
}

impl ProgramSemanticsLowerer for CSharpSemanticLowerer {
    fn identity(&self) -> SemanticAdapterIdentity {
        // The lowerer reads no semantic models, so its legacy dependency is
        // fixed. Structural format changes also invalidate its source maps.
        csharp_identity_for_format(self.trial, structural_format_identity(Language::CSharp))
    }

    fn capabilities(&self) -> SemanticCapabilities {
        csharp_capabilities()
    }

    fn primary_declaration_lowerer(&self) -> Option<&dyn PrimaryDeclarationSemanticsLowerer> {
        Some(self)
    }

    fn lower(
        &self,
        file: &ProjectFile,
        prepared: &PreparedSyntaxTree,
        budget: &SemanticBudget,
        cancellation: &CancellationToken,
        _memory_owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<SemanticOutcome<Vec<ProcedureSemanticsParts>>, SemanticProviderError> {
        let source_work = SemanticWork {
            source_bytes: prepared.source().len(),
            ..SemanticWork::default()
        };
        let mut admitted = budget.clone();
        if let Err(exceeded) = admitted.admit(source_work) {
            return Ok(SemanticOutcome::ExceededBudget {
                partial: None,
                exceeded,
                work: source_work,
            });
        }
        lower_with_primary_declarations(self, file, prepared, &admitted, cancellation, || {
            brokk_bifrost_csharp::declarations::parse_csharp_file(
                file,
                prepared.source(),
                prepared.tree(),
            )
        })
    }
}

impl PrimaryDeclarationSemanticsLowerer for CSharpSemanticLowerer {
    fn lower_with_primary_declarations(
        &self,
        file: &ProjectFile,
        prepared: &PreparedSyntaxTree,
        primary: &ParsedFile,
        budget: &SemanticBudget,
        cancellation: &CancellationToken,
    ) -> Result<SemanticOutcome<Vec<ProcedureSemanticsParts>>, SemanticProviderError> {
        let (procedure_inventory, initial_work) =
            match enumerate_procedures(file, prepared, primary, budget, cancellation)?
                .into_lowering_input()
            {
                ProcedureLoweringInput::Complete {
                    value,
                    initial_work,
                } => (value, initial_work),
                ProcedureLoweringInput::Stopped(outcome) => return Ok(outcome),
            };

        let ProcedureInventory {
            specs,
            static_callable_returns,
            type_receiver_shadows,
            member_declarations,
            type_index,
            conversion_operators,
        } = procedure_inventory;
        // Call points carry the structural identity of their invocation, so
        // `program-point-of` can select one from a structural row. A refused
        // index stops lowering.
        let mut initial_work = initial_work;
        let structural_node_index = match StructuralNodeIndex::for_source(
            &brokk_bifrost_csharp::structural::CSHARP_STRUCTURAL_SPEC,
            prepared,
            budget.limits().nested_entries,
            budget,
            cancellation,
        )? {
            StructuralNodeIndexOutcome::Complete { index, work_items } => {
                initial_work = initial_work.conservative_add(SemanticWork {
                    nested_entries: work_items,
                    ..SemanticWork::default()
                });
                Some(index)
            }
            StructuralNodeIndexOutcome::Exceeded { minimum_work_items } => {
                let work = initial_work.conservative_add(SemanticWork {
                    nested_entries: minimum_work_items,
                    ..SemanticWork::default()
                });
                let exceeded = budget
                    .check_admission(work)
                    .expect_err("structural index exceeds its semantic budget");
                return Ok(SemanticOutcome::ExceededBudget {
                    partial: None,
                    exceeded,
                    work,
                });
            }
            StructuralNodeIndexOutcome::Cancelled => {
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work: initial_work,
                });
            }
        };
        lower_procedure_batch(
            &specs,
            initial_work,
            budget,
            cancellation,
            |spec, staged_budget, cancellation| {
                lower_procedure(
                    prepared,
                    spec,
                    &specs,
                    &static_callable_returns,
                    &type_receiver_shadows,
                    &member_declarations,
                    &type_index,
                    &conversion_operators,
                    structural_node_index.as_ref(),
                    staged_budget,
                    cancellation,
                )
            },
        )
    }
}

fn csharp_capabilities() -> SemanticCapabilities {
    let mut builder =
        brokk_bifrost_analysis::analyzer::semantic::capabilities::tree_sitter_adapter_capabilities(
        );
    for capability in [
        // Partial, not complete: a write through a field, static, or indexer
        // target becomes a `MemoryStore` against a structured location, but
        // whether that location is the *declared* member is only known when
        // this file can resolve the base's type, so an unresolved occurrence
        // still publishes its own location-subject gap (#2661).
        SemanticCapability::StaticMemory,
        SemanticCapability::AsyncSuspendResume,
        SemanticCapability::GeneratorSuspension,
    ] {
        builder = builder.partial(capability);
    }
    builder.build()
}

#[derive(Clone)]
struct ProcedureSpec<'tree> {
    id: ProcedureId,
    body: Node<'tree>,
    locator: SemanticLocator,
    lexical_parent: Option<ProcedureId>,
    kind: ProcedureKind,
    properties: ProcedureProperties,
    callable: Node<'tree>,
}

/// One member -- a method, a field, or a property -- named by the type that
/// declares it. The namespace is part of the key because two namespaces may
/// each declare a `Config` with a `Value` member and they are not the same
/// member.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TypeMemberKey {
    namespace: Box<[Box<str>]>,
    owner: Box<str>,
    name: Box<str>,
}

type StaticCallableReturnTypes = HashMap<TypeMemberKey, Option<Box<str>>>;

/// One field or property declaration, as the enumeration pass sees it.
///
/// `anchor` identifies the declaration, but a procedure-scoped locator also
/// carries the accessing procedure and cannot identify a shared static slot.
#[derive(Debug, Clone)]
struct MemberDeclaration {
    anchor: SourceAnchor,
    is_static: bool,
    /// The member's declared type spelling, when this file knows it.
    ///
    /// This is what lets a write through the member ask the same
    /// identity-preservation question a local declaration asks, instead of
    /// declining every member assignment's result on principle (#2661).
    type_spelling: Option<Box<str>>,
}

/// Declared fields and properties, keyed by owning type and member name.
///
/// A `None` value records a name that more than one declaration in this file
/// claims. Such a name resolves to no single anchor, so an occurrence of it
/// must decline rather than pick one arbitrarily -- the same collapse
/// [`StaticCallableReturnTypes`] performs for an overloaded method.
type MemberDeclarations = HashMap<TypeMemberKey, Option<MemberDeclaration>>;

/// One of C#'s predefined types, read from the grammar's `predefined_type`
/// keyword rather than from a rendered type spelling.
///
/// These are the types no user code can extend: a program can declare neither
/// an operator on `int` nor a conversion to or from `object`. That closure is
/// what lets every conversion between them be decided from the language
/// definition alone, with no declaration to resolve (#2847).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum CSharpPredefinedType {
    Bool,
    SByte,
    Byte,
    Short,
    UShort,
    Int,
    UInt,
    Long,
    ULong,
    NInt,
    NUInt,
    Char,
    Float,
    Double,
    Decimal,
    Object,
    String,
}

/// C# specification 12.4.7.3, for known non-native built-in numeric types.
/// Each row gives the dominant type and the types it cannot combine with.
/// Small integral operands fall through to int; uint plus a signed operand
/// needs long. Native integers require platform-width rules and stay unknown.
fn binary_numeric_type(
    operator: &str,
    left: CSharpPredefinedType,
    right: CSharpPredefinedType,
) -> Option<CSharpPredefinedType> {
    use CSharpPredefinedType::*;
    const NUMERIC: &[CSharpPredefinedType] = &[
        SByte, Byte, Short, UShort, Int, UInt, Long, ULong, Char, Float, Double, Decimal,
    ];
    const PROMOTION: &[(CSharpPredefinedType, &[CSharpPredefinedType])] = &[
        (Decimal, &[Float, Double]),
        (Double, &[]),
        (Float, &[]),
        (ULong, &[SByte, Short, Int, Long]),
        (Long, &[]),
        (UInt, &[]),
    ];
    if matches!(operator, "&" | "|" | "^") && left == Bool && right == Bool {
        return Some(Bool);
    }
    if !NUMERIC.contains(&left) || !NUMERIC.contains(&right) {
        return None;
    }
    if matches!(operator, "<<" | ">>" | ">>>") {
        return (matches!(right, SByte | Byte | Short | UShort | Char | Int)
            && !matches!(left, Float | Double | Decimal))
        .then_some(if matches!(left, SByte | Byte | Short | UShort | Char) {
            Int
        } else {
            left
        });
    }
    if !matches!(operator, "+" | "-" | "*" | "/" | "%" | "&" | "|" | "^") {
        return None;
    }
    if matches!(operator, "&" | "|" | "^")
        && [left, right]
            .iter()
            .any(|ty| matches!(ty, Float | Double | Decimal))
    {
        return None;
    }
    for &(dominant, incompatible) in PROMOTION {
        if left == dominant || right == dominant {
            if incompatible.contains(&left) || incompatible.contains(&right) {
                return None;
            }
            return Some(
                if dominant == UInt
                    && [left, right]
                        .iter()
                        .any(|ty| matches!(ty, SByte | Short | Int))
                {
                    Long
                } else {
                    dominant
                },
            );
        }
    }
    Some(Int)
}

impl CSharpPredefinedType {
    const fn keyword(self) -> &'static str {
        match self {
            Self::Bool => "bool",
            Self::SByte => "sbyte",
            Self::Byte => "byte",
            Self::Short => "short",
            Self::UShort => "ushort",
            Self::Int => "int",
            Self::UInt => "uint",
            Self::Long => "long",
            Self::ULong => "ulong",
            Self::NInt => "nint",
            Self::NUInt => "nuint",
            Self::Char => "char",
            Self::Float => "float",
            Self::Double => "double",
            Self::Decimal => "decimal",
            Self::Object => "object",
            Self::String => "string",
        }
    }

    fn from_keyword(keyword: &str) -> Option<Self> {
        Some(match keyword {
            "bool" => Self::Bool,
            "sbyte" => Self::SByte,
            "byte" => Self::Byte,
            "short" => Self::Short,
            "ushort" => Self::UShort,
            "int" => Self::Int,
            "uint" => Self::UInt,
            "long" => Self::Long,
            "ulong" => Self::ULong,
            "nint" => Self::NInt,
            "nuint" => Self::NUInt,
            "char" => Self::Char,
            "float" => Self::Float,
            "double" => Self::Double,
            "decimal" => Self::Decimal,
            "object" => Self::Object,
            "string" => Self::String,
            _ => return None,
        })
    }

    /// Whether a value of this type lives in its own storage. `object` and
    /// `string` are the two predefined reference types.
    const fn is_value_type(self) -> bool {
        !matches!(self, Self::Object | Self::String)
    }

    /// Whether an assignment converts `self` to `target` with no cast and no
    /// user code, and whether the converted value is still the same number.
    ///
    /// This is the language's own implicit numeric conversion table. The
    /// conversions the specification names as possibly losing precision --
    /// the integral types to `float`, and the 64-bit integral types to
    /// `double` -- are the ones that replace the tracked value rather than
    /// re-representing it.
    fn implicit_numeric_conversion(self, target: Self) -> Option<ValuePreservation> {
        use crate::analyzer::csharp::semantic::CSharpPredefinedType::Byte;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::Char;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::Decimal;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::Double;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::Float;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::Int;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::Long;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::NInt;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::NUInt;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::SByte;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::Short;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::UInt;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::ULong;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::UShort;
        let widening = matches!(
            (self, target),
            (SByte, Short | Int | Long | NInt | Float | Double | Decimal)
                | (
                    Byte,
                    Short
                        | UShort
                        | Int
                        | UInt
                        | Long
                        | ULong
                        | NInt
                        | NUInt
                        | Float
                        | Double
                        | Decimal
                )
                | (Short, Int | Long | NInt | Float | Double | Decimal)
                | (
                    UShort,
                    Int | UInt | Long | ULong | NInt | NUInt | Float | Double | Decimal
                )
                | (Int, Long | NInt | Float | Double | Decimal)
                | (UInt, Long | ULong | NUInt | Float | Double | Decimal)
                | (Long | ULong, Float | Double | Decimal)
                | (NInt, Long | Float | Double | Decimal)
                | (NUInt, ULong | Float | Double | Decimal)
                | (
                    Char,
                    UShort | Int | UInt | Long | ULong | NInt | NUInt | Float | Double | Decimal
                )
                | (Float, Double)
        );
        if !widening {
            return None;
        }
        let loses_precision = matches!(
            (self, target),
            (Int | UInt | Long | ULong | NInt | NUInt, Float)
                | (Long | ULong | NInt | NUInt, Double)
        );
        Some(if loses_precision {
            ValuePreservation::Changing
        } else {
            ValuePreservation::Preserving
        })
    }

    /// Whether a cast converts `self` to `target` with no user code.
    ///
    /// Every pair of C# numeric types has an explicit conversion, so a cast
    /// admits the implicit table plus the narrowing, sign-reinterpreting, and
    /// truncating remainder. `bool` participates in none of them.
    fn cast_numeric_conversion(self, target: Self) -> Option<ValuePreservation> {
        if let Some(preservation) = self.implicit_numeric_conversion(target) {
            return Some(preservation);
        }
        let numeric = |candidate: Self| candidate.is_value_type() && candidate != Self::Bool;
        (numeric(self) && numeric(target)).then_some(ValuePreservation::Changing)
    }
}

/// The exact type a C# type node names, when this file can resolve it.
///
/// A same-file declaration names itself. A written name this file cannot
/// resolve is interned by its AST structure and the declaration where lookup
/// starts, so equal names in one scope can be carried without asserting which
/// external declaration they denote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum CSharpTypeIdentity {
    Predefined(CSharpPredefinedType),
    /// Source-only name lookup, scoped to one declaration where lookup starts.
    Unresolved(usize),
    /// Elements are interned structurally in this file's type index. Keeping
    /// explicit IDs makes nested arrays stack-safe and preserves Copy identity.
    Array {
        element: usize,
        rank: usize,
    },
    /// One type declared in this file. `start_byte` is the identity: one file
    /// holds at most one declaration at a byte, and `kind` is a property of
    /// that same declaration rather than a second identity.
    Declared {
        start_byte: usize,
        kind: CSharpDeclaredTypeKind,
    },
}

impl CSharpTypeIdentity {
    /// Whether this file proves values have separate value-type storage.
    /// An unresolved name returns false without asserting reference semantics.
    const fn is_value_type(self) -> bool {
        match self {
            Self::Array { .. } | Self::Unresolved(_) => false,
            Self::Predefined(predefined) => predefined.is_value_type(),
            Self::Declared { kind, .. } => !matches!(kind, CSharpDeclaredTypeKind::Reference),
        }
    }

    const fn is_reference_type(self) -> bool {
        matches!(
            self,
            Self::Predefined(CSharpPredefinedType::Object | CSharpPredefinedType::String)
                | Self::Array { .. }
                | Self::Declared {
                    kind: CSharpDeclaredTypeKind::Reference,
                    ..
                }
        )
    }

    /// The copy an exact same-type carry performs: one scalar, or a whole
    /// aggregate whose copied member contents remain a separate concern.
    const fn same_type_copy(self) -> Option<TransferKind> {
        match self {
            Self::Predefined(predefined) if predefined.is_value_type() => Some(TransferKind::Copy),
            Self::Declared {
                kind: CSharpDeclaredTypeKind::Struct,
                ..
            } => Some(TransferKind::AggregateCopy),
            Self::Declared {
                kind: CSharpDeclaredTypeKind::Enum,
                ..
            } => Some(TransferKind::Copy),
            Self::Array { .. }
            | Self::Unresolved(_)
            | Self::Predefined(_)
            | Self::Declared {
                kind: CSharpDeclaredTypeKind::Reference,
                ..
            } => None,
        }
    }
}

/// How carrying a value of one exact type into a destination of another exact
/// type relates the two.
///
/// These answers are different in kind. A transfer gives the destination
/// its own storage while keeping the value dependence; an alias means both
/// names denote one object; and a user-defined operator is ordinary user code
/// whose result depends on its operand only as far as its own body says, so it
/// is published as the call it is rather than as a transfer whose preservation
/// this file cannot state. `SameTypeUnknown` proves no copy or alias relation.
#[derive(Debug, Clone, Copy)]
enum CSharpValueCarry {
    Transfer(TransferKind),
    Alias,
    SameTypeUnknown,
    UserDefined(CSharpConversionOperator),
}

impl CSharpValueCarry {
    /// The struct identity whose slots this carry copies, if any.
    fn copied_slot_type(
        self,
        types: (CSharpTypeIdentity, CSharpTypeIdentity),
    ) -> Option<CSharpTypeIdentity> {
        match self {
            Self::Transfer(TransferKind::Boxing) => Some(types.0),
            Self::Transfer(TransferKind::AggregateCopy | TransferKind::Unboxing) => Some(types.1),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum ImplicitConversionDecision {
    Carry(CSharpValueCarry, (CSharpTypeIdentity, CSharpTypeIdentity)),
    Preserved,
    Unknown,
    UserDefined,
    Ref,
}

/// How one array-building expression allocates and fills its array.
struct ArrayInitializerPlan<'tree> {
    /// The elements to convert and store, in order; `None` when the elements
    /// are only evaluated as ordinary children and nothing is stored.
    elements: Option<Vec<ArrayElement<'tree>>>,
    /// The element type each stored element converts to, when it is known.
    element_type: Option<CSharpTypeIdentity>,
    /// Whether the value is certainly a fresh array object. A shared empty
    /// array singleton must not claim a fresh identity.
    allocation: bool,
    /// Why some elements are not stored, when that is so.
    gap: Option<&'static str>,
}

/// One element of an array initializer. A spread has no expression; its
/// positions and count are unknown.
#[derive(Clone, Copy)]
struct ArrayElement<'tree> {
    /// The node evaluated for the element and anchoring its conversion.
    anchor: Node<'tree>,
    expression: Option<Node<'tree>>,
}

type ImplicitConversionResult = (
    ProgramPointId,
    Option<(ProgramPointId, ValueId)>,
    ImplicitConversionDecision,
);

impl CSharpValueCarry {
    /// The value-flow edge a known or unknown same-type carry publishes next
    /// to its assignment, given the alias flow of the destination.
    /// A user-defined operator publishes a call instead and has no edge here.
    const fn flow_kind(self, alias: ValueFlowKind) -> Option<ValueFlowKind> {
        match self {
            Self::Transfer(kind) => Some(ValueFlowKind::Transfer(ValueTransfer {
                kind,
                // C# selects a copy, a boxing, or a predefined conversion from
                // the types alone: no procedure runs, so the transfer names no
                // call site.
                operation: TransferOperation::None,
            })),
            Self::Alias => Some(alias),
            Self::SameTypeUnknown => Some(ValueFlowKind::LanguageDefined),
            Self::UserDefined(_) => None,
        }
    }
}

/// Whether a declared type's values are copied into independent storage or
/// share one object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum CSharpDeclaredTypeKind {
    /// A `struct` or `record struct`: an aggregate copied member by member.
    Struct,
    /// An `enum`: one scalar value.
    Enum,
    /// A `class`, `record`, `interface`, or `delegate`: a shared object.
    Reference,
}

#[derive(Debug, Clone)]
struct CSharpTypeDeclaration {
    start_byte: usize,
    name: Box<str>,
    kind: CSharpDeclaredTypeKind,
    /// The declaring type's start byte when this declaration is nested. An
    /// unqualified occurrence outside that type does not name it.
    container: Option<usize>,
    /// The namespace this declaration sits in. An unqualified occurrence names
    /// it from inside that namespace or one nested in it, and not otherwise.
    namespace: Box<[Box<str>]>,
}

/// Type declarations by the simple name a type node can spell, keyed the way
/// an unqualified occurrence names them.
///
/// A `None` value records a name that more than one declaration in this file
/// claims. Such a name resolves to no single declaration, so an occurrence of
/// it must decline -- the same collapse [`MemberDeclarations`] performs.
type TypeDeclarations = HashMap<Box<str>, Option<CSharpTypeDeclaration>>;

/// Type declarations by their full path: the namespace segments, every
/// enclosing type's name, then the type's own name. This is how a qualified
/// occurrence such as `Probe.StartInfo` or `Outer.Inner` names a type.
///
/// A `None` value records a path that names no single non-generic
/// declaration: two declarations claim it (a `partial` type, as for
/// [`TypeDeclarations`]), or the type or an enclosing type is generic, so an
/// identifier-only spelling of it is a different arity.
type QualifiedTypeDeclarations = HashMap<Box<[Box<str>]>, Option<usize>>;

/// What a qualified type name is resolved against.
#[derive(Debug, Default)]
struct CSharpQualifiedTypes {
    declarations: QualifiedTypeDeclarations,
    /// Every proper prefix of a key in `declarations`: the namespaces and the
    /// enclosing types this file declares. A qualified occurrence binds its
    /// first segment in the innermost scope that declares that name.
    prefixes: HashSet<Box<[Box<str>]>>,
    /// Each type declaration as a lookup scope for a qualified name's first
    /// segment, keyed by its start byte.
    scopes: HashMap<usize, CSharpTypeScope>,
    /// Nested types that are neither `public` nor `internal`, by full path,
    /// with the start byte of the type that declares them. Outside that type
    /// C# member lookup skips such a type and may find an accessible inherited
    /// one instead, which this file does not model. `None` records a path
    /// that more than one container claims.
    restricted: HashMap<Box<[Box<str>]>, Option<usize>>,
}

/// One type declaration as a scope that a qualified name's first segment is
/// looked up in.
#[derive(Debug)]
struct CSharpTypeScope {
    path: Box<[Box<str>]>,
    /// A `partial` type declares nested types elsewhere too.
    partial: bool,
    /// Whether the declaration has a base list, through which it may inherit
    /// nested types.
    inherits: bool,
}

/// What one scope says about a qualified name's first segment.
enum CSharpScopeLookup {
    /// The scope declares it; the path continues from here.
    Declared(Vec<Box<str>>),
    Absent,
    /// The scope might declare it in source this file cannot see.
    Unknown,
}

/// One exact ordinary static callable and its declared parameter types.
#[derive(Debug)]
struct CSharpStaticCallable {
    procedure: ProcedureId,
    parameters: Box<[(Box<str>, CSharpTypeIdentity)]>,
    return_type: Option<CSharpTypeIdentity>,
}

/// Everything a bare type name has to clear before it names one of this
/// file's type declarations.
///
/// A name is not a type identity just because a declaration in the file spells
/// it the same way. A method or type parameter binds the name to a
/// substitution this pass knows nothing about; a `using X = ...;` alias binds
/// it to another type entirely; and a declaration nested in another type, or
/// sitting in a namespace this position is not inside, is not in scope
/// unqualified. Each must avoid that same-named declaration; a scoped
/// unresolved identity can still compare two occurrences (#2847, #8576).
#[derive(Debug, Default)]
struct CSharpTypeIndex {
    /// Query-local canonical element identities, discarded with this
    /// index. Equal nested array shapes receive equal element IDs.
    array_elements: std::cell::RefCell<CSharpArrayElements>,
    /// Interned only for this file index; no workspace-wide index.
    unresolved: std::cell::RefCell<CSharpUnresolvedTypes>,
    declarations: TypeDeclarations,
    qualified: CSharpQualifiedTypes,
    /// Names bound by a `using X = ...;` alias anywhere in this file.
    aliases: HashSet<Box<str>>,
    /// Direct base types keyed by the source declaration that names them.
    /// `None` records a base type that this source-only index could not
    /// resolve; such a base prevents a user-defined operator proof.
    base_types: HashMap<usize, Vec<Option<CSharpTypeIdentity>>>,
    /// Instance storage per declared type, keyed by the declaration's start
    /// byte. A value-type copy duplicates exactly these slots.
    members: HashMap<usize, CSharpTypeMembers>,
    /// What each declaration is, keyed by its start byte, so a lexically
    /// enclosing type resolves without a name lookup that a shadowing name
    /// could divert.
    kinds: HashMap<usize, CSharpDeclaredTypeKind>,
    callables: HashMap<(usize, Box<str>), Option<CSharpStaticCallable>>,
}

type CSharpUnresolvedTypes = CSharpInterner<((usize, usize), Vec<CSharpNamePart>)>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum CSharpNamePart {
    Kind(&'static str),
    Identifier(Box<str>),
    Identity(CSharpTypeIdentity),
}

type CSharpArrayElements = CSharpInterner<CSharpTypeIdentity>;

#[derive(Debug)]
struct CSharpInterner<K> {
    ids: HashMap<K, usize>,
    keys: Vec<K>,
}

impl<K> Default for CSharpInterner<K> {
    fn default() -> Self {
        Self {
            ids: HashMap::default(),
            keys: Vec::new(),
        }
    }
}

impl<K: Clone + Eq + std::hash::Hash + std::fmt::Debug> CSharpInterner<K> {
    fn intern(&mut self, key: K) -> usize {
        let id = if let Some(&id) = self.ids.get(&key) {
            id
        } else {
            let id = self.keys.len();
            self.ids.insert(key.clone(), id);
            self.keys.push(key.clone());
            id
        };
        debug_assert_eq!(self.keys[id], key, "intern ids round-trip to their key");
        id
    }
}

pub(super) fn fresh_logical_instance(
    node: Node<'_>,
    source: &str,
) -> brokk_bifrost_analysis::analyzer::languages::FreshEndpoint {
    use brokk_bifrost_analysis::analyzer::languages::FreshEndpoint;
    if node.kind() != "object_creation_expression" || node.has_error() {
        return FreshEndpoint::Unknown("not an error-free object creation");
    }
    let Some(created_type) = node.child_by_field_name("type") else {
        return FreshEndpoint::Unknown("creation has no type field");
    };
    let root = std::iter::successors(Some(node), |node| node.parent())
        .last()
        .unwrap();
    let index = match CSharpTypeIndex::from_tree(root, source) {
        Ok(index) => index,
        Err(reason) => return FreshEndpoint::Unknown(reason),
    };
    match index.qualified_declaration(created_type, source) {
        Some(CSharpTypeIdentity::Declared { start_byte, kind }) => {
            if matches!(
                kind,
                CSharpDeclaredTypeKind::Struct | CSharpDeclaredTypeKind::Enum
            ) {
                return FreshEndpoint::Unknown("created type is a value type");
            }
            let declaration = root
                .named_descendant_for_byte_range(start_byte, start_byte)
                .unwrap();
            let declaration =
                std::iter::successors(Some(declaration), |node| node.parent()).find(|node| {
                    node.start_byte() == start_byte
                        && matches!(
                            node.kind(),
                            "class_declaration"
                                | "record_declaration"
                                | "interface_declaration"
                                | "delegate_declaration"
                        )
                });
            match declaration {
                Some(declaration)
                    if matches!(
                        declaration.kind(),
                        "class_declaration" | "record_declaration"
                    ) =>
                {
                    if created_type.kind() != "identifier" {
                        return FreshEndpoint::Unknown(
                            "qualified class binding requires selected namespace authority",
                        );
                    }
                    // A closer namespace can declare a shadowing type in another file.
                    if enclosing_namespace_path(source, declaration)
                        != enclosing_namespace_path(source, created_type)
                    {
                        return FreshEndpoint::Unknown(
                            "class binding crosses an open namespace boundary",
                        );
                    }
                    FreshEndpoint::Proven
                }
                _ => FreshEndpoint::Unknown("created declaration is not a reference class"),
            }
        }
        _ if created_type.kind() == "identifier"
            && nonempty_node_text(source, created_type)
                .is_some_and(|name| type_parameter_binds(created_type, name, source)) =>
        {
            FreshEndpoint::Unknown("created type is a type parameter")
        }
        None if created_type.kind() == "nullable_type" => {
            FreshEndpoint::Unknown("nullable value type or unavailable type identity")
        }
        _ => FreshEndpoint::Unknown(
            "created type is unresolved, ambiguous, aliased, or outside this file",
        ),
    }
}

/// One instance member whose storage a value-type copy duplicates.
///
/// The anchor is the *declaration's*, which is the same anchor an ordinary
/// member access uses, so the copy writes the very location a later read of
/// the destination addresses.
#[derive(Debug, Clone)]
struct CSharpTypeMember {
    name: Box<str>,
    anchor: SourceAnchor,
    value_copy: MemoryValueCopy,
    type_identity: Option<CSharpTypeIdentity>,
    type_spelling: Option<Box<str>>,
}

/// The instance state one declared type holds, as this file sees it.
#[derive(Debug, Default, Clone)]
struct CSharpTypeMembers {
    /// Declared instance fields, auto-properties, and field-like events, in
    /// declaration order.
    members: Vec<CSharpTypeMember>,
    /// Whether this type declares a user-defined `operator +` in the source
    /// visible to this lowering. A partial type keeps `exact` false, so the
    /// absence of an operator is not treated as proof in that case.
    has_user_defined_add_operator: bool,
    /// Whether this file enumerated every slot the type holds. A `partial`
    /// declaration, a positional record, and a member whose own type is
    /// another aggregate each leave state a one-level copy does not carry.
    exact: bool,
}

impl CSharpTypeIndex {
    fn from_tree(root: Node<'_>, source: &str) -> Result<Self, &'static str> {
        let mut index = Self::default();
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            // The lowering index compares raw spellings. Do not use it as
            // binding authority when C# identifier equality needs normalization.
            if node.kind() == "identifier"
                && let Some(name) = nonempty_node_text(source, node)
                && brokk_bifrost_csharp::syntax::csharp_lookup_identifier(name) != name
            {
                return Err("file requires normalized C# identifier authority");
            }
            index.record_node(node, source);
            stack.extend(named_children(node).into_iter().rev());
        }
        Ok(index)
    }

    fn record_node(&mut self, node: Node<'_>, source: &str) {
        record_type_declaration(
            &mut self.declarations,
            &mut self.qualified,
            &mut self.members,
            &mut self.kinds,
            node,
            source,
        );
        // Aliases must not resolve to same-named nominal declarations.
        if node.kind() == "using_directive"
            && has_direct_token(node, "=")
            && let Some(alias) = node
                .child_by_field_name("name")
                .filter(|name| name.kind() == "identifier")
                .and_then(|name| nonempty_node_text(source, name))
        {
            self.aliases.insert(Box::from(alias));
        }
    }

    fn unresolved_name(
        &self,
        node: Node<'_>,
        source: &str,
        arguments: &HashMap<(usize, usize), Option<CSharpTypeIdentity>>,
    ) -> Option<CSharpTypeIdentity> {
        let scope = std::iter::successors(Some(node), |node| node.parent()).find(|parent| {
            matches!(
                parent.kind(),
                "method_declaration"
                    | "local_function_statement"
                    | "class_declaration"
                    | "struct_declaration"
                    | "interface_declaration"
                    | "record_declaration"
                    | "record_struct_declaration"
                    | "delegate_declaration"
                    | "enum_declaration"
                    | "namespace_declaration"
                    | "file_scoped_namespace_declaration"
                    | "compilation_unit"
            )
        })?;
        let mut shape = Vec::new();
        let mut stack = vec![node];
        while let Some(current) = stack.pop() {
            match current.kind() {
                "identifier" => shape.push(CSharpNamePart::Identifier(
                    nonempty_node_text(source, current)?.into(),
                )),
                "type_argument_list" => {
                    shape.push(CSharpNamePart::Kind("type_argument_list"));
                    for argument in named_children(current) {
                        shape.push(CSharpNamePart::Identity(
                            arguments
                                .get(&(argument.start_byte(), argument.end_byte()))
                                .copied()
                                .flatten()?,
                        ));
                    }
                }
                kind => {
                    shape.push(CSharpNamePart::Kind(kind));
                    for index in (0..current.child_count()).rev() {
                        let child = current.child(index)?;
                        if child.kind() != "type_argument_list" && !child.is_named() {
                            // Punctuation distinguishes alias qualification and nullable syntax.
                            if matches!(child.kind(), "::" | "?" | ".") {
                                shape.push(CSharpNamePart::Kind(child.kind()));
                            }
                        } else {
                            stack.push(child);
                        }
                    }
                }
            }
        }
        let key = ((scope.start_byte(), scope.end_byte()), shape);
        let id = self.unresolved.borrow_mut().intern(key);
        Some(CSharpTypeIdentity::Unresolved(id))
    }

    /// Resolve generic arguments from the leaves upward, without recursive Rust calls.
    fn resolve(&self, node: Node<'_>, source: &str) -> Option<CSharpTypeIdentity> {
        let mut stack = vec![node];
        let mut argument_nodes = vec![node];
        while let Some(current) = stack.pop() {
            if current.kind() == "type_argument_list" {
                argument_nodes.extend(named_children(current));
            }
            for child in named_children(current) {
                stack.push(child);
            }
        }
        let mut arguments = HashMap::default();
        for argument in argument_nodes.into_iter().rev() {
            let identity = self.resolve_one(argument, source, &arguments);
            arguments.insert((argument.start_byte(), argument.end_byte()), identity);
        }
        arguments
            .get(&(node.start_byte(), node.end_byte()))
            .copied()
            .flatten()
    }

    fn resolve_one(
        &self,
        node: Node<'_>,
        source: &str,
        arguments: &HashMap<(usize, usize), Option<CSharpTypeIdentity>>,
    ) -> Option<CSharpTypeIdentity> {
        let mut current = node;
        let mut wrappers = Vec::new();
        loop {
            match current.kind() {
                "array_type" => {
                    let rank = current.child_by_field_name("rank")?;
                    let mut cursor = rank.walk();
                    let dimensions = rank
                        .children(&mut cursor)
                        .filter(|child| child.kind() == ",")
                        .count()
                        + 1;
                    wrappers.push((Some(dimensions), current));
                    current = current.child_by_field_name("type")?;
                }
                "nullable_type" => {
                    wrappers.push((None, current));
                    current = current.child_by_field_name("type")?;
                }
                _ => break,
            }
        }
        let mut identity = match current.kind() {
            "predefined_type" => nonempty_node_text(source, current)
                .and_then(CSharpPredefinedType::from_keyword)
                .map(CSharpTypeIdentity::Predefined),
            "identifier" => {
                let name = nonempty_node_text(source, current)?;
                let declaration = (!self.aliases.contains(name)
                    && !type_parameter_binds(current, name, source))
                .then(|| self.declarations.get(name).and_then(Option::as_ref))
                .flatten()
                .filter(|declaration| declaration_is_visible_from(declaration, current, source));
                declaration.map_or_else(
                    || self.unresolved_name(current, source, arguments),
                    |declaration| {
                        Some(CSharpTypeIdentity::Declared {
                            start_byte: declaration.start_byte,
                            kind: declaration.kind,
                        })
                    },
                )
            }
            "qualified_name" => self
                .qualified_declaration(current, source)
                .or_else(|| self.unresolved_name(current, source, arguments)),
            "generic_name" | "alias_qualified_name" => {
                self.unresolved_name(current, source, arguments)
            }
            _ => None,
        }?;
        while let Some((wrapper, wrapper_node)) = wrappers.pop() {
            match wrapper {
                Some(rank) => {
                    // Adjacent rank specifiers run outside-in in C# source
                    // order (17.2.1), opposite the grammar's nested type nodes.
                    // Nullable annotations separate these groups.
                    let mut ranks = vec![rank];
                    while let Some((Some(rank), _)) = wrappers.last().copied() {
                        wrappers.pop();
                        ranks.push(rank);
                    }
                    for rank in ranks.into_iter().rev() {
                        let element = self.array_elements.borrow_mut().intern(identity);
                        identity = CSharpTypeIdentity::Array { element, rank };
                    }
                }
                // Nullable reference annotations do not change identity. A
                // nullable value type needs its own representation, not T.
                None if identity.is_value_type() => return None,
                None if matches!(identity, CSharpTypeIdentity::Unresolved(_)) => {
                    identity = self.unresolved_name(wrapper_node, source, arguments)?;
                }
                None => {}
            }
        }
        Some(identity)
    }

    /// The declaration in this file a dotted name of plain identifiers names.
    ///
    /// C# binds the first segment in the innermost scope that declares it:
    /// each enclosing type, then each enclosing namespace outward, then the
    /// global namespace. Once a scope of this file declares the first segment,
    /// the rest of the name must follow from there or the name declines; a
    /// scope further out is not consulted. A name whose first segment is an
    /// alias or a type parameter, or that only another file declares,
    /// declines, which leaves the scoped unresolved identity (#9408).
    fn qualified_declaration(&self, node: Node<'_>, source: &str) -> Option<CSharpTypeIdentity> {
        let mut segments = Vec::new();
        let mut current = node;
        loop {
            match current.kind() {
                "qualified_name" => {
                    let name = current
                        .child_by_field_name("name")
                        .filter(|name| name.kind() == "identifier")?;
                    segments.push(Box::<str>::from(nonempty_node_text(source, name)?));
                    current = current.child_by_field_name("qualifier")?;
                }
                "identifier" => {
                    segments.push(Box::<str>::from(nonempty_node_text(source, current)?));
                    break;
                }
                _ => return None,
            }
        }
        segments.reverse();
        let first = &segments[0];
        if self.aliases.contains(first) || type_parameter_binds(node, first, source) {
            return None;
        }
        let mut bound = None;
        let mut owner = scope_type_node(node);
        while let Some(declaration) = owner {
            match self.type_scope_lookup(declaration.start_byte(), first) {
                CSharpScopeLookup::Declared(path) => {
                    bound = Some(path);
                    break;
                }
                CSharpScopeLookup::Absent => owner = enclosing_type_node(declaration),
                CSharpScopeLookup::Unknown => return None,
            }
        }
        if bound.is_none() {
            let namespace = enclosing_namespace_path(source, node);
            let importing = namespace_levels_with_usings(node, namespace.len(), source);
            for length in (0..=namespace.len()).rev() {
                let mut path = namespace[..length].to_vec();
                path.push(first.clone());
                if self.declares_path(&path) {
                    bound = Some(path);
                    break;
                }
                // A `using` in this namespace body is consulted before the
                // next namespace out, and what it imports is not in view.
                if importing.contains(&length) {
                    return None;
                }
            }
        }
        let mut path = bound?;
        path.extend(segments[1..].iter().cloned());
        // Each trailing segment is a member lookup in the type before it, and
        // that lookup sees only accessible nested types. Decline unless every
        // restricted type on the path is used inside the type that declares it.
        let accessible =
            (1..=path.len()).all(
                |length| match self.qualified.restricted.get(&path[..length]) {
                    None => true,
                    Some(None) => false,
                    Some(Some(container)) => {
                        let mut current = scope_type_node(node);
                        while let Some(owner) = current {
                            if owner.start_byte() == *container {
                                return true;
                            }
                            current = enclosing_type_node(owner);
                        }
                        false
                    }
                },
            );
        if !accessible {
            return None;
        }
        let start_byte = self
            .qualified
            .declarations
            .get(path.as_slice())
            .copied()
            .flatten()?;
        self.declared_at(start_byte)
    }

    fn declares_path(&self, path: &[Box<str>]) -> bool {
        self.qualified.prefixes.contains(path) || self.qualified.declarations.contains_key(path)
    }

    /// Look `first` up among the nested types of the type declared at
    /// `owner`. Every nested type is accessible inside the type that declares
    /// it, so its own declarations answer directly.
    ///
    /// A type with a base list may also bring inherited nested types into
    /// scope, subject to which bases count for its kind (base classes for a
    /// class, base interfaces only for an interface) and to accessibility.
    /// This lookup does not model those rules, and a `partial` type declares
    /// nested types elsewhere, so either answer is unknown.
    fn type_scope_lookup(&self, owner: usize, first: &str) -> CSharpScopeLookup {
        let Some(scope) = self.qualified.scopes.get(&owner) else {
            return CSharpScopeLookup::Unknown;
        };
        if scope.partial {
            return CSharpScopeLookup::Unknown;
        }
        let mut path = scope.path.to_vec();
        path.push(Box::from(first));
        if self.declares_path(&path) {
            CSharpScopeLookup::Declared(path)
        } else if scope.inherits {
            CSharpScopeLookup::Unknown
        } else {
            CSharpScopeLookup::Absent
        }
    }

    /// A lossless spelling for inferred predefined types and their arrays.
    /// External names and declared types retain their structured identity only.
    fn inferred_spelling(&self, mut identity: CSharpTypeIdentity) -> Option<Box<str>> {
        let mut ranks = Vec::new();
        let elements = self.array_elements.borrow();
        while let CSharpTypeIdentity::Array { element, rank } = identity {
            ranks.push(rank);
            identity = elements.keys[element];
        }
        let CSharpTypeIdentity::Predefined(primitive) = identity else {
            return None;
        };
        let mut spelling = primitive.keyword().to_owned();
        for rank in ranks {
            spelling.push('[');
            spelling.extend(std::iter::repeat_n(',', rank - 1));
            spelling.push(']');
        }
        Some(spelling.into_boxed_str())
    }

    /// The exact type one declaration in this file is, addressed by the
    /// declaration itself rather than by a name that could be shadowed.
    fn declared_at(&self, start_byte: usize) -> Option<CSharpTypeIdentity> {
        self.kinds
            .get(&start_byte)
            .map(|kind| CSharpTypeIdentity::Declared {
                start_byte,
                kind: *kind,
            })
    }

    fn declaration(&self, identity: CSharpTypeIdentity) -> Option<&CSharpTypeDeclaration> {
        let CSharpTypeIdentity::Declared { start_byte, .. } = identity else {
            return None;
        };
        self.declarations
            .values()
            .filter_map(Option::as_ref)
            .find(|declaration| declaration.start_byte == start_byte)
    }

    fn has_no_user_defined_add_operator(&self, identity: CSharpTypeIdentity) -> bool {
        let mut pending = vec![identity];
        let mut visited = HashSet::default();
        while let Some(identity) = pending.pop() {
            match identity {
                CSharpTypeIdentity::Predefined(CSharpPredefinedType::Object) => {}
                CSharpTypeIdentity::Array { .. } => {}
                CSharpTypeIdentity::Unresolved(_) => return false,
                CSharpTypeIdentity::Predefined(_) => return false,
                CSharpTypeIdentity::Declared { start_byte, .. } => {
                    if !visited.insert(start_byte) {
                        return false;
                    }
                    let Some(members) = self.members.get(&start_byte) else {
                        return false;
                    };
                    if !members.exact || members.has_user_defined_add_operator {
                        return false;
                    }
                    let Some(base_types) = self.base_types.get(&start_byte) else {
                        continue;
                    };
                    for base in base_types {
                        let Some(base) = base else {
                            return false;
                        };
                        pending.push(*base);
                    }
                }
            }
        }
        true
    }

    fn member(&self, owner: CSharpTypeIdentity, name: &str) -> Option<&CSharpTypeMember> {
        let CSharpTypeIdentity::Declared { start_byte, .. } = owner else {
            return None;
        };
        let mut matches = self
            .members
            .get(&start_byte)?
            .members
            .iter()
            .filter(|member| member.name.as_ref() == name);
        let member = matches.next()?;
        matches.next().is_none().then_some(member)
    }

    /// The instance storage a declared type holds.
    fn storage_of(&self, start_byte: usize) -> Option<&CSharpTypeMembers> {
        self.members.get(&start_byte)
    }
}

/// Whether a type parameter in scope at `node` binds `name`.
///
/// The walk covers every enclosing declaration that can introduce one: a
/// generic method or local function, and every enclosing generic type. A
/// method type parameter `T` and a file-level `struct T` are different types,
/// and only the parameter is in scope inside the method.
fn type_parameter_binds(node: Node<'_>, name: &str, source: &str) -> bool {
    let mut current = Some(node);
    while let Some(candidate) = current {
        // The list is found by kind rather than by field: a
        // `method_declaration` labels it `type_parameters`, a
        // `class_declaration` carries it unlabelled.
        let parameters = candidate
            .child_by_field_name("type_parameters")
            .or_else(|| {
                named_children(candidate)
                    .into_iter()
                    .find(|child| child.kind() == "type_parameter_list")
            });
        if let Some(parameters) = parameters {
            for parameter in named_children(parameters) {
                if parameter.kind() == "type_parameter"
                    && parameter
                        .child_by_field_name("name")
                        .or_else(|| first_named_child(parameter))
                        .and_then(|declared| nonempty_node_text(source, declared))
                        == Some(name)
                {
                    return true;
                }
            }
        }
        current = candidate.parent();
    }
    false
}

/// Whether an unqualified occurrence at `node` can name `declaration`.
///
/// A nested type is reachable unqualified only from inside the type that
/// declares it. A namespace-scope type is reachable from its own namespace and
/// from any namespace nested in it, which is the outward search C# performs.
/// A `using` import could widen this; leaving it out only declines, which is
/// the safe direction.
fn declaration_is_visible_from(
    declaration: &CSharpTypeDeclaration,
    node: Node<'_>,
    source: &str,
) -> bool {
    if let Some(container) = declaration.container {
        let mut current = scope_type_node(node);
        while let Some(owner) = current {
            if owner.start_byte() == container {
                return true;
            }
            current = enclosing_type_node(owner);
        }
        return false;
    }
    let occurrence = enclosing_namespace_path(source, node);
    declaration.namespace.len() <= occurrence.len()
        && declaration
            .namespace
            .iter()
            .zip(occurrence.iter())
            .all(|(declared, enclosing)| declared == enclosing)
}

/// A type declaration's full path, and whether it or an enclosing type is
/// generic: the namespace segments, every enclosing type's name outermost
/// first, then its own name. `None` when a declaration on the way has no name.
fn qualified_type_path(node: Node<'_>, source: &str) -> Option<(Vec<Box<str>>, bool)> {
    let mut names = Vec::new();
    let mut generic = false;
    let mut current = Some(node);
    while let Some(declaration) = current {
        names.push(declaration_container_name(source, declaration)?);
        generic |= named_children(declaration)
            .into_iter()
            .any(|child| child.kind() == "type_parameter_list");
        current = enclosing_type_node(declaration);
    }
    let mut path = enclosing_namespace_path(source, node).into_vec();
    path.extend(names.into_iter().rev());
    Some((path, generic))
}

/// The namespace depths, counted in segments, whose namespace body around
/// `node` holds a `using` directive. `depth` is the length of the occurrence's
/// namespace path. A file-scoped namespace takes every top-level directive,
/// including those that apply at the global level, which only declines more.
fn namespace_levels_with_usings(node: Node<'_>, depth: usize, source: &str) -> Vec<usize> {
    let has_using = |container: Node<'_>| {
        named_children(container).into_iter().any(|child| {
            child.kind() == "using_directive"
                || (child.kind() == "declaration_list"
                    && named_children(child)
                        .into_iter()
                        .any(|entry| entry.kind() == "using_directive"))
        })
    };
    let mut levels = Vec::new();
    let mut remaining = depth;
    let mut root = node;
    let mut current = node.parent();
    while let Some(ancestor) = current {
        if ancestor.kind() == "namespace_declaration" {
            if has_using(ancestor) {
                levels.push(remaining);
            }
            let segments = ancestor.child_by_field_name("name").map_or(0, |name| {
                brokk_bifrost_csharp::syntax::csharp_type_node_segments(name, source).len()
            });
            remaining = remaining.saturating_sub(segments);
        }
        root = ancestor;
        current = ancestor.parent();
    }
    if remaining > 0 && has_using(root) {
        levels.push(remaining);
    }
    levels
}

/// One `implicit`/`explicit operator` declaration whose source and target
/// types this file resolved exactly.
#[derive(Debug, Clone, Copy)]
struct CSharpConversionOperator {
    procedure: ProcedureId,
    /// Whether the operator runs without a cast. An `explicit` operator is
    /// selected only by a cast expression.
    implicit: bool,
}

/// User-defined conversion operators keyed by the exact `(source, target)`
/// pair they convert between.
///
/// A `None` value records a pair that more than one declaration claims. C#
/// rejects such a program, and this file cannot say which operator a
/// half-edited one would run, so the pair selects nothing.
type ConversionOperators =
    HashMap<(CSharpTypeIdentity, CSharpTypeIdentity), Option<CSharpConversionOperator>>;

/// One conversion operator awaiting the completed type index.
///
/// The operator's own source and target types are ordinary type nodes, so they
/// can only be resolved once every declaration in the file has been recorded.
struct PendingConversionOperator<'tree> {
    procedure: ProcedureId,
    declaration: Node<'tree>,
}

/// Record a type declaration under its simple name, collapsing a name that
/// more than one declaration in this file claims.
///
/// The declaration also opens its own instance-storage row. A `partial`
/// declaration and a positional record each declare state elsewhere, so the
/// row starts inexact for them and a copy of that type keeps a typed decline.
fn record_type_declaration(
    types: &mut TypeDeclarations,
    qualified: &mut CSharpQualifiedTypes,
    members: &mut HashMap<usize, CSharpTypeMembers>,
    kinds: &mut HashMap<usize, CSharpDeclaredTypeKind>,
    node: Node<'_>,
    source: &str,
) {
    let kind = match node.kind() {
        "struct_declaration" | "record_struct_declaration" => CSharpDeclaredTypeKind::Struct,
        "enum_declaration" => CSharpDeclaredTypeKind::Enum,
        "class_declaration" | "interface_declaration" | "delegate_declaration" => {
            CSharpDeclaredTypeKind::Reference
        }
        // A `record` is a class unless it spells `record struct`, which some
        // grammar generations report under this one kind rather than under
        // `record_struct_declaration`.
        "record_declaration" => {
            if has_direct_token(node, "struct") {
                CSharpDeclaredTypeKind::Struct
            } else {
                CSharpDeclaredTypeKind::Reference
            }
        }
        _ => return,
    };
    let Some(name) = declaration_container_name(source, node) else {
        return;
    };
    let declaration = CSharpTypeDeclaration {
        start_byte: node.start_byte(),
        name: Box::from(name.as_ref()),
        kind,
        container: enclosing_type_node(node).map(|owner| owner.start_byte()),
        namespace: enclosing_namespace_path(source, node),
    };
    kinds.insert(node.start_byte(), kind);
    if let Some((path, generic)) = qualified_type_path(node, source) {
        if let Some(container) = declaration.container
            && !has_modifier(source, node, "public")
            && !has_modifier(source, node, "internal")
        {
            match qualified.restricted.entry(path.clone().into_boxed_slice()) {
                std::collections::hash_map::Entry::Occupied(mut entry) => {
                    entry.insert(None);
                }
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(Some(container));
                }
            }
        }
        for length in 1..path.len() {
            qualified.prefixes.insert(Box::from(&path[..length]));
        }
        qualified.scopes.insert(
            node.start_byte(),
            CSharpTypeScope {
                path: path.clone().into_boxed_slice(),
                partial: has_modifier(source, node, "partial"),
                inherits: named_children(node)
                    .into_iter()
                    .any(|child| child.kind() == "base_list"),
            },
        );
        match qualified.declarations.entry(path.into_boxed_slice()) {
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                entry.insert(None);
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert((!generic).then_some(node.start_byte()));
            }
        }
    }
    members.insert(
        node.start_byte(),
        CSharpTypeMembers {
            members: Vec::new(),
            has_user_defined_add_operator: false,
            exact: !has_modifier(source, node, "partial")
                && node.child_by_field_name("parameters").is_none(),
        },
    );
    match types.entry(name) {
        std::collections::hash_map::Entry::Occupied(mut entry) => {
            // A partial type declares one type in several places, but this
            // file cannot tell a second part from a second type, so both
            // collapse into a decline.
            entry.insert(None);
        }
        std::collections::hash_map::Entry::Vacant(entry) => {
            entry.insert(Some(declaration));
        }
    }
}

/// One declared instance slot awaiting the completed type index.
///
/// Whether a slot is copyable one level deep depends on its own declared type,
/// which can only be resolved once every declaration in the file is recorded.
struct PendingTypeMember<'tree> {
    owner: usize,
    member: CSharpTypeMember,
    declared_type: Option<Node<'tree>>,
}

/// One direct base-type reference awaiting the completed source type index.
struct PendingBaseType<'tree> {
    owner: usize,
    base: Node<'tree>,
}

fn record_type_bases<'tree>(pending: &mut Vec<PendingBaseType<'tree>>, node: Node<'tree>) {
    if !matches!(
        node.kind(),
        "class_declaration"
            | "interface_declaration"
            | "struct_declaration"
            | "record_declaration"
            | "record_struct_declaration"
    ) {
        return;
    }
    let Some(base_list) = named_children(node)
        .into_iter()
        .find(|child| child.kind() == "base_list")
    else {
        return;
    };
    for base in named_children(base_list) {
        pending.push(PendingBaseType {
            owner: node.start_byte(),
            base,
        });
    }
}

fn base_type_node(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "simple_base_type" | "primary_constructor_base_type" => node
            .child_by_field_name("type")
            .or_else(|| first_named_child(node)),
        _ => Some(node),
    }
}

fn resolve_base_type(
    type_index: &CSharpTypeIndex,
    node: Node<'_>,
    source: &str,
) -> Option<CSharpTypeIdentity> {
    let node = base_type_node(node)?;
    type_index.resolve(node, source).or_else(|| {
        let spelling = brokk_bifrost_csharp::syntax::csharp_type_node_identity(node, source);
        matches!(spelling.as_str(), "object" | "System.Object")
            .then_some(CSharpTypeIdentity::Predefined(CSharpPredefinedType::Object))
    })
}

/// Whether a property declares storage of its own.
///
/// An auto-property is a slot; a property with an accessor body or an
/// expression body computes its value from slots that are already recorded, so
/// copying it would duplicate state the copy already carries.
fn property_declares_storage(node: Node<'_>) -> bool {
    let Some(accessors) = named_children(node)
        .into_iter()
        .find(|child| child.kind() == "accessor_list")
    else {
        return false;
    };
    let declared = named_children(accessors)
        .into_iter()
        .filter(|child| child.kind() == "accessor_declaration")
        .collect::<Vec<_>>();
    !declared.is_empty()
        && declared.iter().all(|accessor| {
            accessor.child_by_field_name("body").is_none()
                && accessor.child_by_field_name("value").is_none()
        })
}

/// Record the instance slots a type declaration holds, so a value-type copy
/// can duplicate them one level deep.
fn record_type_members<'tree>(
    pending: &mut Vec<PendingTypeMember<'tree>>,
    inexact: &mut HashSet<usize>,
    node: Node<'tree>,
    source: &str,
) {
    let names: Vec<Node<'tree>> = match node.kind() {
        "field_declaration" | "event_field_declaration" => named_children(node)
            .into_iter()
            .filter(|child| child.kind() == "variable_declaration")
            .flat_map(named_children)
            .filter(|child| child.kind() == "variable_declarator")
            .filter_map(|declarator| {
                declarator
                    .child_by_field_name("name")
                    .or_else(|| first_runtime_named_child(declarator))
            })
            .collect(),
        "property_declaration" if property_declares_storage(node) => {
            node.child_by_field_name("name").into_iter().collect()
        }
        // A fixed-size buffer is inline storage this pass does not address.
        "fixed_size_buffer_declaration" => {
            if let Some(owner) = enclosing_type_node(node) {
                inexact.insert(owner.start_byte());
            }
            return;
        }
        _ => return,
    };
    let Some(owner) = enclosing_type_node(node) else {
        return;
    };
    if has_modifier(source, node, "static") || has_modifier(source, node, "const") {
        return;
    }
    let declared_type = named_children(node)
        .into_iter()
        .find(|child| child.kind() == "variable_declaration")
        .and_then(|declaration| declaration.child_by_field_name("type"))
        .or_else(|| node.child_by_field_name("type"));
    for name_node in names {
        let Some(name) = nonempty_node_text(source, name_node) else {
            inexact.insert(owner.start_byte());
            continue;
        };
        let Ok(anchor) = source_anchor(name_node, 0) else {
            inexact.insert(owner.start_byte());
            continue;
        };
        pending.push(PendingTypeMember {
            owner: owner.start_byte(),
            member: CSharpTypeMember {
                name: Box::from(name),
                anchor,
                value_copy: MemoryValueCopy::Unknown,
                type_identity: None,
                type_spelling: declared_type.and_then(|ty| declared_type_spelling(ty, source)),
            },
            declared_type,
        });
    }
}

/// The single parameter's declared type node of a conversion operator.
///
/// A conversion operator takes exactly one parameter. Anything else is a
/// half-written declaration whose selected operand type is unknown.
fn conversion_operator_parameter_type<'tree>(declaration: Node<'tree>) -> Option<Node<'tree>> {
    let parameters = declaration.child_by_field_name("parameters")?;
    let declared = named_children(parameters)
        .into_iter()
        .filter(|child| child.kind() == "parameter")
        .collect::<Vec<_>>();
    let [parameter] = declared.as_slice() else {
        return None;
    };
    parameter.child_by_field_name("type")
}

#[derive(Debug, Default)]
struct TypeReceiverShadows {
    resolution_open: bool,
    names: HashSet<Box<str>>,
}

type TypeReceiverShadowIndex = HashMap<usize, TypeReceiverShadows>;

struct ProcedureInventory<'tree> {
    specs: Vec<ProcedureSpec<'tree>>,
    static_callable_returns: StaticCallableReturnTypes,
    type_receiver_shadows: TypeReceiverShadowIndex,
    member_declarations: MemberDeclarations,
    type_index: CSharpTypeIndex,
    conversion_operators: ConversionOperators,
}

type ProcedureEnumeration<'tree> = ProcedureInventoryOutcome<ProcedureInventory<'tree>>;

struct ProcedureEnumerationFrame<'tree> {
    node: Node<'tree>,
    lexical_parent: Option<ProcedureId>,
    declaration_path: usize,
}

fn enumerate_procedures<'tree>(
    file: &ProjectFile,
    prepared: &'tree PreparedSyntaxTree,
    primary: &ParsedFile,
    budget: &SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<ProcedureEnumeration<'tree>, SemanticProviderError> {
    let root = prepared.tree().root_node();
    let ancestry = ParentIndex::new(root);
    let mut inventory =
        ProcedureInventoryBuilder::new(file, prepared.dialect(), root, "csharp-source", budget)?;
    let mut specs = Vec::new();
    let (static_callable_returns, member_declarations) =
        primary_declaration_maps(primary, prepared)?;
    if let Err(stop) = inventory.observe_additional_work(SemanticWork {
        nested_entries: primary.csharp_semantic_declarations.len(),
        ..SemanticWork::default()
    }) {
        return Ok(stop.into_outcome());
    }
    let mut type_receiver_shadows = TypeReceiverShadowIndex::default();
    let mut type_index = CSharpTypeIndex::default();
    let mut pending_base_types: Vec<PendingBaseType<'tree>> = Vec::new();
    let mut pending_members: Vec<PendingTypeMember<'tree>> = Vec::new();
    let mut callable_nodes = Vec::new();
    let mut inexact_types = HashSet::<usize>::default();
    let mut pending_conversions: Vec<PendingConversionOperator<'tree>> = Vec::new();
    let root_path = file_scoped_namespace_path(prepared.source(), root, &mut inventory)?;
    let mut stack = vec![ProcedureEnumerationFrame {
        node: root,
        lexical_parent: None,
        declaration_path: root_path,
    }];

    while let Some(frame) = stack.pop() {
        if cancellation.is_cancelled() {
            return Ok(inventory.cancelled());
        }
        if let Err(stop) = inventory.charge_traversal_entry() {
            return Ok(stop.into_outcome());
        }
        let mut child_path = frame.declaration_path;
        if let Some(segment_kind) = declaration_container_kind(frame.node) {
            let name = declaration_container_name(prepared.source(), frame.node);
            let anchor =
                source_anchor(frame.node, 0).map_err(SemanticProviderError::invalid_identity)?;
            child_path = inventory.push_container(
                frame.declaration_path,
                segment_kind,
                name.as_deref(),
                anchor,
            )?;
            if segment_kind == DeclarationSegmentKind::Type {
                type_receiver_shadows.insert(
                    frame.node.start_byte(),
                    TypeReceiverShadows {
                        resolution_open: has_modifier(prepared.source(), frame.node, "partial"),
                        names: HashSet::default(),
                    },
                );
            }
        }
        type_index.record_node(frame.node, prepared.source());
        record_type_receiver_shadow(&mut type_receiver_shadows, frame.node, prepared.source());
        if frame.node.kind() == "method_declaration" {
            callable_nodes.push(frame.node);
        }
        record_type_bases(&mut pending_base_types, frame.node);
        if frame.node.kind() == "operator_declaration"
            && frame
                .node
                .child_by_field_name("operator")
                .is_some_and(|operator| operator.kind() == "+")
            && let Some(owner) = enclosing_type_node(frame.node)
            && let Some(members) = type_index.members.get_mut(&owner.start_byte())
        {
            members.has_user_defined_add_operator = true;
        }
        record_type_members(
            &mut pending_members,
            &mut inexact_types,
            frame.node,
            prepared.source(),
        );
        let mut child_parent = frame.lexical_parent;
        if let Some((kind, segment_kind, body, properties)) =
            callable_shape(prepared.source(), frame.node, &ancestry)
        {
            let name = callable_name(prepared.source(), frame.node);
            let anchor =
                source_anchor(frame.node, 0).map_err(SemanticProviderError::invalid_identity)?;
            let identity = match inventory.allocate_procedure(
                child_path,
                segment_kind,
                name.as_deref(),
                anchor,
            )? {
                Ok(identity) => identity,
                Err(stop) => return Ok(stop.into_outcome()),
            };
            if frame.node.kind() == "conversion_operator_declaration" {
                pending_conversions.push(PendingConversionOperator {
                    procedure: identity.id,
                    declaration: frame.node,
                });
            }
            let spec = ProcedureSpec {
                id: identity.id,
                body,
                locator: identity.locator,
                lexical_parent: frame.lexical_parent,
                kind,
                properties,
                callable: frame.node,
            };
            specs.push(spec);
            child_parent = Some(identity.id);
            child_path = identity.declaration_path;
        }

        let mut cursor = frame.node.walk();
        let children = frame.node.named_children(&mut cursor).collect::<Vec<_>>();
        for child in children.into_iter().rev() {
            stack.push(ProcedureEnumerationFrame {
                node: child,
                lexical_parent: child_parent,
                declaration_path: child_path,
            });
        }
    }

    // A slot's own declared type, and an operator's source and target types,
    // are ordinary type nodes: they resolve only now that every declaration in
    // the file is recorded.
    for owner in inexact_types {
        if let Some(row) = type_index.members.get_mut(&owner) {
            row.exact = false;
        }
    }
    for pending in pending_base_types {
        let identity = resolve_base_type(&type_index, pending.base, prepared.source());
        type_index
            .base_types
            .entry(pending.owner)
            .or_default()
            .push(identity);
    }
    for pending in pending_members {
        if cancellation.is_cancelled() {
            return Ok(inventory.cancelled());
        }
        if let Err(stop) = inventory.charge_traversal_entry() {
            return Ok(stop.into_outcome());
        }
        // A slot holding another aggregate carries state of its own, and a
        // slot whose type this file cannot resolve might. Copying either one
        // level deep is partial, so the owner's copy keeps a typed decline.
        let identity = pending
            .declared_type
            .and_then(|node| type_index.resolve(node, prepared.source()));
        let carries_nested_state = identity.is_none_or(|identity| {
            matches!(
                identity,
                CSharpTypeIdentity::Declared {
                    kind: CSharpDeclaredTypeKind::Struct,
                    ..
                }
            )
        });
        let mut member = pending.member;
        member.type_identity = identity;
        member.value_copy = identity.map_or(MemoryValueCopy::Unknown, |identity| {
            if matches!(identity, CSharpTypeIdentity::Unresolved(_)) {
                MemoryValueCopy::Unknown
            } else if identity.is_value_type() {
                MemoryValueCopy::Value
            } else {
                MemoryValueCopy::Reference
            }
        });
        if let Some(row) = type_index.members.get_mut(&pending.owner) {
            row.members.push(member);
            row.exact &= !carries_nested_state;
        }
    }

    let procedures_by_start = specs
        .iter()
        .map(|spec| (spec.callable.start_byte(), spec.id))
        .collect::<HashMap<_, _>>();
    for callable in callable_nodes {
        if cancellation.is_cancelled() {
            return Ok(inventory.cancelled());
        }
        if let Err(stop) = inventory.charge_traversal_entry() {
            return Ok(stop.into_outcome());
        }
        let Some(owner) = enclosing_type_node(callable) else {
            continue;
        };
        let Some(name) = callable
            .child_by_field_name("name")
            .and_then(|name| nonempty_node_text(prepared.source(), name))
        else {
            continue;
        };
        let exact = (|| {
            if !has_modifier(prepared.source(), callable, "static")
                || has_modifier(prepared.source(), callable, "async")
            {
                return None;
            }
            let mut ancestor = Some(callable);
            while let Some(node) = ancestor {
                if node.child_by_field_name("type_parameters").is_some()
                    || has_modifier(prepared.source(), node, "partial")
                {
                    return None;
                }
                ancestor = node.parent();
            }
            let procedure = *procedures_by_start.get(&callable.start_byte())?;
            let layout =
                formal_parameter_slots_for_owner(Language::CSharp, callable, prepared.source())?;
            let mut parameters = Vec::new();
            for slot in layout.slots {
                if slot.receiver || slot.variadic.is_some() || slot.default_range.is_some() {
                    return None;
                }
                let parameter = callable.named_descendant_for_byte_range(
                    slot.declaration_range.start_byte,
                    slot.declaration_range.end_byte,
                )?;
                if ["ref", "out", "in", "params", "this"]
                    .iter()
                    .any(|modifier| {
                        has_direct_token(parameter, modifier)
                            || has_modifier(prepared.source(), parameter, modifier)
                    })
                {
                    return None;
                }
                let identity = type_index
                    .resolve(parameter.child_by_field_name("type")?, prepared.source())?;
                parameters.push((Box::from(slot.unique_name()?), identity));
            }
            Some(CSharpStaticCallable {
                procedure,
                parameters: parameters.into_boxed_slice(),
                return_type: callable_return_type(callable)
                    .and_then(|ty| type_index.resolve(ty, prepared.source())),
            })
        })();
        match type_index
            .callables
            .entry((owner.start_byte(), Box::from(name)))
        {
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                entry.insert(None);
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(exact);
            }
        }
    }

    let mut conversion_operators = ConversionOperators::default();
    for pending in pending_conversions {
        if cancellation.is_cancelled() {
            return Ok(inventory.cancelled());
        }
        if let Err(stop) = inventory.charge_traversal_entry() {
            return Ok(stop.into_outcome());
        }
        let Some(target) = pending
            .declaration
            .child_by_field_name("type")
            .and_then(|node| type_index.resolve(node, prepared.source()))
        else {
            continue;
        };
        let Some(source_type) = conversion_operator_parameter_type(pending.declaration)
            .and_then(|node| type_index.resolve(node, prepared.source()))
        else {
            continue;
        };
        let operator = CSharpConversionOperator {
            procedure: pending.procedure,
            implicit: has_direct_token(pending.declaration, "implicit"),
        };
        match conversion_operators.entry((source_type, target)) {
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                entry.insert(None);
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(Some(operator));
            }
        }
    }

    Ok(inventory.complete(ProcedureInventory {
        specs,
        static_callable_returns,
        type_receiver_shadows,
        member_declarations,
        type_index,
        conversion_operators,
    }))
}

fn file_scoped_namespace_path(
    source: &str,
    root: Node<'_>,
    inventory: &mut ProcedureInventoryBuilder<'_>,
) -> Result<usize, SemanticProviderError> {
    let Some(namespace) = CSharpFileScopedNamespaces::from_root(root, || true)
        .expect("an unbounded walk completes")
        .first()
    else {
        return Ok(inventory.root_path());
    };
    let name = declaration_container_name(source, namespace);
    let anchor = source_anchor(namespace, 0).map_err(SemanticProviderError::invalid_identity)?;
    inventory.push_container(
        inventory.root_path(),
        DeclarationSegmentKind::Namespace,
        name.as_deref(),
        anchor,
    )
}

fn declaration_container_kind(node: Node<'_>) -> Option<DeclarationSegmentKind> {
    match node.kind() {
        "namespace_declaration" => Some(DeclarationSegmentKind::Namespace),
        "class_declaration"
        | "interface_declaration"
        | "struct_declaration"
        | "enum_declaration"
        | "record_declaration"
        | "record_struct_declaration" => Some(DeclarationSegmentKind::Type),
        _ => None,
    }
}

use brokk_bifrost_analysis::analyzer::common::declaration_container_name;

use brokk_bifrost_analysis::analyzer::common::is_comment_kind;

fn callable_name(source: &str, node: Node<'_>) -> Option<Box<str>> {
    if node.kind() == "constructor_declaration" && has_modifier(source, node, "static") {
        return Some(Box::<str>::from("<static-constructor>"));
    }
    if node.kind() == "destructor_declaration" {
        return node
            .child_by_field_name("name")
            .and_then(|name| nonempty_node_text(source, name))
            .map(|name| format!("~{name}").into_boxed_str());
    }
    if node.kind() == "accessor_declaration" {
        let accessor = node
            .child_by_field_name("name")
            .and_then(|name| nonempty_node_text(source, name))?;
        let owner = node
            .parent()
            .filter(|parent| parent.kind() == "accessor_list")
            .and_then(|_| csharp_accessor_owner(node, |node| node.parent()))
            .and_then(|owner| accessor_owner_name(source, owner))
            .unwrap_or_else(|| Box::<str>::from("<accessor>"));
        return Some(format!("{owner}.{accessor}").into_boxed_str());
    }
    if matches!(node.kind(), "property_declaration" | "indexer_declaration") {
        return accessor_owner_name(source, node)
            .map(|owner| format!("{owner}.get").into_boxed_str());
    }
    if node.kind() == "operator_declaration" {
        return node
            .child_by_field_name("operator")
            .and_then(|operator| nonempty_node_text(source, operator))
            .map(|operator| format!("operator {operator}").into_boxed_str());
    }
    if node.kind() == "conversion_operator_declaration" {
        let target = node
            .child_by_field_name("type")
            .and_then(|ty| nonempty_node_text(source, ty))?;
        let flavor = if has_direct_token(node, "implicit") {
            "implicit"
        } else {
            "explicit"
        };
        return Some(format!("{flavor} operator {target}").into_boxed_str());
    }
    node.child_by_field_name("name")
        .and_then(|name| nonempty_node_text(source, name))
        .map(Box::<str>::from)
        .or_else(|| enclosing_variable_name(source, node))
}

/// Build executable maps from the primary source projection. Exact name
/// anchors come from canonical occurrence identities; no declaration AST or
/// rendered signature supplies these properties during executable lowering.
fn primary_declaration_maps(
    primary: &ParsedFile,
    prepared: &PreparedSyntaxTree,
) -> Result<(StaticCallableReturnTypes, MemberDeclarations), SemanticProviderError> {
    let mut returns = StaticCallableReturnTypes::default();
    let mut members = MemberDeclarations::default();
    let facts = primary.source_facts.as_ref().expect("C# primary facts");
    for declaration in &primary.csharp_semantic_declarations {
        let source = facts.occurrences.declaration(declaration.declaration);
        let name = source
            .name
            .expect("semantic declarations have source names");
        let range = facts.occurrences.occurrence(name).range;
        let name = &prepared.source()[range.start_byte..range.end_byte];
        let key = TypeMemberKey {
            namespace: declaration
                .namespace
                .iter()
                .map(|name| Box::<str>::from(name.as_str()))
                .collect(),
            owner: declaration.owner.clone().into_boxed_str(),
            name: Box::from(name),
        };
        let type_spelling = declaration
            .type_spelling
            .clone()
            .map(String::into_boxed_str);
        match declaration.kind {
            CSharpSemanticDeclarationKind::StaticMethodReturn
            | CSharpSemanticDeclarationKind::InstanceMethodReturn => match returns.entry(key) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(type_spelling);
                }
                std::collections::hash_map::Entry::Occupied(mut entry) => {
                    entry.insert(None);
                }
            },
            CSharpSemanticDeclarationKind::Member => {
                let position =
                    |byte: usize, line: usize| -> Result<SourcePosition, SemanticProviderError> {
                        let row = line
                            .checked_sub(1)
                            .expect("source occurrences use one-based lines");
                        let column = byte - prepared.line_starts()[row];
                        Ok(SourcePosition::new(
                            u32::try_from(byte).map_err(|_| {
                                SemanticProviderError::invalid_identity("source byte exceeds u32")
                            })?,
                            u32::try_from(row).map_err(|_| {
                                SemanticProviderError::invalid_identity("source row exceeds u32")
                            })?,
                            u32::try_from(column).map_err(|_| {
                                SemanticProviderError::invalid_identity("source column exceeds u32")
                            })?,
                        ))
                    };
                let span = SourceSpan::new(
                    position(range.start_byte, range.start_line)?,
                    position(range.end_byte, range.end_line)?,
                )
                .map_err(|error| SemanticProviderError::invalid_identity(error.to_string()))?;
                let member = MemberDeclaration {
                    anchor: SourceAnchor::new(span, 0),
                    is_static: declaration.is_static,
                    type_spelling,
                };
                match members.entry(key) {
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(Some(member));
                    }
                    std::collections::hash_map::Entry::Occupied(mut entry) => {
                        entry.insert(None);
                    }
                }
            }
        }
    }
    Ok((returns, members))
}

fn enclosing_namespace_path(source: &str, node: Node<'_>) -> Box<[Box<str>]> {
    csharp_enclosing_namespace_path(source, node)
        .into_iter()
        .map(Box::from)
        .collect()
}

fn accessor_owner_name(source: &str, owner: Node<'_>) -> Option<Box<str>> {
    match owner.kind() {
        "indexer_declaration" => Some(Box::<str>::from("this")),
        "property_declaration" | "event_declaration" => owner
            .child_by_field_name("name")
            .and_then(|name| nonempty_node_text(source, name))
            .map(Box::<str>::from),
        _ => None,
    }
}

fn enclosing_variable_name(source: &str, node: Node<'_>) -> Option<Box<str>> {
    let mut value = node;
    loop {
        let parent = value.parent()?;
        match parent.kind() {
            "parenthesized_expression" => value = parent,
            "variable_declarator" => {
                return parent
                    .child_by_field_name("name")
                    .and_then(|name| nonempty_node_text(source, name))
                    .map(Box::<str>::from);
            }
            "assignment_expression" if field_matches(parent, "right", value) => {
                return parent
                    .child_by_field_name("left")
                    .and_then(|left| nonempty_node_text(source, left))
                    .map(Box::<str>::from);
            }
            _ => return None,
        }
    }
}

fn callable_shape<'tree>(
    source: &str,
    node: Node<'tree>,
    ancestry: &ParentIndex<'tree>,
) -> Option<(
    ProcedureKind,
    DeclarationSegmentKind,
    Node<'tree>,
    ProcedureProperties,
)> {
    let (kind, segment_kind, body, is_static) = match node.kind() {
        "method_declaration" => (
            ProcedureKind::Method,
            DeclarationSegmentKind::Method,
            callable_body(node)?,
            has_modifier(source, node, "static"),
        ),
        "constructor_declaration" if has_modifier(source, node, "static") => (
            ProcedureKind::Initializer,
            DeclarationSegmentKind::Initializer,
            callable_body(node)?,
            true,
        ),
        "constructor_declaration" => (
            ProcedureKind::Constructor,
            DeclarationSegmentKind::Constructor,
            callable_body(node)?,
            false,
        ),
        "local_function_statement" => (
            ProcedureKind::LocalFunction,
            DeclarationSegmentKind::LocalFunction,
            callable_body(node)?,
            has_modifier(source, node, "static"),
        ),
        "lambda_expression" => (
            ProcedureKind::Lambda,
            DeclarationSegmentKind::Lambda,
            callable_body(node)?,
            has_modifier(source, node, "static"),
        ),
        "anonymous_method_expression" => (
            ProcedureKind::Lambda,
            DeclarationSegmentKind::AnonymousCallable,
            named_children(node)
                .into_iter()
                .find(|child| child.kind() == "block")?,
            has_modifier(source, node, "static"),
        ),
        "accessor_declaration" => (
            ProcedureKind::Accessor,
            DeclarationSegmentKind::Method,
            callable_body(node)?,
            node.parent()
                .filter(|parent| parent.kind() == "accessor_list")
                .and_then(|_| csharp_accessor_owner(node, |node| node.parent()))
                .is_some_and(|owner| has_modifier(source, owner, "static")),
        ),
        "property_declaration" | "indexer_declaration"
            if node
                .child_by_field_name("value")
                .is_some_and(|value| value.kind() == "arrow_expression_clause") =>
        {
            (
                ProcedureKind::Accessor,
                DeclarationSegmentKind::Method,
                first_named_child(node.child_by_field_name("value")?)?,
                has_modifier(source, node, "static"),
            )
        }
        "operator_declaration" | "conversion_operator_declaration" => (
            ProcedureKind::Operator,
            DeclarationSegmentKind::Method,
            callable_body(node)?,
            true,
        ),
        "destructor_declaration" => (
            ProcedureKind::Method,
            DeclarationSegmentKind::Method,
            callable_body(node)?,
            false,
        ),
        _ => return None,
    };
    let is_generator = body_contains_yield(body);
    let dispatch_extensibility =
        brokk_bifrost_csharp::syntax::csharp_callable_dispatch_extensibility(
            source, node, is_static, ancestry,
        );
    Some((
        kind,
        segment_kind,
        body,
        ProcedureProperties {
            is_async: has_modifier(source, node, "async"),
            is_generator,
            is_static,
            is_synthetic: false,
            invocation: if is_generator {
                ProcedureInvocationKind::Deferred
            } else {
                ProcedureInvocationKind::Immediate
            },
            dispatch_extensibility,
            call_boundary: ProcedureCallBoundary::Direct,
            receiver_binding: Default::default(),
            construction_return: if kind == ProcedureKind::Constructor {
                brokk_bifrost_analysis::analyzer::semantic::ConstructionReturn::PreservesAllocation
            } else {
                brokk_bifrost_analysis::analyzer::semantic::ConstructionReturn::MayReplaceAllocation
            },
        },
    ))
}

/// The declared return type node of a callable, when it spells one.
///
/// A constructor, a lambda, an accessor body, and a `void` method each spell
/// no returned type, so a value returned from one carries into nothing this
/// pass can name.
fn callable_return_type(callable: Node<'_>) -> Option<Node<'_>> {
    callable
        .child_by_field_name("returns")
        .or_else(|| callable.child_by_field_name("type"))
}

fn callable_body(node: Node<'_>) -> Option<Node<'_>> {
    let body = node.child_by_field_name("body")?;
    if body.kind() == "arrow_expression_clause" {
        first_named_child(body)
    } else {
        Some(body)
    }
}

use brokk_bifrost_core::analyzer::tree_walk::has_child_of_kind as has_direct_token;

fn body_contains_yield(body: Node<'_>) -> bool {
    brokk_bifrost_analysis::analyzer::tree_walk::body_contains_kind_outside_nested_callables(
        body,
        "yield_statement",
        is_callable_kind,
    )
}

type CSharpLoweringError = ProcedureLoweringError;

type EdgeTarget = ControlTarget;

#[derive(Debug, Clone, Copy)]
enum Work<'tree> {
    Statement {
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
    },
    Expression {
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
    },
    Condition {
        node: Node<'tree>,
        entry: ProgramPointId,
        when_true: EdgeTarget,
        when_false: EdgeTarget,
        scope: ScopeFrameId,
    },
    /// Runs once an awaited operand has been lowered, to publish the
    /// awaiter-pattern gap against the operand's own call site.
    AwaitedOperand {
        operand: Node<'tree>,
        suspend: ProgramPointId,
    },
}

impl<'tree> Work<'tree> {
    const fn statement(
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
    ) -> Self {
        Self::Statement {
            node,
            entry,
            next,
            scope,
        }
    }

    const fn expression(
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
    ) -> Self {
        Self::Expression {
            node,
            entry,
            next,
            scope,
        }
    }

    const fn condition(
        node: Node<'tree>,
        entry: ProgramPointId,
        when_true: EdgeTarget,
        when_false: EdgeTarget,
        scope: ScopeFrameId,
    ) -> Self {
        Self::Condition {
            node,
            entry,
            when_true,
            when_false,
            scope,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct CleanupRegion<'tree> {
    id: CleanupRegionId,
    body: CleanupBody<'tree>,
    outer_scope: ScopeFrameId,
}

#[derive(Debug, Clone, Copy)]
enum CleanupBody<'tree> {
    Statement(Node<'tree>),
    OpaqueResource(Node<'tree>),
    OpaqueFixed(Node<'tree>),
    OpaqueMonitor(Node<'tree>),
}

impl<'tree> CleanupBody<'tree> {
    const fn source_node(self) -> Node<'tree> {
        match self {
            Self::Statement(node)
            | Self::OpaqueResource(node)
            | Self::OpaqueFixed(node)
            | Self::OpaqueMonitor(node) => node,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CoalescingNullness {
    UntypedNullLiteral,
    TypedKnownNull,
    KnownNonNull,
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CoalescingArm {
    Identity,
    UnmodeledValue,
    UnknownConversion,
    Abrupt,
}

struct CSharpCoalescingDecision {
    result_type: Option<CSharpTypeIdentity>,
    result_non_null: bool,
    left: Option<CoalescingArm>,
    right: Option<CoalescingArm>,
}

#[derive(Clone, Copy)]
enum RangeEndpointConversion {
    InfallibleBuiltin,
    FallibleBuiltin,
    UnknownConversion,
}

fn unwrap_transparent_value(mut node: Node<'_>) -> Node<'_> {
    while matches!(
        node.kind(),
        "parenthesized_expression" | "checked_expression"
    ) {
        let Some(inner) = first_runtime_named_child(node) else {
            break;
        };
        node = inner;
    }
    node
}

#[derive(Default)]
struct LabelTarget {
    /// `None` when the procedure repeats the label, which then names no
    /// statement for certain.
    statement: Option<ProgramPointId>,
    /// Lowered `goto`s, which a later repetition makes uncertain.
    gotos: Vec<ProgramPointId>,
}

struct LoweringContext<'tree, 'targets> {
    prepared: &'tree PreparedSyntaxTree,
    specs: &'targets [ProcedureSpec<'tree>],
    static_callable_returns: &'targets StaticCallableReturnTypes,
    type_receiver_shadows: &'targets TypeReceiverShadowIndex,
    member_declarations: &'targets MemberDeclarations,
    type_index: &'targets CSharpTypeIndex,
    conversion_operators: &'targets ConversionOperators,
    structural_node_index: Option<&'targets StructuralNodeIndex>,
    /// The declared return type of the procedure being lowered, when the
    /// callable spells one.
    return_type: Option<Node<'tree>>,
    /// One value per distinct constant subscript value in this procedure,
    /// keyed by [`constant_subscript_value`].
    ///
    /// An element location is identified by its base and index *values*, so
    /// two occurrences of `values[0]` (or `values[0]` and `values[0x0]`) must
    /// share one index value or they address two different elements.
    constant_index_values: HashMap<u64, ValueId>,
    /// The anchor each member name this file cannot resolve is keyed by: the
    /// name's first occurrence in this procedure (#9402).
    ///
    /// Occurrence anchors would give `a.Query` and `b.Query` two member
    /// identities, so a store through one alias and a load through another
    /// would look disjoint. Keyed by name, every occurrence agrees, and the
    /// query-time member-identity discharge proves that the name names one
    /// declaration in this procedure before it retires the location's gap.
    unresolved_member_anchors: HashMap<Box<str>, SourceAnchor>,
    callable_type_parameters: HashSet<Box<str>>,
    session: ProcedureLoweringSession<'targets>,
    expression_values: HashMap<usize, ValueId>,
    // Expression typing depends on local bindings, which are stable after inventory.
    expression_types: std::cell::RefCell<HashMap<usize, (Option<CSharpTypeIdentity>, bool)>>,
    parameters: HashMap<Box<str>, ValueId>,
    captured_bindings: HashMap<Box<str>, (ValueId, MemoryLocationId)>,
    parameter_types: HashMap<Box<str>, Box<str>>,
    parameter_resolved_types: HashMap<Box<str>, CSharpTypeIdentity>,
    /// `ref`, `out` and `in` formals, which alias storage a call can change.
    by_reference_parameters: HashSet<Box<str>>,
    locals: HashMap<Box<str>, Vec<LocalBinding>>,
    /// Labels indexed while a statement list is scheduled. C# labels have
    /// procedure scope; entries are created before any child work runs, so a
    /// forward goto in the same enclosing list can target its exact point.
    labels: HashMap<Box<str>, LabelTarget>,
    /// `var` declarators awaiting their initializer's resolved type. A local
    /// with no declared type node takes the type of the value it is given, and
    /// that value can name an earlier local, so the resolution runs after
    /// every binding in the body exists.
    implicit_locals: Vec<ImplicitLocalBinding<'tree>>,
    /// `var` foreach bindings take the collection's element type after
    /// ordinary `var` locals have taken their initializer types.
    implicit_foreach_locals: Vec<ImplicitLocalBinding<'tree>>,
    receiver: Option<ValueId>,
    cleanups: Vec<CleanupRegion<'tree>>,
    /// Whether this procedure is a lambda or local function, whose free
    /// names can denote the enclosing procedure's locals.
    nested: bool,
    /// Whether this procedure is an `async` callable, whose `return` completes
    /// the task the caller receives instead of handing back its operand.
    is_async: bool,
    /// Awaited invocation nodes, mapped to the call site their lowering
    /// published, and its invoke point, once it has run.
    awaited_calls: HashMap<usize, Option<(CallSiteId, ProgramPointId)>>,
}

/// One structured heap location an access expression names, together with
/// whether this file proved which declaration it addresses.
#[derive(Debug, Clone, Copy)]
struct MemoryTarget {
    location: MemoryLocationId,
    kind: MemoryAccessKind,
    resolved: bool,
    /// Whether the target is an instance slot this file declares on the
    /// accessed type: a field, an auto-property or a field-like event. A
    /// store to a slot runs no accessor (#9651).
    slot: bool,
}

impl MemoryTarget {
    fn compound_target(self) -> CompoundAssignmentTarget {
        CompoundAssignmentTarget::Memory {
            location: self.location,
            kind: self.kind,
        }
    }
}

struct ObjectInitializerStore {
    memory: MemoryTarget,
    destination: Option<CSharpTypeIdentity>,
    declared: Option<Box<str>>,
}

struct LocalBinding {
    declaration_start: usize,
    visible_from: usize,
    scope_start: usize,
    scope_end: usize,
    value: ValueId,
    type_identity: Option<Box<str>>,
    /// The exact declaration or predefined type this local holds, when this
    /// file resolved it (#2847).
    resolved_type: Option<CSharpTypeIdentity>,
}

/// One `var` declarator whose type is the type of its initializer.
struct ImplicitLocalBinding<'tree> {
    name: Box<str>,
    declaration_start: usize,
    initializer: Node<'tree>,
}

#[allow(clippy::too_many_arguments)]
fn lower_procedure<'tree, 'targets>(
    prepared: &'tree PreparedSyntaxTree,
    spec: &ProcedureSpec<'tree>,
    specs: &'targets [ProcedureSpec<'tree>],
    static_callable_returns: &'targets StaticCallableReturnTypes,
    type_receiver_shadows: &'targets TypeReceiverShadowIndex,
    member_declarations: &'targets MemberDeclarations,
    type_index: &'targets CSharpTypeIndex,
    conversion_operators: &'targets ConversionOperators,
    structural_node_index: Option<&'targets StructuralNodeIndex>,
    budget: &'targets SemanticBudget,
    cancellation: &'targets CancellationToken,
) -> Result<(ProcedureSemanticsParts, SemanticWork), CSharpLoweringError> {
    let mut parts = ProcedureSemanticsParts::new(
        spec.id,
        spec.locator.clone(),
        spec.kind,
        SourceMappingId::new(0),
        EvidenceId::new(0),
        spec.properties,
    );
    parts.lexical_parent = spec.lexical_parent;
    parts.properties = spec.properties;
    let ProcedureLoweringStart {
        mut builder,
        session,
        entry,
        normal_exit,
        exceptional_exit,
        function_scope,
    } = ProcedureLoweringSession::start(parts, budget, cancellation)?;
    let mut context = LoweringContext {
        prepared,
        specs,
        static_callable_returns,
        type_receiver_shadows,
        member_declarations,
        type_index,
        conversion_operators,
        structural_node_index,
        return_type: callable_return_type(spec.callable),
        constant_index_values: HashMap::default(),
        unresolved_member_anchors: HashMap::default(),
        callable_type_parameters: callable_type_parameter_names(spec.callable, prepared.source()),
        session,
        expression_values: HashMap::default(),
        expression_types: std::cell::RefCell::default(),
        parameters: HashMap::default(),
        captured_bindings: HashMap::default(),
        parameter_types: HashMap::default(),
        parameter_resolved_types: HashMap::default(),
        by_reference_parameters: HashSet::default(),
        locals: HashMap::default(),
        labels: HashMap::default(),
        implicit_locals: Vec::new(),
        implicit_foreach_locals: Vec::new(),
        receiver: None,
        cleanups: Vec::new(),
        nested: spec.lexical_parent.is_some(),
        is_async: spec.properties.is_async,
        awaited_calls: HashMap::default(),
    };
    let constructor_initializer = (spec.kind == ProcedureKind::Constructor)
        .then(|| {
            named_children(spec.callable)
                .into_iter()
                .find(|child| child.kind() == "constructor_initializer")
        })
        .flatten();
    context.emit_procedure_inputs(
        &mut builder,
        entry,
        spec.callable,
        spec.kind,
        spec.properties,
    )?;
    context.emit_capture_inputs(&mut builder, spec, entry)?;
    // Constructor-initializer expression variables remain visible in the body.
    // Inventory every executable root before lowering either one.
    if let Some(initializer) = constructor_initializer {
        context.emit_local_bindings(&mut builder, initializer)?;
    }
    context.emit_local_bindings(&mut builder, spec.body)?;
    context.resolve_implicit_local_types();
    context.emit_local_function_captures(&mut builder, spec.body, entry)?;

    if spec.lexical_parent.is_some() {
        context.session.record_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Procedure,
            SemanticCapability::Captures,
            SemanticGapKind::Unsupported,
            "lexical captures by nested C# callables are not yet modeled",
        )?;
    }

    if spec.kind == ProcedureKind::Initializer {
        context.session.record_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Procedure,
            SemanticCapability::DeferredExecution,
            SemanticGapKind::Unsupported,
            "initializer scheduling and source-order composition across initializer fragments are not yet modeled",
        )?;
    }
    if spec.callable.kind() == "destructor_declaration" {
        context.session.record_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Procedure,
            SemanticCapability::DeferredExecution,
            SemanticGapKind::Unsupported,
            "finalizer scheduling and nondeterministic execution are not modeled",
        )?;
    }
    if spec.properties.is_generator {
        context.session.record_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Procedure,
            SemanticCapability::GeneratorSuspension,
            SemanticGapKind::Unsupported,
            "iterator state-machine construction and suspension are not fully modeled",
        )?;
    }

    let implicit_base =
        spec.kind == ProcedureKind::Constructor && constructor_initializer.is_none();
    if implicit_base {
        context.session.record_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Point,
            SemanticCapability::Calls,
            SemanticGapKind::Unsupported,
            "implicit base-constructor invocation is not represented as a call site",
        )?;
    }

    let body_entry = context
        .session
        .add_node_point(&mut builder, spec.body, Vec::new())?;
    let body_work = if spec.body.kind() == "block" {
        Work::Statement {
            node: spec.body,
            entry: body_entry,
            next: EdgeTarget::normal(normal_exit),
            scope: function_scope,
        }
    } else if !callable_returns_value(prepared.source(), spec) {
        Work::Expression {
            node: spec.body,
            entry: body_entry,
            next: EdgeTarget::normal(normal_exit),
            scope: function_scope,
        }
    } else {
        let implicit_return =
            context
                .session
                .add_node_point(&mut builder, spec.body, Vec::new())?;
        let source = context.expression_value(
            &mut builder,
            spec.body,
            expression_value_kind(prepared.source(), spec.body),
        )?;
        let source = context.completed_task_value(&mut builder, implicit_return, source)?;
        let value = context.value(&mut builder, implicit_return, SemanticValueKind::Return)?;
        context.append_effect(
            &mut builder,
            implicit_return,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Return,
                source,
                target: value,
            },
        )?;
        context.append_effect(
            &mut builder,
            implicit_return,
            SemanticEffect::ProcedureReturn { value: Some(value) },
        )?;
        context.session.add_target_edge(
            &mut builder,
            implicit_return,
            EdgeTarget::normal(normal_exit),
        )?;
        Work::Expression {
            node: spec.body,
            entry: body_entry,
            next: EdgeTarget::normal(implicit_return),
            scope: function_scope,
        }
    };
    let mut pending = vec![body_work];
    if let Some(initializer) = constructor_initializer {
        let initializer_entry =
            context
                .session
                .add_node_point(&mut builder, initializer, Vec::new())?;
        context.session.add_target_edge(
            &mut builder,
            entry,
            EdgeTarget::normal(initializer_entry),
        )?;
        pending.push(Work::Expression {
            node: initializer,
            entry: initializer_entry,
            next: EdgeTarget::normal(body_entry),
            scope: function_scope,
        });
    } else {
        context
            .session
            .add_target_edge(&mut builder, entry, EdgeTarget::normal(body_entry))?;
    }
    // The implicit `base()` runs before the body, outside every handler the
    // body declares, so its exception leaves the constructor.
    if implicit_base {
        context.implicit_abort_route(
            &mut builder,
            spec.callable,
            entry,
            function_scope,
            &mut pending,
        )?;
    }

    drive_and_finish_procedure(
        builder,
        pending.drain(..).rev(),
        entry,
        normal_exit,
        exceptional_exit,
        cancellation,
        |builder, work, stack| context.step(builder, work, stack),
    )
}

fn callable_returns_value(source: &str, spec: &ProcedureSpec<'_>) -> bool {
    match spec.kind {
        ProcedureKind::Constructor | ProcedureKind::Initializer => false,
        ProcedureKind::Accessor => {
            if spec.callable.kind() != "accessor_declaration" {
                return true;
            }
            spec.callable
                .child_by_field_name("name")
                .and_then(|name| node_text(source, name))
                .is_some_and(|name| name == "get")
        }
        ProcedureKind::Method if spec.callable.kind() == "destructor_declaration" => false,
        ProcedureKind::Method | ProcedureKind::LocalFunction => {
            let returns = spec
                .callable
                .child_by_field_name("returns")
                .or_else(|| spec.callable.child_by_field_name("type"));
            returns
                .and_then(|returns| node_text(source, returns))
                .is_none_or(|returns| returns.trim() != "void")
        }
        ProcedureKind::Function
        | ProcedureKind::Lambda
        | ProcedureKind::Closure
        | ProcedureKind::Operator => true,
    }
}

impl<'tree, 'targets> DerivedValueHooks<'tree, 'targets, Vec<Work<'tree>>>
    for LoweringContext<'tree, 'targets>
{
    type Error = CSharpLoweringError;

    fn session(&mut self) -> &mut ProcedureLoweringSession<'targets> {
        &mut self.session
    }

    fn derived_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<Option<ValueId>, CSharpLoweringError> {
        self.expression_value(
            builder,
            node,
            expression_value_kind(self.prepared.source(), node),
        )
        .map(Some)
    }

    fn schedule_operands(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        operands: &[Node<'tree>],
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        self.schedule_expressions(builder, entry, operands, next, scope, stack)
    }
}

/// C# array initializers (C# 12 section 17.7) on the shared array-initializer
/// model. Each element is the already-converted value that the array stores.
impl<'tree, 'targets> ArrayInitializerHooks<'targets> for LoweringContext<'tree, 'targets> {
    type Element = ValueId;
    type Error = CSharpLoweringError;

    fn session(&mut self) -> &mut ProcedureLoweringSession<'targets> {
        &mut self.session
    }

    fn element_value(
        &mut self,
        _builder: &mut ProcedureCfgBuilder,
        _point: ProgramPointId,
        element: ValueId,
    ) -> Result<ValueId, CSharpLoweringError> {
        Ok(element)
    }

    /// The canonical value of array position `ordinal`, the one every
    /// constant `array[ordinal]` access shares whatever its spelling (see
    /// [`LoweringContext::subscript_value`]), so a later constant-index read
    /// finds the stored location.
    fn ordinal_index_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        ordinal: usize,
    ) -> Result<ValueId, CSharpLoweringError> {
        let key = u64::try_from(ordinal).expect("an initializer ordinal fits in u64");
        if let Some(value) = self.constant_index_values.get(&key) {
            return Ok(*value);
        }
        let value = self.value(builder, point, SemanticValueKind::Constant)?;
        self.constant_index_values.insert(key, value);
        Ok(value)
    }
}

impl<'tree, 'targets> LoweringContext<'tree, 'targets> {
    fn emit_capture_inputs(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        spec: &ProcedureSpec<'tree>,
        entry: ProgramPointId,
    ) -> Result<(), CSharpLoweringError> {
        let Some(lexical_parent) = spec.lexical_parent else {
            return Ok(());
        };
        if !matches!(
            spec.kind,
            ProcedureKind::Lambda | ProcedureKind::LocalFunction
        ) {
            return Ok(());
        }
        for (name, reference) in
            csharp_bound_capture_references(spec, self.specs, self.prepared.source())
        {
            let metadata = self.session.add_value_mapping(builder, reference)?;
            let binding = self.session.add_value_with_metadata(
                builder,
                metadata,
                SemanticValueKind::Local,
            )?;
            let location = self.session.add_memory_location(
                builder,
                entry,
                MemoryLocationKind::Capture {
                    lexical_parent,
                    binding: Some(binding),
                },
            )?;
            self.captured_bindings.insert(name, (binding, location));
            self.session.record_gap(
                builder,
                entry,
                SemanticGapSubject::MemoryLocation(location),
                SemanticCapability::Captures,
                SemanticGapKind::Unsupported,
                "nested C# callable capture values are not yet lowered",
            )?;
        }
        Ok(())
    }

    fn emit_procedure_inputs(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        callable: Node<'tree>,
        procedure_kind: ProcedureKind,
        properties: ProcedureProperties,
    ) -> Result<(), CSharpLoweringError> {
        if self.session.cancellation().is_cancelled() {
            return Err(CSharpLoweringError::Cancelled(Box::new(
                builder.prospective_work(),
            )));
        }
        let layout = formal_parameter_slots_for_owner_with_nodes(
            Language::CSharp,
            callable,
            self.prepared.source(),
        );
        if self.session.cancellation().is_cancelled() {
            return Err(CSharpLoweringError::Cancelled(Box::new(
                builder.prospective_work(),
            )));
        }
        let slots = match layout {
            Some(slots) => slots,
            None => {
                self.session.record_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Procedure,
                    SemanticCapability::ParameterFlow,
                    SemanticGapKind::Unknown,
                    "C# callable formal parameter layout is unavailable",
                )?;
                Vec::new()
            }
        };
        let mut ordinal = 0_u32;
        for (slot, node) in slots {
            if self.session.cancellation().is_cancelled() {
                return Err(CSharpLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            let metadata = self.session.add_value_mapping(builder, node)?;
            let parameter_name = slot.unique_name().map(Box::<str>::from);
            let passing_mode = slot.passing_mode;
            let value = if slot.receiver {
                let value = self.session.add_value_with_metadata(
                    builder,
                    metadata,
                    SemanticValueKind::Receiver {
                        dispatch: true,
                        mode: Default::default(),
                    },
                )?;
                self.receiver = Some(value);
                value
            } else {
                let value = self.session.add_value_with_metadata(
                    builder,
                    metadata,
                    SemanticValueKind::Parameter {
                        ordinal,
                        multiplicity: formal_multiplicity(slot.variadic),
                        name: parameter_name,
                        passing_mode,
                    },
                )?;
                ordinal = ordinal.checked_add(1).ok_or_else(|| {
                    CSharpLoweringError::Invalid("too many formal parameters".into())
                })?;
                value
            };
            let declared_type = (!slot.receiver)
                .then(|| brokk_bifrost_csharp::declarations::csharp_parameter_type_node(node))
                .flatten();
            let type_identity = declared_type
                .and_then(|type_node| declared_type_spelling(type_node, self.prepared.source()));
            let resolved_type = declared_type
                .and_then(|type_node| self.type_index.resolve(type_node, self.prepared.source()));
            let by_reference = !slot.receiver
                && ["ref", "out", "in"].iter().any(|modifier| {
                    has_direct_token(node, modifier)
                        || has_modifier(self.prepared.source(), node, modifier)
                });
            for name in slot.names {
                if by_reference {
                    self.by_reference_parameters
                        .insert(name.clone().into_boxed_str());
                }
                if let Some(type_identity) = &type_identity {
                    self.parameter_types
                        .insert(name.clone().into_boxed_str(), type_identity.clone());
                }
                if let Some(resolved_type) = resolved_type {
                    self.parameter_resolved_types
                        .insert(name.clone().into_boxed_str(), resolved_type);
                }
                self.parameters.insert(name.into_boxed_str(), value);
            }
        }

        if self.receiver.is_none()
            && !properties.is_static
            && matches!(
                procedure_kind,
                ProcedureKind::Method
                    | ProcedureKind::Constructor
                    | ProcedureKind::Initializer
                    | ProcedureKind::Accessor
            )
        {
            let metadata = self.session.add_value_mapping(builder, callable)?;
            self.receiver = Some(self.session.add_value_with_metadata(
                builder,
                metadata,
                SemanticValueKind::Receiver {
                    dispatch: true,
                    mode: Default::default(),
                },
            )?);
        }
        if let Some(receiver) = self.receiver {
            self.parameters.insert("this".into(), receiver);
            self.parameters.insert("base".into(), receiver);
        }
        Ok(())
    }

    fn emit_local_bindings(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        body: Node<'tree>,
    ) -> Result<(), CSharpLoweringError> {
        try_walk_named_tree_preorder_with_parent(body, true, |node, parent| {
            if self.session.cancellation().is_cancelled() {
                return Err(CSharpLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            if is_csharp_nested_execution_boundary(node) {
                return Ok(WalkControl::SkipChildren);
            }
            // Foreach bindings are inventoried at the statement. Deconstruction
            // remains unsupported, including its declaration-expression leaves.
            if parent.get().is_some_and(|parent| {
                parent.kind() == "foreach_statement"
                    && parent.child_by_field_name("left") == Some(node)
            }) {
                return Ok(WalkControl::SkipChildren);
            }
            // One extractor defines both this inventory and closure publication.
            let names = csharp_local_binding_names(node, self.prepared.source());
            let mut bindings = Vec::new();
            if !names.is_empty() && node.kind() != "foreach_statement" {
                let declared_type = if node.kind() == "variable_declarator" {
                    parent
                        .get()
                        .and_then(|parent| parent.child_by_field_name("type"))
                } else {
                    node.child_by_field_name("type")
                };
                let tuple_sources = named_children(node)
                    .into_iter()
                    .find(|child| child.kind() == "tuple_pattern")
                    .and_then(|pattern| {
                        csharp_tuple_leaf_pairs(pattern, variable_declarator_initializer(node)?)
                    })
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(name, source)| (name.id(), source))
                    .collect::<HashMap<_, _>>();
                for name in names.iter().copied() {
                    let initializer = match node.kind() {
                        "variable_declarator" if node.child_by_field_name("name") == Some(name) => {
                            variable_declarator_initializer(node)
                        }
                        "variable_declarator" => tuple_sources.get(&name.id()).copied(),
                        "declaration_expression" => {
                            brokk_bifrost_core::analyzer::tree_walk::find_ancestor(
                                node,
                                |ancestor| ancestor.kind() == "assignment_expression",
                            )
                            .and_then(|assignment| {
                                csharp_tuple_leaf_pairs(
                                    assignment.child_by_field_name("left")?,
                                    assignment.child_by_field_name("right")?,
                                )
                            })
                            .and_then(|leaves| {
                                leaves.into_iter().find(|(target, _)| *target == node)
                            })
                            .map(|(_, source)| source)
                        }
                        "declaration_pattern"
                        | "var_pattern"
                        | "recursive_pattern"
                        | "list_pattern" => csharp_pattern_input(node),
                        _ => None,
                    };
                    bindings.push((name, node, declared_type, initializer));
                }
            }
            for (name, owner, declared_type, initializer) in bindings {
                let Some(text) = node_text(self.prepared.source(), name) else {
                    continue;
                };
                let Some((visible_from, scope_start, scope_end)) =
                    csharp_local_binding_range(owner)
                else {
                    continue;
                };
                let metadata = self.session.add_value_mapping(builder, name)?;
                let value = self.session.add_value_with_metadata(
                    builder,
                    metadata,
                    SemanticValueKind::Local,
                )?;
                let type_identity = declared_type.and_then(|type_node| {
                    declared_type_spelling(type_node, self.prepared.source())
                });
                let resolved_type = declared_type.and_then(|type_node| {
                    self.type_index.resolve(type_node, self.prepared.source())
                });
                // A `var` local has no declared type node at all; it takes the
                // type of the value it is initialized with, which is resolved
                // once every binding in the body exists.
                if (declared_type.is_some_and(|type_node| type_node.kind() == "implicit_type")
                    || (declared_type.is_none() && csharp_pattern_input(node).is_some()))
                    && let Some(initializer) = initializer
                {
                    self.implicit_locals.push(ImplicitLocalBinding {
                        name: text.into(),
                        declaration_start: name.start_byte(),
                        initializer,
                    });
                }
                self.locals
                    .entry(text.into())
                    .or_default()
                    .push(LocalBinding {
                        declaration_start: name.start_byte(),
                        visible_from,
                        scope_start,
                        scope_end,
                        value,
                        type_identity,
                        resolved_type,
                    });
            }
            if node.kind() == "foreach_statement"
                && node
                    .child_by_field_name("left")
                    .is_some_and(|left| left.kind() == "identifier")
                // Without a type the name is a deconstruction target, which
                // only recovery leaves bare.
                && let Some(declared_type) = node.child_by_field_name("type")
                && let Some(binding) = names.first().copied()
                && let Some(name) = node_text(self.prepared.source(), binding)
            {
                let (visible_from, scope_start, scope_end) =
                    csharp_local_binding_range(node).expect("foreach introduces its binding scope");
                let metadata = self.session.add_value_mapping(builder, binding)?;
                let value = self.session.add_value_with_metadata(
                    builder,
                    metadata,
                    SemanticValueKind::Local,
                )?;
                let (type_identity, resolved_type) = if declared_type.kind() == "implicit_type" {
                    self.implicit_foreach_locals.push(ImplicitLocalBinding {
                        name: name.into(),
                        declaration_start: binding.start_byte(),
                        initializer: node
                            .child_by_field_name("right")
                            .expect("foreach collection field"),
                    });
                    (None, None)
                } else {
                    (
                        declared_type_spelling(declared_type, self.prepared.source()),
                        self.type_node_identity(declared_type),
                    )
                };
                self.locals
                    .entry(name.into())
                    .or_default()
                    .push(LocalBinding {
                        declaration_start: binding.start_byte(),
                        visible_from,
                        scope_start,
                        scope_end,
                        value,
                        type_identity,
                        resolved_type,
                    });
            }
            Ok(WalkControl::Continue)
        })
    }

    fn local_at(&self, name: &str, byte: usize) -> Option<ValueId> {
        self.local_binding_at(name, byte)
            .map(|binding| binding.value)
    }

    fn assignment_binding(
        &self,
        name: &str,
        start_byte: usize,
    ) -> Option<(ValueId, ValueFlowKind)> {
        match self.local_at(name, start_byte) {
            Some(local) => Some((local, ValueFlowKind::Local)),
            None if !self.by_reference_parameters.contains(name) => {
                Some((*self.parameters.get(name)?, ValueFlowKind::Parameter))
            }
            None => None,
        }
    }

    fn binding_type_at(&self, name: &str, byte: usize) -> Option<&str> {
        self.local_binding_at(name, byte)
            .and_then(|binding| binding.type_identity.as_deref())
            .or_else(|| self.parameter_types.get(name).map(Box::as_ref))
    }

    /// Fill in the type of every `var` local from the value it is given.
    ///
    /// Preorder collection means an earlier declaration is resolved before a
    /// later one that reads it, so a chain of `var` locals resolves in one
    /// bounded pass rather than by recursion.
    fn resolve_implicit_local_types(&mut self) {
        // A binding change can alter earlier invocation answers, so each change
        // drops the cache. Replacing the map (rather than `clear`, which keeps and
        // rescans the largest capacity) keeps a reset proportional to the entries
        // the next initializer adds.
        self.expression_types.take();
        for pending in std::mem::take(&mut self.implicit_locals) {
            let Some(resolved) = self.expression_type_identity(pending.initializer) else {
                continue;
            };
            let spelling = self.type_index.inferred_spelling(resolved);
            if let Some(binding) = self.locals.get_mut(&pending.name).and_then(|bindings| {
                bindings
                    .iter_mut()
                    .find(|binding| binding.declaration_start == pending.declaration_start)
            }) {
                binding.type_identity = spelling;
                binding.resolved_type = Some(resolved);
                self.expression_types.take();
            }
        }
        for pending in std::mem::take(&mut self.implicit_foreach_locals) {
            let Some(resolved) = self.foreach_element_type_identity(pending.initializer) else {
                continue;
            };
            let spelling = self.type_index.inferred_spelling(resolved);
            if let Some(binding) = self.locals.get_mut(&pending.name).and_then(|bindings| {
                bindings
                    .iter_mut()
                    .find(|binding| binding.declaration_start == pending.declaration_start)
            }) {
                binding.type_identity = spelling;
                binding.resolved_type = Some(resolved);
                self.expression_types.take();
            }
        }
    }

    fn foreach_element_type_identity(&self, iterable: Node<'tree>) -> Option<CSharpTypeIdentity> {
        match self.expression_type_identity(iterable)? {
            CSharpTypeIdentity::Array { element, .. } => {
                Some(self.type_index.array_elements.borrow().keys[element])
            }
            CSharpTypeIdentity::Predefined(CSharpPredefinedType::String) => {
                Some(CSharpTypeIdentity::Predefined(CSharpPredefinedType::Char))
            }
            _ => None,
        }
    }

    /// The exact type a named binding holds, when this file resolved it.
    ///
    /// A local shadowing a parameter answers for the local even when the local
    /// itself has no resolved type: the parameter is not what the name means
    /// at that byte.
    fn binding_resolved_type(&self, name: &str, byte: usize) -> Option<CSharpTypeIdentity> {
        match self.local_binding_at(name, byte) {
            Some(binding) => binding.resolved_type,
            None => self.parameter_resolved_types.get(name).copied(),
        }
    }

    /// Follow declared member types from an exact lexical binding. The
    /// explicit stack keeps deeply nested member expressions stack-safe.
    fn expression_type_identity(&self, node: Node<'tree>) -> Option<CSharpTypeIdentity> {
        self.expression_type_identity_and_non_null(node).0
    }

    fn expression_type_identity_and_non_null(
        &self,
        node: Node<'tree>,
    ) -> (Option<CSharpTypeIdentity>, bool) {
        self.try_expression_type_identity_and_non_null(node)
            .unwrap_or((None, false))
    }

    fn try_expression_type_identity_and_non_null(
        &self,
        node: Node<'tree>,
    ) -> Option<(Option<CSharpTypeIdentity>, bool)> {
        enum Task<'tree, 'callable> {
            Evaluate(Node<'tree>),
            Member(Node<'tree>),
            ArrayElement,
            Binary(Node<'tree>),
            Conditional(Node<'tree>),
            Invocation(
                Node<'tree>,
                &'callable CSharpStaticCallable,
                Vec<CSharpTypeIdentity>,
            ),
        }
        let mut tasks = vec![Task::Evaluate(node)];
        let mut values: Vec<(Option<CSharpTypeIdentity>, bool)> = Vec::new();
        while let Some(task) = tasks.pop() {
            match task {
                Task::Invocation(node, callable, identities) => {
                    let start = values.len() - identities.len();
                    let matches = values
                        .drain(start..)
                        .zip(identities)
                        .all(|(actual, expected)| actual.0 == Some(expected));
                    let result = if matches { callable.return_type } else { None };
                    self.expression_types
                        .borrow_mut()
                        .insert(node.id(), (result, false));
                    values.push((result, false));
                }
                Task::Member(name) => {
                    let owner = values.pop().expect("member operand was evaluated").0;
                    values.push((
                        owner.and_then(|owner| {
                            let name = nonempty_node_text(self.prepared.source(), name)?;
                            self.type_index.member(owner, name)?.type_identity
                        }),
                        false,
                    ));
                }
                Task::ArrayElement => {
                    let array = values.pop().expect("array operand was evaluated").0;
                    values.push((
                        match array {
                            Some(CSharpTypeIdentity::Array { element, rank: 1 }) => {
                                Some(self.type_index.array_elements.borrow().keys[element])
                            }
                            _ => None,
                        },
                        false,
                    ));
                }
                Task::Binary(binary) => {
                    let right = values.pop().expect("right operand was evaluated");
                    let left = values.pop().expect("left operand was evaluated");
                    if binary_operator(binary) == Some("??") {
                        let decision = self.coalescing_decision(
                            binary.child_by_field_name("left")?,
                            binary.child_by_field_name("right")?,
                            left,
                            right,
                        );
                        let result = (decision.result_type, decision.result_non_null);
                        self.expression_types
                            .borrow_mut()
                            .insert(binary.id(), result);
                        values.push(result);
                        continue;
                    }
                    let (left, right) = (left.0, right.0);
                    let identity = (|| {
                        let operator = binary.child_by_field_name("operator")?.kind();
                        // Comparison and conditional logical operators return bool,
                        // including overloaded comparisons; no numeric type is guessed.
                        if matches!(
                            operator,
                            "==" | "!=" | "<" | ">" | "<=" | ">=" | "&&" | "||"
                        ) {
                            return Some(CSharpTypeIdentity::Predefined(
                                CSharpPredefinedType::Bool,
                            ));
                        }
                        let string = CSharpTypeIdentity::Predefined(CSharpPredefinedType::String);
                        if operator == "+"
                            && ((left == Some(string)
                                && self.string_concatenation_operand_identity(right))
                                || (right == Some(string)
                                    && self.string_concatenation_operand_identity(left)))
                        {
                            return Some(string);
                        }
                        let (
                            CSharpTypeIdentity::Predefined(left),
                            CSharpTypeIdentity::Predefined(right),
                        ) = (left?, right?)
                        else {
                            return None;
                        };
                        let result = binary_numeric_type(operator, left, right)?;
                        Some(CSharpTypeIdentity::Predefined(result))
                    })();
                    self.expression_types
                        .borrow_mut()
                        .insert(binary.id(), (identity, false));
                    values.push((identity, false));
                }
                Task::Conditional(conditional) => {
                    let alternative = values.pop().expect("alternative was evaluated");
                    let consequence = values.pop().expect("consequence was evaluated");
                    let result = self.conditional_type(
                        conditional.child_by_field_name("consequence")?,
                        conditional.child_by_field_name("alternative")?,
                        consequence,
                        alternative,
                    );
                    self.expression_types
                        .borrow_mut()
                        .insert(conditional.id(), result);
                    values.push(result);
                }
                Task::Evaluate(current) => match current.kind() {
                    "parenthesized_expression" | "checked_expression" => {
                        tasks.push(Task::Evaluate(first_runtime_named_child(current)?));
                    }
                    "member_access_expression" => {
                        let name = current.child_by_field_name("name")?;
                        if name.kind() != "identifier" {
                            return None;
                        }
                        tasks.push(Task::Member(name));
                        tasks.push(Task::Evaluate(current.child_by_field_name("expression")?));
                    }
                    "element_access_expression" => {
                        tasks.push(Task::ArrayElement);
                        tasks.push(Task::Evaluate(current.child_by_field_name("expression")?));
                    }
                    "invocation_expression" => {
                        let cached = self.expression_types.borrow().get(&current.id()).copied();
                        if let Some(result) = cached {
                            values.push(result);
                        } else if let Some((callable, arguments)) = self.static_call_shape(current)
                        {
                            let (nodes, identities): (Vec<_>, Vec<_>) =
                                arguments.into_iter().unzip();
                            tasks.push(Task::Invocation(current, callable, identities));
                            for argument in nodes.into_iter().rev() {
                                tasks.push(Task::Evaluate(argument));
                            }
                        } else {
                            self.expression_types
                                .borrow_mut()
                                .insert(current.id(), (None, false));
                            values.push((None, false));
                        }
                    }
                    "binary_expression" => {
                        let cached = self.expression_types.borrow().get(&current.id()).copied();
                        if let Some(result) = cached {
                            values.push(result);
                        } else {
                            tasks.push(Task::Binary(current));
                            tasks.push(Task::Evaluate(current.child_by_field_name("right")?));
                            tasks.push(Task::Evaluate(current.child_by_field_name("left")?));
                        }
                    }
                    "conditional_expression" => {
                        let cached = self.expression_types.borrow().get(&current.id()).copied();
                        if let Some(result) = cached {
                            values.push(result);
                        } else {
                            tasks.push(Task::Conditional(current));
                            tasks.push(Task::Evaluate(current.child_by_field_name("alternative")?));
                            tasks.push(Task::Evaluate(current.child_by_field_name("consequence")?));
                        }
                    }
                    _ => {
                        let identity = (|| match current.kind() {
                            "integer_literal" | "real_literal" => {
                                csharp_numeric_literal_type(self.prepared.source(), current)
                                    .map(CSharpTypeIdentity::Predefined)
                            }
                            "boolean_literal" => {
                                Some(CSharpTypeIdentity::Predefined(CSharpPredefinedType::Bool))
                            }
                            "character_literal" => {
                                Some(CSharpTypeIdentity::Predefined(CSharpPredefinedType::Char))
                            }
                            "string_literal" | "verbatim_string_literal" | "raw_string_literal" => {
                                // In brokk-tree-sitter-c-sharp 0.23.8 the plain
                                // literal has a string_literal_encoding child,
                                // while verbatim/raw suffixes are anonymous
                                // tokens. All three selected nodes include u8.
                                let literal = node_text(self.prepared.source(), current)?;
                                (!literal.ends_with("u8") && !literal.ends_with("U8")).then_some(
                                    CSharpTypeIdentity::Predefined(CSharpPredefinedType::String),
                                )
                            }
                            "default_expression" if self.default_value_kind(current).is_some() => {
                                self.literal_type_node(current)
                                    .and_then(|ty| self.type_node_identity(ty))
                            }
                            "cast_expression"
                            | "object_creation_expression"
                            | "array_creation_expression" => {
                                self.type_node_identity(current.child_by_field_name("type")?)
                            }
                            "collection_expression" => self.collection_target_type(current),
                            "identifier" => {
                                let name = node_text(self.prepared.source(), current)?;
                                if self.implicit_member(current).is_none() {
                                    self.binding_resolved_type(name, current.start_byte())
                                } else {
                                    let owner = enclosing_type_node(current).and_then(|owner| {
                                        self.type_index.declared_at(owner.start_byte())
                                    })?;
                                    self.type_index.member(owner, name)?.type_identity
                                }
                            }
                            "this" => enclosing_type_node(current)
                                .and_then(|owner| self.type_index.declared_at(owner.start_byte())),
                            _ => None,
                        })();
                        values.push((identity, false));
                    }
                },
            }
        }
        Some(values.pop().expect("expression was evaluated"))
    }

    fn coalescing_nullness(
        &self,
        node: Node<'tree>,
        value: (Option<CSharpTypeIdentity>, bool),
    ) -> CoalescingNullness {
        let node = unwrap_transparent_value(node);
        if node.kind() == "null_literal" {
            return CoalescingNullness::UntypedNullLiteral;
        }
        if node.kind() == "default_expression"
            && self.default_value_kind(node) == Some(SemanticValueKind::Null)
        {
            return CoalescingNullness::TypedKnownNull;
        }
        if (is_string_literal_kind(node.kind())
            && value.0 == Some(CSharpTypeIdentity::Predefined(CSharpPredefinedType::String)))
            || node.kind() == "array_creation_expression"
            || (node.kind() == "object_creation_expression"
                && value.0.is_some_and(CSharpTypeIdentity::is_reference_type))
            || value.1
        {
            return CoalescingNullness::KnownNonNull;
        }
        CoalescingNullness::Unknown
    }

    /// The type of `c ? a : b` when neither arm needs a conversion to reach it,
    /// and whether the result is known non-null: both arms have one type, or
    /// one arm is `null` or a `throw` and the other has a type that admits it.
    /// Any other pair converts an arm, or takes its type from the context.
    fn conditional_type(
        &self,
        consequence: Node<'tree>,
        alternative: Node<'tree>,
        consequence_value: (Option<CSharpTypeIdentity>, bool),
        alternative_value: (Option<CSharpTypeIdentity>, bool),
    ) -> (Option<CSharpTypeIdentity>, bool) {
        use CoalescingNullness::{KnownNonNull, UntypedNullLiteral};
        let throws = |arm| unwrap_transparent_value(arm).kind() == "throw_expression";
        let consequence_nullness = self.coalescing_nullness(consequence, consequence_value);
        let alternative_nullness = self.coalescing_nullness(alternative, alternative_value);
        let identity = match (consequence_value.0, alternative_value.0) {
            (Some(left), Some(right)) if left == right => Some(left),
            (Some(ty), None) if throws(alternative) => Some(ty),
            (None, Some(ty)) if throws(consequence) => Some(ty),
            (Some(ty), None) if alternative_nullness == UntypedNullLiteral => {
                ty.is_reference_type().then_some(ty)
            }
            (None, Some(ty)) if consequence_nullness == UntypedNullLiteral => {
                ty.is_reference_type().then_some(ty)
            }
            _ => None,
        };
        let non_null = (throws(consequence) || consequence_nullness == KnownNonNull)
            && (throws(alternative) || alternative_nullness == KnownNonNull);
        (identity, identity.is_some() && non_null)
    }

    fn coalescing_decision(
        &self,
        left: Node<'tree>,
        right: Node<'tree>,
        left_value: (Option<CSharpTypeIdentity>, bool),
        right_value: (Option<CSharpTypeIdentity>, bool),
    ) -> CSharpCoalescingDecision {
        use CoalescingNullness::*;
        let left_nullness = self.coalescing_nullness(left, left_value);
        let right_nullness = self.coalescing_nullness(right, right_value);
        let left_possible = !matches!(left_nullness, UntypedNullLiteral | TypedKnownNull);
        let right_possible = left_nullness != KnownNonNull;
        let right_is_throw = unwrap_transparent_value(right).kind() == "throw_expression";
        let (result_type, left_arm, right_arm) = if right_is_throw {
            let left_arm = left_possible.then_some(
                if left_value
                    .0
                    .is_some_and(CSharpTypeIdentity::is_reference_type)
                {
                    CoalescingArm::Identity
                } else {
                    CoalescingArm::UnmodeledValue
                },
            );
            (
                left_value
                    .0
                    .filter(|l| left_possible && l.is_reference_type()),
                left_arm,
                right_possible.then_some(CoalescingArm::Abrupt),
            )
        } else {
            match (left_value.0, right_value.0) {
                (Some(l), Some(r)) if l == r && l.is_reference_type() => (
                    Some(l),
                    left_possible.then_some(CoalescingArm::Identity),
                    right_possible.then_some(CoalescingArm::Identity),
                ),
                (_, Some(r)) if left_nullness == UntypedNullLiteral && r.is_reference_type() => (
                    Some(r),
                    None,
                    right_possible.then_some(CoalescingArm::Identity),
                ),
                (Some(l), _) if right_nullness == UntypedNullLiteral && l.is_reference_type() => (
                    Some(l),
                    left_possible.then_some(CoalescingArm::Identity),
                    right_possible.then_some(CoalescingArm::Identity),
                ),
                _ => (
                    None,
                    left_possible.then_some(CoalescingArm::UnknownConversion),
                    right_possible.then_some(CoalescingArm::UnknownConversion),
                ),
            }
        };
        let left_non_null = matches!(
            left_arm,
            None | Some(CoalescingArm::Identity | CoalescingArm::UnmodeledValue)
        );
        let right_non_null = match right_arm {
            None | Some(CoalescingArm::Abrupt) => true,
            Some(CoalescingArm::Identity) => right_nullness == KnownNonNull,
            Some(CoalescingArm::UnmodeledValue | CoalescingArm::UnknownConversion) => false,
        };
        CSharpCoalescingDecision {
            result_type,
            result_non_null: left_non_null && right_non_null,
            left: left_arm,
            right: right_arm,
        }
    }

    fn range_endpoint_conversion(&self, node: Node<'tree>) -> RangeEndpointConversion {
        use CSharpPredefinedType::*;
        let inner = unwrap_transparent_value(node);
        if inner.kind() == "prefix_unary_expression"
            && unary_operator(inner).is_some_and(|op| op.kind() == "^")
        {
            return RangeEndpointConversion::InfallibleBuiltin;
        }
        let identity = self.expression_type_identity(node);
        match identity {
            Some(CSharpTypeIdentity::Predefined(Byte | UShort | Char)) => {
                RangeEndpointConversion::InfallibleBuiltin
            }
            Some(CSharpTypeIdentity::Predefined(Int)) if inner.kind() == "integer_literal" => {
                RangeEndpointConversion::InfallibleBuiltin
            }
            Some(CSharpTypeIdentity::Predefined(SByte | Short | Int))
                if inner.kind() == "default_expression"
                    && self.default_value_kind(inner)
                        == Some(SemanticValueKind::UnsignedInteger(0)) =>
            {
                RangeEndpointConversion::InfallibleBuiltin
            }
            Some(CSharpTypeIdentity::Predefined(SByte | Short | Int)) => {
                RangeEndpointConversion::FallibleBuiltin
            }
            _ => RangeEndpointConversion::UnknownConversion,
        }
    }

    fn add_aggregate_result_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        terminal: ProgramPointId,
        result: ValueId,
        next: EdgeTarget,
    ) -> Result<(), CSharpLoweringError> {
        self.session.add_gap_with_impacts_and_discharge(
            builder,
            terminal,
            SemanticGapSubject::Value(result),
            SemanticCapability::Values,
            SemanticGapImpacts::NONE,
            SemanticGapKind::Unsupported,
            SemanticGapDischarge::DataDependency,
            "C# aggregate construction is not yet modeled",
        )?;
        self.session.add_target_edge(builder, terminal, next)?;
        Ok(())
    }

    fn access_member_declaration(
        &self,
        base: Node<'tree>,
        name: &str,
        access: Node<'tree>,
    ) -> Option<MemberDeclaration> {
        self.expression_type_identity(base)
            .and_then(|owner| self.instance_member_declaration(owner, name))
            .or_else(|| {
                self.access_owner_type(base)
                    .and_then(|owner| self.member_declaration_for(&owner, name, access))
            })
    }

    /// The instance slot `name` that the type identity `owner` declares, as a
    /// member declaration. The identity already settled which type the
    /// occurrence names, however it was spelled.
    fn instance_member_declaration(
        &self,
        owner: CSharpTypeIdentity,
        name: &str,
    ) -> Option<MemberDeclaration> {
        let member = self.type_index.member(owner, name)?;
        Some(MemberDeclaration {
            anchor: member.anchor,
            is_static: false,
            type_spelling: member.type_spelling.clone(),
        })
    }

    fn type_node_identity(&self, node: Node<'tree>) -> Option<CSharpTypeIdentity> {
        self.type_index.resolve(node, self.prepared.source())
    }

    /// The carry every C# conversion context shares.
    ///
    /// An exact same-type carry copies a known value type, aliases a known
    /// reference type, or retains dependence without an identity claim when
    /// this file cannot classify the type. A value type to `object` boxes.
    /// A reference type to `object` remains open: the target's erased type is
    /// not enough evidence to relabel the source identity (#4379).
    fn language_carry(
        &self,
        source: CSharpTypeIdentity,
        destination: CSharpTypeIdentity,
    ) -> Option<CSharpValueCarry> {
        if source == destination {
            if matches!(destination, CSharpTypeIdentity::Unresolved(_)) {
                return Some(CSharpValueCarry::SameTypeUnknown);
            }
            return Some(
                destination
                    .same_type_copy()
                    .map_or(CSharpValueCarry::Alias, CSharpValueCarry::Transfer),
            );
        }
        if destination == CSharpTypeIdentity::Predefined(CSharpPredefinedType::Object)
            && source.is_value_type()
        {
            return Some(CSharpValueCarry::Transfer(TransferKind::Boxing));
        }
        None
    }

    /// The carry an assignment, initialization, or return performs, where C#
    /// admits only an implicit conversion.
    fn assignment_carry(
        &self,
        source: CSharpTypeIdentity,
        destination: CSharpTypeIdentity,
    ) -> Option<CSharpValueCarry> {
        if let Some(carry) = self.language_carry(source, destination) {
            return Some(carry);
        }
        if let (CSharpTypeIdentity::Predefined(source), CSharpTypeIdentity::Predefined(destination)) =
            (source, destination)
            && let Some(preservation) = source.implicit_numeric_conversion(destination)
        {
            return Some(CSharpValueCarry::Transfer(TransferKind::Conversion {
                preservation,
            }));
        }
        self.conversion_operator(source, destination)
            .filter(|operator| operator.implicit)
            .map(CSharpValueCarry::UserDefined)
    }

    /// The carry a cast performs, where C# admits the explicit conversions as
    /// well.
    fn cast_carry(
        &self,
        source: CSharpTypeIdentity,
        destination: CSharpTypeIdentity,
    ) -> Option<CSharpValueCarry> {
        if let Some(carry) = self.language_carry(source, destination) {
            return Some(carry);
        }
        if source == CSharpTypeIdentity::Predefined(CSharpPredefinedType::Object)
            && !matches!(destination, CSharpTypeIdentity::Unresolved(_))
        {
            // Unboxing extracts the contained value into its own storage; a
            // reference cast keeps naming the same object. Neither can run
            // user code, because conversions from `object` are reserved.
            return Some(if destination.is_value_type() {
                CSharpValueCarry::Transfer(TransferKind::Unboxing)
            } else {
                CSharpValueCarry::Alias
            });
        }
        if let (CSharpTypeIdentity::Predefined(source), CSharpTypeIdentity::Predefined(destination)) =
            (source, destination)
            && let Some(preservation) = source.cast_numeric_conversion(destination)
        {
            return Some(CSharpValueCarry::Transfer(TransferKind::Conversion {
                preservation,
            }));
        }
        self.conversion_operator(source, destination)
            .map(CSharpValueCarry::UserDefined)
    }

    /// The single user-defined operator this file selects for a pair, if any.
    /// A pair more than one declaration claims selects none.
    fn conversion_operator(
        &self,
        source: CSharpTypeIdentity,
        destination: CSharpTypeIdentity,
    ) -> Option<CSharpConversionOperator> {
        self.conversion_operators
            .get(&(source, destination))
            .copied()
            .flatten()
    }

    /// The carry a `return` performs into the callable's declared return type,
    /// with that type, so an aggregate copy can carry its contents.
    fn return_carry(&self, value: Node<'tree>) -> Option<(CSharpValueCarry, CSharpTypeIdentity)> {
        let destination = self.type_node_identity(self.return_type?)?;
        let source = self.expression_type_identity(value)?;
        self.assignment_carry(source, destination)
            .map(|carry| (carry, destination))
    }

    /// Publish one assignment and the edge that says what the destination now
    /// holds.
    ///
    /// A transfer edge is the adjacent identity-separating marker the shared
    /// contract requires, so an access-path or heap walk stops there instead
    /// of mistaking the destination for the source's storage.
    fn emit_assignment_flow(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        kind: ValueFlowKind,
        source: ValueId,
        target: ValueId,
    ) -> Result<(), CSharpLoweringError> {
        self.session
            .append_assignment_value_flow(builder, point, kind, source, target)
    }

    /// Publish the exact user-defined operator a conversion selects as the
    /// call it is, and return the point its normal completion reaches.
    ///
    /// The operator is ordinary user code: whether its result depends on its
    /// operand is a property of its body, not of its signature. Publishing the
    /// exact call lets that body answer, and lets a conversion that drops the
    /// operand stay disconnected instead of inheriting a transfer edge it did
    /// not earn.
    #[allow(clippy::too_many_arguments)]
    fn emit_user_defined_conversion(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        node: Node<'tree>,
        scope: ScopeFrameId,
        operator: CSharpConversionOperator,
        source: ValueId,
        target: ValueId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<ProgramPointId, CSharpLoweringError> {
        self.emit_conversion_call(
            builder,
            point,
            node,
            scope,
            CallableTargetResolution::Proven(CallableTarget::Local(operator.procedure)),
            source,
            target,
            stack,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_unknown_conversion(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        node: Node<'tree>,
        scope: ScopeFrameId,
        source: ValueId,
        target: ValueId,
        alias: ValueFlowKind,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(ProgramPointId, ValueId), CSharpLoweringError> {
        let converted = self
            .session
            .add_node_value(builder, node, SemanticValueKind::Temporary)?;
        let normal = self.emit_conversion_call(
            builder,
            point,
            node,
            scope,
            CallableTargetResolution::Unknown,
            source,
            converted,
            stack,
        )?;
        self.emit_assignment_flow(builder, normal, alias, converted, target)?;
        Ok((normal, converted))
    }

    /// Decide a conversion and publish only its conversion effects. The caller
    /// owns the destination assignment or memory store.
    #[allow(clippy::too_many_arguments)]
    fn decide_implicit_conversion(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        operand: Node<'tree>,
        call_node: Node<'tree>,
        scope: ScopeFrameId,
        source: ValueId,
        target: ValueId,
        destination: Option<CSharpTypeIdentity>,
        declared: Option<&str>,
        preservation: Option<bool>,
        unknown_target: Option<ValueId>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<ImplicitConversionResult, CSharpLoweringError> {
        let source_type = self.expression_type_identity(operand);
        let carry = destination
            .zip(source_type)
            .and_then(|(destination, source)| self.assignment_carry(source, destination));
        match carry {
            Some(CSharpValueCarry::UserDefined(operator)) => {
                let normal = self.emit_user_defined_conversion(
                    builder, point, operand, scope, operator, source, target, stack,
                )?;
                Ok((
                    normal,
                    Some((point, source)),
                    ImplicitConversionDecision::UserDefined,
                ))
            }
            Some(carry) => Ok((
                point,
                Some((point, source)),
                ImplicitConversionDecision::Carry(
                    carry,
                    (
                        source_type.expect("carry source is resolved"),
                        destination.expect("carry destination is resolved"),
                    ),
                ),
            )),
            None if preservation
                .unwrap_or_else(|| self.identity_is_preserved(declared, operand)) =>
            {
                Ok((
                    point,
                    Some((point, source)),
                    ImplicitConversionDecision::Preserved,
                ))
            }
            // A local declared with a named type and initialized from a value
            // this file cannot type (`string tool = Request.ReadInput();`)
            // runs no user code exactly when the value already has the declared
            // type. Only the workspace resolver can tell, so the value keeps its
            // identity here and the conversion stays an obligation the
            // language's query-time proof discharges (#8299). Undischarged, it
            // leaves the value and any code a conversion could run open.
            None if super::residual_conversion::residual_declarator_type(operand).is_some() => {
                self.session.add_gap_with_impacts_and_discharge(
                    builder,
                    point,
                    SemanticGapSubject::Value(target),
                    SemanticCapability::Values,
                    SemanticGapImpacts::DEFERRED_EFFECTS,
                    SemanticGapKind::Unknown,
                    SemanticGapDischarge::ResidualConversion,
                    "C# implicit conversion of the initializer to the declared local type is not proven to be an identity",
                )?;
                Ok((
                    point,
                    Some((point, source)),
                    ImplicitConversionDecision::Preserved,
                ))
            }
            None if operand.kind() == "ref_expression" => {
                self.session.record_gap(
                    builder,
                    point,
                    SemanticGapSubject::Value(target),
                    SemanticCapability::Values,
                    SemanticGapKind::Unknown,
                    "C# ref binding alias identity is not yet lowered",
                )?;
                Ok((point, None, ImplicitConversionDecision::Ref))
            }
            None => {
                let converted = match unknown_target {
                    Some(target) => target,
                    None => self.session.add_node_value(
                        builder,
                        call_node,
                        SemanticValueKind::Temporary,
                    )?,
                };
                let normal = self.emit_conversion_call(
                    builder,
                    point,
                    call_node,
                    scope,
                    CallableTargetResolution::Unknown,
                    source,
                    converted,
                    stack,
                )?;
                Ok((
                    normal,
                    Some((normal, converted)),
                    ImplicitConversionDecision::Unknown,
                ))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_implicit_conversion(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        source: ValueId,
        converted: Option<(ProgramPointId, ValueId)>,
        target: ValueId,
        decision: ImplicitConversionDecision,
        alias: ValueFlowKind,
    ) -> Result<(), CSharpLoweringError> {
        match decision {
            ImplicitConversionDecision::Carry(carry, types) => {
                self.emit_carried_value(builder, point, carry, alias, types, source, target)?;
            }
            ImplicitConversionDecision::Preserved => {
                self.emit_assignment_flow(builder, point, alias, source, target)?;
            }
            ImplicitConversionDecision::Unknown => {
                let (normal, value) = converted.expect("unknown conversion returns a value");
                self.emit_assignment_flow(builder, normal, alias, value, target)?;
            }
            ImplicitConversionDecision::UserDefined | ImplicitConversionDecision::Ref => {}
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_conversion_call(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        node: Node<'tree>,
        scope: ScopeFrameId,
        resolution: CallableTargetResolution,
        source: ValueId,
        target: ValueId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<ProgramPointId, CSharpLoweringError> {
        self.emit_operator_call(
            builder,
            point,
            node,
            scope,
            resolution,
            None,
            vec![SemanticCallArgument::direct(
                source,
                ArgumentDomain::Positional,
            )]
            .into_boxed_slice(),
            target,
            "C# implicit conversion callee is unknown",
            "C# implicit conversion call target is unknown",
            stack,
        )
        .map(|(normal, _)| normal)
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_operator_call(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        node: Node<'tree>,
        scope: ScopeFrameId,
        resolution: CallableTargetResolution,
        receiver: Option<ValueId>,
        arguments: Box<[SemanticCallArgument]>,
        target: ValueId,
        callee_detail: &str,
        call_detail: &str,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(ProgramPointId, CallSiteId), CSharpLoweringError> {
        let normal = self.session.add_node_point(builder, node, Vec::new())?;
        let exceptional = self.session.add_node_point(builder, node, Vec::new())?;
        let callee = self
            .session
            .add_node_value(builder, node, SemanticValueKind::Callable)?;
        let thrown = self
            .session
            .add_node_value(builder, node, SemanticValueKind::Exception)?;
        let metadata = self.metadata(point)?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::CallableReference {
                result: callee,
                callable: CallableValue {
                    kind: if receiver.is_some() {
                        CallableReferenceKind::BoundMethod
                    } else {
                        CallableReferenceKind::Function
                    },
                    targets: resolution.clone(),
                    target_evidence: metadata.evidence,
                    bound_receiver: receiver,
                    environment: None,
                },
            },
        )?;
        let call_site = self.session.add_call_site(
            builder,
            CallSiteScaffold {
                point,
                callee,
                receiver,
                member_selection: None,
                arguments,
                normal_results: Box::new([]),
                result: Some(target),
                thrown: Some(thrown),
                declared_targets: resolution.clone(),
                normal_continuation: normal,
                exceptional_continuation: exceptional,
            },
        )?;
        // A proven user-defined operator records nothing here. An unresolved
        // conversion carries the standard callee and call-site pair, as every
        // other unresolved call does.
        self.session.add_callable_resolution_gaps(
            builder,
            point,
            callee,
            call_site,
            &resolution,
            callee_detail,
            call_detail,
        )?;
        self.session
            .add_target_edge(builder, point, EdgeTarget::normal(normal))?;
        self.session
            .add_target_edge(builder, point, EdgeTarget::exceptional(exceptional))?;
        self.abrupt(
            builder,
            exceptional,
            scope,
            CompletionKind::Throw,
            None,
            stack,
        )?;
        Ok((normal, call_site))
    }

    fn local_binding_at(&self, name: &str, byte: usize) -> Option<&LocalBinding> {
        brokk_bifrost_analysis::analyzer::common::visible_local_binding(
            self.locals.get(name)?,
            byte,
            |binding| (binding.visible_from, binding.scope_start, binding.scope_end),
            |_, (_, scope_start, scope_end)| scope_end - scope_start,
        )
    }

    fn local_declaration_value(&self, name: &str, declaration_start: usize) -> Option<ValueId> {
        brokk_bifrost_analysis::analyzer::common::local_value_for_declaration(
            self.locals
                .get(name)?
                .iter()
                .map(|binding| (binding.declaration_start, binding.value)),
            declaration_start,
        )
    }

    /// Recover a literal's explicit type or its structurally declared target.
    /// No invocation or inferred `var` type is guessed here.
    fn literal_type_node(&self, mut node: Node<'tree>) -> Option<Node<'tree>> {
        if let Some(ty) = node.child_by_field_name("type") {
            return Some(ty);
        }
        while let Some(parent) = node.parent() {
            match parent.kind() {
                "parenthesized_expression" => node = parent,
                "variable_declarator" if is_local_variable_declarator(parent) => {
                    return parent.parent()?.child_by_field_name("type");
                }
                "return_statement" | "arrow_expression_clause" => return self.return_type,
                // `y ??= default` takes the underlying type of a nullable `y`.
                "assignment_expression"
                    if is_simple_assignment(parent) && field_matches(parent, "right", node) =>
                {
                    let target = parent.child_by_field_name("left")?;
                    if target.kind() != "identifier" {
                        return None;
                    }
                    let name = node_text(self.prepared.source(), target)?;
                    if let Some(binding) = self.local_binding_at(name, target.start_byte()) {
                        let declaration = self
                            .prepared
                            .tree()
                            .root_node()
                            .named_descendant_for_byte_range(
                                binding.declaration_start,
                                binding.declaration_start + 1,
                            )?;
                        return declaration.parent()?.parent()?.child_by_field_name("type");
                    }
                    let mut owner = parent.parent();
                    while let Some(candidate) = owner {
                        if is_callable_kind(candidate.kind()) {
                            let parameters = candidate.child_by_field_name("parameters")?;
                            return named_children(parameters).into_iter().find_map(|parameter| {
                                let (declared, ty) = brokk_bifrost_csharp::syntax::csharp_parameter_name_and_type(parameter)?;
                                (node_text(self.prepared.source(), declared) == Some(name)).then_some(ty)
                            });
                        }
                        owner = candidate.parent();
                    }
                    return None;
                }
                "parameter" => return parent.child_by_field_name("type"),
                _ => return None,
            }
        }
        None
    }

    fn default_value_kind(&self, node: Node<'tree>) -> Option<SemanticValueKind> {
        let ty = self.literal_type_node(node)?;
        if ty.kind() == "nullable_type" {
            let underlying = ty.child_by_field_name("type")?;
            if underlying.kind() == "identifier"
                && node_text(self.prepared.source(), underlying).is_some_and(|name| {
                    type_parameter_binds(underlying, name, self.prepared.source())
                })
            {
                // An unconstrained T? can be a nullable annotation on T,
                // rather than Nullable<T>; default(T?) need not be null.
                return None;
            }
            return Some(SemanticValueKind::Null);
        }
        if ty.kind() == "array_type" {
            return Some(SemanticValueKind::Null);
        }
        // Nullable<T> is a language/runtime intrinsic. A source declaration or
        // type parameter with that name prevents claiming its intrinsic meaning.
        let segments =
            brokk_bifrost_csharp::syntax::csharp_type_node_segments(ty, self.prepared.source());
        if (matches!(segments.as_slice(), [name] if name == "Nullable`1")
            || matches!(segments.as_slice(), [namespace, name] if namespace == "System" && name == "Nullable`1"))
            && !self.type_index.declarations.contains_key("Nullable")
            && !type_parameter_binds(ty, "Nullable", self.prepared.source())
            && named_children(ty)
                .into_iter()
                .any(|child| child.kind() == "type_argument_list" || child.kind() == "generic_name")
        {
            return Some(SemanticValueKind::Null);
        }
        match self.type_node_identity(ty)? {
            CSharpTypeIdentity::Predefined(predefined) if predefined.is_value_type() => {
                Some(match predefined {
                    CSharpPredefinedType::Bool => SemanticValueKind::Boolean(false),
                    CSharpPredefinedType::Float | CSharpPredefinedType::Double => {
                        SemanticValueKind::FloatingPoint { bits: 0 }
                    }
                    CSharpPredefinedType::Decimal => SemanticValueKind::Constant,
                    _ => SemanticValueKind::UnsignedInteger(0),
                })
            }
            CSharpTypeIdentity::Declared {
                kind: CSharpDeclaredTypeKind::Enum,
                ..
            } => Some(SemanticValueKind::UnsignedInteger(0)),
            identity
                if !identity.is_value_type()
                    && !matches!(identity, CSharpTypeIdentity::Unresolved(_)) =>
            {
                Some(SemanticValueKind::Null)
            }
            _ => None,
        }
    }

    fn expression_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        kind: SemanticValueKind,
    ) -> Result<ValueId, CSharpLoweringError> {
        let kind = if node.kind() == "default_expression" {
            self.default_value_kind(node).unwrap_or(kind)
        } else {
            kind
        };
        self.session.cached_node_value(
            builder,
            &mut self.expression_values,
            node,
            kind,
            |session, builder, node| session.add_value_mapping(builder, node),
        )
    }
    fn emit_lexical_input_flow(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        point: ProgramPointId,
        target: ValueId,
    ) -> Result<(), CSharpLoweringError> {
        let Some(name) = node_text(self.prepared.source(), node) else {
            return Ok(());
        };
        let (source, kind) = if matches!(node.kind(), "this" | "base") {
            (self.receiver, ValueFlowKind::Receiver)
        } else if node.kind() == "identifier" {
            if let Some(local) = self.local_at(name, node.start_byte()) {
                (Some(local), ValueFlowKind::Local)
            } else if let Some((captured, _)) = self.captured_bindings.get(name) {
                (Some(*captured), ValueFlowKind::Local)
            } else {
                (self.parameters.get(name).copied(), ValueFlowKind::Parameter)
            }
        } else {
            (None, ValueFlowKind::Local)
        };
        if let Some(source) = source {
            self.session
                .append_value_flow_if_distinct(builder, point, kind, source, target)?;
        }
        Ok(())
    }

    fn step(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        work: Work<'tree>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        if self.session.cancellation().is_cancelled() {
            return Err(CSharpLoweringError::Cancelled(Box::default()));
        }
        match work {
            Work::Statement {
                node,
                entry,
                next,
                scope,
            } => {
                self.session.record_statement_entry(builder, node, entry)?;
                self.statement(builder, node, entry, next, scope, None, stack)
            }
            Work::Expression {
                node,
                entry,
                next,
                scope,
            } => self.expression(builder, node, entry, next, scope, stack),
            Work::Condition {
                node,
                entry,
                when_true,
                when_false,
                scope,
            } => self.condition(builder, node, entry, when_true, when_false, scope, stack),
            Work::AwaitedOperand { operand, suspend } => {
                self.awaited_operand_gap(builder, operand, suspend)
            }
        }
    }

    fn local_declaration(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        declaration: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let declared_type = declaration.child_by_field_name("type");
        if let Some(declarator) = named_children(declaration)
            .into_iter()
            .filter(|child| child.kind() == "variable_declarator")
            .find(|declarator| {
                named_children(*declarator)
                    .iter()
                    .any(|child| child.kind() == "tuple_pattern")
            })
        {
            let pattern = named_children(declarator)
                .into_iter()
                .find(|child| child.kind() == "tuple_pattern")
                .expect("deconstruction declarator has a tuple pattern");
            let initializer = variable_declarator_initializer(declarator)
                .ok_or_else(|| missing_field(declarator, "initializer"))?;
            return self.deconstructing_assignment(
                builder,
                declarator,
                pattern,
                initializer,
                entry,
                next,
                scope,
                stack,
            );
        }
        let initializers = named_children(declaration)
            .into_iter()
            .filter(|child| child.kind() == "variable_declarator")
            .filter_map(|declarator| {
                let name = declarator.child_by_field_name("name")?;
                let initializer = variable_declarator_initializer(declarator)?;
                (name.kind() == "identifier").then_some((declarator, name, initializer))
            })
            .collect::<Vec<_>>();
        if initializers.is_empty() {
            return self.session.add_target_edge(builder, entry, next);
        }

        let expression_entries = initializers
            .iter()
            .map(|(_, _, initializer)| {
                self.session
                    .add_node_point(builder, *initializer, Vec::new())
            })
            .collect::<Result<Vec<_>, _>>()?;
        let terminals = initializers
            .iter()
            .map(|(declarator, _, _)| {
                self.session
                    .add_node_point(builder, *declarator, Vec::new())
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.session
            .add_target_edge(builder, entry, EdgeTarget::normal(expression_entries[0]))?;
        for (index, (_, name, initializer)) in initializers.iter().enumerate().rev() {
            let target_name = node_text(self.prepared.source(), *name).ok_or_else(|| {
                CSharpLoweringError::Invalid("local declaration has invalid name range".into())
            })?;
            let target = self
                .local_declaration_value(target_name, name.start_byte())
                .ok_or_else(|| {
                    CSharpLoweringError::Invalid("local declaration was not preindexed".into())
                })?;
            let value = self.expression_value(
                builder,
                *initializer,
                expression_value_kind(self.prepared.source(), *initializer),
            )?;
            // A `var` local has no declared type of its own: it takes the type
            // of the value it is given, so the initializer answers for both
            // ends of the carry.
            let destination = declared_type.and_then(|declared_type| {
                if declared_type.kind() == "implicit_type" {
                    self.expression_type_identity(*initializer)
                } else {
                    self.type_node_identity(declared_type)
                }
            });
            let declared =
                declared_type.and_then(|ty| declared_type_spelling(ty, self.prepared.source()));
            let preservation = declared_type
                .filter(|ty| ty.kind() == "implicit_type")
                .map(|_| true);
            let (continuation, converted, decision) = self.decide_implicit_conversion(
                builder,
                terminals[index],
                *initializer,
                initializers[index].0,
                scope,
                value,
                target,
                destination,
                declared.as_deref(),
                preservation,
                None,
                stack,
            )?;
            self.publish_implicit_conversion(
                builder,
                terminals[index],
                value,
                converted,
                target,
                decision,
                ValueFlowKind::Local,
            )?;
            let following = expression_entries
                .get(index + 1)
                .copied()
                .map(EdgeTarget::normal)
                .unwrap_or(next);
            self.session
                .add_target_edge(builder, continuation, following)?;
            stack.push(Work::Expression {
                node: *initializer,
                entry: expression_entries[index],
                next: EdgeTarget::normal(terminals[index]),
                scope,
            });
        }
        Ok(())
    }

    /// Whether carrying `value` into a target declared as `declared` keeps the
    /// value's own identity, instead of possibly running a user-defined
    /// implicit conversion first (#2661).
    ///
    /// C# lets any type declare `implicit operator T(S)`, and such an operator
    /// is ordinary user code that returns whatever it likes -- `Service s =
    /// source;` can bind `s` to an object that the initializer never named.
    /// Connecting the two unconditionally would relabel the pre-conversion
    /// allocation as the declared type, so the connection is made only when
    /// this file proves that no conversion can intervene.
    ///
    /// `declared` is the target's declared type spelling, or `None` when this
    /// file does not know it. `None` proves nothing on its own.
    fn identity_is_preserved(&self, declared: Option<&str>, value: Node<'tree>) -> bool {
        // A bare declarator array initializer constructs its declared array.
        // A stackalloc initialized into `var` or a pointer has a built-in
        // pointer result; other destinations may run a user-defined conversion.
        if value.kind() == "initializer_expression" && array_initializer_value(value) {
            return true;
        }
        if matches!(
            value.kind(),
            "stackalloc_expression" | "implicit_stackalloc_expression"
        ) && stackalloc_builtin_destination(value)
        {
            return true;
        }
        // A var declarator infers its type without an assignment conversion.
        // #8954: this lowerer has no workspace/external visibility inputs to
        // distinguish contextual var from a visible type named var. The issue
        // covers this and the other implicit_type inference sites.
        // For literal forms, a predefined destination cannot declare a user
        // operator; for an inferred array, an array destination cannot either
        // (C# specification 10.5.2). These are source-form-specific proofs.
        if let Some(destination) = value
            .parent()
            .filter(|parent| {
                parent.kind() == "variable_declarator"
                    && variable_declarator_initializer(*parent) == Some(value)
            })
            .and_then(|declarator| declarator.parent())
            .filter(|declaration| declaration.kind() == "variable_declaration")
            .and_then(|declaration| declaration.child_by_field_name("type"))
            && (destination.kind() == "implicit_type"
                || (destination.kind() == "predefined_type"
                    && matches!(
                        value.kind(),
                        "integer_literal"
                            | "real_literal"
                            | "character_literal"
                            | "boolean_literal"
                            | "string_literal"
                            | "verbatim_string_literal"
                            | "raw_string_literal"
                            | "interpolated_string_expression"
                    ))
                || (destination.kind() == "array_type"
                    && value.kind() == "implicit_array_creation_expression"))
        {
            return true;
        }
        // Anonymous function conversion does not consider user conversion
        // operators (C# specification 10.2.15). Its delegate or expression
        // tree is constructed directly for the destination.
        if matches!(
            value.kind(),
            "lambda_expression" | "anonymous_method_expression"
        ) {
            return true;
        }
        // An anonymous type cannot be named as a conversion-operator source;
        // no class or struct can declare an operator for it (C# 10.5.2).
        if value.kind() == "anonymous_object_creation_expression" {
            return true;
        }
        if value.kind() == "null_literal" {
            // A non-nullable struct can declare a conversion from a reference
            // operand (including null); that conversion must remain a call.
            return self.default_value_kind(value) == Some(SemanticValueKind::Null)
                || declared
                    .and_then(CSharpPredefinedType::from_keyword)
                    .is_some_and(|ty| !ty.is_value_type());
        }
        if value.kind() == "default_expression"
            && self.default_value_kind(value).is_some()
            && let Some(ty) = self.literal_type_node(value)
            && declared
                .zip(declared_type_spelling(ty, self.prepared.source()))
                .is_some_and(|(declared, source)| declared == source.as_ref())
        {
            // Nullable and array types need not have an object identity in
            // this index to prove that a same-type default carries unchanged.
            return true;
        }
        // `new()` is target-typed: it constructs the declared type itself.
        if value.kind() == "implicit_object_creation_expression" {
            return true;
        }
        // A built-in operator does not prove the assignment conversion into
        // a user destination. Only a predefined destination rules out a user
        // conversion after the operation (#8953).
        if declared
            .and_then(CSharpPredefinedType::from_keyword)
            .is_some()
            && self.operation_is_builtin(value)
        {
            return true;
        }
        let source = self.prepared.source();
        let Some(declared) = declared else {
            return false;
        };
        match value.kind() {
            "object_creation_expression" | "array_creation_expression" => value
                .child_by_field_name("type")
                .and_then(|created| declared_type_spelling(created, source))
                .is_some_and(|created| created.as_ref() == declared),
            "identifier" => match self.implicit_member(value) {
                Some(member) => member.type_spelling.as_deref() == Some(declared),
                None => node_text(source, value)
                    .and_then(|name| self.binding_type_at(name, value.start_byte()))
                    .is_some_and(|bound| bound == declared),
            },
            "invocation_expression" => self
                .static_invocation_return_type(value)
                .is_some_and(|returned| returned == declared),
            _ => false,
        }
    }

    fn static_invocation_return_type(&self, invocation: Node<'tree>) -> Option<&str> {
        let key = static_invocation_key(invocation, self.prepared.source())?;
        // An unqualified callee is shadowed by a same-named local, parameter,
        // or local function holding a delegate, exactly as a receiver name is
        // shadowed by a same-named value.
        for name in [&key.owner, &key.name] {
            if self.local_at(name, invocation.start_byte()).is_some()
                || self.parameters.contains_key(name.as_ref())
                || self.callable_type_parameters.contains(name.as_ref())
            {
                return None;
            }
        }
        if receiver_name_is_lexically_shadowed(invocation, &key.owner, self.type_receiver_shadows) {
            return None;
        }
        self.static_callable_returns.get(&key)?.as_deref()
    }

    /// The return type of an invocation whose source declaration is exact.
    /// Static calls use the existing type/name key; an instance call also
    /// resolves the receiver's source-declared type, including implicit
    /// `this` and a typed local or parameter receiver.
    fn invocation_return_type(&self, invocation: Node<'tree>) -> Option<&str> {
        self.static_invocation_return_type(invocation)
            .or_else(|| self.instance_invocation_return_type(invocation))
    }

    fn instance_invocation_return_type(&self, invocation: Node<'tree>) -> Option<&str> {
        let function = invocation.child_by_field_name("function")?;
        let receiver = csharp_call_receiver(function)?;
        let name_node = function.child_by_field_name("name")?;
        let member = brokk_bifrost_csharp::syntax::csharp_member_name(name_node)?;
        if member.explicit_generic_arity.is_some() {
            return None;
        }
        let name = nonempty_node_text(self.prepared.source(), member.identifier)?;
        let owner = if receiver.kind() == "identifier" {
            let receiver_name = nonempty_node_text(self.prepared.source(), receiver)?;
            if self
                .local_at(receiver_name, receiver.start_byte())
                .is_some()
                || self.parameters.contains_key(receiver_name)
                || self.callable_type_parameters.contains(receiver_name)
                || receiver_name_is_lexically_shadowed(
                    invocation,
                    receiver_name,
                    self.type_receiver_shadows,
                )
            {
                self.expression_type_identity(receiver)?
            } else {
                self.type_index
                    .resolve(receiver, self.prepared.source())
                    .or_else(|| self.expression_type_identity(receiver))?
            }
        } else {
            self.expression_type_identity(receiver)?
        };
        let declaration = self.type_index.declaration(owner)?;
        let key = TypeMemberKey {
            namespace: declaration.namespace.clone(),
            owner: declaration.name.clone(),
            name: Box::from(name),
        };
        self.static_callable_returns.get(&key)?.as_deref()
    }

    /// Whether an expression provably denotes a value of a predefined type.
    ///
    /// This is a proof, not a guess: every branch either reads a declared type
    /// spelling this file recorded, or is a literal whose type the grammar
    /// fixes. An expression this cannot account for answers `false`, so an
    /// unknown type is never mistaken for a predefined one.
    fn expression_is_predefined(&self, node: Node<'tree>) -> bool {
        match node.kind() {
            kind if literal_is_predefined(kind) => true,
            "parenthesized_expression" | "checked_expression" => {
                first_runtime_named_child(node).is_some_and(|inner| {
                    // A parenthesized group denotes exactly its inner value.
                    self.expression_is_predefined(inner)
                })
            }
            "identifier" => {
                node_text(self.prepared.source(), node)
                    .and_then(|name| self.binding_type_at(name, node.start_byte()))
                    .is_some_and(csharp_predefined_type)
                    || self.expression_type_identity(node).is_some_and(|identity| {
                        matches!(identity, CSharpTypeIdentity::Predefined(_))
                    })
            }
            "invocation_expression" => self
                .invocation_return_type(node)
                .is_some_and(csharp_predefined_type),
            "cast_expression" => node
                .child_by_field_name("type")
                .and_then(|target| declared_type_spelling(target, self.prepared.source()))
                .is_some_and(|target| csharp_predefined_type(&target)),
            // A built-in operation over predefined operands is itself
            // predefined, which is what lets `(value * 3) + 7` compose.
            "binary_expression" | "prefix_unary_expression" | "postfix_unary_expression" => {
                self.operation_is_builtin(node)
            }
            _ => false,
        }
    }

    /// Whether an expression's static type is exactly `string`. This is
    /// narrower than `expression_is_predefined`: string concatenation needs a
    /// string operand on one side and treats the other side according to its
    /// own operator proof.
    fn expression_is_string(&self, node: Node<'tree>) -> bool {
        match node.kind() {
            "string_literal"
            | "raw_string_literal"
            | "verbatim_string_literal"
            | "interpolated_string_expression" => true,
            "parenthesized_expression" | "checked_expression" => first_runtime_named_child(node)
                .is_some_and(|inner| self.expression_is_string(inner)),
            "identifier" => {
                self.expression_type_identity(node).is_some_and(|identity| {
                    identity == CSharpTypeIdentity::Predefined(CSharpPredefinedType::String)
                }) || node_text(self.prepared.source(), node)
                    .and_then(|name| self.binding_type_at(name, node.start_byte()))
                    .is_some_and(|type_spelling| type_spelling == "string")
            }
            "invocation_expression" => self
                .invocation_return_type(node)
                .is_some_and(|returned| returned == "string"),
            "cast_expression" => node
                .child_by_field_name("type")
                .and_then(|target| declared_type_spelling(target, self.prepared.source()))
                .is_some_and(|target| target.as_ref() == "string"),
            "binary_expression" => self.is_string_concatenation(node),
            _ => false,
        }
    }

    /// Whether `node` is the predefined C# string-concatenation operator.
    /// User-defined `operator +` declarations and unresolved operand types
    /// deliberately do not qualify: their result may be arbitrary user code.
    fn is_string_concatenation(&self, node: Node<'tree>) -> bool {
        if node.kind() != "binary_expression"
            || node
                .child_by_field_name("operator")
                .is_none_or(|operator| operator.kind() != "+")
        {
            return false;
        }
        let operands = runtime_expression_children(node);
        let [left, right] = operands.as_slice() else {
            return false;
        };
        (self.expression_is_string(*left) && self.string_concatenation_operand(*right))
            || (self.expression_is_string(*right) && self.string_concatenation_operand(*left))
    }

    fn string_concatenation_operand(&self, node: Node<'tree>) -> bool {
        self.expression_is_predefined(node)
            || self.string_concatenation_operand_identity(self.expression_type_identity(node))
    }

    fn string_concatenation_operand_identity(&self, identity: Option<CSharpTypeIdentity>) -> bool {
        identity.is_some_and(|identity| {
            matches!(identity, CSharpTypeIdentity::Predefined(_))
                || self.type_index.has_no_user_defined_add_operator(identity)
        })
    }

    fn builtin_operation_can_throw(&self, node: Node<'tree>) -> bool {
        if node.kind() == "binary_expression"
            && node
                .child_by_field_name("operator")
                .is_some_and(|operator| matches!(operator.kind(), "+" | "-" | "*"))
            && let Some(operand @ CSharpTypeIdentity::Predefined(_)) =
                self.expression_type_identity(node)
            && operand != CSharpTypeIdentity::Predefined(CSharpPredefinedType::String)
        {
            return compound_arithmetic_can_throw(CSharpCompoundContext {
                operand: Some(operand),
                overflow_checks: arithmetic_overflow_checks_apply(node),
            });
        }
        operation_can_throw_implicitly(node)
    }

    /// Whether an operator expression provably runs the language's own
    /// operator rather than a user-defined `operator` declaration (#2661).
    ///
    /// C# lets a type declare `public static T operator +(T, T)`, which is
    /// ordinary user code returning whatever it likes. Connecting an operand
    /// to such a result would republish the operand's object as the result --
    /// the same unsoundness a user-defined implicit conversion causes for a
    /// local initializer, and the points-to trace follows `ValueFlow` edges
    /// regardless of their kind. Operator overloading is impossible when every
    /// operand is of a predefined type, so that is the proof required here.
    ///
    /// An increment or decrement is built in when its exact target type
    /// proves a predefined operator (see [`Self::predefined_update_target`]).
    fn operation_is_builtin(&self, node: Node<'tree>) -> bool {
        // Only an operator expression asks this question. Without the kind
        // check every node with predefined-typed children answered "built-in",
        // and `slot = ref other` fabricated value flow into an alias rebind.
        if !matches!(
            node.kind(),
            "binary_expression" | "prefix_unary_expression" | "postfix_unary_expression"
        ) {
            return false;
        }
        if is_update_expression(node) {
            return self.predefined_update_target(node).is_some();
        }
        if self.is_string_concatenation(node) {
            return true;
        }
        let operands = runtime_expression_children(node);
        !operands.is_empty()
            && operands
                .iter()
                .all(|operand| self.expression_is_predefined(*operand))
    }

    /// The binding a built-in numeric or enum update writes. Exact resolved
    /// types distinguish these from overloadable user types. Members can be
    /// properties, and by-reference targets retain their existing gaps.
    fn predefined_update_target(
        &self,
        node: Node<'tree>,
    ) -> Option<(Node<'tree>, ValueId, ValueFlowKind, CSharpTypeIdentity)> {
        if !is_update_expression(node) {
            return None;
        }
        let operand = first_runtime_named_child(node)?;
        if operand.kind() != "identifier" {
            return None;
        }
        let name = node_text(self.prepared.source(), operand)?;
        let (target, kind) = self.assignment_binding(name, operand.start_byte())?;
        // A `ref` local resolves no type: its declaration names a `ref_type`,
        // which the type index does not read, so it stays a gap.
        let operand_type = self.binding_resolved_type(name, operand.start_byte())?;
        let builtin = match operand_type {
            CSharpTypeIdentity::Predefined(ty) => {
                ty.is_value_type() && ty != CSharpPredefinedType::Bool
            }
            CSharpTypeIdentity::Declared {
                kind: CSharpDeclaredTypeKind::Enum,
                ..
            } => true,
            _ => false,
        };
        builtin.then_some((operand, target, kind, operand_type))
    }

    /// Read the old binding, apply the built-in update, then write and yield
    /// the old (postfix) or new (prefix) value. Integral and enum updates carry
    /// an integer offset; floating and decimal results derive from the operand
    /// without claiming an integer value. Decimal always may overflow, while
    /// integral/enum overflow follows the existing checked-context rule and
    /// floating updates never throw. Only normal completion writes the binding.
    fn predefined_update(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let (operand, target, kind, operand_type) = self
            .predefined_update_target(node)
            .expect("a predefined update has a lowered target");
        let decrement = unary_operator(node).is_some_and(|operator| operator.kind() == "--");
        let operation = self.session.add_node_point(builder, node, Vec::new())?;
        let terminal = self.session.add_node_point(builder, node, Vec::new())?;
        let old = self.expression_value(builder, operand, SemanticValueKind::Temporary)?;
        let computed = self.value(builder, terminal, SemanticValueKind::Temporary)?;
        let result = self.expression_value(builder, node, SemanticValueKind::Temporary)?;
        self.append_effect(
            builder,
            terminal,
            SemanticEffect::ValueFlow {
                kind: if matches!(
                    operand_type,
                    CSharpTypeIdentity::Predefined(
                        CSharpPredefinedType::Float
                            | CSharpPredefinedType::Double
                            | CSharpPredefinedType::Decimal
                    )
                ) {
                    ValueFlowKind::LanguageDefined
                } else {
                    ValueFlowKind::IntegerOffset {
                        offset: SignedIntegerMagnitude::new(decrement, 1),
                    }
                },
                source: old,
                target: computed,
            },
        )?;
        self.session.append_compound_update_write(
            builder,
            terminal,
            CompoundAssignmentTarget::Binding {
                value: target,
                flow: kind,
            },
            computed,
        )?;
        self.yield_update_value(builder, terminal, node, result, old, computed)?;
        if compound_arithmetic_can_throw(CSharpCompoundContext {
            operand: Some(operand_type),
            overflow_checks: arithmetic_overflow_checks_apply(node),
        }) {
            self.implicit_abort_route(builder, node, operation, scope, stack)?;
        }
        self.session
            .add_target_edge(builder, operation, EdgeTarget::normal(terminal))?;
        self.session.add_target_edge(builder, terminal, next)?;
        self.schedule_expressions(
            builder,
            entry,
            &[operand],
            EdgeTarget::normal(operation),
            scope,
            stack,
        )
    }

    /// Publish an update expression's value after its write: the old value
    /// for a postfix update, otherwise the new one. It is exactly one of the
    /// two values the update already holds, so it is a copy rather than an
    /// opaque derivation.
    fn yield_update_value(
        &self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        node: Node<'tree>,
        result: ValueId,
        old: ValueId,
        new: ValueId,
    ) -> Result<(), CSharpLoweringError> {
        self.append_effect(
            builder,
            point,
            SemanticEffect::Assignment {
                target: result,
                value: if node.kind() == "postfix_unary_expression" {
                    old
                } else {
                    new
                },
            },
        )
    }

    fn unknown_update(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let left = if node.kind() == "assignment_expression" {
            required_field(node, "left")?
        } else {
            first_runtime_named_child(node).expect("update has an operand")
        };
        let read = self.session.add_node_point(builder, left, Vec::new())?;
        let operation = self.session.add_node_point(builder, node, Vec::new())?;
        let old = self.expression_value(builder, left, SemanticValueKind::Temporary)?;
        // Compound target accesses publish their own load. Read explicitly
        // only when access lowering suppresses the load for a unary update,
        // after the receiver and index have been evaluated.
        let location = self.memory_access_target(builder, read, left)?;
        if let Some(load) = location.filter(|_| access_is_write_target(left)) {
            self.append_effect(
                builder,
                read,
                SemanticEffect::MemoryLoad {
                    kind: load.kind,
                    location: load.location,
                    result: old,
                },
            )?;
            self.add_memory_identity_gap(builder, read, load)?;
        }
        let computed = self
            .session
            .add_node_value(builder, node, SemanticValueKind::Temporary)?;
        let mut arguments = vec![SemanticCallArgument::direct(
            old,
            ArgumentDomain::Positional,
        )];
        if let Some(right) = node.child_by_field_name("right") {
            let value = self.expression_value(
                builder,
                right,
                expression_value_kind(self.prepared.source(), right),
            )?;
            arguments.push(SemanticCallArgument::direct(
                value,
                ArgumentDomain::Positional,
            ));
        }
        let normal = self
            .emit_operator_call(
                builder,
                operation,
                node,
                scope,
                CallableTargetResolution::Unknown,
                None,
                arguments.into_boxed_slice(),
                computed,
                "C# update operator callee is unknown",
                "C# update operator call target is unknown",
                stack,
            )?
            .0;
        let binding = if left.kind() == "identifier" {
            nonempty_node_text(self.prepared.source(), left)
                .and_then(|name| self.assignment_binding(name, left.start_byte()))
        } else {
            None
        };
        if let Some((value, flow)) = binding {
            self.session.append_compound_update_write(
                builder,
                normal,
                CompoundAssignmentTarget::Binding { value, flow },
                computed,
            )?;
        } else if let Some(store) = location {
            self.session.append_compound_update_write(
                builder,
                normal,
                store.compound_target(),
                computed,
            )?;
            self.add_memory_identity_gap(builder, normal, store)?;
        } else {
            self.session.record_gap(
                builder,
                normal,
                SemanticGapSubject::Point,
                SemanticCapability::Assignments,
                SemanticGapKind::Unsupported,
                "compound or increment/decrement assignment flow is not yet lowered",
            )?;
        }
        let result = self.expression_value(builder, node, SemanticValueKind::Temporary)?;
        self.yield_update_value(builder, normal, node, result, old, computed)?;
        self.session.add_target_edge(builder, normal, next)?;
        let operands = node
            .child_by_field_name("right")
            .into_iter()
            .collect::<Vec<_>>();
        self.schedule_expressions(
            builder,
            read,
            &operands,
            EdgeTarget::normal(operation),
            scope,
            stack,
        )?;
        self.schedule_expressions(
            builder,
            entry,
            &[left],
            EdgeTarget::normal(read),
            scope,
            stack,
        )
    }

    /// The abstract location an access expression names, when this file can
    /// structure it (#2661).
    ///
    /// A member or element target is a write to a *location*, not to a value,
    /// so it publishes a `MemoryStore` and deliberately carries no
    /// `Assignment` or `ValueFlow` edge. That separation is what keeps the
    /// user-defined-conversion problem out of the heap stratum: the backward
    /// points-to trace in `workspace_oracle/heap.rs` follows only value edges,
    /// so a store cannot republish a pre-conversion allocation as the member's
    /// content the way an unguarded local assignment would. The identity
    /// question `identity_is_preserved` answers for a local therefore does not
    /// need re-asking here -- it is answered by construction.
    fn memory_access_target(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        access: Node<'tree>,
    ) -> Result<Option<MemoryTarget>, CSharpLoweringError> {
        match access.kind() {
            "member_access_expression" => self.member_location(builder, point, access),
            "element_access_expression" => self.element_location(builder, point, access),
            "identifier" => {
                let Some(declaration) = self.implicit_member(access) else {
                    return Ok(None);
                };
                let base = self.receiver;
                let slot = node_text(self.prepared.source(), access).is_some_and(|name| {
                    enclosing_type_node(access)
                        .and_then(|owner| self.type_index.declared_at(owner.start_byte()))
                        .and_then(|owner| self.type_index.member(owner, name))
                        .is_some()
                });
                Ok(self
                    .declared_member_location(builder, point, access, Some(declaration), base)?
                    .map(|target| MemoryTarget { slot, ..target }))
            }
            _ => Ok(None),
        }
    }

    /// The field or property a simple name denotes through an implicit
    /// `this` (or its type, for a static member): a name that no local or
    /// parameter binds, declared by the innermost enclosing type in this file.
    /// A lambda or local function can name an enclosing procedure's local, so
    /// its free names stay unresolved.
    fn implicit_member(&self, node: Node<'tree>) -> Option<MemberDeclaration> {
        if self.nested || node.kind() != "identifier" {
            return None;
        }
        let name = nonempty_node_text(self.prepared.source(), node)?;
        if self.local_at(name, node.start_byte()).is_some() || self.parameters.contains_key(name) {
            return None;
        }
        let owner = enclosing_type_node(node)
            .and_then(|owner| declaration_container_name(self.prepared.source(), owner))?;
        self.member_declaration_for(&owner, name, node)
    }

    fn member_location(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        access: Node<'tree>,
    ) -> Result<Option<MemoryTarget>, CSharpLoweringError> {
        let (Some(base), Some(name_node)) = (
            access.child_by_field_name("expression"),
            access.child_by_field_name("name"),
        ) else {
            return Ok(None);
        };
        let Some(name) =
            nonempty_node_text(self.prepared.source(), name_node).map(Box::<str>::from)
        else {
            return Ok(None);
        };
        let declaration = self.access_member_declaration(base, &name, access);
        // Without a base value this is not an instance access at all -- it is
        // a member of a type this file could not resolve. Inventing a base
        // object would invent an aliasing fact, so decline.
        let base_value = if declaration
            .as_ref()
            .is_some_and(|declaration| declaration.is_static)
        {
            None
        } else {
            let Some(base_value) = self.access_base_value(builder, base)? else {
                return Ok(None);
            };
            Some(base_value)
        };
        let slot = self
            .expression_type_identity(base)
            .and_then(|owner| self.type_index.member(owner, &name))
            .is_some();
        Ok(self
            .declared_member_location(builder, point, name_node, declaration, base_value)?
            .map(|target| MemoryTarget { slot, ..target }))
    }

    /// The location of a member named at `name_node`, addressed through
    /// `base_value` unless the declaration is static.
    fn declared_member_location(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        name_node: Node<'tree>,
        declaration: Option<MemberDeclaration>,
        base_value: Option<ValueId>,
    ) -> Result<Option<MemoryTarget>, CSharpLoweringError> {
        // A `static` or `const` member is one class-wide slot, addressed by
        // nothing: it has no base object for a `Field` location to name.
        if let Some(declaration) = declaration
            .as_ref()
            .filter(|declaration| declaration.is_static)
        {
            // A `const` is substituted at compile time from a constant
            // initializer, so no procedure can write it: its procedure-scoped
            // slot is complete without cross-procedure identity.
            if self.member_declaration_is_const(declaration) {
                let member = self.member_locator(name_node, Some(declaration))?;
                let location = self.session.add_memory_location(
                    builder,
                    point,
                    MemoryLocationKind::Static { member },
                )?;
                return Ok(Some(MemoryTarget {
                    location,
                    kind: MemoryAccessKind::Static,
                    resolved: true,
                    slot: false,
                }));
            }
            // The declaration anchor keeps one identity for every access in
            // this procedure; only identity across procedures is unmodeled.
            let anchor = declaration.anchor;
            let location = self.session.add_unmodeled_static_memory_location(
                builder,
                point,
                anchor,
                "C# static member identity across procedures is not modeled",
            )?;
            return Ok(Some(MemoryTarget {
                location,
                kind: MemoryAccessKind::Static,
                resolved: false,
                slot: false,
            }));
        }
        let Some(base_value) = base_value else {
            return Ok(None);
        };
        // Both bare names and explicit this/base use the formal receiver.
        // Other bases already have their own evaluated expression values.
        let base_value = if Some(base_value) == self.receiver {
            self.session
                .add_receiver_read(builder, point, name_node, base_value)?
        } else {
            base_value
        };
        let member = self.member_locator(name_node, declaration.as_ref())?;
        let location = self.session.add_memory_location(
            builder,
            point,
            MemoryLocationKind::Field {
                base: base_value,
                member,
            },
        )?;
        Ok(Some(MemoryTarget {
            location,
            kind: MemoryAccessKind::Field,
            resolved: declaration.is_some(),
            slot: false,
        }))
    }

    fn element_location(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        access: Node<'tree>,
    ) -> Result<Option<MemoryTarget>, CSharpLoweringError> {
        let Some(base) = access.child_by_field_name("expression") else {
            return Ok(None);
        };
        let Some(base_value) = self.access_base_value(builder, base)? else {
            return Ok(None);
        };
        let base_value = if Some(base_value) == self.receiver {
            self.session
                .add_receiver_read(builder, point, base, base_value)?
        } else {
            base_value
        };
        // One subscript is the element's own index. A multi-dimensional or
        // named subscript names no single index expression, so the location
        // stays index-less rather than adopting the first argument as if it
        // were the whole address.
        let subscripts = access
            .child_by_field_name("subscript")
            .map(named_children)
            .unwrap_or_default();
        let subscript = match subscripts.as_slice() {
            [only] => first_argument_value(*only),
            _ => None,
        };
        let index = match subscript {
            Some(value) => Some(self.subscript_value(builder, value)?),
            None => None,
        };
        let location = self.session.add_memory_location(
            builder,
            point,
            MemoryLocationKind::Index {
                base: base_value,
                index,
                constant_index: None,
                identity:
                    brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Element,
            },
        )?;
        Ok(Some(MemoryTarget {
            location,
            kind: MemoryAccessKind::Index,
            // An array element access runs no user code: C# arrays have no
            // user-declarable indexer, so a provably-array base addresses the
            // element directly. Any other base may resolve to a user-defined
            // `this[...]` accessor pair, and nothing here proves which one
            // runs.
            //
            // The index must also be a constant integer literal. A location
            // is identified by its index *value*, and only such a subscript is
            // canonicalized to one value across occurrences and spellings
            // (`values[1]` and `values[0x1]`) -- so claiming resolution for
            // `values[i]` or `values['a']` would let a store and a load address
            // two different elements while publishing no decline, and the
            // solver would read that disconnection as a proven absence rather
            // than as missing information. A confident wrong answer is worse
            // than an honest partial.
            resolved: self.base_is_array(base)
                && subscript.is_some_and(|subscript| {
                    constant_subscript_value(self.prepared.source(), subscript).is_some()
                }),
            slot: false,
        }))
    }

    /// The value a subscript denotes, canonicalized when it is a constant
    /// integer so that every occurrence of `values[0]`, in any spelling, names
    /// one element location.
    fn subscript_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<ValueId, CSharpLoweringError> {
        let kind = expression_value_kind(self.prepared.source(), node);
        let Some(key) = constant_subscript_value(self.prepared.source(), node) else {
            return self.expression_value(builder, node, kind);
        };
        if let Some(value) = brokk_bifrost_analysis::analyzer::common::reuse_cached_expression_value(
            &self.constant_index_values,
            &mut self.expression_values,
            &key,
            node.id(),
        ) {
            return Ok(value);
        }
        let value = self.expression_value(builder, node, kind)?;
        self.constant_index_values.insert(key, value);
        Ok(value)
    }

    /// Whether an access base provably denotes an array.
    ///
    /// [`declared_type_spelling`] keeps array ranks precisely so this question
    /// can be answered from a declared type: `int[]` and `int` are distinct
    /// spellings there, though `csharp_type_node_identity` collapses them.
    fn base_is_array(&self, base: Node<'tree>) -> bool {
        match base.kind() {
            "identifier" => node_text(self.prepared.source(), base)
                .and_then(|name| self.binding_type_at(name, base.start_byte()))
                .is_some_and(|declared| declared.ends_with("[]")),
            "array_creation_expression" | "implicit_array_creation_expression" => true,
            _ => false,
        }
    }

    /// The value an access is addressed through, or `None` when the base names
    /// a type rather than an object.
    fn access_base_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        base: Node<'tree>,
    ) -> Result<Option<ValueId>, CSharpLoweringError> {
        if matches!(base.kind(), "this" | "base") {
            return Ok(self.receiver);
        }
        if base.kind() == "identifier"
            && let Some(name) = node_text(self.prepared.source(), base)
            && self.local_at(name, base.start_byte()).is_none()
            && !self.parameters.contains_key(name)
        {
            return Ok(None);
        }
        self.expression_value(
            builder,
            base,
            expression_value_kind(self.prepared.source(), base),
        )
        .map(Some)
    }

    /// The type that declares the member an access names, when this file knows
    /// it: the enclosing type for `this`, a value's declared type spelling for
    /// an instance access, or the identifier itself for a static one.
    fn access_owner_type(&self, base: Node<'tree>) -> Option<Box<str>> {
        if base.kind() == "this" {
            return enclosing_type_node(base)
                .and_then(|owner| declaration_container_name(self.prepared.source(), owner));
        }
        if base.kind() != "identifier" {
            return None;
        }
        let name = node_text(self.prepared.source(), base)?;
        if let Some(declared) = self.binding_type_at(name, base.start_byte()) {
            return Some(Box::from(declared));
        }
        if self.local_at(name, base.start_byte()).is_some() || self.parameters.contains_key(name) {
            // A value in scope whose declared type this file does not know.
            // Its members belong to some type, but not to a named one.
            return None;
        }
        Some(Box::from(name))
    }

    fn member_declaration_for(
        &self,
        owner: &str,
        name: &str,
        access: Node<'tree>,
    ) -> Option<MemberDeclaration> {
        let key = TypeMemberKey {
            namespace: enclosing_namespace_path(self.prepared.source(), access),
            owner: Box::from(owner),
            name: Box::from(name),
        };
        unique_map_value(self.member_declarations, &key)
    }

    /// The declared type an assignment target holds, when this file knows it.
    ///
    /// A member target reads its own declaration's type; an element target
    /// reads the array's element type, which is the base spelling with one
    /// rank removed. This is what lets a write through a location ask the same
    /// identity-preservation question a local declaration asks, rather than
    /// declining every such assignment's result on principle (#2661).
    fn assignment_target_type(&self, target: Node<'tree>) -> Option<Box<str>> {
        match target.kind() {
            "identifier" => self.implicit_member(target)?.type_spelling,
            "member_access_expression" => {
                let base = target.child_by_field_name("expression")?;
                let name = nonempty_node_text(
                    self.prepared.source(),
                    target.child_by_field_name("name")?,
                )?;
                self.access_member_declaration(base, name, target)?
                    .type_spelling
            }
            "element_access_expression" => {
                let base = target.child_by_field_name("expression")?;
                let declared = match base.kind() {
                    "identifier" => {
                        let name = node_text(self.prepared.source(), base)?;
                        self.binding_type_at(name, base.start_byte())?
                    }
                    _ => return None,
                };
                declared.strip_suffix("[]").map(Box::<str>::from)
            }
            _ => None,
        }
    }

    /// Whether a member declaration is a `const` field.
    fn member_declaration_is_const(&self, declaration: &MemberDeclaration) -> bool {
        let span = declaration.anchor.span();
        let mut node = self
            .prepared
            .tree()
            .root_node()
            .named_descendant_for_byte_range(span.start_byte() as usize, span.end_byte() as usize);
        while let Some(current) = node {
            if current.kind() == "field_declaration" {
                return has_modifier(self.prepared.source(), current, "const");
            }
            node = current.parent();
        }
        false
    }

    /// Anchor a member location to its *declaration* when one is known, so two
    /// occurrences of the same member agree on one identity, and to the
    /// member name's first occurrence in this procedure otherwise.
    fn member_locator(
        &mut self,
        occurrence: Node<'tree>,
        declaration: Option<&MemberDeclaration>,
    ) -> Result<SemanticLocator, CSharpLoweringError> {
        let anchor = match declaration {
            Some(declaration) => declaration.anchor,
            None => {
                let anchor = source_anchor(occurrence, 0).map_err(CSharpLoweringError::Invalid)?;
                let name = nonempty_node_text(self.prepared.source(), occurrence)
                    .expect("a member location names a nonempty member");
                *self
                    .unresolved_member_anchors
                    .entry(Box::from(name))
                    .or_insert(anchor)
            }
        };
        let procedure = self.session.locator();
        Ok(procedure.memory_location_at(anchor))
    }

    /// Publish a read of a member or an element as a `MemoryLoad` into the
    /// access's own value, when the location can be structured.
    ///
    /// The load is the read-side symmetry of [`Self::emit_memory_store`]: a
    /// member's identity is a location, not a value, so a read of one is a
    /// load from that location rather than a value edge from a binding.
    fn emit_memory_load(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        access: Node<'tree>,
    ) -> Result<(), CSharpLoweringError> {
        let Some(load) = self.memory_access_target(builder, point, access)? else {
            return Ok(());
        };
        let result = self.expression_value(
            builder,
            access,
            expression_value_kind(self.prepared.source(), access),
        )?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::MemoryLoad {
                kind: load.kind,
                location: load.location,
                result,
            },
        )?;
        self.add_memory_identity_gap(builder, point, load)
    }

    fn emit_memory_store(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        store: MemoryTarget,
        value: ValueId,
    ) -> Result<(), CSharpLoweringError> {
        self.append_effect(
            builder,
            point,
            SemanticEffect::MemoryStore {
                kind: store.kind,
                location: store.location,
                value,
            },
        )?;
        self.add_memory_identity_gap(builder, point, store)
    }

    /// Publish the location's own identity gap when the occurrence was
    /// structured but its declaration was not resolved.
    ///
    /// The subject is the location, not the point: a
    /// [`SemanticGapSubject::MemoryLocation`] carries `MEMORY` impact and
    /// leaves the value stratum alone, which is the whole reason the heap
    /// stratum is separate from it.
    fn add_memory_identity_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        store: MemoryTarget,
    ) -> Result<(), CSharpLoweringError> {
        // Static locations record their identity gap at construction.
        if store.resolved || store.kind == MemoryAccessKind::Static {
            return Ok(());
        }
        let (capability, detail) = match store.kind {
            MemoryAccessKind::Index => (
                SemanticCapability::IndexMemory,
                "indexed access is structured, but the indexer and element identity are not resolved",
            ),
            MemoryAccessKind::Static => (
                SemanticCapability::StaticMemory,
                "static member access is structured, but its declaration identity is not resolved",
            ),
            _ => (
                SemanticCapability::FieldMemory,
                "field or property access is structured, but its declaration identity is not resolved",
            ),
        };
        self.session.record_gap(
            builder,
            point,
            SemanticGapSubject::MemoryLocation(store.location),
            capability,
            SemanticGapKind::Unknown,
            detail,
        )
    }

    /// The value an expression yields when it reads `source` as an rvalue of the
    /// same type `ty`. A reference keeps its identity. A value type is copied,
    /// and a type this file cannot classify keeps its dependence without an
    /// identity claim, so a change to the result leaves `source` alone.
    fn rvalue_of_same_type(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        ty: CSharpTypeIdentity,
        source: ValueId,
    ) -> Result<ValueId, CSharpLoweringError> {
        let carry = self
            .language_carry(ty, ty)
            .expect("a type carries into itself");
        if matches!(carry, CSharpValueCarry::Alias) {
            return Ok(source);
        }
        let copy = self.value(builder, point, SemanticValueKind::Temporary)?;
        if matches!(carry, CSharpValueCarry::SameTypeUnknown) {
            // An `Assignment` here would state that both name one object.
            self.append_effect(
                builder,
                point,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::LanguageDefined,
                    source,
                    target: copy,
                },
            )?;
            self.session.record_gap(
                builder,
                point,
                SemanticGapSubject::Value(copy),
                SemanticCapability::FieldMemory,
                SemanticGapKind::Unknown,
                "the type is not declared in this file, so whether its value is copied or shared is unknown",
            )?;
        } else {
            self.emit_carried_value(
                builder,
                point,
                carry,
                ValueFlowKind::Local,
                (ty, ty),
                source,
                copy,
            )?;
        }
        Ok(copy)
    }

    /// Publish a proven carry: the assignment, the edge that says what the
    /// destination holds, and, for an aggregate copy, the contents themselves.
    #[allow(clippy::too_many_arguments)]
    fn emit_carried_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        carry: CSharpValueCarry,
        alias: ValueFlowKind,
        types: (CSharpTypeIdentity, CSharpTypeIdentity),
        source: ValueId,
        target: ValueId,
    ) -> Result<(), CSharpLoweringError> {
        let kind = carry
            .flow_kind(alias)
            .expect("a user-defined operator is published as its call by the caller");
        self.emit_assignment_flow(builder, point, kind, source, target)?;
        if let Some(identity) = carry.copied_slot_type(types) {
            self.emit_aggregate_copy_contents(builder, point, identity, source, target)?;
        }
        Ok(())
    }

    /// Put the source aggregate's contents into the destination's own storage.
    ///
    /// The adjacent `Transfer` says the destination is separate storage; this
    /// is what makes that storage hold the copied value. Each declared slot is
    /// loaded from the source and stored into the destination, so a scalar
    /// slot becomes independent while a reference slot keeps naming the same
    /// object -- which is exactly what copying a C# struct does. The
    /// destination also gets its own allocation identity, because without one
    /// nothing distinguishes two reads of it as addressing one location.
    ///
    /// A type whose slots this file cannot enumerate exactly keeps a typed
    /// decline instead of a silently partial copy.
    fn emit_aggregate_copy_contents(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        identity: CSharpTypeIdentity,
        source: ValueId,
        target: ValueId,
    ) -> Result<(), CSharpLoweringError> {
        let CSharpTypeIdentity::Declared {
            start_byte,
            kind: CSharpDeclaredTypeKind::Struct,
        } = identity
        else {
            return Ok(());
        };
        let Some(storage) = self.type_index.storage_of(start_byte) else {
            return Ok(());
        };
        let exact = storage.exact;
        let slots = storage.members.clone();
        if slots.len() > CSHARP_MAX_COPIED_SLOTS {
            return self.session.record_exceeded_budget_gap(
                builder,
                point,
                SemanticGapSubject::Value(target),
                SemanticCapability::FieldMemory,
                SemanticBudgetExceeded::new(
                    SemanticBudgetDimension::MemoryLocations,
                    CSHARP_MAX_COPIED_SLOTS,
                    slots.len(),
                ),
                "value-type copy holds more declared slots than one copy duplicates",
            );
        }
        self.session
            .add_allocation(builder, point, target, AllocationKind::Object)?;
        for slot in &slots {
            let member = self.declared_member_locator(slot.anchor);
            let from = self.session.add_memory_location_with_value_copy(
                builder,
                point,
                MemoryLocationKind::Field {
                    base: source,
                    member: member.clone(),
                },
                slot.value_copy,
            )?;
            let loaded = self.value(builder, point, SemanticValueKind::Temporary)?;
            self.append_effect(
                builder,
                point,
                SemanticEffect::MemoryLoad {
                    kind: MemoryAccessKind::Field,
                    location: from,
                    result: loaded,
                },
            )?;
            let into = self.session.add_memory_location_with_value_copy(
                builder,
                point,
                MemoryLocationKind::Field {
                    base: target,
                    member,
                },
                slot.value_copy,
            )?;
            self.append_effect(
                builder,
                point,
                SemanticEffect::MemoryStore {
                    kind: MemoryAccessKind::Field,
                    location: into,
                    value: loaded,
                },
            )?;
        }
        if exact {
            return Ok(());
        }
        let copied = slots
            .iter()
            .map(|slot| slot.name.as_ref())
            .collect::<Vec<_>>();
        self.session.record_gap(
            builder,
            point,
            SemanticGapSubject::Value(target),
            SemanticCapability::FieldMemory,
            SemanticGapKind::Unknown,
            &format!(
                "value-type copy carries the declared slots this file resolved ({copied:?}); the type holds further state it does not enumerate"
            ),
        )
    }

    /// A member location anchored at its declaration, so a copy addresses the
    /// very location an ordinary member access addresses.
    fn declared_member_locator(&self, anchor: SourceAnchor) -> SemanticLocator {
        let procedure = self.session.locator();
        procedure.memory_location_at(anchor)
    }

    /// Prepare an object initializer's member location and declared type.
    /// The caller emits the store after the initializer's conversion.
    fn prepare_object_initializer_store(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        creation: Node<'tree>,
        name_node: Node<'tree>,
    ) -> Result<Option<ObjectInitializerStore>, CSharpLoweringError> {
        let Some(name) = nonempty_node_text(self.prepared.source(), name_node) else {
            return Ok(None);
        };
        let created = creation.child_by_field_name("type");
        let owner = created.and_then(|ty| self.type_node_identity(ty));
        let declaration = owner
            .and_then(|owner| self.instance_member_declaration(owner, name))
            .or_else(|| {
                created
                    .and_then(|created| declared_type_spelling(created, self.prepared.source()))
                    .and_then(|owner| self.member_declaration_for(&owner, name, creation))
            });
        // A `static` member has no per-object slot, so an initializer cannot
        // name one; declining keeps the write out of the heap stratum.
        if declaration
            .as_ref()
            .is_some_and(|declaration| declaration.is_static)
        {
            return Ok(None);
        }
        let declared = declaration
            .as_ref()
            .and_then(|declaration| declaration.type_spelling.clone());
        let destination = owner
            .and_then(|owner| self.type_index.member(owner, name))
            .and_then(|member| member.type_identity);
        let base = self.expression_value(
            builder,
            creation,
            expression_value_kind(self.prepared.source(), creation),
        )?;
        let member = self.member_locator(name_node, declaration.as_ref())?;
        let location = self.session.add_memory_location(
            builder,
            point,
            MemoryLocationKind::Field { base, member },
        )?;
        Ok(Some(ObjectInitializerStore {
            memory: MemoryTarget {
                location,
                kind: MemoryAccessKind::Field,
                resolved: declaration.is_some(),
                slot: false,
            },
            destination,
            declared,
        }))
    }

    /// Built-in compound updates follow Go/Rust's operand -> opaque computed
    /// value -> assignment shape. The shared language-defined flow helper
    /// retains dependencies without claiming that arithmetic copies an operand.
    fn compound_assignment_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let left = required_field(node, "left")?;
        let right = required_field(node, "right")?;
        let operation = self.session.add_node_point(builder, node, Vec::new())?;
        let terminal = self.session.add_node_point(builder, node, Vec::new())?;
        let old = self.expression_value(
            builder,
            left,
            expression_value_kind(self.prepared.source(), left),
        )?;
        let operand = self.expression_value(
            builder,
            right,
            expression_value_kind(self.prepared.source(), right),
        )?;
        let computed = self.expression_value(builder, node, SemanticValueKind::Temporary)?;
        let binding = if left.kind() == "identifier" {
            let name = node_text(self.prepared.source(), left)
                .ok_or_else(|| missing_field(node, "target name"))?;
            self.assignment_binding(name, left.start_byte())
        } else {
            None
        };
        let target = if let Some((value, flow)) = binding {
            Some(CompoundAssignmentTarget::Binding { value, flow })
        } else if let Some(target) = self.memory_access_target(builder, terminal, left)? {
            self.add_memory_identity_gap(builder, terminal, target)?;
            Some(target.compound_target())
        } else {
            self.session.record_gap(
                builder,
                terminal,
                SemanticGapSubject::Point,
                SemanticCapability::Assignments,
                SemanticGapKind::Unsupported,
                "compound assignment target has no resolved binding or memory location",
            )?;
            None
        };
        let operator = required_field(node, "operator")?.kind();
        if let Some(target) = target {
            let can_throw = self.session.append_compound_assignment(
                builder,
                COMPOUND_OPERATORS,
                operator,
                CSharpCompoundContext {
                    operand: self.expression_type_identity(left),
                    overflow_checks: arithmetic_overflow_checks_apply(node),
                },
                CompoundAssignment {
                    update: CompoundOperation {
                        operation,
                        write: terminal,
                        old,
                        right: operand,
                        result: computed,
                    },
                    target,
                },
                compute_language_defined_compound_assignment,
            )?;
            if can_throw {
                self.implicit_abort_route(builder, node, operation, scope, stack)?;
            }
        } else {
            self.session
                .add_target_edge(builder, operation, EdgeTarget::normal(terminal))?;
        }
        self.session.add_target_edge(builder, terminal, next)?;
        self.schedule_expressions(
            builder,
            entry,
            &[left, right],
            EdgeTarget::normal(operation),
            scope,
            stack,
        )
    }

    fn assignment_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let left = required_field(node, "left")?;
        let right = required_field(node, "right")?;
        if left.kind() == "tuple_expression" {
            return self
                .deconstructing_assignment(builder, node, left, right, entry, next, scope, stack);
        }
        let terminal = self.session.add_node_point(builder, node, Vec::new())?;
        let continuation =
            self.assignment_write(builder, node, left, right, terminal, scope, stack)?;
        let evaluations =
            if left.kind() == "identifier" && !self.assigns_implicit_member(node, left) {
                vec![right]
            } else {
                runtime_expression_children(node)
            };
        self.session.add_target_edge(builder, continuation, next)?;
        self.schedule_expressions(
            builder,
            entry,
            &evaluations,
            EdgeTarget::normal(terminal),
            scope,
            stack,
        )
    }

    /// Whether a simple name in target position writes `this.name`, exactly as
    /// a member access target does. An object initializer's names are
    /// initializer members instead, which the assignment does not read.
    fn assigns_implicit_member(&self, assignment: Node<'tree>, left: Node<'tree>) -> bool {
        object_initializer_member_target(assignment).is_none()
            && self.implicit_member(left).is_some()
    }

    /// `a ??= b` reads `a` and yields it when it is not null. Otherwise it
    /// evaluates `b`, assigns it to `a` as `a = b` does, and yields the
    /// assigned value.
    fn coalescing_assignment(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let left = required_field(node, "left")?;
        let right = required_field(node, "right")?;
        let old = self.expression_value(
            builder,
            left,
            expression_value_kind(self.prepared.source(), left),
        )?;
        let result = self.expression_value(
            builder,
            node,
            expression_value_kind(self.prepared.source(), node),
        )?;
        let test = self.session.add_node_point(builder, left, Vec::new())?;
        let kept = self.session.add_node_point(builder, left, Vec::new())?;
        let right_entry = self.session.add_node_point(builder, right, Vec::new())?;
        let write = self.session.add_node_point(builder, node, Vec::new())?;
        let when_kept = EdgeTarget::conditional_true(kept);
        let when_null = EdgeTarget::conditional_false(right_entry);
        self.session.add_target_edge(builder, test, when_kept)?;
        self.session.add_target_edge(builder, test, when_null)?;
        self.session.add_guard_for_targets(
            builder,
            test,
            GuardPredicate::NullComparison {
                null_on_true: false,
            },
            Some(old),
            Some(when_kept),
            Some(when_null),
        )?;
        if self
            .expression_type_identity(left)
            .is_some_and(CSharpTypeIdentity::is_reference_type)
        {
            self.append_effect(
                builder,
                kept,
                SemanticEffect::Assignment {
                    target: result,
                    value: old,
                },
            )?;
        } else {
            // A nullable value type yields its unwrapped value.
            const UNWRAPPING: &str =
                "C# null-coalescing assignment target unwrapping is not yet modeled";
            self.session.append_unproven_language_defined_value_flows(
                builder,
                kept,
                [old],
                result,
                UNWRAPPING,
            )?;
            self.session.record_gap(
                builder,
                kept,
                SemanticGapSubject::Value(result),
                SemanticCapability::Values,
                SemanticGapKind::Unknown,
                UNWRAPPING,
            )?;
        }
        self.session.add_target_edge(builder, kept, next)?;
        let written = self.assignment_write(builder, node, left, right, write, scope, stack)?;
        if left.kind() == "identifier"
            && self.implicit_member(left).is_none()
            && node_text(self.prepared.source(), left)
                .is_none_or(|name| self.assignment_binding(name, left.start_byte()).is_none())
        {
            self.session.record_gap(
                builder,
                written,
                SemanticGapSubject::Point,
                SemanticCapability::Assignments,
                SemanticGapKind::Unsupported,
                "null-coalescing assignment target has no resolved binding or memory location",
            )?;
        }
        self.session.add_target_edge(builder, written, next)?;
        stack.push(Work::Expression {
            node: right,
            entry: right_entry,
            next: EdgeTarget::normal(write),
            scope,
        });
        stack.push(Work::Expression {
            node: left,
            entry,
            next: EdgeTarget::normal(test),
            scope,
        });
        Ok(())
    }

    /// Assign the evaluated `right` to `left` at `terminal`, and publish the
    /// value the assignment expression yields. Returns the point where the
    /// assignment, including any conversion call, has completed.
    #[allow(clippy::too_many_arguments)]
    fn assignment_write(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        left: Node<'tree>,
        right: Node<'tree>,
        terminal: ProgramPointId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<ProgramPointId, CSharpLoweringError> {
        let value = self.expression_value(
            builder,
            right,
            expression_value_kind(self.prepared.source(), right),
        )?;
        let result = self.expression_value(
            builder,
            node,
            expression_value_kind(self.prepared.source(), node),
        )?;

        let mut continuation = terminal;
        if left.kind() == "identifier" && !self.assigns_implicit_member(node, left) {
            let name = node_text(self.prepared.source(), left).ok_or_else(|| {
                CSharpLoweringError::Invalid("assignment has invalid target range".into())
            })?;
            // The initializer's assignment names a member even when a local
            // or parameter has the same name. Its right side still uses the
            // ordinary lexical scope.
            let initializer_member = object_initializer_member_target(node);
            let local = self.local_at(name, left.start_byte());
            let target = initializer_member
                .is_none()
                .then(|| local.or_else(|| self.parameters.get(name).copied()))
                .flatten();
            let initializer_store = initializer_member
                .map(|creation| {
                    self.prepare_object_initializer_store(builder, terminal, creation, left)
                })
                .transpose()?
                .flatten();
            // The declared type of the assignment target decides what carrying
            // the value into it does: copy it, share it, or run a user-defined
            // conversion first (#2661, #2847).
            let destination =
                target.and_then(|_| self.binding_resolved_type(name, left.start_byte()));
            // An initializer's target is the member, not a binding of that
            // name, so its declared type is what answers the conversion
            // question.
            let source_type = self.expression_type_identity(right);
            let declared = self
                .binding_type_at(name, left.start_byte())
                .map(str::to_owned);
            let preservation = if initializer_member.is_some() {
                None
            } else {
                match (destination, source_type) {
                    (Some(target), Some(source)) => Some(target == source),
                    (Some(CSharpTypeIdentity::Array { .. }), None) => Some(false),
                    _ => None,
                }
            };
            if let Some(store) = initializer_store {
                let (normal, converted, decision) = self.decide_implicit_conversion(
                    builder,
                    terminal,
                    right,
                    node,
                    scope,
                    value,
                    result,
                    store.destination,
                    store.declared.as_deref(),
                    None,
                    Some(result),
                    stack,
                )?;
                if matches!(
                    decision,
                    ImplicitConversionDecision::Carry(..) | ImplicitConversionDecision::Preserved
                ) {
                    self.publish_implicit_conversion(
                        builder,
                        terminal,
                        value,
                        converted,
                        result,
                        decision,
                        ValueFlowKind::Local,
                    )?;
                }
                self.emit_memory_store(builder, normal, store.memory, result)?;
                continuation = normal;
            } else if let Some(target) = target {
                let alias = if local.is_some() {
                    ValueFlowKind::Local
                } else {
                    ValueFlowKind::Parameter
                };
                let (normal, converted, decision) = self.decide_implicit_conversion(
                    builder,
                    terminal,
                    right,
                    node,
                    scope,
                    value,
                    target,
                    destination,
                    declared.as_deref(),
                    preservation,
                    None,
                    stack,
                )?;
                self.publish_implicit_conversion(
                    builder, terminal, value, converted, target, decision, alias,
                )?;
                continuation = normal;
                if matches!(decision, ImplicitConversionDecision::UserDefined) {
                    // The operator's result is in the target, and the
                    // assignment yields that value, not the operand.
                    let ty = destination.expect("a user-defined conversion has a resolved target");
                    let yielded = self.rvalue_of_same_type(builder, normal, ty, target)?;
                    self.append_effect(
                        builder,
                        normal,
                        SemanticEffect::Assignment {
                            target: result,
                            value: yielded,
                        },
                    )?;
                } else if let Some((point, converted)) = converted {
                    self.append_effect(
                        builder,
                        point,
                        SemanticEffect::Assignment {
                            target: result,
                            value: converted,
                        },
                    )?;
                } else {
                    self.session.record_gap(
                        builder,
                        terminal,
                        SemanticGapSubject::Value(result),
                        SemanticCapability::Values,
                        SemanticGapKind::Unknown,
                        if right.kind() == "ref_expression" {
                            "C# ref assignment result alias identity is not yet lowered"
                        } else {
                            "C# assignment result identity is unavailable until implicit conversion resolution is available"
                        },
                    )?;
                }
            } else {
                if preservation
                    .unwrap_or_else(|| self.identity_is_preserved(declared.as_deref(), right))
                {
                    self.append_effect(
                        builder,
                        terminal,
                        SemanticEffect::Assignment {
                            target: result,
                            value,
                        },
                    )?;
                } else {
                    self.session.record_gap(
                        builder,
                        terminal,
                        SemanticGapSubject::Value(result),
                        SemanticCapability::Values,
                        SemanticGapKind::Unknown,
                        "C# assignment result identity is unavailable until implicit conversion resolution is available",
                    )?;
                }
            }
        } else {
            continuation = self.emit_location_assignment(
                builder,
                node,
                left,
                right,
                terminal,
                scope,
                value,
                None,
                Some(result),
                stack,
            )?;
        }
        Ok(continuation)
    }

    #[allow(clippy::too_many_arguments)]
    fn deconstructing_assignment(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        target: Node<'tree>,
        source: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let mut pending = vec![(target, source)];
        let mut leaves = Vec::new();
        let mut unsupported = None;
        while let Some((target, source)) = pending.pop() {
            charge_lowering_traversal_step(builder, self.session.cancellation())?;
            if matches!(target.kind(), "tuple_expression" | "tuple_pattern") {
                if source.kind() != "tuple_expression" {
                    unsupported = Some(
                        "C# deconstruction of a non-tuple-literal source needs its type and Deconstruct resolution",
                    );
                    break;
                }
                let target_parts = csharp_tuple_parts(target);
                let source_parts = csharp_tuple_parts(source);
                if target_parts.len() != source_parts.len() {
                    unsupported =
                        Some("C# deconstruction target and tuple literal have different arity");
                    break;
                }
                pending.extend(target_parts.into_iter().zip(source_parts).rev());
            } else {
                if source.kind() == "tuple_expression" {
                    unsupported = Some("C# deconstruction leaf has a tuple source");
                    break;
                }
                if !matches!(
                    target.kind(),
                    "identifier"
                        | "discard"
                        | "declaration_expression"
                        | "member_access_expression"
                        | "element_access_expression"
                ) {
                    unsupported = Some("C# deconstruction target kind is unsupported");
                    break;
                }
                leaves.push((target, source));
            }
        }
        if let Some(reason) = unsupported {
            let point = self.session.add_node_point(builder, node, Vec::new())?;
            self.session.record_gap(
                builder,
                point,
                SemanticGapSubject::Point,
                SemanticCapability::Assignments,
                SemanticGapKind::Unsupported,
                reason,
            )?;
            self.session.record_gap(
                builder,
                point,
                SemanticGapSubject::Point,
                SemanticCapability::Calls,
                SemanticGapKind::Unknown,
                "assignment target accessors and overloaded assignment conversions require type refinement",
            )?;
            self.implicit_abort_route(builder, node, point, scope, stack)?;
            if node.kind() == "assignment_expression" {
                self.record_deconstructing_assignment_result_gap(builder, point, node)?;
            }
            self.session.add_target_edge(builder, point, next)?;
            return self.schedule_expressions(
                builder,
                entry,
                &[source],
                EdgeTarget::normal(point),
                scope,
                stack,
            );
        }

        let cancellation = self.session.cancellation();
        let steps = ordered_decomposition_steps(
            builder,
            cancellation,
            target,
            source,
            |builder, target, source, children| {
                if !matches!(target.kind(), "tuple_expression" | "tuple_pattern") {
                    return Ok(DecompositionExpansion::Leaf);
                }
                for (target, source) in csharp_tuple_parts(target)
                    .into_iter()
                    .zip(csharp_tuple_parts(source))
                {
                    children.push(builder, cancellation, target, source)?;
                }
                Ok(DecompositionExpansion::Children {
                    boundary: Some(target),
                })
            },
        )?;
        let mut evaluations = Vec::new();
        for &(target, _) in &leaves {
            if matches!(
                target.kind(),
                "member_access_expression" | "element_access_expression"
            ) {
                evaluations.extend(runtime_expression_children(target));
            }
        }
        evaluations.extend(leaves.iter().map(|&(_, leaf_source)| leaf_source));
        let start = self.session.add_node_point(builder, node, Vec::new())?;
        let mut previous = start;
        let mut prepared_values = HashMap::default();
        for step in steps {
            match step {
                DecompositionStep::Boundary(boundary) => {
                    let point = self.session.add_node_point(builder, boundary, Vec::new())?;
                    self.session
                        .add_target_edge(builder, previous, EdgeTarget::normal(point))?;
                    previous = point;
                    if boundary.id() == target.id() {
                        // The RHS work runs before this boundary. Capture and convert
                        // every leaf before the first write, including nested leaves.
                        for &(leaf_target, leaf_source) in &leaves {
                            let source_value = self.expression_value(
                                builder,
                                leaf_source,
                                expression_value_kind(self.prepared.source(), leaf_source),
                            )?;
                            let (destination, declared, preservation) = match leaf_target.kind() {
                                "declaration_expression" => {
                                    let ty = required_field(leaf_target, "type")?;
                                    if ty.kind() == "implicit_type" {
                                        (
                                            self.expression_type_identity(leaf_source),
                                            None,
                                            Some(true),
                                        )
                                    } else {
                                        let destination = self.type_node_identity(ty);
                                        let declared =
                                            declared_type_spelling(ty, self.prepared.source());
                                        let preservation = (destination.is_none()).then_some(false);
                                        (destination, declared, preservation)
                                    }
                                }
                                "identifier"
                                    if leaf_target
                                        .parent()
                                        .is_some_and(|parent| parent.kind() == "tuple_pattern") =>
                                {
                                    (self.expression_type_identity(leaf_source), None, Some(true))
                                }
                                "identifier" => {
                                    let name = node_text(self.prepared.source(), leaf_target);
                                    let destination = name.and_then(|name| {
                                        self.binding_resolved_type(name, leaf_target.start_byte())
                                    });
                                    let declared = name
                                        .and_then(|name| {
                                            self.binding_type_at(name, leaf_target.start_byte())
                                        })
                                        .map(Box::<str>::from);
                                    let preservation = match (
                                        destination,
                                        self.expression_type_identity(leaf_source),
                                    ) {
                                        (Some(target), Some(source)) => Some(target == source),
                                        (Some(CSharpTypeIdentity::Array { .. }), None) => {
                                            Some(false)
                                        }
                                        _ => None,
                                    };
                                    (destination, declared, preservation)
                                }
                                "member_access_expression" | "element_access_expression" => (
                                    self.expression_type_identity(leaf_target),
                                    self.assignment_target_type(leaf_target),
                                    None,
                                ),
                                _ => (None, None, Some(true)),
                            };
                            let discard = leaf_target.kind() == "discard"
                                || (leaf_target.kind() == "identifier"
                                    && node_text(self.prepared.source(), leaf_target) == Some("_")
                                    && self
                                        .assignment_binding("_", leaf_target.start_byte())
                                        .is_none()
                                    && !self.parameters.contains_key("_"));
                            if discard {
                                prepared_values.insert(leaf_target.id(), source_value);
                            } else {
                                let prepared = self.session.add_node_value(
                                    builder,
                                    leaf_source,
                                    SemanticValueKind::Temporary,
                                )?;
                                let (normal, converted, decision) = self
                                    .decide_implicit_conversion(
                                        builder,
                                        previous,
                                        leaf_source,
                                        node,
                                        scope,
                                        source_value,
                                        prepared,
                                        destination,
                                        declared.as_deref(),
                                        preservation,
                                        None,
                                        stack,
                                    )?;
                                self.publish_implicit_conversion(
                                    builder,
                                    previous,
                                    source_value,
                                    converted,
                                    prepared,
                                    decision,
                                    ValueFlowKind::Local,
                                )?;
                                previous = normal;
                                prepared_values.insert(leaf_target.id(), prepared);
                            }
                        }
                    }
                }
                DecompositionStep::Leaf { target, source } => {
                    let point = self.session.add_node_point(builder, target, Vec::new())?;
                    self.session
                        .add_target_edge(builder, previous, EdgeTarget::normal(point))?;
                    let value = *prepared_values
                        .get(&target.id())
                        .expect("root boundary prepares tuple leaves before stores");
                    previous = if matches!(
                        target.kind(),
                        "member_access_expression" | "element_access_expression"
                    ) {
                        self.emit_location_assignment(
                            builder,
                            node,
                            target,
                            source,
                            point,
                            scope,
                            value,
                            Some(value),
                            None,
                            stack,
                        )?
                    } else {
                        let name_node = if target.kind() == "declaration_expression" {
                            required_field(target, "name")?
                        } else {
                            target
                        };
                        let name = node_text(self.prepared.source(), name_node)
                            .ok_or_else(|| missing_field(target, "name"))?;
                        let declaration = target.kind() == "declaration_expression"
                            || target
                                .parent()
                                .is_some_and(|parent| parent.kind() == "tuple_pattern");
                        let binding = if declaration {
                            self.local_declaration_value(name, name_node.start_byte())
                                .map(|value| (value, ValueFlowKind::Local))
                        } else {
                            self.assignment_binding(name, name_node.start_byte())
                        };
                        if name == "_" && binding.is_none() && !self.parameters.contains_key("_") {
                            point
                        } else if let Some((target_value, alias)) = binding {
                            self.emit_assignment_flow(builder, point, alias, value, target_value)?;
                            point
                        } else {
                            self.session.record_gap(
                                builder,
                                point,
                                SemanticGapSubject::Point,
                                SemanticCapability::Assignments,
                                SemanticGapKind::Unsupported,
                                "C# deconstruction name has no local or parameter binding",
                            )?;
                            point
                        }
                    };
                }
            }
        }
        if node.kind() == "assignment_expression" {
            let terminal = self.session.add_node_point(builder, node, Vec::new())?;
            self.session
                .add_target_edge(builder, previous, EdgeTarget::normal(terminal))?;
            self.record_deconstructing_assignment_result_gap(builder, terminal, node)?;
            previous = terminal;
        }
        self.session.add_target_edge(builder, previous, next)?;
        self.schedule_expressions(
            builder,
            entry,
            &evaluations,
            EdgeTarget::normal(start),
            scope,
            stack,
        )
    }

    fn record_deconstructing_assignment_result_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        node: Node<'tree>,
    ) -> Result<(), CSharpLoweringError> {
        let result = self.expression_value(
            builder,
            node,
            expression_value_kind(self.prepared.source(), node),
        )?;
        self.session.add_gap_with_impacts_and_discharge(
            builder,
            point,
            SemanticGapSubject::Value(result),
            SemanticCapability::Values,
            SemanticGapImpacts::NONE,
            SemanticGapKind::Unsupported,
            SemanticGapDischarge::DataDependency,
            "C# deconstructing assignment tuple result is not yet modeled",
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_location_assignment(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        target: Node<'tree>,
        source: Node<'tree>,
        point: ProgramPointId,
        scope: ScopeFrameId,
        value: ValueId,
        prepared: Option<ValueId>,
        result: Option<ValueId>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<ProgramPointId, CSharpLoweringError> {
        let preserved =
            self.identity_is_preserved(self.assignment_target_type(target).as_deref(), source);
        let store = self.memory_access_target(builder, point, target)?;
        if let Some(prepared) = prepared {
            if let Some(store) = store {
                self.session.record_gap(
                    builder, point, SemanticGapSubject::Point,
                    SemanticCapability::Calls, SemanticGapKind::Unknown,
                    "assignment target accessors and overloaded assignment conversions require type refinement",
                )?;
                self.implicit_abort_route(builder, node, point, scope, stack)?;
                self.emit_memory_store(builder, point, store, prepared)?;
            } else {
                self.session.record_gap(
                    builder,
                    point,
                    SemanticGapSubject::Point,
                    SemanticCapability::Assignments,
                    SemanticGapKind::Unsupported,
                    "C# deconstruction memory target has no resolved location",
                )?;
            }
            return Ok(point);
        }
        if !preserved && let Some(store) = store {
            let assigned =
                self.session
                    .add_node_value(builder, node, SemanticValueKind::Temporary)?;
            let declared = self.assignment_target_type(target);
            let (continuation, converted, decision) = self.decide_implicit_conversion(
                builder,
                point,
                source,
                node,
                scope,
                value,
                assigned,
                self.expression_type_identity(target),
                declared.as_deref(),
                Some(false),
                Some(assigned),
                stack,
            )?;
            // A decided conversion is either built in or publishes its own
            // operator call, so only an undecided one or an accessor can run
            // unrecorded code here.
            let unrecorded_code = !store.slot
                || matches!(
                    decision,
                    ImplicitConversionDecision::Unknown | ImplicitConversionDecision::Ref
                );
            if matches!(decision, ImplicitConversionDecision::Carry(..)) {
                self.publish_implicit_conversion(
                    builder,
                    point,
                    value,
                    converted,
                    assigned,
                    decision,
                    ValueFlowKind::Local,
                )?;
            }
            if unrecorded_code {
                self.session.record_gap(
                    builder, continuation, SemanticGapSubject::Point,
                    SemanticCapability::Calls, SemanticGapKind::Unknown,
                    "assignment target accessors and overloaded assignment conversions require type refinement",
                )?;
            }
            self.implicit_abort_route(builder, node, continuation, scope, stack)?;
            self.emit_memory_store(builder, continuation, store, assigned)?;
            if let Some(result) = result {
                self.append_effect(
                    builder,
                    continuation,
                    SemanticEffect::Assignment {
                        target: result,
                        value: assigned,
                    },
                )?;
            }
            return Ok(continuation);
        }
        if let Some(result) = result.filter(|_| preserved) {
            self.append_effect(
                builder,
                point,
                SemanticEffect::Assignment {
                    target: result,
                    value,
                },
            )?;
        } else if let Some(result) = result.filter(|_| store.is_none()) {
            self.session.record_gap(
                builder, point, SemanticGapSubject::Value(result),
                SemanticCapability::Values, SemanticGapKind::Unknown,
                "C# assignment result identity is unavailable until implicit conversion resolution is available",
            )?;
        }
        // Reaching here with a store means the value's identity is
        // preserved, so no conversion runs and only an accessor could.
        let accessor_may_run = store.as_ref().is_none_or(|store| !store.slot);
        if let Some(store) = store {
            self.emit_memory_store(builder, point, store, value)?;
        } else {
            self.session.record_gap(
                builder, point, SemanticGapSubject::Point,
                SemanticCapability::Assignments, SemanticGapKind::Unsupported,
                "tuple, deconstruction, and ref assignment targets are not yet lowered into memory flow",
            )?;
        }
        if accessor_may_run {
            self.session.record_gap(
                builder, point, SemanticGapSubject::Point,
                SemanticCapability::Calls, SemanticGapKind::Unknown,
                "assignment target accessors and overloaded assignment conversions require type refinement",
            )?;
        }
        self.implicit_abort_route(builder, node, point, scope, stack)?;
        Ok(point)
    }

    #[allow(clippy::too_many_arguments)]
    fn transparent_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        value: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let source = self.expression_value(
            builder,
            value,
            expression_value_kind(self.prepared.source(), value),
        )?;
        let target = self.expression_value(
            builder,
            node,
            expression_value_kind(self.prepared.source(), node),
        )?;
        let terminal = self
            .session
            .add_transparent_assignment(builder, node, source, target, next)?;
        stack.push(Work::Expression {
            node: value,
            entry,
            next: EdgeTarget::normal(terminal),
            scope,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn conversion_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        value: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let terminal = self.session.add_node_point(builder, node, Vec::new())?;
        let target = self.expression_value(
            builder,
            node,
            expression_value_kind(self.prepared.source(), node),
        )?;
        // Only a cast names its result type. `x as T` yields either a `T` or
        // null, and neither the choice nor the null is represented yet.
        let carry = (node.kind() == "cast_expression")
            .then(|| {
                let destination = self.type_node_identity(node.child_by_field_name("type")?)?;
                let source = self.expression_type_identity(value)?;
                self.cast_carry(source, destination)
                    .map(|carry| (carry, destination))
            })
            .flatten();
        let mut continuation = terminal;
        match carry {
            Some((CSharpValueCarry::UserDefined(operator), _)) => {
                let source = self.expression_value(
                    builder,
                    value,
                    expression_value_kind(self.prepared.source(), value),
                )?;
                continuation = self.emit_user_defined_conversion(
                    builder, terminal, node, scope, operator, source, target, stack,
                )?;
            }
            Some((carry, destination)) => {
                let source = self.expression_value(
                    builder,
                    value,
                    expression_value_kind(self.prepared.source(), value),
                )?;
                self.emit_carried_value(
                    builder,
                    terminal,
                    carry,
                    ValueFlowKind::Local,
                    (
                        self.expression_type_identity(value)
                            .expect("carry source is resolved"),
                        destination,
                    ),
                    source,
                    target,
                )?;
            }
            None if node.kind() == "cast_expression"
                && (self.expression_type_identity(value).is_none_or(|identity| {
                    matches!(identity, CSharpTypeIdentity::Unresolved(_))
                }) || node
                    .child_by_field_name("type")
                    .and_then(|ty| self.type_node_identity(ty))
                    .is_none_or(|identity| {
                        matches!(identity, CSharpTypeIdentity::Unresolved(_))
                    })) =>
            {
                let source = self.expression_value(
                    builder,
                    value,
                    expression_value_kind(self.prepared.source(), value),
                )?;
                (continuation, _) = self.emit_unknown_conversion(
                    builder,
                    terminal,
                    node,
                    scope,
                    source,
                    target,
                    ValueFlowKind::Local,
                    stack,
                )?;
            }
            None => {
                self.session.record_gap(
                    builder,
                    terminal,
                    SemanticGapSubject::Value(target),
                    SemanticCapability::Values,
                    SemanticGapKind::Unknown,
                    "C# cast/as identity is provisional until conversion resolution is available",
                )?;
            }
        }
        if node.kind() == "cast_expression" && continuation == terminal {
            // A resolved cast without a conversion call can throw on its own:
            // an invalid reference cast or a checked overflow routes an implicit
            // abort. A conversion call's exceptional continuation already
            // carries that route; adding a
            // second exceptional edge from the same invoke point would break
            // the one-continuation control-flow contract.
            self.implicit_abort_route(builder, node, terminal, scope, stack)?;
        }
        self.session.add_target_edge(builder, continuation, next)?;
        stack.push(Work::Expression {
            node: value,
            entry,
            next: EdgeTarget::normal(terminal),
            scope,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn condition(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        when_true: EdgeTarget,
        when_false: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        if let Some(value) = csharp_folded_boolean_constant(self.prepared.source(), node) {
            self.session
                .fold_constant_condition(builder, entry, value, when_true, when_false)?;
            return Ok(());
        }
        match (node.kind(), binary_operator(node)) {
            ("binary_expression", Some(operator @ ("&&" | "||"))) => {
                let left = required_field(node, "left")?;
                let right = required_field(node, "right")?;
                let right_entry = self.session.add_node_point(builder, right, Vec::new())?;
                let kind = match operator {
                    "&&" => ShortCircuitKind::And,
                    "||" => ShortCircuitKind::Or,
                    _ => unreachable!("the match arm selects C# boolean operators"),
                };
                schedule_short_circuit_condition(
                    stack,
                    kind,
                    (left, entry),
                    (right, right_entry),
                    when_true,
                    when_false,
                    scope,
                    Work::condition,
                );
                Ok(())
            }
            ("binary_expression", Some("??")) => {
                let left = required_field(node, "left")?;
                let right = required_field(node, "right")?;
                let right_entry = self.session.add_node_point(builder, right, Vec::new())?;
                let left_result = self.session.add_node_point(builder, left, Vec::new())?;
                self.session
                    .add_target_edge(builder, left_result, when_true)?;
                self.session
                    .add_target_edge(builder, left_result, when_false)?;
                stack.push(Work::Condition {
                    node: right,
                    entry: right_entry,
                    when_true,
                    when_false,
                    scope,
                });
                let null_test = self.session.add_node_point(builder, left, Vec::new())?;
                self.session.add_target_edge(
                    builder,
                    null_test,
                    EdgeTarget::conditional_true(left_result),
                )?;
                self.session.add_target_edge(
                    builder,
                    null_test,
                    EdgeTarget::conditional_false(right_entry),
                )?;
                stack.push(Work::Expression {
                    node: left,
                    entry,
                    next: EdgeTarget::normal(null_test),
                    scope,
                });
                Ok(())
            }
            ("is_pattern_expression", _) => {
                let operand = required_field(node, "expression")?;
                let mut pattern = required_field(node, "pattern")?;
                let (mut matched, mut unmatched) = (when_true, when_false);
                let mut negated = false;
                while matches!(pattern.kind(), "parenthesized_pattern" | "negated_pattern") {
                    if pattern.kind() == "negated_pattern" {
                        std::mem::swap(&mut matched, &mut unmatched);
                        negated = !negated;
                    }
                    pattern = first_named_child(pattern).expect("wrapped pattern has an operand");
                }
                let value = self.expression_value(
                    builder,
                    operand,
                    expression_value_kind(self.prepared.source(), operand),
                )?;
                let bound = self.establish_pattern_bindings(
                    builder,
                    pattern,
                    operand,
                    value,
                    matched.point,
                )?;
                let matched = EdgeTarget {
                    point: bound,
                    kind: matched.kind,
                };
                let decision = self.session.add_node_point(builder, node, Vec::new())?;
                let result = self.expression_value(builder, node, SemanticValueKind::Temporary)?;
                self.pattern_operation_gaps(builder, decision, pattern)?;
                let irrefutable =
                    brokk_bifrost_csharp::syntax::csharp_is_irrefutable_pattern(pattern);
                if irrefutable {
                    let constant =
                        self.value(builder, decision, SemanticValueKind::Boolean(!negated))?;
                    self.emit_assignment_flow(
                        builder,
                        decision,
                        ValueFlowKind::Local,
                        constant,
                        result,
                    )?;
                } else {
                    self.append_effect(
                        builder,
                        decision,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::LanguageDefined,
                            source: value,
                            target: result,
                        },
                    )?;
                    self.session.add_target_edge(builder, decision, unmatched)?;
                }
                self.session.add_target_edge(builder, decision, matched)?;
                self.session.add_guard_for_targets(
                    builder,
                    decision,
                    if irrefutable {
                        GuardPredicate::ConstantBoolean { value: !negated }
                    } else {
                        GuardPredicate::Opaque {
                            digest: GuardConditionDigest::from_syntax_kind(node.kind()),
                        }
                    },
                    (!irrefutable).then_some(result),
                    if negated {
                        (!irrefutable).then_some(unmatched)
                    } else {
                        Some(matched)
                    },
                    if negated {
                        Some(matched)
                    } else {
                        (!irrefutable).then_some(unmatched)
                    },
                )?;
                stack.push(Work::Expression {
                    node: operand,
                    entry,
                    next: EdgeTarget::normal(decision),
                    scope,
                });
                Ok(())
            }
            ("conditional_expression", _) => {
                let condition = required_field(node, "condition")?;
                let consequence = required_field(node, "consequence")?;
                let alternative = required_field(node, "alternative")?;
                let consequence_entry =
                    self.session
                        .add_node_point(builder, consequence, Vec::new())?;
                let alternative_entry =
                    self.session
                        .add_node_point(builder, alternative, Vec::new())?;
                schedule_conditional_choice(
                    stack,
                    (condition, entry),
                    (consequence, consequence_entry),
                    (alternative, alternative_entry),
                    when_true,
                    when_false,
                    scope,
                    Work::condition,
                );
                Ok(())
            }
            ("parenthesized_expression", _) => {
                let value = first_named_child(node).ok_or_else(|| missing_field(node, "value"))?;
                stack.push(Work::Condition {
                    node: value,
                    entry,
                    when_true,
                    when_false,
                    scope,
                });
                Ok(())
            }
            // `!` on a `bool` runs no user code and only swaps the arms. On a
            // type with a user-defined `!` the operand's own decision is
            // opaque, so swapping its arms claims nothing more.
            ("prefix_unary_expression", _)
                if node.child(0).is_some_and(|operator| operator.kind() == "!") =>
            {
                let operand =
                    first_named_child(node).ok_or_else(|| missing_field(node, "operand"))?;
                stack.push(Work::Condition {
                    node: operand,
                    entry,
                    when_true: when_false,
                    when_false: when_true,
                    scope,
                });
                Ok(())
            }
            _ => {
                let decision = self.session.add_node_point(builder, node, Vec::new())?;
                self.session.add_target_edge(builder, decision, when_true)?;
                self.session
                    .add_target_edge(builder, decision, when_false)?;
                let (predicate, subject) = match self.normalize_condition(builder, node)? {
                    Some(normalized) => normalized,
                    None => {
                        let subject = self.expression_value(
                            builder,
                            node,
                            expression_value_kind(self.prepared.source(), node),
                        )?;
                        let predicate = GuardPredicate::Opaque {
                            digest: GuardConditionDigest::from_syntax_kind(node.kind()),
                        };
                        (predicate, subject)
                    }
                };
                self.session.add_guard_for_targets(
                    builder,
                    decision,
                    predicate,
                    Some(subject),
                    Some(when_true),
                    Some(when_false),
                )?;
                stack.push(Work::Expression {
                    node,
                    entry,
                    next: EdgeTarget::normal(decision),
                    scope,
                });
                Ok(())
            }
        }
    }

    /// Records the open operation boundary of a pattern that
    /// [`pattern_runs_user_operations`] reports, at a point that holds no other
    /// call or exceptional-control gap. A switch expression's dispatch already
    /// holds an exceptional-control gap, so it names both causes itself.
    fn pattern_operation_gaps(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        pattern: Node<'tree>,
    ) -> Result<(), CSharpLoweringError> {
        if pattern_runs_user_operations(pattern) {
            for capability in [
                SemanticCapability::Calls,
                SemanticCapability::ExceptionalControlFlow,
            ] {
                self.session.record_gap(
                    builder,
                    point,
                    SemanticGapSubject::Point,
                    capability,
                    SemanticGapKind::Unsupported,
                    PATTERN_OPERATIONS_GAP,
                )?;
            }
        }
        Ok(())
    }

    /// Only the selected match edge reaches these assignments. Nested property,
    /// positional and list projections need their own value producer; until it
    /// exists they retain a scoped gap rather than impersonating the whole input.
    ///
    /// The selected edge's guard fact covers the edge into this point, and the
    /// point has exactly one outgoing edge, so its continuation is `Normal`.
    /// Emitting the arm's conditional kind here would publish a second arm no
    /// guard fact can name (#16612); switch patterns already continue this way.
    fn establish_pattern_bindings(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        pattern: Node<'tree>,
        operand: Node<'tree>,
        value: ValueId,
        next: ProgramPointId,
    ) -> Result<ProgramPointId, CSharpLoweringError> {
        let bindings = csharp_local_binding_inventory(pattern, self.prepared.source(), true);
        if bindings.is_empty() {
            return Ok(next);
        }
        let point = self.session.add_node_point(builder, pattern, Vec::new())?;
        for (name, owner, declaration) in bindings {
            let target = self
                .local_declaration_value(&name, declaration.start_byte())
                .expect("pattern binding was inventoried");
            if csharp_pattern_input(owner) != Some(operand) {
                self.establish_unknown_local(
                    builder,
                    point,
                    declaration,
                    target,
                    SemanticValueKind::Temporary,
                    "nested pattern component value is not lowered",
                )?;
                continue;
            }
            let source_type = self.expression_type_identity(operand);
            let destination = match owner.child_by_field_name("type") {
                Some(ty) if ty.kind() != "implicit_type" => self.type_node_identity(ty),
                _ => source_type,
            };
            // Pattern matching never invokes user-defined conversions. On a
            // successful type test reference casts alias and value casts unbox.
            let carry = source_type
                .zip(destination)
                .and_then(|(source, destination)| self.language_carry(source, destination))
                .or_else(|| match (source_type, destination) {
                    (Some(source), Some(destination))
                        if source.is_reference_type() && destination.is_value_type() =>
                    {
                        Some(CSharpValueCarry::Transfer(TransferKind::Unboxing))
                    }
                    (Some(source), Some(destination))
                        if destination.is_reference_type() && source.is_reference_type() =>
                    {
                        Some(CSharpValueCarry::Alias)
                    }
                    _ => None,
                });
            if let Some(carry) = carry {
                self.emit_carried_value(
                    builder,
                    point,
                    carry,
                    ValueFlowKind::Local,
                    (
                        source_type.expect("known source"),
                        destination.expect("known destination"),
                    ),
                    value,
                    target,
                )?;
            } else {
                self.emit_assignment_flow(
                    builder,
                    point,
                    ValueFlowKind::LanguageDefined,
                    value,
                    target,
                )?;
                self.session.record_gap(
                    builder,
                    point,
                    SemanticGapSubject::Value(target),
                    SemanticCapability::Values,
                    SemanticGapKind::Unknown,
                    "pattern conversion is not lowered for these operand and binding types",
                )?;
            }
        }
        self.session
            .add_target_edge(builder, point, EdgeTarget::normal(next))?;
        Ok(point)
    }

    fn establish_unknown_local(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        declaration: Node<'tree>,
        target: ValueId,
        kind: SemanticValueKind,
        detail: &'static str,
    ) -> Result<(), CSharpLoweringError> {
        let value = self.session.add_node_value(builder, declaration, kind)?;
        self.session.record_gap(
            builder,
            point,
            SemanticGapSubject::Value(value),
            SemanticCapability::Values,
            SemanticGapKind::Unknown,
            detail,
        )?;
        self.emit_assignment_flow(builder, point, ValueFlowKind::Local, value, target)
    }

    /// A guard the scalar solver can decide: a truth test, an ordered or
    /// equality comparison with a decimal integer literal, a `string`
    /// equality (`==`, `!=` or ordinal `Equals`) with a string literal, or a
    /// `null` test, of one local or by-value parameter whose predefined type makes the
    /// operator the built-in one. A user-defined type may overload `<`, `==` or `true`,
    /// and `nint`/`nuint` have a platform width, so every other condition
    /// stays opaque.
    fn normalize_condition(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<Option<(GuardPredicate, ValueId)>, CSharpLoweringError> {
        use crate::analyzer::csharp::semantic::CSharpPredefinedType::Bool;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::Byte;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::Char;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::Int;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::Long;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::Object;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::SByte;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::Short;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::String;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::UInt;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::ULong;

        use crate::analyzer::csharp::semantic::CSharpPredefinedType::UShort;
        let source = self.prepared.source();
        let lexical_type = |this: &Self, operand: Node<'tree>| {
            if operand.kind() != "identifier" || this.implicit_member(operand).is_some() {
                return None;
            }
            let name = node_text(source, operand)?;
            if this.local_binding_at(name, operand.start_byte()).is_none()
                && this.by_reference_parameters.contains(name)
            {
                return None;
            }
            match this.binding_resolved_type(name, operand.start_byte())? {
                CSharpTypeIdentity::Predefined(predefined) => Some(predefined),
                CSharpTypeIdentity::Declared { .. }
                | CSharpTypeIdentity::Array { .. }
                | CSharpTypeIdentity::Unresolved(_) => None,
            }
        };
        if lexical_type(self, node) == Some(Bool) {
            let value = self.expression_value(builder, node, SemanticValueKind::Temporary)?;
            return Ok(Some((GuardPredicate::Truthy { value }, value)));
        }
        if node.kind() == "invocation_expression" {
            let Some((subject, constant)) = string_equals_operands(source, node)
                .filter(|(subject, _)| lexical_type(self, *subject) == Some(String))
            else {
                return Ok(None);
            };
            let constant =
                self.expression_value(builder, constant, expression_value_kind(source, constant))?;
            let subject = self.expression_value(builder, subject, SemanticValueKind::Temporary)?;
            return Ok(Some((
                GuardPredicate::ConstantEquality {
                    negated: false,
                    constant,
                },
                subject,
            )));
        }
        if node.kind() != "binary_expression" {
            return Ok(None);
        }
        let (Some(operator), Some(left), Some(right)) = (
            node.child_by_field_name("operator"),
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return Ok(None);
        };
        let equal_on_true = match operator.kind() {
            "==" => Some(true),
            "!=" => Some(false),
            _ => None,
        };
        let is_constant = |operand: Node<'tree>| {
            matches!(operand.kind(), "null_literal" | "integer_literal")
                || is_string_literal_kind(operand.kind())
        };
        let (subject, constant, reversed) = match (is_constant(left), is_constant(right)) {
            (false, true) => (left, right, false),
            (true, false) => (right, left, true),
            _ => return Ok(None),
        };
        let Some(subject_type) = lexical_type(self, subject) else {
            return Ok(None);
        };
        let predicate = if constant.kind() == "null_literal" {
            // `object` compares references and `string` has the library's
            // own equality, so neither runs user code against `null`.
            let (Some(null_on_true), Object | String) = (equal_on_true, subject_type) else {
                return Ok(None);
            };
            GuardPredicate::NullComparison { null_on_true }
        } else if is_string_literal_kind(constant.kind()) {
            // `string` equality is the library's ordinal comparison, so it
            // runs no user code; `object` would compare references.
            let (Some(equal_on_true), String) = (equal_on_true, subject_type) else {
                return Ok(None);
            };
            let constant =
                self.expression_value(builder, constant, expression_value_kind(source, constant))?;
            GuardPredicate::ConstantEquality {
                negated: !equal_on_true,
                constant,
            }
        } else {
            if !matches!(
                subject_type,
                SByte | Byte | Short | UShort | Int | UInt | Long | ULong | Char
            ) || csharp_integer_literal_value(source, constant).is_none()
            {
                return Ok(None);
            }
            let constant =
                self.expression_value(builder, constant, expression_value_kind(source, constant))?;
            let relation = IntegerComparison::from_operator(operator.kind());
            match (relation, equal_on_true) {
                (Some(relation), _) => GuardPredicate::OrderedIntegerComparison {
                    relation: if reversed {
                        relation.reverse()
                    } else {
                        relation
                    },
                    constant,
                },
                (None, Some(equal_on_true)) => GuardPredicate::ConstantEquality {
                    negated: !equal_on_true,
                    constant,
                },
                (None, None) => return Ok(None),
            }
        };
        let subject = self.expression_value(builder, subject, SemanticValueKind::Temporary)?;
        Ok(Some((predicate, subject)))
    }

    #[allow(clippy::too_many_arguments)]
    fn statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        _attached_label: Option<&'tree str>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        match node.kind() {
            "block" | "compilation_unit" => {
                let children = named_children(node)
                    .into_iter()
                    .filter(|child| is_statement_kind(child.kind()))
                    .collect::<Vec<_>>();
                self.schedule_statements(builder, entry, &children, next, scope, stack)
            }
            "expression_statement" => {
                if let Some(expression) = first_named_child(node) {
                    stack.push(Work::Expression {
                        node: expression,
                        entry,
                        next,
                        scope,
                    });
                    Ok(())
                } else {
                    self.session.add_target_edge(builder, entry, next)
                }
            }
            "return_statement" => {
                let terminal = if let Some(value_node) = first_named_child(node) {
                    let point = self.session.add_node_point(builder, node, Vec::new())?;
                    let source =
                        self.expression_value(builder, value_node, expression_value_kind(self.prepared.source(), value_node))?;
                    let value = self.value(builder, point, SemanticValueKind::Return)?;
                    // A by-value return leaves the returned expression's
                    // storage behind: the caller receives its own copy, so the
                    // returned value gets independent storage here rather than
                    // being republished as the local the body still owns.
                    let source = match (!self.is_async)
                        .then(|| self.return_carry(value_node))
                        .flatten()
                    {
                        Some((carry @ CSharpValueCarry::Transfer(_), destination)) => {
                            let transferred =
                                self.value(builder, point, SemanticValueKind::Temporary)?;
                            let types = (self.expression_type_identity(value_node).expect("carry source is resolved"), destination);
                            self.emit_carried_value(
                                builder,
                                point,
                                carry,
                                ValueFlowKind::Local,
                                types,
                                source,
                                transferred,
                            )?;
                            if carry.copied_slot_type(types).is_some() {
                                // Every carry that fills copied slots (see emit_carried_value)
                                // defines its destination before the slot stores, so that
                                // whole read sees an empty aggregate. Read the filled copy at
                                // the return point.
                                let consumed = self.value(builder, point, SemanticValueKind::Temporary)?;
                                self.emit_assignment_flow(builder, point, ValueFlowKind::Local, transferred, consumed)?;
                                consumed
                            } else {
                                transferred
                            }
                        }
                        Some((CSharpValueCarry::Alias | CSharpValueCarry::SameTypeUnknown | CSharpValueCarry::UserDefined(_), _))
                        | None => source,
                    };
                    let source = self.completed_task_value(builder, point, source)?;
                    self.append_effect(
                        builder,
                        point,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::Return,
                            source,
                            target: value,
                        },
                    )?;
                    self.append_effect(
                        builder,
                        point,
                        SemanticEffect::ProcedureReturn { value: Some(value) },
                    )?;
                    stack.push(Work::Expression {
                        node: value_node,
                        entry,
                        next: EdgeTarget::normal(point),
                        scope,
                    });
                    point
                } else {
                    self.append_effect(
                        builder,
                        entry,
                        SemanticEffect::ProcedureReturn { value: None },
                    )?;
                    entry
                };
                self.abrupt(
                    builder,
                    terminal,
                    scope,
                    CompletionKind::Return,
                    None,
                    stack,
                )
            }
            "throw_statement" => {
                let value_node = first_named_child(node);
                let terminal = if value_node.is_some() {
                    self.session.add_node_point(builder, node, Vec::new())?
                } else {
                    entry
                };
                let value = value_node
                    .map(|_| self.value(builder, terminal, SemanticValueKind::Exception))
                    .transpose()?;
                self.append_effect(builder, terminal, SemanticEffect::Throw { value })?;
                if let Some(value_node) = value_node {
                    stack.push(Work::Expression {
                        node: value_node,
                        entry,
                        next: EdgeTarget::normal(terminal),
                        scope,
                    });
                }
                self.abrupt(builder, terminal, scope, CompletionKind::Throw, None, stack)
            }
            "yield_statement" => {
                let value_node = if has_direct_token(node, "return") && !node.has_error() {
                    first_named_child(node)
                } else {
                    None
                };
                let terminal = if value_node.is_some() {
                    self.session.add_node_point(builder, node, Vec::new())?
                } else {
                    entry
                };
                if let Some(value_node) = value_node {
                    self.session.add_partial_generator_normal_continuation(
                        builder,
                        terminal,
                        next,
                        "yield suspension and resumption are not lowered",
                    )?;
                    self.session.record_gap(
                        builder,
                        terminal,
                        SemanticGapSubject::Point,
                        SemanticCapability::ResourceManagement,
                        SemanticGapKind::Unsupported,
                        "early iterator disposal and enclosing finally cleanup are not lowered",
                    )?;
                    stack.push(Work::Expression {
                        node: value_node,
                        entry,
                        next: EdgeTarget::normal(terminal),
                        scope,
                    });
                    return Ok(());
                }
                self.session.record_gap(
                    builder,
                    terminal,
                    SemanticGapSubject::Point,
                    SemanticCapability::GeneratorSuspension,
                    SemanticGapKind::Unsupported,
                    "yield suspension and resumption are not lowered",
                )
            }
            "break_statement" | "continue_statement" => {
                let kind = if node.kind() == "break_statement" {
                    CompletionKind::Break
                } else {
                    CompletionKind::Continue
                };
                self.abrupt(builder, entry, scope, kind, None, stack)
            }
            "goto_statement" => {
                let Some(label) = csharp_goto_label(node, self.prepared.source()) else {
                    return self.session.record_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::NonLocalControl,
                        SemanticGapKind::Unsupported,
                        "goto case/default and recovered goto targets are not lowered",
                    );
                };
                let exact = self.labels.get_mut(label).and_then(|label| {
                    let statement = label.statement?;
                    label.gotos.push(entry);
                    Some(statement)
                });
                let Some(target) = exact else {
                    return self.session.record_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::NonLocalControl,
                        SemanticGapKind::Unsupported,
                        "goto target is outside the exact label index",
                    );
                };
                self.session
                    .add_target_edge(builder, entry, EdgeTarget::normal(target))
            }
            "labeled_statement" => {
                let exact_label = csharp_labeled_statement_name(node, self.prepared.source())
                    .and_then(|label| self.labels.get(label)?.statement)
                    .is_some_and(|target| target == entry);
                if !exact_label {
                    self.session.record_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::NonLocalControl,
                        SemanticGapKind::Unsupported,
                        "incoming goto edges to this label are not lowered",
                    )?;
                }
                let body = named_children(node)
                    .into_iter()
                    .find(|child| child.kind() != "identifier")
                    .ok_or_else(|| missing_field(node, "body"))?;
                stack.push(Work::Statement {
                    node: body,
                    entry,
                    next,
                    scope,
                });
                Ok(())
            }
            "if_statement" => {
                let condition = required_field(node, "condition")?;
                let consequence = required_field(node, "consequence")?;
                let alternative = node.child_by_field_name("alternative");
                let consequence_entry = self.session.add_node_point(builder, consequence, Vec::new())?;
                stack.push(Work::Statement {
                    node: consequence,
                    entry: consequence_entry,
                    next,
                    scope,
                });
                let false_target = if let Some(alternative) = alternative {
                    let alternative_entry = self.session.add_node_point(builder, alternative, Vec::new())?;
                    stack.push(Work::Statement {
                        node: alternative,
                        entry: alternative_entry,
                        next,
                        scope,
                    });
                    EdgeTarget::conditional_false(alternative_entry)
                } else {
                    EdgeTarget::conditional_false(next.point)
                };
                stack.push(Work::Condition {
                    node: condition,
                    entry,
                    when_true: EdgeTarget::conditional_true(consequence_entry),
                    when_false: false_target,
                    scope,
                });
                Ok(())
            }
            "while_statement" => {
                let condition = required_field(node, "condition")?;
                let body = required_field(node, "body")?;
                let condition_entry = self.session.add_node_point(builder, condition, Vec::new())?;
                let body_entry = self.session.add_node_point(builder, body, Vec::new())?;
                // Each iteration re-enters the condition.
                self.session
                    .record_loop_site(builder, node, condition_entry, body_entry)?;
                let loop_scope = builder.push_scope(
                    Some(scope),
                    ScopeBinding::Loop {
                        label: None,
                        break_target: next.point,
                        break_edge_kind: next.kind,
                        continue_target: condition_entry,
                        continue_edge_kind: ControlEdgeKind::LoopBack,
                    },
                )?;
                stack.push(Work::Statement {
                    node: body,
                    entry: body_entry,
                    next: EdgeTarget::loop_back(condition_entry),
                    scope: loop_scope,
                });
                stack.push(Work::Condition {
                    node: condition,
                    entry: condition_entry,
                    when_true: EdgeTarget::conditional_true(body_entry),
                    when_false: EdgeTarget::conditional_false(next.point),
                    scope: loop_scope,
                });
                self.session.add_target_edge(builder, entry, EdgeTarget::normal(condition_entry))
            }
            "do_statement" => {
                let body = required_field(node, "body")?;
                let condition = required_field(node, "condition")?;
                let condition_entry = self.session.add_node_point(builder, condition, Vec::new())?;
                // A do body starts every iteration, so it is its own header.
                self.session.record_loop_site(builder, node, entry, entry)?;
                let loop_scope = builder.push_scope(
                    Some(scope),
                    ScopeBinding::Loop {
                        label: None,
                        break_target: next.point,
                        break_edge_kind: next.kind,
                        continue_target: condition_entry,
                        continue_edge_kind: ControlEdgeKind::Normal,
                    },
                )?;
                stack.push(Work::Condition {
                    node: condition,
                    entry: condition_entry,
                    when_true: EdgeTarget::loop_back(entry),
                    when_false: EdgeTarget::conditional_false(next.point),
                    scope: loop_scope,
                });
                stack.push(Work::Statement {
                    node: body,
                    entry,
                    next: EdgeTarget::normal(condition_entry),
                    scope: loop_scope,
                });
                Ok(())
            }
            "for_statement" => self.for_statement(builder, node, entry, next, scope, None, stack),
            "foreach_statement" => self.foreach_statement(builder, node, entry, next, scope, stack),
            "switch_statement" => self.switch_statement(builder, node, entry, next, scope, stack),
            "try_statement" => self.try_statement(builder, node, entry, next, scope, stack),
            "using_statement" => self.using_statement(builder, node, entry, next, scope, stack),
            "lock_statement" => self.lock_statement(builder, node, entry, next, scope, stack),
            "fixed_statement" => self.fixed_statement(builder, node, entry, next, scope, stack),
            "checked_statement" | "unsafe_statement" => {
                if node.kind() == "checked_statement" {
                    self.session.record_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::ExceptionalControlFlow,
                        SemanticGapKind::Unsupported,
                        "checked overflow exceptions from enclosed operators are not fully lowered",
                    )?;
                }
                let body = first_named_child(node).ok_or_else(|| missing_field(node, "body"))?;
                stack.push(Work::Statement {
                    node: body,
                    entry,
                    next,
                    scope,
                });
                Ok(())
            }
            kind if is_conditional_compilation_kind(kind) => {
                self.session.record_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::NormalControlFlow,
                    SemanticGapKind::Unsupported,
                    "conditional-compilation branch selection depends on an unavailable preprocessor configuration",
                )
            }
            "local_declaration_statement" => {
                let declaration = named_children(node)
                    .into_iter()
                    .find(|child| child.kind() == "variable_declaration")
                    .ok_or_else(|| missing_field(node, "declaration"))?;
                if has_direct_token(node, "using") {
                    self.session.record_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::ResourceManagement,
                        SemanticGapKind::Unsupported,
                        "using-declaration disposal at the enclosing scope boundary is not lowered",
                    )?;
                    self.session.record_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::CleanupControlFlow,
                        SemanticGapKind::Unsupported,
                        "using-declaration return and exception cleanup routes are not lowered",
                    )?;
                    if has_direct_token(node, "await") {
                        self.session.record_gap(
                            builder,
                            entry,
                            SemanticGapSubject::Point,
                            SemanticCapability::AsyncSuspendResume,
                            SemanticGapKind::Unsupported,
                            "await using disposal suspension is not lowered",
                        )?;
                    }
                }
                self.local_declaration(builder, declaration, entry, next, scope, stack)
            }
            "empty_statement"
            | "local_function_statement"
            | "method_declaration"
            | "constructor_declaration"
            | "destructor_declaration"
            | "operator_declaration"
            | "conversion_operator_declaration"
            | "property_declaration"
            | "indexer_declaration"
            | "event_declaration"
            | "accessor_declaration"
            | "class_declaration"
            | "interface_declaration"
            | "struct_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "record_struct_declaration" => self.session.add_target_edge(builder, entry, next),
            _ => self.unhandled_control_syntax(builder, node, entry, next),
        }
    }

    /// The terminal point of a member or element access: its abort route, the
    /// accessor code it can run, and its load when the access is a read.
    fn member_access_terminal(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        terminal: ProgramPointId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        // Simple writes check the location at the assignment's store point.
        // Updates still read the location before evaluating the right operand.
        if !access_is_write_target(node) || node.parent().is_some_and(is_update_expression) {
            self.implicit_abort_route(builder, node, terminal, scope, stack)?;
        }
        // The lowered route answers where an abort goes, not what a
        // property getter, an indexer, or a type initializer the
        // access can enter does. That is an invocation question, so it
        // is a `Calls` claim like the user-defined operator one, not an
        // `ExceptionalControlFlow` claim: the solver reads a point
        // claim of that capability as an unlowered abort route and
        // reopens every caller's exceptional return (#3679).
        self.session.record_gap(
            builder,
            terminal,
            SemanticGapSubject::Point,
            SemanticCapability::Calls,
            SemanticGapKind::Unknown,
            "property or element access can invoke accessor, indexer, or type-initializer user code whose value and effect semantics are not modeled",
        )?;
        // A read of a member or an element loads from a location
        // (#2661). A write target and a method group are not reads at
        // all: the target's own store already represents the write,
        // and `obj.Method()` names a method group whose call site the
        // invocation already publishes.
        if !access_is_write_target(node) && !access_is_call_target(node) {
            self.emit_memory_load(builder, terminal, node)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let result = self.expression_value(
            builder,
            node,
            expression_value_kind(self.prepared.source(), node),
        )?;
        if matches!(node.kind(), "identifier" | "this" | "base") {
            self.emit_lexical_input_flow(builder, node, entry, result)?;
        }
        match node.kind() {
            "object_creation_expression"
                if is_intrinsic_object_construction(node, self.prepared.source()) =>
            {
                self.intrinsic_object_construction(builder, node, entry, next, scope, stack)
            }
            "invocation_expression"
            | "object_creation_expression"
            | "implicit_object_creation_expression"
            | "constructor_initializer" => {
                self.call_expression(builder, node, entry, next, scope, stack)
            }
            "is_pattern_expression" => {
                let merge = self.session.add_node_point(builder, node, Vec::new())?;
                self.session.add_target_edge(builder, merge, next)?;
                self.condition(
                    builder,
                    node,
                    entry,
                    EdgeTarget::conditional_true(merge),
                    EdgeTarget::conditional_false(merge),
                    scope,
                    stack,
                )
            }
            "switch_expression" => self.switch_expression(builder, node, entry, next, scope, stack),
            "lambda_expression" | "anonymous_method_expression" => {
                self.callable_expression(builder, node, entry, next)
            }
            "conditional_expression" => {
                let condition = required_field(node, "condition")?;
                let consequence = required_field(node, "consequence")?;
                let alternative = required_field(node, "alternative")?;
                let consequence_entry =
                    self.session
                        .add_node_point(builder, consequence, Vec::new())?;
                let alternative_entry =
                    self.session
                        .add_node_point(builder, alternative, Vec::new())?;
                let consequence_terminal =
                    self.session
                        .add_node_point(builder, consequence, Vec::new())?;
                let alternative_terminal =
                    self.session
                        .add_node_point(builder, alternative, Vec::new())?;
                let consequence_value = self.expression_value(
                    builder,
                    consequence,
                    expression_value_kind(self.prepared.source(), consequence),
                )?;
                let alternative_value = self.expression_value(
                    builder,
                    alternative,
                    expression_value_kind(self.prepared.source(), alternative),
                )?;
                let result_type = self.expression_type_identity(node);
                for (branch, terminal, value) in [
                    (consequence, consequence_terminal, consequence_value),
                    (alternative, alternative_terminal, alternative_value),
                ] {
                    let mut selected = value;
                    if let Some(ty) = result_type {
                        selected = self.rvalue_of_same_type(builder, terminal, ty, value)?;
                    } else {
                        self.session.append_unproven_language_defined_value_flows(
                            builder,
                            terminal,
                            [value],
                            result,
                            "a C# conditional branch may run a user-defined conversion",
                        )?;
                    }
                    self.conditional_branch_result(
                        builder,
                        branch,
                        terminal,
                        result,
                        result_type.map(|_| selected),
                        next,
                        scope,
                        stack,
                    )?;
                }
                stack.push(Work::Expression {
                    node: alternative,
                    entry: alternative_entry,
                    next: EdgeTarget::normal(alternative_terminal),
                    scope,
                });
                stack.push(Work::Expression {
                    node: consequence,
                    entry: consequence_entry,
                    next: EdgeTarget::normal(consequence_terminal),
                    scope,
                });
                stack.push(Work::Condition {
                    node: condition,
                    entry,
                    when_true: EdgeTarget::conditional_true(consequence_entry),
                    when_false: EdgeTarget::conditional_false(alternative_entry),
                    scope,
                });
                Ok(())
            }
            "binary_expression" if binary_operator(node) == Some("??") => {
                let left = required_field(node, "left")?;
                let right = required_field(node, "right")?;
                let decision = self.coalescing_decision(
                    left,
                    right,
                    self.expression_type_identity_and_non_null(left),
                    self.expression_type_identity_and_non_null(right),
                );
                let test = self.session.add_node_point(builder, left, Vec::new())?;
                let mut branches = Vec::new();
                if let Some(arm) = decision.left {
                    let left_terminal = self.session.add_node_point(builder, left, Vec::new())?;
                    let left_value = self.expression_value(
                        builder,
                        left,
                        expression_value_kind(self.prepared.source(), left),
                    )?;
                    self.session.add_target_edge(
                        builder,
                        test,
                        EdgeTarget::conditional_true(left_terminal),
                    )?;
                    branches.push((left, left_terminal, left_value, arm));
                }
                // An operand that cannot be evaluated keeps its points but has no
                // incoming edge, as the dead side of a constant condition does.
                let right_entry = self.session.add_node_point(builder, right, Vec::new())?;
                if decision.right.is_some() {
                    self.session.add_target_edge(
                        builder,
                        test,
                        EdgeTarget::conditional_false(right_entry),
                    )?;
                }
                let right_next = match decision.right {
                    None | Some(CoalescingArm::Abrupt) => next,
                    Some(arm) => {
                        let right_terminal =
                            self.session.add_node_point(builder, right, Vec::new())?;
                        let right_value = self.expression_value(
                            builder,
                            right,
                            expression_value_kind(self.prepared.source(), right),
                        )?;
                        branches.push((right, right_terminal, right_value, arm));
                        EdgeTarget::normal(right_terminal)
                    }
                };
                stack.push(Work::Expression {
                    node: right,
                    entry: right_entry,
                    next: right_next,
                    scope,
                });
                for (branch, terminal, value, arm) in branches {
                    match arm {
                        CoalescingArm::Identity => {
                            self.conditional_branch_result(
                                builder,
                                branch,
                                terminal,
                                result,
                                Some(value),
                                next,
                                scope,
                                stack,
                            )?;
                        }
                        CoalescingArm::UnmodeledValue => {
                            self.session.record_gap(
                                builder,
                                terminal,
                                SemanticGapSubject::Value(result),
                                SemanticCapability::Values,
                                SemanticGapKind::Unknown,
                                "C# null-coalescing operand unwrapping is not yet modeled",
                            )?;
                            self.session.add_target_edge(builder, terminal, next)?;
                        }
                        CoalescingArm::UnknownConversion => {
                            self.session.add_gap_with_impacts(
                                builder,
                                terminal,
                                SemanticGapSubject::Point,
                                SemanticCapability::Calls,
                                SemanticGapImpacts::single(SemanticGapImpact::HeapRead)
                                    .with(SemanticGapImpact::HeapWrite)
                                    .with(SemanticGapImpact::Aliasing),
                                SemanticGapKind::Unknown,
                                "C# coalescing conversion may invoke user code",
                            )?;
                            self.conditional_branch_result(
                                builder, branch, terminal, result, None, next, scope, stack,
                            )?;
                        }
                        CoalescingArm::Abrupt => {
                            unreachable!("abrupt coalescing arms do not enter normal merge")
                        }
                    }
                }
                stack.push(Work::Expression {
                    node: left,
                    entry,
                    next: EdgeTarget::normal(test),
                    scope,
                });
                Ok(())
            }
            "binary_expression" if matches!(binary_operator(node), Some("&&" | "||")) => {
                let left = required_field(node, "left")?;
                let right = required_field(node, "right")?;
                let right_entry = self.session.add_node_point(builder, right, Vec::new())?;
                stack.push(Work::Expression {
                    node: right,
                    entry: right_entry,
                    next,
                    scope,
                });
                let (when_true, when_false) = match binary_operator(node) {
                    Some("&&") => (
                        EdgeTarget::conditional_true(right_entry),
                        EdgeTarget::conditional_false(next.point),
                    ),
                    Some("||") => (
                        EdgeTarget::conditional_true(next.point),
                        EdgeTarget::conditional_false(right_entry),
                    ),
                    _ => unreachable!("guarded by short-circuit operator"),
                };
                stack.push(Work::Condition {
                    node: left,
                    entry,
                    when_true,
                    when_false,
                    scope,
                });
                Ok(())
            }
            "assignment_expression" if is_simple_assignment(node) => {
                self.assignment_expression(builder, node, entry, next, scope, stack)
            }
            "tuple_expression" | "anonymous_object_creation_expression" => {
                let children = if node.kind() == "tuple_expression" {
                    csharp_tuple_parts(node)
                } else {
                    runtime_expression_children(node)
                };
                let terminal = self.session.add_node_point(builder, node, Vec::new())?;
                self.add_aggregate_result_gap(builder, terminal, result, next)?;
                self.schedule_expressions(
                    builder,
                    entry,
                    &children,
                    EdgeTarget::normal(terminal),
                    scope,
                    stack,
                )
            }
            "range_expression" => {
                let children = runtime_expression_children(node);
                let terminal = self.session.add_node_point(builder, node, Vec::new())?;
                self.add_aggregate_result_gap(builder, terminal, result, next)?;
                if children.is_empty() {
                    return self.session.add_target_edge(
                        builder,
                        entry,
                        EdgeTarget::normal(terminal),
                    );
                }
                let mut current_entry = entry;
                let mut scheduled = Vec::with_capacity(children.len());
                for (index, child) in children.iter().copied().enumerate() {
                    let next_entry = if index + 1 < children.len() {
                        self.session
                            .add_node_point(builder, children[index + 1], Vec::new())?
                    } else {
                        terminal
                    };
                    let conversion = self.range_endpoint_conversion(child);
                    let destination = match conversion {
                        RangeEndpointConversion::InfallibleBuiltin => next_entry,
                        RangeEndpointConversion::FallibleBuiltin
                        | RangeEndpointConversion::UnknownConversion => {
                            let convert_point =
                                self.session.add_node_point(builder, child, Vec::new())?;
                            if matches!(conversion, RangeEndpointConversion::UnknownConversion) {
                                self.session.add_gap_with_impacts(
                                    builder,
                                    convert_point,
                                    SemanticGapSubject::Point,
                                    SemanticCapability::Calls,
                                    SemanticGapImpacts::single(SemanticGapImpact::HeapRead)
                                        .with(SemanticGapImpact::HeapWrite)
                                        .with(SemanticGapImpact::Aliasing),
                                    SemanticGapKind::Unknown,
                                    "C# range endpoint conversion may invoke user code",
                                )?;
                            }
                            self.implicit_abort_route(builder, child, convert_point, scope, stack)?;
                            self.session.add_target_edge(
                                builder,
                                convert_point,
                                EdgeTarget::normal(next_entry),
                            )?;
                            convert_point
                        }
                    };
                    scheduled.push(Work::Expression {
                        node: child,
                        entry: current_entry,
                        next: EdgeTarget::normal(destination),
                        scope,
                    });
                    current_entry = next_entry;
                }
                for work in scheduled.into_iter().rev() {
                    stack.push(work);
                }
                Ok(())
            }
            "assignment_expression"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|operator| {
                        COMPOUND_OPERATORS
                            .iter()
                            .any(|entry| entry.compound == operator.kind())
                    })
                    && runtime_expression_children(node).iter().all(|operand| {
                        self.expression_is_predefined(*operand)
                            || matches!(
                                self.expression_type_identity(*operand),
                                Some(CSharpTypeIdentity::Predefined(_))
                            )
                    }) =>
            {
                self.compound_assignment_expression(builder, node, entry, next, scope, stack)
            }
            "assignment_expression"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|operator| operator.kind() == "??=") =>
            {
                self.coalescing_assignment(builder, node, entry, next, scope, stack)
            }
            "await_expression" => self.await_expression(builder, node, entry, next, scope, stack),
            "throw_expression" => {
                let value_node = first_named_child(node)
                    .ok_or_else(|| missing_field(node, "thrown expression"))?;
                let terminal = self.session.add_node_point(builder, node, Vec::new())?;
                let value = self.value(builder, terminal, SemanticValueKind::Exception)?;
                self.append_effect(
                    builder,
                    terminal,
                    SemanticEffect::Throw { value: Some(value) },
                )?;
                stack.push(Work::Expression {
                    node: value_node,
                    entry,
                    next: EdgeTarget::normal(terminal),
                    scope,
                });
                self.abrupt(builder, terminal, scope, CompletionKind::Throw, None, stack)
            }
            "conditional_access_expression" => {
                let condition = required_field(node, "condition")?;
                let binding = named_children(node)
                    .into_iter()
                    .find(|child| child.id() != condition.id())
                    .ok_or_else(|| missing_field(node, "binding"))?;
                let binding_entry = self.session.add_node_point(builder, binding, Vec::new())?;
                let result = self.expression_value(
                    builder,
                    node,
                    expression_value_kind(self.prepared.source(), node),
                )?;
                self.session.add_gap_with_impacts_and_discharge(
                    builder,
                    binding_entry,
                    SemanticGapSubject::Value(result),
                    SemanticCapability::LocalFlow,
                    SemanticGapImpacts::NONE,
                    SemanticGapKind::Unsupported,
                    SemanticGapDischarge::DataDependency,
                    "conditional-access result is not modeled",
                )?;
                // The gap belongs to this access's own binding point. The
                // entry is shared with an enclosing access when the grammar
                // nests one inside another (`a?.b ?? c?.d` parses as
                // `(a?.b ?? c)?.d`, and `a?.b?.c` nests directly), and two
                // identical gaps at one point fail the IR gap contract.
                self.session.record_gap(
                    builder,
                    binding_entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::NormalControlFlow,
                    SemanticGapKind::Unsupported,
                    "conditional-access value propagation is represented only by its control split",
                )?;
                stack.push(Work::Expression {
                    node: binding,
                    entry: binding_entry,
                    next,
                    scope,
                });
                stack.push(Work::Condition {
                    node: condition,
                    entry,
                    when_true: EdgeTarget::conditional_true(binding_entry),
                    when_false: EdgeTarget::conditional_false(next.point),
                    scope,
                });
                Ok(())
            }
            "parenthesized_expression"
            | "checked_expression"
            | "ref_expression"
            | "makeref_expression"
            | "reftype_expression"
            | "refvalue_expression" => {
                // The context selects checks on enclosed operations; entering
                // checked/unchecked itself cannot throw.
                if let Some(value) = first_runtime_named_child(node) {
                    self.transparent_expression(builder, node, value, entry, next, scope, stack)
                } else {
                    self.session.add_target_edge(builder, entry, next)
                }
            }
            "cast_expression" | "as_expression" => {
                let value = node
                    .child_by_field_name("value")
                    .or_else(|| node.child_by_field_name("left"))
                    .or_else(|| first_runtime_named_child(node))
                    .ok_or_else(|| missing_field(node, "value"))?;
                self.conversion_expression(builder, node, value, entry, next, scope, stack)
            }
            "null_literal" => {
                self.expression_value(builder, node, SemanticValueKind::Null)?;
                self.session.add_target_edge(builder, entry, next)
            }
            "default_expression" if self.default_value_kind(node).is_some() => {
                let kind = self
                    .default_value_kind(node)
                    .expect("default type was classified");
                self.expression_value(builder, node, kind)?;
                self.session.add_target_edge(builder, entry, next)
            }
            "default_expression" => {
                let value = self.expression_value(
                    builder,
                    node,
                    expression_value_kind(self.prepared.source(), node),
                )?;
                self.session.record_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Value(value),
                    SemanticCapability::Values,
                    SemanticGapKind::Unknown,
                    "null/default object identity is not represented in the semantic value domain",
                )?;
                self.session.add_target_edge(builder, entry, next)
            }
            "variable_declaration" => {
                self.local_declaration(builder, node, entry, next, scope, stack)
            }
            "identifier" if self.implicit_member(node).is_some() => {
                // A simple name that denotes a member accesses it through the
                // implicit `this`, like `this.name`.
                let terminal = self.session.add_node_point(builder, node, Vec::new())?;
                self.member_access_terminal(builder, node, terminal, scope, stack)?;
                self.session
                    .add_target_edge(builder, entry, EdgeTarget::normal(terminal))?;
                self.session.add_target_edge(builder, terminal, next)
            }
            "member_access_expression"
            | "member_binding_expression"
            | "element_access_expression"
            | "element_binding_expression" => {
                // Receiver and index expressions are evaluated before the
                // access itself can throw. Keeping the exceptional boundary on
                // a terminal preserves conservative downstream control flow
                // without making the already-evaluated receiver incomplete.
                let terminal = self.session.add_node_point(builder, node, Vec::new())?;
                self.member_access_terminal(builder, node, terminal, scope, stack)?;
                self.session.add_target_edge(builder, terminal, next)?;
                let children = runtime_expression_children(node);
                self.schedule_expressions(
                    builder,
                    entry,
                    &children,
                    EdgeTarget::normal(terminal),
                    scope,
                    stack,
                )
            }
            "interpolated_string_expression" | "interpolation" => {
                let values = if node.kind() == "interpolated_string_expression" {
                    named_children(node)
                        .into_iter()
                        .filter(|child| child.kind() == "interpolation")
                        .collect::<Vec<_>>()
                } else {
                    runtime_expression_children(node)
                };
                let terminal = self.session.add_node_point(builder, node, Vec::new())?;
                let result = self.expression_value(
                    builder,
                    node,
                    expression_value_kind(self.prepared.source(), node),
                )?;
                self.derive_from_operands(
                    builder, result, &values, entry, terminal, next, scope, stack,
                )
            }
            "query_expression" => {
                self.session.record_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::DeferredExecution,
                    SemanticGapKind::Unsupported,
                    "query-expression deferred iterator execution is not lowered",
                )?;
                self.session.record_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::Calls,
                    SemanticGapKind::Unsupported,
                    "query-expression translation into method calls is not lowered",
                )?;
                let children = runtime_expression_children(node);
                self.schedule_expressions(builder, entry, &children, next, scope, stack)
            }
            "spread_element" => {
                let operation = self.session.add_node_point(builder, node, Vec::new())?;
                self.session.record_gap(
                    builder,
                    operation,
                    SemanticGapSubject::Point,
                    SemanticCapability::Calls,
                    SemanticGapKind::Unknown,
                    "collection spread enumeration may invoke user code",
                )?;
                self.implicit_abort_route(builder, node, operation, scope, stack)?;
                self.session.add_target_edge(builder, operation, next)?;
                let children = runtime_expression_children(node);
                self.schedule_expressions(
                    builder,
                    entry,
                    &children,
                    EdgeTarget::normal(operation),
                    scope,
                    stack,
                )
            }
            "collection_expression"
                if !matches!(
                    self.collection_target_type(node),
                    Some(CSharpTypeIdentity::Array { .. })
                ) =>
            {
                self.lower_collection_calls(builder, node, entry, next, scope, stack)
            }
            "prefix_unary_expression" | "postfix_unary_expression"
                if self.predefined_update_target(node).is_some() =>
            {
                self.predefined_update(builder, node, entry, next, scope, stack)
            }
            // An operator over predefined operands runs the language's own
            // operator, so its result derives from its operands and the flow
            // is publishable (#2661). An operator that could resolve to a
            // user-defined `operator` declaration keeps its decline, because
            // such a declaration returns whatever it likes.
            "binary_expression" | "prefix_unary_expression" | "postfix_unary_expression"
                if self.operation_is_builtin(node) =>
            {
                let children = runtime_expression_children(node);
                let terminal = self.session.add_node_point(builder, node, Vec::new())?;
                let result = self.expression_value(
                    builder,
                    node,
                    expression_value_kind(self.prepared.source(), node),
                )?;
                let operands = children
                    .iter()
                    .map(|child| {
                        self.expression_value(
                            builder,
                            *child,
                            expression_value_kind(self.prepared.source(), *child),
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                self.session
                    .append_language_defined_value_flows(builder, terminal, operands, result)?;
                if self.builtin_operation_can_throw(node) {
                    // Integral division by zero and checked-context overflow
                    // still throw. Neither embeds an operand value.
                    self.implicit_abort_route(builder, node, terminal, scope, stack)?;
                }
                self.session.add_target_edge(builder, terminal, next)?;
                self.schedule_expressions(
                    builder,
                    entry,
                    &children,
                    EdgeTarget::normal(terminal),
                    scope,
                    stack,
                )
            }
            "assignment_expression" if !is_simple_assignment(node) => {
                self.unknown_update(builder, node, entry, next, scope, stack)
            }
            "prefix_unary_expression" | "postfix_unary_expression"
                if is_update_expression(node) =>
            {
                self.unknown_update(builder, node, entry, next, scope, stack)
            }
            "assignment_expression"
            | "binary_expression"
            | "prefix_unary_expression"
            | "postfix_unary_expression"
            | "is_expression"
            | "array_creation_expression"
            | "implicit_array_creation_expression"
            | "collection_expression"
            | "initializer_expression"
            | "with_expression"
            | "stackalloc_expression"
            | "implicit_stackalloc_expression"
            | "argument"
            | "argument_list"
            | "bracketed_argument_list"
            | "collection_element"
            | "expression_element"
            | "variable_declarator"
            | "declaration_expression"
            | "sizeof_expression"
            | "typeof_expression" => {
                let assignment_gap =
                    node.kind() == "assignment_expression" || is_update_expression(node);
                let can_throw = operation_can_throw_implicitly(node);
                let invokes = may_invoke_user_code(node);
                let children = runtime_expression_children(node);
                let array_initializer = array_initializer_value(node);
                if !(assignment_gap || can_throw || invokes || array_initializer) {
                    // Containers such as argument lists and declarators only
                    // sequence their children; they have no operation point.
                    return self
                        .schedule_expressions(builder, entry, &children, next, scope, stack);
                }
                // C# evaluates operands left to right before the operator
                // applies, so its fault and its user-code call follow them.
                let operation = self.session.add_node_point(builder, node, Vec::new())?;
                let array = self.array_initializer_plan(node);
                // A `stackalloc` initializer builds no array object and
                // stores nothing.
                let unstored = match &array {
                    Some(plan) => plan.gap,
                    None => array_initializer.then_some("array elements are not stored"),
                };
                if let Some(message) = unstored {
                    let result = self.expression_value(
                        builder,
                        node,
                        expression_value_kind(self.prepared.source(), node),
                    )?;
                    self.add_unstored_elements_gap(builder, operation, result, message)?;
                }
                if assignment_gap {
                    self.session.record_gap(
                        builder,
                        operation,
                        SemanticGapSubject::Point,
                        SemanticCapability::Assignments,
                        SemanticGapKind::Unsupported,
                        "compound or increment/decrement assignment flow is not yet lowered",
                    )?;
                }
                if can_throw {
                    self.implicit_abort_route(builder, node, operation, scope, stack)?;
                }
                if invokes {
                    self.session.record_gap(
                        builder,
                        operation,
                        SemanticGapSubject::Point,
                        SemanticCapability::Calls,
                        SemanticGapKind::Unknown,
                        "property, indexer, conversion, or overloaded-operator invocation requires type refinement",
                    )?;
                }
                self.session.add_target_edge(builder, operation, next)?;
                let Some(plan) = array else {
                    return self.schedule_expressions(
                        builder,
                        entry,
                        &children,
                        EdgeTarget::normal(operation),
                        scope,
                        stack,
                    );
                };
                let stored = match &plan.elements {
                    Some(elements) => self.schedule_array_elements(
                        builder,
                        entry,
                        elements,
                        plan.element_type,
                        operation,
                        scope,
                        stack,
                    )?,
                    None => {
                        self.schedule_expressions(
                            builder,
                            entry,
                            &children,
                            EdgeTarget::normal(operation),
                            scope,
                            stack,
                        )?;
                        Vec::new()
                    }
                };
                if plan.allocation {
                    // Elements before the first spread sit at known ordinals.
                    let stored = stored
                        .into_iter()
                        .map_while(|value| value)
                        .collect::<Vec<_>>();
                    let result = self.expression_value(
                        builder,
                        node,
                        expression_value_kind(self.prepared.source(), node),
                    )?;
                    lower_array_initializer(self, builder, operation, result, &stored)?;
                }
                Ok(())
            }
            kind if is_runtime_leaf(kind) => self.session.add_target_edge(builder, entry, next),
            _ => self.unhandled_control_syntax(builder, node, entry, next),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn for_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        label: Option<&'tree str>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let body = required_field(node, "body")?;
        let initializers = children_by_field_name(node, "initializer")
            .into_iter()
            .filter(Node::is_named)
            .collect::<Vec<_>>();
        let condition = node.child_by_field_name("condition");
        let updates = children_by_field_name(node, "update")
            .into_iter()
            .filter(Node::is_named)
            .collect::<Vec<_>>();
        let has_first_iteration = csharp_for_has_first_iteration(
            self.prepared.source(),
            &initializers,
            condition,
            &updates,
        );
        let condition_entry = match condition {
            Some(condition) => self
                .session
                .add_node_point(builder, condition, Vec::new())?,
            None => self.session.add_node_point(builder, node, Vec::new())?,
        };
        let body_entry = self.session.add_node_point(builder, body, Vec::new())?;
        // Updates run before the condition, which starts every iteration.
        self.session
            .record_loop_site(builder, node, condition_entry, body_entry)?;
        let updates = updates
            .into_iter()
            .map(|update| {
                self.session
                    .add_node_point(builder, update, Vec::new())
                    .map(|entry| (update, entry))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let initializers = initializers
            .into_iter()
            .map(|initializer| {
                self.session
                    .add_node_point(builder, initializer, Vec::new())
                    .map(|entry| (initializer, entry))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let initial_condition_target = if has_first_iteration {
            ControlTarget::normal(body_entry)
        } else {
            ControlTarget::normal(condition_entry)
        };
        schedule_loop_flow(
            builder,
            &self.session,
            entry,
            next,
            scope,
            label.map(Box::<str>::from),
            &initializers,
            condition.map(|payload| (payload, condition_entry)),
            condition_entry,
            initial_condition_target,
            (body, body_entry),
            &updates,
            stack,
            Work::expression,
            Work::expression,
            Work::statement,
            Work::condition,
        )
        .map(|_| ())
    }

    #[allow(clippy::too_many_arguments)]
    fn foreach_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let iterable = required_field(node, "right")?;
        let binding = required_field(node, "left")?;
        let body = required_field(node, "body")?;
        let test = self.session.add_node_point(builder, node, Vec::new())?;
        let binding_entry = self.session.add_node_point(builder, binding, Vec::new())?;
        let body_entry = self.session.add_node_point(builder, body, Vec::new())?;
        let loop_scope = builder.push_scope(
            Some(scope),
            ScopeBinding::Loop {
                label: None,
                break_target: next.point,
                break_edge_kind: next.kind,
                continue_target: test,
                continue_edge_kind: ControlEdgeKind::LoopBack,
            },
        )?;
        let element_type = self.foreach_element_type_identity(iterable);
        if element_type.is_some() {
            self.implicit_abort_route(builder, node, test, scope, stack)?;
        } else {
            self.session.record_gap(
                builder,
                test,
                SemanticGapSubject::Point,
                SemanticCapability::Calls,
                SemanticGapKind::Unsupported,
                "implicit enumerator acquisition and MoveNext calls are not represented as call sites",
            )?;
            self.session.record_gap(
                builder,
                test,
                SemanticGapSubject::Point,
                SemanticCapability::ExceptionalControlFlow,
                SemanticGapKind::Unsupported,
                "implicit enumerator acquisition and advancement exceptions are not lowered",
            )?;
            self.session.record_gap(
                builder,
                test,
                SemanticGapSubject::Point,
                SemanticCapability::ResourceManagement,
                SemanticGapKind::Unsupported,
                "enumerator disposal and completion-sensitive cleanup are not lowered",
            )?;
        }
        if has_direct_token(node, "await") {
            self.session.record_gap(
                builder,
                test,
                SemanticGapSubject::Point,
                SemanticCapability::AsyncSuspendResume,
                SemanticGapKind::Unsupported,
                "await foreach suspension and asynchronous disposal are not lowered",
            )?;
        }
        self.session
            .add_target_edge(builder, test, EdgeTarget::conditional_true(binding_entry))?;
        if binding.kind() == "identifier"
            && let Some(declared_type) = node.child_by_field_name("type")
        {
            let name = node_text(self.prepared.source(), binding).expect("foreach identifier text");
            let target = self
                .local_declaration_value(name, binding.start_byte())
                .expect("foreach binding preindexed");
            let source = self.expression_value(
                builder,
                iterable,
                expression_value_kind(self.prepared.source(), iterable),
            )?;
            let element = self.session.add_node_value(
                builder,
                binding,
                SemanticValueKind::LanguageDefined("csharp.foreach.element".into()),
            )?;
            // Match Java enhanced-for: collection, element, then the local write.
            if matches!(
                self.expression_type_identity(iterable),
                Some(CSharpTypeIdentity::Array { .. })
            ) {
                // An array iteration reads whichever element it is at, the
                // wildcard cell that every element store also writes, so an
                // element an initializer stored reaches the loop variable
                // (#8685).
                let location = self.session.add_memory_location(
                    builder,
                    binding_entry,
                    MemoryLocationKind::Index {
                        base: source,
                        index: None,
                        constant_index: None,
                        identity: IndexedLocationIdentity::Element,
                    },
                )?;
                self.append_effect(
                    builder,
                    binding_entry,
                    SemanticEffect::MemoryLoad {
                        kind: MemoryAccessKind::Index,
                        location,
                        result: element,
                    },
                )?;
            } else {
                self.append_effect(
                    builder,
                    binding_entry,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::LanguageDefined,
                        source,
                        target: element,
                    },
                )?;
            }
            self.append_effect(
                builder,
                binding_entry,
                SemanticEffect::Assignment {
                    target,
                    value: element,
                },
            )?;
            self.append_effect(
                builder,
                binding_entry,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Local,
                    source: element,
                    target,
                },
            )?;
            let conversion_is_identity = declared_type.kind() == "implicit_type"
                || (element_type.is_some()
                    && element_type == self.type_node_identity(declared_type));
            if !conversion_is_identity {
                self.session.record_gap(
                    builder,
                    binding_entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::Calls,
                    SemanticGapKind::Unknown,
                    "foreach explicit conversion to the iteration type may call a user-defined operator",
                )?;
                self.implicit_abort_route(builder, node, binding_entry, scope, stack)?;
            }
        } else {
            self.session.record_gap(
                builder,
                binding_entry,
                SemanticGapSubject::Point,
                SemanticCapability::Assignments,
                SemanticGapKind::Unsupported,
                "deconstructing foreach iteration variable is not lowered",
            )?;
        }
        self.session
            .add_target_edge(builder, test, EdgeTarget::conditional_false(next.point))?;
        self.session
            .add_target_edge(builder, binding_entry, EdgeTarget::normal(body_entry))?;
        stack.push(Work::Statement {
            node: body,
            entry: body_entry,
            next: EdgeTarget::loop_back(test),
            scope: loop_scope,
        });
        stack.push(Work::Expression {
            node: iterable,
            entry,
            next: EdgeTarget::normal(test),
            scope: loop_scope,
        });
        Ok(())
    }

    fn switch_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let value = required_field(node, "value")?;
        let body = required_field(node, "body")?;
        let dispatch = self.session.add_node_point(builder, node, Vec::new())?;
        let sections = named_children(body)
            .into_iter()
            .filter(|child| child.kind() == "switch_section")
            .collect::<Vec<_>>();
        if sections.is_empty() {
            self.session.add_target_edge(builder, dispatch, next)?;
            stack.push(Work::Expression {
                node: value,
                entry,
                next: EdgeTarget::normal(dispatch),
                scope,
            });
            return Ok(());
        }

        let switch_scope = builder.push_scope(
            Some(scope),
            ScopeBinding::Breakable {
                label: None,
                accepts_unlabeled: true,
                break_target: next.point,
                break_edge_kind: next.kind,
            },
        )?;
        let entries = sections
            .iter()
            .map(|section| self.session.add_node_point(builder, *section, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        let mut has_default = false;
        for (index, section) in sections.iter().enumerate() {
            has_default |= has_direct_token(*section, "default");
            let (control, statements) = switch_section_children(*section);
            let pattern = control
                .iter()
                .copied()
                .find(|child| child.kind() != "when_clause" && is_pattern_syntax(child.kind()));
            let guarded = control.iter().any(|child| child.kind() == "when_clause");
            let has_non_constant_pattern = control.iter().any(|child| {
                child.kind() != "when_clause"
                    && is_pattern_syntax(child.kind())
                    && (child.kind() != "constant_pattern" || is_untyped_positional_pattern(*child))
            });
            if guarded || has_non_constant_pattern {
                self.session.record_gap(
                    builder,
                    entries[index],
                    SemanticGapSubject::Point,
                    SemanticCapability::NormalControlFlow,
                    SemanticGapKind::Unsupported,
                    if guarded {
                        "switch pattern and when-clause matching require type refinement"
                    } else {
                        "switch pattern selection is not lowered"
                    },
                )?;
            }
            if guarded {
                self.session.record_gap(
                    builder,
                    entries[index],
                    SemanticGapSubject::Point,
                    SemanticCapability::ExceptionalControlFlow,
                    SemanticGapKind::Unsupported,
                    "switch when-clause evaluation failures are not lowered",
                )?;
            }
            let input = self.expression_value(
                builder,
                value,
                expression_value_kind(self.prepared.source(), value),
            )?;
            // The grammar gives each label its own section. Adjacent empty
            // sections fall through to the body without binding another label.
            let selected = if let Some(pattern) = pattern {
                self.pattern_operation_gaps(builder, dispatch, pattern)?;
                self.establish_pattern_bindings(builder, pattern, value, input, entries[index])?
            } else {
                entries[index]
            };
            self.session.add_target_edge(
                builder,
                dispatch,
                EdgeTarget {
                    point: selected,
                    kind: ControlEdgeKind::SwitchCase,
                },
            )?;
            if statements.is_empty() {
                let target = entries
                    .get(index + 1)
                    .copied()
                    .map(EdgeTarget::normal)
                    .unwrap_or(next);
                self.session
                    .add_target_edge(builder, entries[index], target)?;
            } else {
                self.schedule_statements(
                    builder,
                    entries[index],
                    &statements,
                    next,
                    switch_scope,
                    stack,
                )?;
            }
        }
        if !has_default {
            self.session.add_target_edge(
                builder,
                dispatch,
                EdgeTarget::conditional_false(next.point),
            )?;
        }
        stack.push(Work::Expression {
            node: value,
            entry,
            next: EdgeTarget::normal(dispatch),
            scope: switch_scope,
        });
        Ok(())
    }

    /// Complete a selected branch only after its operand has been evaluated.
    /// An unproven conversion can run user code and throw before the shared
    /// continuation, even when evaluating the operand itself cannot throw.
    #[allow(clippy::too_many_arguments)]
    fn conditional_branch_result(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        branch: Node<'tree>,
        terminal: ProgramPointId,
        result: ValueId,
        identity_value: Option<ValueId>,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        if let Some(value) = identity_value {
            self.append_effect(
                builder,
                terminal,
                SemanticEffect::Assignment {
                    target: result,
                    value,
                },
            )?;
        } else {
            self.session.record_gap(
                builder,
                terminal,
                SemanticGapSubject::Value(result),
                SemanticCapability::Values,
                SemanticGapKind::Unknown,
                "C# conditional-expression result identity is unavailable until branch conversions are resolved",
            )?;
            self.implicit_abort_route(builder, branch, terminal, scope, stack)?;
        }
        self.session.add_target_edge(builder, terminal, next)
    }

    fn switch_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let children = named_children(node);
        let value = children
            .iter()
            .copied()
            .find(|child| child.kind() != "switch_expression_arm")
            .ok_or_else(|| missing_field(node, "value"))?;
        let arms = children
            .into_iter()
            .filter(|child| child.kind() == "switch_expression_arm")
            .collect::<Vec<_>>();
        let dispatch = self.session.add_node_point(builder, node, Vec::new())?;
        let merge = self.session.add_node_point(builder, node, Vec::new())?;
        self.session.add_target_edge(builder, merge, next)?;
        self.session.record_gap(
            builder,
            dispatch,
            SemanticGapSubject::Point,
            SemanticCapability::NormalControlFlow,
            SemanticGapKind::Unsupported,
            "switch-expression pattern and when-clause selection require type refinement",
        )?;
        // Every arm's pattern is attempted at dispatch, so its operations and
        // their exceptions belong to dispatch too. IR validation allows one gap
        // per scoped fact (#18662): name both exceptional causes in one gap.
        let switch_failure =
            "non-exhaustive switch-expression failure and filter exceptions are only bounded here";
        let exceptional = if arms
            .iter()
            .any(|arm| pattern_runs_user_operations(switch_expression_arm_pattern(*arm)))
        {
            self.session.record_gap(
                builder,
                dispatch,
                SemanticGapSubject::Point,
                SemanticCapability::Calls,
                SemanticGapKind::Unsupported,
                PATTERN_OPERATIONS_GAP,
            )?;
            std::borrow::Cow::Owned(format!("{switch_failure}; {PATTERN_OPERATIONS_GAP}"))
        } else {
            std::borrow::Cow::Borrowed(switch_failure)
        };
        self.session.record_gap(
            builder,
            dispatch,
            SemanticGapSubject::Point,
            SemanticCapability::ExceptionalControlFlow,
            SemanticGapKind::Unsupported,
            &exceptional,
        )?;

        for arm in arms {
            let arm_entry = self.session.add_node_point(builder, arm, Vec::new())?;
            let input = self.expression_value(
                builder,
                value,
                expression_value_kind(self.prepared.source(), value),
            )?;
            let pattern = switch_expression_arm_pattern(arm);
            let selected =
                self.establish_pattern_bindings(builder, pattern, value, input, arm_entry)?;
            self.session.add_target_edge(
                builder,
                dispatch,
                EdgeTarget {
                    point: selected,
                    kind: ControlEdgeKind::SwitchCase,
                },
            )?;
            let arm_value =
                switch_expression_arm_value(arm).ok_or_else(|| missing_field(arm, "value"))?;
            stack.push(Work::Expression {
                node: arm_value,
                entry: arm_entry,
                next: EdgeTarget::normal(merge),
                scope,
            });
        }
        let unmatched = self.session.add_node_point(builder, node, Vec::new())?;
        self.session
            .add_target_edge(builder, dispatch, EdgeTarget::exceptional(unmatched))?;
        self.abrupt(
            builder,
            unmatched,
            scope,
            CompletionKind::Throw,
            None,
            stack,
        )?;
        stack.push(Work::Expression {
            node: value,
            entry,
            next: EdgeTarget::normal(dispatch),
            scope,
        });
        Ok(())
    }

    fn try_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let body = required_field(node, "body")?;
        let children = named_children(node);
        let catches = children
            .iter()
            .copied()
            .filter(|child| child.kind() == "catch_clause")
            .collect::<Vec<_>>();
        let finalizer = children
            .iter()
            .copied()
            .find(|child| child.kind() == "finally_clause")
            .and_then(first_named_child);

        let (cleanup_scope, cleanup_region) = if let Some(finalizer) = finalizer {
            let region =
                CleanupRegionId::new(u32::try_from(self.cleanups.len()).map_err(|_| {
                    CSharpLoweringError::Invalid("too many cleanup regions".into())
                })?);
            self.cleanups.push(CleanupRegion {
                id: region,
                body: CleanupBody::Statement(finalizer),
                outer_scope: scope,
            });
            (
                builder.push_scope(Some(scope), ScopeBinding::Cleanup { region })?,
                Some(region),
            )
        } else {
            (scope, None)
        };

        let normal_destination = if cleanup_region.is_some() && next.kind != ControlEdgeKind::Normal
        {
            let relay = self.session.add_node_point(builder, node, Vec::new())?;
            self.session.add_target_edge(builder, relay, next)?;
            relay
        } else {
            next.point
        };
        let normal_route = cleanup_region
            .map(|region| builder.normal_cleanup_completion(region, normal_destination))
            .transpose()?;

        let catch_bodies = catches
            .iter()
            .map(|catch| required_field(*catch, "body"))
            .collect::<Result<Vec<_>, _>>()?;
        let catch_entries = catch_bodies
            .iter()
            .map(|body| self.session.add_node_point(builder, *body, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        let exact_single_catch = catches.len() == 1 && csharp_catch_is_unfiltered(catches[0]);
        let try_scope = if catch_entries.is_empty() {
            cleanup_scope
        } else if exact_single_catch {
            builder.push_scope(
                Some(cleanup_scope),
                ScopeBinding::Handler {
                    entry: catch_entries[0],
                },
            )?
        } else {
            let dispatcher = self.session.add_node_point(builder, node, Vec::new())?;
            self.session.record_gap(
                builder,
                dispatcher,
                SemanticGapSubject::Point,
                SemanticCapability::ExceptionalControlFlow,
                SemanticGapKind::Unknown,
                "catch-type compatibility and multi-catch selection require type refinement",
            )?;
            for catch_entry in &catch_entries {
                self.session.add_target_edge(
                    builder,
                    dispatcher,
                    EdgeTarget {
                        point: *catch_entry,
                        kind: ControlEdgeKind::SwitchCase,
                    },
                )?;
            }
            let unmatched = self.session.add_node_point(builder, node, Vec::new())?;
            self.session.add_target_edge(
                builder,
                dispatcher,
                EdgeTarget::exceptional(unmatched),
            )?;
            self.abrupt(
                builder,
                unmatched,
                cleanup_scope,
                CompletionKind::Throw,
                None,
                stack,
            )?;
            builder.push_scope(
                Some(cleanup_scope),
                ScopeBinding::Handler { entry: dispatcher },
            )?
        };

        for ((catch, catch_body), catch_entry) in
            catches.iter().zip(&catch_bodies).zip(&catch_entries)
        {
            for declaration in named_children(*catch)
                .into_iter()
                .filter(|child| child.kind() == "catch_declaration")
            {
                for name in csharp_local_binding_names(declaration, self.prepared.source()) {
                    let text = node_text(self.prepared.source(), name).expect("catch binding name");
                    let target = self
                        .local_declaration_value(text, name.start_byte())
                        .expect("catch binding was inventoried");
                    self.establish_unknown_local(
                        builder,
                        *catch_entry,
                        name,
                        target,
                        SemanticValueKind::Exception,
                        "caught exception carrier is not lowered",
                    )?;
                }
            }
            if named_children(*catch)
                .into_iter()
                .any(|child| child.kind() == "catch_filter_clause")
            {
                self.session.record_gap(
                    builder,
                    *catch_entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::ExceptionalControlFlow,
                    SemanticGapKind::Unsupported,
                    "catch-filter evaluation, false routing, and filter-failure semantics are not lowered",
                )?;
            }
            if let Some(route) = &normal_route {
                let catch_exit = self
                    .session
                    .add_node_point(builder, *catch_body, Vec::new())?;
                self.route(builder, catch_exit, route, stack)?;
                stack.push(Work::Statement {
                    node: *catch_body,
                    entry: *catch_entry,
                    next: EdgeTarget::normal(catch_exit),
                    scope: cleanup_scope,
                });
            } else {
                stack.push(Work::Statement {
                    node: *catch_body,
                    entry: *catch_entry,
                    next,
                    scope: cleanup_scope,
                });
            }
        }

        if let Some(route) = normal_route.as_ref() {
            let body_exit = self.session.add_node_point(builder, body, Vec::new())?;
            self.route(builder, body_exit, route, stack)?;
            stack.push(Work::Statement {
                node: body,
                entry,
                next: EdgeTarget::normal(body_exit),
                scope: try_scope,
            });
        } else {
            stack.push(Work::Statement {
                node: body,
                entry,
                next,
                scope: try_scope,
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn lock_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let children = named_children(node);
        let body = children
            .iter()
            .copied()
            .find(|child| is_statement_kind(child.kind()))
            .ok_or_else(|| missing_field(node, "body"))?;
        let lock = children
            .into_iter()
            .find(|child| child.id() != body.id())
            .ok_or_else(|| missing_field(node, "lock"))?;
        let monitor = self.session.add_node_point(builder, lock, Vec::new())?;
        let body_entry = self.session.add_node_point(builder, body, Vec::new())?;
        let region = CleanupRegionId::new(
            u32::try_from(self.cleanups.len())
                .map_err(|_| CSharpLoweringError::Invalid("too many cleanup regions".into()))?,
        );
        self.cleanups.push(CleanupRegion {
            id: region,
            body: CleanupBody::OpaqueMonitor(node),
            outer_scope: scope,
        });
        let lock_scope = builder.push_scope(Some(scope), ScopeBinding::Cleanup { region })?;
        self.session.record_gap(
            builder,
            monitor,
            SemanticGapSubject::Point,
            SemanticCapability::CleanupControlFlow,
            SemanticGapKind::Unsupported,
            "Monitor ownership and reentrancy effects are represented only as opaque boundaries",
        )?;
        self.session.record_gap(
            builder,
            monitor,
            SemanticGapSubject::Point,
            SemanticCapability::ExceptionalControlFlow,
            SemanticGapKind::Unsupported,
            "implicit Monitor.Enter acquisition exceptions are not lowered",
        )?;
        self.session
            .add_target_edge(builder, monitor, EdgeTarget::normal(body_entry))?;
        let cleanup_destination = self.session.cleanup_next_target(builder, node, next)?.point;
        let body_exit = self.session.add_node_point(builder, body, Vec::new())?;
        let normal_route = builder.normal_cleanup_completion(region, cleanup_destination)?;
        self.route(builder, body_exit, &normal_route, stack)?;
        stack.push(Work::Statement {
            node: body,
            entry: body_entry,
            next: EdgeTarget::normal(body_exit),
            scope: lock_scope,
        });
        stack.push(Work::Expression {
            node: lock,
            entry,
            next: EdgeTarget::normal(monitor),
            scope,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn using_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let body = required_field(node, "body")?;
        let resource = named_children(node)
            .into_iter()
            .find(|child| child.id() != body.id())
            .ok_or_else(|| missing_field(node, "resource"))?;
        let boundary = self.opaque_resource_statement(
            builder,
            node,
            resource,
            body,
            entry,
            next,
            scope,
            CleanupBody::OpaqueResource(node),
            stack,
        )?;
        if has_direct_token(node, "await") {
            self.session.record_gap(
                builder,
                boundary,
                SemanticGapSubject::Point,
                SemanticCapability::AsyncSuspendResume,
                SemanticGapKind::Unsupported,
                "await using acquisition and asynchronous disposal suspension are not lowered",
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn fixed_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let children = named_children(node);
        let resource = children
            .iter()
            .copied()
            .find(|child| child.kind() == "variable_declaration")
            .ok_or_else(|| missing_field(node, "declaration"))?;
        let body = children
            .into_iter()
            .find(|child| child.id() != resource.id() && is_statement_kind(child.kind()))
            .ok_or_else(|| missing_field(node, "body"))?;
        self.opaque_resource_statement(
            builder,
            node,
            resource,
            body,
            entry,
            next,
            scope,
            CleanupBody::OpaqueFixed(node),
            stack,
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn opaque_resource_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        resource: Node<'tree>,
        body: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        cleanup_body: CleanupBody<'tree>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<ProgramPointId, CSharpLoweringError> {
        let boundary = self.session.add_node_point(builder, resource, Vec::new())?;
        let body_entry = self.session.add_node_point(builder, body, Vec::new())?;
        let region = CleanupRegionId::new(
            u32::try_from(self.cleanups.len())
                .map_err(|_| CSharpLoweringError::Invalid("too many cleanup regions".into()))?,
        );
        self.cleanups.push(CleanupRegion {
            id: region,
            body: cleanup_body,
            outer_scope: scope,
        });
        let resource_scope = builder.push_scope(Some(scope), ScopeBinding::Cleanup { region })?;
        self.session.record_gap(
            builder,
            boundary,
            SemanticGapSubject::Point,
            SemanticCapability::ResourceManagement,
            SemanticGapKind::Unsupported,
            "resource acquisition, value identity, and partial-initialization cleanup are not fully lowered",
        )?;
        self.session.record_gap(
            builder,
            boundary,
            SemanticGapSubject::Point,
            SemanticCapability::ExceptionalControlFlow,
            SemanticGapKind::Unsupported,
            "resource acquisition and cleanup can raise exceptions not fully represented",
        )?;
        self.session
            .add_target_edge(builder, boundary, EdgeTarget::normal(body_entry))?;
        let cleanup_destination = if next.kind == ControlEdgeKind::Normal {
            next.point
        } else {
            let relay = self.session.add_node_point(builder, node, Vec::new())?;
            self.session.add_target_edge(builder, relay, next)?;
            relay
        };
        let body_exit = self.session.add_node_point(builder, body, Vec::new())?;
        let normal_route = builder.normal_cleanup_completion(region, cleanup_destination)?;
        self.route(builder, body_exit, &normal_route, stack)?;
        stack.push(Work::Statement {
            node: body,
            entry: body_entry,
            next: EdgeTarget::normal(body_exit),
            scope: resource_scope,
        });
        stack.push(Work::Expression {
            node: resource,
            entry,
            next: EdgeTarget::normal(boundary),
            scope,
        });
        Ok(boundary)
    }

    #[allow(clippy::too_many_arguments)]
    fn intrinsic_object_construction(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let normal = self.session.add_node_point(builder, node, Vec::new())?;
        let exceptional = self.session.add_node_point(builder, node, Vec::new())?;
        let result = self.expression_value(builder, node, SemanticValueKind::Temporary)?;
        self.session
            .add_allocation(builder, normal, result, AllocationKind::Object)?;
        self.session
            .add_target_edge(builder, entry, EdgeTarget::normal(normal))?;
        self.session
            .add_target_edge(builder, entry, EdgeTarget::exceptional(exceptional))?;
        self.session.add_target_edge(builder, normal, next)?;
        self.abrupt(
            builder,
            exceptional,
            scope,
            CompletionKind::Throw,
            None,
            stack,
        )
    }

    /// Bind an ordinary static call only when the AST names one declaration
    /// and every argument has its exact formal type. Overloads, defaults,
    /// generic substitutions and by-reference formals retain normal dispatch
    /// uncertainty instead of inventing by-value copy evidence.
    fn exact_static_call(
        &self,
        node: Node<'tree>,
    ) -> Option<(ProcedureId, Vec<CSharpTypeIdentity>)> {
        let (callable, arguments) = self.static_call_shape(node)?;
        let mut identities = Vec::with_capacity(arguments.len());
        for (argument, identity) in arguments {
            if self.expression_type_identity(argument) != Some(identity) {
                return None;
            }
            identities.push(identity);
        }
        Some((callable.procedure, identities))
    }

    fn static_call_shape(
        &self,
        node: Node<'tree>,
    ) -> Option<(
        &CSharpStaticCallable,
        Vec<(Node<'tree>, CSharpTypeIdentity)>,
    )> {
        let function = node.child_by_field_name("function")?;
        let (owner, name_node) = match function.kind() {
            "identifier" => (enclosing_type_node(node)?.start_byte(), function),
            "member_access_expression" => {
                let receiver = function.child_by_field_name("expression")?;
                if receiver.kind() != "identifier" {
                    return None;
                }
                let name = nonempty_node_text(self.prepared.source(), receiver)?;
                if self.local_at(name, node.start_byte()).is_some()
                    || self.parameters.contains_key(name)
                    || receiver_name_is_lexically_shadowed(node, name, self.type_receiver_shadows)
                {
                    return None;
                }
                let CSharpTypeIdentity::Declared { start_byte, .. } =
                    self.type_index.resolve(receiver, self.prepared.source())?
                else {
                    return None;
                };
                (start_byte, function.child_by_field_name("name")?)
            }
            _ => return None,
        };
        if name_node.kind() != "identifier" {
            return None;
        }
        let name = nonempty_node_text(self.prepared.source(), name_node)?;
        if function.kind() == "identifier" {
            if self.local_at(name, node.start_byte()).is_some()
                || self.parameters.contains_key(name)
                || receiver_name_is_lexically_shadowed(node, name, self.type_receiver_shadows)
            {
                return None;
            }
            let mut ancestor = node.parent();
            while let Some(scope) = ancestor {
                if scope.kind() == "block"
                    && named_children(scope).iter().any(|child| {
                        child.kind() == "local_function_statement"
                            && child
                                .child_by_field_name("name")
                                .and_then(|n| nonempty_node_text(self.prepared.source(), n))
                                == Some(name)
                    })
                {
                    return None;
                }
                ancestor = scope.parent();
            }
        }
        let callable = self
            .type_index
            .callables
            .get(&(owner, Box::from(name)))?
            .as_ref()?;
        let arguments = call_arguments(node);
        if arguments.len() != callable.parameters.len() {
            return None;
        }
        let mut bound = HashSet::default();
        let mut identities = Vec::with_capacity(arguments.len());
        for (ordinal, argument) in arguments.into_iter().enumerate() {
            let formal = match csharp_call_argument_shape(argument) {
                CSharpCallArgumentShape::Positional => ordinal,
                CSharpCallArgumentShape::Named => {
                    let name = nonempty_node_text(
                        self.prepared.source(),
                        argument.child_by_field_name("name")?,
                    )?;
                    callable
                        .parameters
                        .iter()
                        .position(|(parameter, _)| parameter.as_ref() == name)?
                }
                CSharpCallArgumentShape::ByReference => return None,
            };
            if !bound.insert(formal) {
                return None;
            }
            let identity = callable.parameters[formal].1;
            identities.push((first_argument_value(argument)?, identity));
        }
        Some((callable, identities))
    }

    #[allow(clippy::too_many_arguments)]
    fn call_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        // Only the invoke point names the call's structural fact, so the
        // call selects exactly one point.
        let invoke = self.session.add_node_point_with_ast_identity(
            builder,
            node,
            Vec::new(),
            self.structural_node_index
                .and_then(|index| index.identity(node)),
        )?;
        let normal = self.session.add_node_point(builder, node, Vec::new())?;
        let exceptional = self.session.add_node_point(builder, node, Vec::new())?;
        let function = node.child_by_field_name("function");
        let callable_anchor = function
            .or_else(|| node.child_by_field_name("type"))
            .or_else(|| first_named_child(node))
            .unwrap_or(node);
        let callee =
            self.session
                .add_node_value(builder, callable_anchor, SemanticValueKind::Callable)?;
        let result = self.expression_value(builder, node, SemanticValueKind::Temporary)?;
        let thrown =
            self.session
                .add_node_value(builder, callable_anchor, SemanticValueKind::Exception)?;
        let exact = self.exact_static_call(node);
        let receiver_node = if exact.is_some() {
            None
        } else {
            function.and_then(csharp_call_receiver)
        };
        let receiver = receiver_node
            .map(|receiver_node| {
                self.expression_value(
                    builder,
                    receiver_node,
                    expression_value_kind(self.prepared.source(), receiver_node),
                )
            })
            .transpose()?;
        let constructor = matches!(
            node.kind(),
            "object_creation_expression"
                | "implicit_object_creation_expression"
                | "constructor_initializer"
        );
        let callable_kind = if constructor {
            CallableReferenceKind::Constructor
        } else if receiver.is_some() {
            CallableReferenceKind::BoundMethod
        } else {
            CallableReferenceKind::Function
        };
        let resolution = if let Some((procedure, _)) = &exact {
            CallableTargetResolution::Proven(CallableTarget::Local(*procedure))
        } else if matches!(
            node.kind(),
            "implicit_object_creation_expression" | "constructor_initializer"
        ) {
            CallableTargetResolution::Unsupported
        } else {
            CallableTargetResolution::Unknown
        };
        let metadata = self.metadata(invoke)?;
        self.append_effect(
            builder,
            invoke,
            SemanticEffect::CallableReference {
                result: callee,
                callable: CallableValue {
                    kind: callable_kind,
                    targets: resolution.clone(),
                    target_evidence: metadata.evidence,
                    bound_receiver: receiver,
                    environment: None,
                },
            },
        )?;

        let mut copies = Vec::new();
        let arguments = call_arguments(node);
        let mut argument_nodes = Vec::with_capacity(arguments.len());
        let mut argument_values = Vec::with_capacity(arguments.len());
        let mut incomplete_argument_mapping = false;
        for (ordinal, argument) in arguments.into_iter().enumerate() {
            let Some(value_node) = first_argument_value(argument) else {
                continue;
            };
            let out_declaration =
                has_direct_token(argument, "out") && value_node.kind() == "declaration_expression";
            if out_declaration {
                for name in csharp_local_binding_names(value_node, self.prepared.source()) {
                    let text = node_text(self.prepared.source(), name).expect("out binding name");
                    let target = self
                        .local_declaration_value(text, name.start_byte())
                        .expect("out binding was inventoried");
                    self.establish_unknown_local(
                        builder,
                        normal,
                        name,
                        target,
                        SemanticValueKind::Temporary,
                        "call out-argument write value is not lowered",
                    )?;
                }
            } else {
                argument_nodes.push(value_node);
            }
            let mut value = self.expression_value(
                builder,
                value_node,
                expression_value_kind(self.prepared.source(), value_node),
            )?;
            if let Some((_, identities)) = &exact {
                let identity = identities[ordinal];
                if let Some(kind) = identity.same_type_copy() {
                    let argument_copy = self.session.add_node_point(builder, node, Vec::new())?;
                    copies.push((argument_nodes.len(), argument_copy));
                    let copied =
                        self.value(builder, argument_copy, SemanticValueKind::Temporary)?;
                    self.emit_carried_value(
                        builder,
                        argument_copy,
                        CSharpValueCarry::Transfer(kind),
                        ValueFlowKind::Local,
                        (identity, identity),
                        value,
                        copied,
                    )?;
                    value = copied;
                    // The copy's defining assignment precedes the slot stores
                    // that fill it, so a whole-value read at that definition
                    // sees an empty aggregate. Read the filled copy once more,
                    // still before the invocation, and pass that value.
                    if kind == TransferKind::AggregateCopy {
                        let consumed =
                            self.value(builder, argument_copy, SemanticValueKind::Temporary)?;
                        self.emit_assignment_flow(
                            builder,
                            argument_copy,
                            ValueFlowKind::Local,
                            copied,
                            consumed,
                        )?;
                        value = consumed;
                    }
                }
            }
            let semantic_argument = match csharp_call_argument_shape(argument) {
                CSharpCallArgumentShape::Positional => {
                    SemanticCallArgument::direct(value, ArgumentDomain::Positional)
                }
                CSharpCallArgumentShape::Named => {
                    let name = argument
                        .child_by_field_name("name")
                        .and_then(|name| node_text(self.prepared.source(), name))
                        .ok_or_else(|| {
                            CSharpLoweringError::Invalid(
                                "C# named argument is missing its structured name".into(),
                            )
                        })?;
                    SemanticCallArgument::keyword(value, name)
                }
                CSharpCallArgumentShape::ByReference => {
                    incomplete_argument_mapping = true;
                    SemanticCallArgument::unclassified(value)
                }
            };
            argument_values.push(semantic_argument);
        }
        let call_site = self.session.add_call_site(
            builder,
            CallSiteScaffold {
                point: invoke,
                callee,
                receiver,
                member_selection: None,
                arguments: argument_values.into_boxed_slice(),
                normal_results: Box::new([]),
                result: Some(result),
                thrown: Some(thrown),
                declared_targets: resolution.clone(),
                normal_continuation: normal,
                exceptional_continuation: exceptional,
            },
        )?;
        if let Some(awaited) = self.awaited_calls.get_mut(&node.id()) {
            *awaited = Some((call_site, invoke));
        }
        if incomplete_argument_mapping {
            self.session.record_gap(
                builder,
                invoke,
                SemanticGapSubject::CallSite(call_site),
                SemanticCapability::ParameterFlow,
                SemanticGapKind::Unsupported,
                "by-reference C# argument-to-parameter mapping is not yet lowered",
            )?;
        }
        if matches!(
            node.kind(),
            "object_creation_expression" | "implicit_object_creation_expression"
        ) {
            self.session
                .add_allocation(builder, normal, result, AllocationKind::Object)?;
        }
        self.session
            .add_target_edge(builder, invoke, EdgeTarget::normal(normal))?;
        self.session
            .add_target_edge(builder, invoke, EdgeTarget::exceptional(exceptional))?;

        if let Some(initializer) = object_initializer(node) {
            stack.push(Work::Expression {
                node: initializer,
                entry: normal,
                next,
                scope,
            });
        } else {
            self.session.add_target_edge(builder, normal, next)?;
        }
        self.abrupt(
            builder,
            exceptional,
            scope,
            CompletionKind::Throw,
            None,
            stack,
        )?;
        self.session.add_callable_resolution_gaps_with_dispatch(
            builder,
            invoke,
            callee,
            call_site,
            &resolution,
            if node.kind() == "constructor_initializer" {
                constructor_chaining_dispatch()
            } else {
                CallTargetDispatch::Unspecified
            },
            "callable target requires whole-program dispatch refinement",
            "call target requires whole-program dispatch refinement",
        )?;

        if !constructor && exact.is_none() {
            self.session.record_gap(
                builder,
                invoke,
                SemanticGapSubject::CallSite(call_site),
                SemanticCapability::DynamicDispatch,
                SemanticGapKind::Unknown,
                "invocation may select a virtual member or delegate target; static/final dispatch and complete override coverage require type-hierarchy refinement",
            )?;
        }

        // Each by-value argument is copied as soon as its expression finishes,
        // before later arguments can mutate its storage. Schedule the suffixes
        // backwards on the work stack, keeping named arguments in source order.
        let mut continuation = EdgeTarget::normal(invoke);
        for (end, copy) in copies.into_iter().rev() {
            self.schedule_expressions(
                builder,
                copy,
                &argument_nodes[end..],
                continuation,
                scope,
                stack,
            )?;
            argument_nodes.truncate(end);
            continuation = EdgeTarget::normal(copy);
        }

        if function.is_some_and(|function| function.kind() == "conditional_access_expression") {
            let function = function.expect("guarded conditional function");
            let condition = required_field(function, "condition")?;
            let binding = conditional_access_binding(function)
                .ok_or_else(|| missing_field(function, "binding"))?;
            let conditional_entry = self.session.add_node_point(builder, function, Vec::new())?;
            self.session.record_gap(
                builder,
                conditional_entry,
                SemanticGapSubject::Point,
                SemanticCapability::NormalControlFlow,
                SemanticGapKind::Unsupported,
                "conditional invocation uses a null-test split; conditional result values are not modeled",
            )?;
            let mut evaluations = Vec::with_capacity(argument_nodes.len() + 1);
            if binding.kind() == "element_binding_expression" {
                evaluations.push(binding);
            }
            evaluations.extend(argument_nodes.iter().copied());
            self.schedule_expressions(
                builder,
                conditional_entry,
                &evaluations,
                continuation,
                scope,
                stack,
            )?;
            stack.push(Work::Condition {
                node: condition,
                entry,
                when_true: EdgeTarget::conditional_true(conditional_entry),
                when_false: EdgeTarget::conditional_false(next.point),
                scope,
            });
            return Ok(());
        }

        let mut evaluations = Vec::with_capacity(argument_nodes.len() + 1);
        if let Some(receiver_node) = receiver_node {
            evaluations.push(receiver_node);
        } else if let Some(function) = function
            && call_function_requires_evaluation(function)
        {
            evaluations.push(function);
        }
        evaluations.extend(argument_nodes);
        self.schedule_expressions(builder, entry, &evaluations, continuation, scope, stack)
    }

    fn await_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let awaited_node = first_named_child(node);
        let awaited = awaited_node
            .map(|awaited_node| {
                self.expression_value(
                    builder,
                    awaited_node,
                    expression_value_kind(self.prepared.source(), awaited_node),
                )
            })
            .transpose()?;
        let result = self.expression_value(builder, node, SemanticValueKind::AwaitResult)?;
        let AwaitScaffold {
            suspend,
            normal_resume: normal,
            exceptional_resume: exceptional,
        } = self
            .session
            .add_await_scaffold(builder, awaited, result, |session, builder| {
                session.add_node_mapping(builder, node)
            })?;
        self.session.add_target_edge(builder, normal, next)?;
        self.abrupt(
            builder,
            exceptional,
            scope,
            CompletionKind::Throw,
            None,
            stack,
        )?;
        if let Some(awaited_node) = awaited_node {
            let mut operand = awaited_node;
            while operand.kind() == "parenthesized_expression"
                && let Some(inner) = first_runtime_named_child(operand)
            {
                operand = inner;
            }
            if operand.kind() == "invocation_expression" {
                self.awaited_calls.insert(operand.id(), None);
            }
            stack.push(Work::AwaitedOperand { operand, suspend });
            stack.push(Work::Expression {
                node: awaited_node,
                entry,
                next: EdgeTarget::normal(suspend),
                scope,
            });
        } else {
            self.session
                .add_target_edge(builder, entry, EdgeTarget::normal(suspend))?;
        }
        Ok(())
    }

    /// Publish what an `await` leaves open once its operand is lowered.
    ///
    /// `await e` runs the awaiter pattern on `e`'s static type: implicit
    /// `GetAwaiter`, `IsCompleted` and `GetResult` calls this file does not
    /// emit. The value transfer itself is the scaffold's: the result depends
    /// on the awaited value. Which awaiter runs, and so whether that transfer
    /// is the whole story, is a property of the awaited call's declared
    /// result type. A complete binding of that call proves it, so the gap is
    /// scoped to the call and declares that discharge. An operand that is
    /// not a call keeps a gap nothing here discharges.
    fn awaited_operand_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        operand: Node<'tree>,
        suspend: ProgramPointId,
    ) -> Result<(), CSharpLoweringError> {
        match self.awaited_calls.remove(&operand.id()).flatten() {
            Some((call_site, invoke)) => self
                .session
                .add_gap_with_impacts_and_discharge(
                    builder,
                    invoke,
                    SemanticGapSubject::CallSite(call_site),
                    SemanticCapability::AsyncSuspendResume,
                    SemanticGapImpacts::NONE,
                    SemanticGapKind::Unknown,
                    SemanticGapDischarge::CallResolution,
                    "the awaiter calls of `await` depend on the awaited call's declared result type",
                )
                .map(|_| ()),
            None => self.session.record_gap(
                builder,
                suspend,
                SemanticGapSubject::Point,
                SemanticCapability::AsyncSuspendResume,
                SemanticGapKind::Unknown,
                "the awaiter calls of `await` on a value that is not a call result are not proven",
            ),
        }
    }

    /// The value an `async` callable's `return` hands to its caller.
    ///
    /// The caller receives the task the method builder completes with the
    /// operand, not the operand: its value depends on the operand, but the two
    /// are distinct objects. A synchronous callable returns its operand.
    fn completed_task_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        source: ValueId,
    ) -> Result<ValueId, CSharpLoweringError> {
        if !self.is_async {
            return Ok(source);
        }
        let task = self.value(builder, point, SemanticValueKind::Temporary)?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::LanguageDefined,
                source,
                target: task,
            },
        )?;
        Ok(task)
    }

    fn callable_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
    ) -> Result<(), CSharpLoweringError> {
        let result = self.expression_value(builder, node, SemanticValueKind::Callable)?;
        if !self.emit_callable_captures(builder, node, entry, result)? {
            let metadata = self.metadata(entry)?;
            let callable =
                CallableValue::unknown_target(CallableReferenceKind::Lambda, metadata.evidence);
            self.append_effect(
                builder,
                entry,
                SemanticEffect::CallableCreation { result, callable },
            )?;
            self.session.record_gap(
                builder,
                entry,
                SemanticGapSubject::Value(result),
                SemanticCapability::CallableReferences,
                SemanticGapKind::Unknown,
                "nested callable target mapping is not yet published",
            )?;
        }
        self.session.add_target_edge(builder, entry, next)
    }

    fn emit_local_function_captures(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        body: Node<'tree>,
        entry: ProgramPointId,
    ) -> Result<(), CSharpLoweringError> {
        let mut functions = Vec::new();
        try_walk_named_tree_preorder(body, true, |node| {
            if node.kind() == "local_function_statement" {
                functions.push(node);
                return Ok::<_, CSharpLoweringError>(WalkControl::SkipChildren);
            }
            if is_csharp_nested_execution_boundary(node) {
                return Ok(WalkControl::SkipChildren);
            }
            Ok(WalkControl::Continue)
        })?;
        for function in functions {
            let callable = self.expression_value(builder, function, SemanticValueKind::Callable)?;
            self.emit_callable_captures(builder, function, entry, callable)?;
        }
        Ok(())
    }

    fn emit_callable_captures(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        callable: Node<'tree>,
        point: ProgramPointId,
        result: ValueId,
    ) -> Result<bool, CSharpLoweringError> {
        if has_modifier(self.prepared.source(), callable, "static") {
            return Ok(false);
        }
        let Some(target) = self
            .specs
            .iter()
            .find(|spec| spec.callable.id() == callable.id())
        else {
            return Ok(false);
        };
        let captured = csharp_bound_capture_references(target, self.specs, self.prepared.source())
            .into_iter()
            .enumerate()
            .filter_map(|(index, (name, reference))| {
                self.local_at(&name, reference.start_byte())
                    .or_else(|| self.parameters.get(&name).copied())
                    .map(|binding| (index, Some(binding), None))
                    .or_else(|| {
                        self.captured_bindings
                            .get(&name)
                            .map(|(_, location)| (index, None, Some(*location)))
                    })
            })
            .collect::<Vec<_>>();
        if captured.is_empty() {
            return Ok(false);
        }
        // Local functions all allocate at the enclosing body's entry point, so
        // the point's mapping is not injective. Identify each environment by
        // its callable's own source mapping.
        let (source, evidence) = builder.value_provenance(result);
        let environment = self.session.add_allocation_at_mapping(
            builder,
            point,
            result,
            AllocationKind::ClosureEnvironment,
            PointMetadata { source, evidence },
        )?;
        let metadata = self.metadata(point)?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::CallableCreation {
                result,
                callable: CallableValue {
                    kind: CallableReferenceKind::Lambda,
                    targets: CallableTargetResolution::Proven(CallableTarget::Local(target.id)),
                    target_evidence: metadata.evidence,
                    bound_receiver: None,
                    environment: Some(environment),
                },
            },
        )?;
        for (index, binding, inherited) in captured {
            let cell = if let Some(binding) = binding {
                self.session.add_memory_location(
                    builder,
                    point,
                    MemoryLocationKind::LexicalCell { binding },
                )?
            } else {
                inherited.expect("captured binding has a parent cell")
            };
            let destination = MemoryLocationId::new(
                u32::try_from(index)
                    .map_err(|_| CSharpLoweringError::Invalid("too many C# captures".into()))?,
            );
            self.session.add_capture(
                builder,
                point,
                result,
                target.id,
                environment,
                CaptureSource::Location(cell),
                destination,
                CaptureMode::MutableCell,
            )?;
        }
        Ok(true)
    }

    /// Lower the route an operation's implicit exception takes, to the
    /// enclosing handler or cleanup, or to the exceptional exit when this
    /// procedure has none.
    ///
    /// The modeled edge is why no "route not lowered" claim is published
    /// here: the route, not a discharge, answers whether the abort can carry a
    /// store. A `Point`-scoped claim instead left every caller's matched
    /// exceptional return unproven and partial, so no procedure containing a
    /// comparison, a cast, or an arithmetic operator could ever be a complete
    /// callee (#3528).
    ///
    /// The edge leaves `operation`, the point that carries the operation's own
    /// effect, so every value its operands established is already live on the
    /// abort path. The failing operation's exception object is a fresh value
    /// this adapter does not type. Catch bindings retain their own typed gap
    /// until exception carriers are linked across handler selection.
    fn implicit_abort_route(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        operation: ProgramPointId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let Some((route, abort)) = self.session.prepare_implicit_abort(builder, node, scope)?
        else {
            return Err(CSharpLoweringError::Invalid(
                "implicit abort has no matching structured continuation".into(),
            ));
        };
        self.session
            .add_target_edge(builder, operation, EdgeTarget::exceptional(abort))?;
        self.route(builder, abort, &route, stack)
    }

    fn unhandled_control_syntax(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        _next: EdgeTarget,
    ) -> Result<(), CSharpLoweringError> {
        self.session
            .add_unhandled_control_syntax_gap(builder, entry, node.kind())
            .map(|_| ())
    }

    fn schedule_statements(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        children: &[Node<'tree>],
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        if children.is_empty() {
            return self.session.add_target_edge(builder, entry, next);
        }
        let entries = children
            .iter()
            .map(|child| self.session.add_node_point(builder, *child, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        for (child, entry) in children.iter().zip(&entries) {
            if let Some(label) = csharp_labeled_statement_name(*child, self.prepared.source())
                && let Some(previous) = self.labels.insert(
                    label.into(),
                    LabelTarget {
                        statement: Some(*entry),
                        gotos: Vec::new(),
                    },
                )
            {
                self.labels.insert(label.into(), LabelTarget::default());
                // The new label and every later `goto` report their own gap.
                // The earlier label and its `goto`s can already be lowered.
                for point in previous.statement.into_iter().chain(previous.gotos) {
                    self.session.record_gap(
                        builder,
                        point,
                        SemanticGapSubject::Point,
                        SemanticCapability::NonLocalControl,
                        SemanticGapKind::Unknown,
                        "C# procedure repeats a label",
                    )?;
                }
            }
        }
        self.session
            .add_target_edge(builder, entry, EdgeTarget::normal(entries[0]))?;
        schedule_sequential_work(
            stack,
            children,
            &entries,
            next,
            scope,
            |_, node, entry, next, scope| Work::Statement {
                node,
                entry,
                next,
                scope,
            },
        );
        Ok(())
    }

    fn schedule_expressions(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        children: &[Node<'tree>],
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        if children.is_empty() {
            return self.session.add_target_edge(builder, entry, next);
        }
        let entries = children
            .iter()
            .map(|child| self.session.add_node_point(builder, *child, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        self.session
            .add_target_edge(builder, entry, EdgeTarget::normal(entries[0]))?;
        schedule_sequential_work(
            stack,
            children,
            &entries,
            next,
            scope,
            |_, node, entry, next, scope| Work::Expression {
                node,
                entry,
                next,
                scope,
            },
        );
        Ok(())
    }

    /// The array a creation, a declarator initializer or an array-target
    /// collection expression builds, or `None` for any other node (including
    /// `stackalloc`, which builds no array object).
    fn array_initializer_plan(&self, node: Node<'tree>) -> Option<ArrayInitializerPlan<'tree>> {
        // A rectangular array (or one whose element type is not known) keeps
        // the whole-value gap: its positions are not single ordinals, so it
        // claims neither a fresh identity nor element stores, as before #8685.
        const UNSTORED: ArrayInitializerPlan<'static> = ArrayInitializerPlan {
            elements: None,
            element_type: None,
            allocation: false,
            gap: Some("array elements are not stored"),
        };
        let rank_one_elements = |elements: Vec<Node<'tree>>, element_type| ArrayInitializerPlan {
            elements: Some(
                elements
                    .into_iter()
                    .map(|expression| ArrayElement {
                        anchor: expression,
                        expression: Some(expression),
                    })
                    .collect(),
            ),
            element_type,
            allocation: true,
            gap: None,
        };
        let element_of = |identity: CSharpTypeIdentity| match identity {
            CSharpTypeIdentity::Array { element, rank: 1 } => {
                Some(self.type_index.array_elements.borrow().keys[element])
            }
            _ => None,
        };
        match node.kind() {
            "array_creation_expression" => {
                let element = self
                    .type_node_identity(node.child_by_field_name("type")?)
                    .and_then(element_of);
                let Some(initializer) = object_initializer(node) else {
                    // A fresh one-dimensional array whose elements hold their
                    // default values. A sized rectangular creation stays as
                    // it was: no allocation and nothing to store.
                    return element.is_some().then_some(ArrayInitializerPlan {
                        elements: None,
                        element_type: None,
                        allocation: true,
                        gap: None,
                    });
                };
                Some(match element {
                    Some(element) => rank_one_elements(named_children(initializer), Some(element)),
                    None => UNSTORED,
                })
            }
            "implicit_array_creation_expression" => {
                let initializer = object_initializer(node)?;
                let rank = 1 + node
                    .children(&mut node.walk())
                    .filter(|child| child.kind() == ",")
                    .count();
                if rank != 1 {
                    return Some(UNSTORED);
                }
                let elements = named_children(initializer);
                // The best common type of one type `T` is `T`. Any other mix
                // may convert an element through a user-defined operator, so
                // it names no destination and each element converts through
                // the unknown conversion call.
                let mut types = elements
                    .iter()
                    .map(|element| self.expression_type_identity(*element));
                let common = types
                    .next()
                    .flatten()
                    .filter(|first| types.all(|other| other == Some(*first)));
                Some(rank_one_elements(elements, common))
            }
            "initializer_expression" if array_initializer_value(node) => {
                let declared = node
                    .parent()?
                    .parent()?
                    .child_by_field_name("type")
                    .and_then(|ty| self.type_node_identity(ty))?;
                let CSharpTypeIdentity::Array { .. } = declared else {
                    return None;
                };
                Some(match element_of(declared) {
                    Some(element) => rank_one_elements(named_children(node), Some(element)),
                    None => UNSTORED,
                })
            }
            "collection_expression" => {
                let target = self.collection_target_type(node)?;
                let CSharpTypeIdentity::Array { .. } = target else {
                    return None;
                };
                let Some(elements) = runtime_expression_children(node)
                    .into_iter()
                    .map(|element| {
                        let content = first_runtime_named_child(element)?;
                        Some(ArrayElement {
                            anchor: element,
                            expression: if content.kind() == "spread_element" {
                                None
                            } else {
                                Some(first_runtime_named_child(content)?)
                            },
                        })
                    })
                    .collect::<Option<Vec<_>>>()
                else {
                    // Recovery left an element without an expression.
                    return Some(UNSTORED);
                };
                let spread = elements.iter().any(|element| element.expression.is_none());
                let element_type = element_of(target);
                // `[]` may lower to a shared `Array.Empty<T>()` and `[..xs]`
                // may be empty, so neither claims a fresh array identity. One
                // expression element makes the array certainly fresh.
                let allocation = element_type.is_some()
                    && elements.iter().any(|element| element.expression.is_some());
                Some(ArrayInitializerPlan {
                    elements: Some(elements),
                    element_type,
                    allocation,
                    // Past the first spread the positions are unknown.
                    gap: (spread || element_type.is_none())
                        .then_some("collection elements are not stored"),
                })
            }
            _ => None,
        }
    }

    /// Evaluate an array initializer's elements left to right, converting
    /// each expression element to the array's element type as an assignment
    /// to an element would. Returns the converted value of every element, in
    /// order, and `None` for a spread.
    #[allow(clippy::too_many_arguments)]
    fn schedule_array_elements(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        elements: &[ArrayElement<'tree>],
        element_type: Option<CSharpTypeIdentity>,
        terminal: ProgramPointId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<Vec<Option<ValueId>>, CSharpLoweringError> {
        let spelling = element_type.and_then(|ty| self.type_index.inferred_spelling(ty));
        let mut converted_values = vec![None; elements.len()];
        let mut continuation = EdgeTarget::normal(terminal);
        for (index, element) in elements.iter().enumerate().rev() {
            if let Some(expression) = element.expression {
                let conversion =
                    self.session
                        .add_node_point(builder, element.anchor, Vec::new())?;
                let source = self.expression_value(
                    builder,
                    expression,
                    expression_value_kind(self.prepared.source(), expression),
                )?;
                let converted = self.session.add_node_value(
                    builder,
                    element.anchor,
                    SemanticValueKind::Temporary,
                )?;
                let (normal, converted_result, decision) = self.decide_implicit_conversion(
                    builder,
                    conversion,
                    expression,
                    element.anchor,
                    scope,
                    source,
                    converted,
                    element_type,
                    spelling.as_deref(),
                    None,
                    None,
                    stack,
                )?;
                self.publish_implicit_conversion(
                    builder,
                    conversion,
                    source,
                    converted_result,
                    converted,
                    decision,
                    ValueFlowKind::Local,
                )?;
                self.session
                    .add_target_edge(builder, normal, continuation)?;
                continuation = EdgeTarget::normal(conversion);
                converted_values[index] = Some(converted);
            }
            let element_entry = self
                .session
                .add_node_point(builder, element.anchor, Vec::new())?;
            stack.push(Work::expression(
                element.anchor,
                element_entry,
                continuation,
                scope,
            ));
            continuation = EdgeTarget::normal(element_entry);
        }
        self.session.add_target_edge(builder, entry, continuation)?;
        Ok(converted_values)
    }

    fn collection_target_type(&self, node: Node<'tree>) -> Option<CSharpTypeIdentity> {
        node.parent().and_then(|parent| match parent.kind() {
            "variable_declarator" => parent
                .parent()
                .filter(|declaration| declaration.kind() == "variable_declaration")
                .and_then(|declaration| declaration.child_by_field_name("type"))
                .and_then(|ty| self.type_node_identity(ty)),
            "assignment_expression" if is_simple_assignment(parent) => parent
                .child_by_field_name("left")
                .and_then(|left| self.expression_type_identity(left)),
            _ => None,
        })
    }

    fn add_unstored_elements_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        value: ValueId,
        message: &'static str,
    ) -> Result<(), CSharpLoweringError> {
        self.session.add_partitioned_gap(
            builder,
            point,
            SemanticGapSubject::Value(value),
            SemanticCapability::IndexMemory,
            SemanticGapImpacts::single(SemanticGapImpact::HeapWrite),
            SemanticGapKind::Unsupported,
            message,
        )?;
        Ok(())
    }

    fn lower_collection_calls(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let elements = runtime_expression_children(node);
        let result = self.expression_value(builder, node, SemanticValueKind::Temporary)?;
        self.add_unstored_elements_gap(
            builder,
            entry,
            result,
            "collection elements are not stored",
        )?;
        // Each point's Calls/Unknown gap means user code MAY run there.
        // Construction first with one Add per element covers the collection-initializer
        // order, and the last Add point covers the builder and span order, where one
        // call follows all the elements. So no consumer can conclude an order the
        // target lacks. The elements stay unstored in the collection's memory:
        // an unresolved call's gap leaves its result open, not the memory it
        // may write (`SemanticGapImpacts` for a call-site `Calls` gap is
        // `VALUE`), so a read of the collection needs the partitioned gap.
        self.session.record_gap(
            builder,
            entry,
            SemanticGapSubject::Point,
            SemanticCapability::Calls,
            SemanticGapKind::Unknown,
            "collection construction may invoke user code",
        )?;
        self.implicit_abort_route(builder, node, entry, scope, stack)?;
        let mut continuation = next;
        for element in elements.into_iter().rev() {
            // The element reaches the collection as the argument of an `Add`
            // call whose target this file cannot resolve; a spread passes the
            // enumerable it spreads. The call has the shape of any unresolved
            // instance-method invocation, and its own exceptional edge and
            // call-site gaps record that user code may run here.
            let Some(argument_node) =
                first_runtime_named_child(element).and_then(first_runtime_named_child)
            else {
                // Recovery left the element without an expression.
                self.session.record_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::Values,
                    SemanticGapKind::Unknown,
                    "collection element has malformed content",
                )?;
                continue;
            };
            let argument = self.expression_value(
                builder,
                argument_node,
                expression_value_kind(self.prepared.source(), argument_node),
            )?;
            let add = self.session.add_node_point(builder, element, Vec::new())?;
            let discarded =
                self.session
                    .add_node_value(builder, element, SemanticValueKind::Temporary)?;
            let (normal, call_site) = self.emit_operator_call(
                builder,
                add,
                element,
                scope,
                CallableTargetResolution::Unknown,
                Some(result),
                vec![SemanticCallArgument::direct(
                    argument,
                    ArgumentDomain::Positional,
                )]
                .into_boxed_slice(),
                discarded,
                "collection Add callee is unknown",
                "collection Add call target is unknown",
                stack,
            )?;
            self.session.record_gap(
                builder,
                add,
                SemanticGapSubject::CallSite(call_site),
                SemanticCapability::DynamicDispatch,
                SemanticGapKind::Unknown,
                "collection Add may select a virtual member or extension target; dispatch requires type refinement",
            )?;
            self.session
                .add_target_edge(builder, normal, continuation)?;
            let element_entry = self.session.add_node_point(builder, element, Vec::new())?;
            stack.push(Work::expression(
                element,
                element_entry,
                EdgeTarget::normal(add),
                scope,
            ));
            continuation = EdgeTarget::normal(element_entry);
        }
        self.session.add_target_edge(builder, entry, continuation)
    }

    fn abrupt(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        from: ProgramPointId,
        scope: ScopeFrameId,
        kind: CompletionKind,
        label: Option<&str>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let Some(route) =
            builder.resolve_completion(scope, &CompletionRequest::new(kind, label))?
        else {
            if matches!(
                kind,
                CompletionKind::Break | CompletionKind::Continue | CompletionKind::Yield
            ) {
                self.session.add_unmatched_completion_gap(
                    builder,
                    from,
                    kind,
                    SemanticCapability::NonLocalControl,
                )?;
                return Ok(());
            }
            return Err(CSharpLoweringError::Invalid(format!(
                "{} completion has no matching structured continuation",
                kind.label()
            )));
        };
        self.route(builder, from, &route, stack)
    }

    fn route(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        from: ProgramPointId,
        route: &CompletionRoute,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), CSharpLoweringError> {
        let mut plan = CleanupRoutePlanner::new(route);
        while let Some(step) = plan.next(
            builder,
            &mut self.session,
            &self.cleanups,
            |region| region.id,
            |region| region.body.source_node(),
        )? {
            match step.region.body {
                CleanupBody::Statement(body) => {
                    let statement_next =
                        self.session.cleanup_next_target(builder, body, step.next)?;
                    stack.push(Work::Statement {
                        node: body,
                        entry: step.entry,
                        next: statement_next,
                        scope: step.region.outer_scope,
                    });
                }
                CleanupBody::OpaqueResource(_) => {
                    self.session.record_gap(
                        builder,
                        step.entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::ResourceManagement,
                        SemanticGapKind::Unsupported,
                        "resource close order, suppression, and value effects are not yet lowered",
                    )?;
                    self.session.record_gap(
                        builder,
                        step.entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::ExceptionalControlFlow,
                        SemanticGapKind::Unsupported,
                        "resource close can raise or suppress exceptions not yet represented",
                    )?;
                    self.session
                        .add_target_edge(builder, step.entry, step.next)?;
                }
                CleanupBody::OpaqueFixed(_) => {
                    self.session.record_gap(
                            builder,
                            step.entry,
                            SemanticGapSubject::Point,
                            SemanticCapability::ResourceManagement,
                            SemanticGapKind::Unsupported,
                            "fixed-region pinning lifetime and pointer invalidation are represented only as an opaque cleanup boundary",
                        )?;
                    self.session
                        .add_target_edge(builder, step.entry, step.next)?;
                }
                CleanupBody::OpaqueMonitor(_) => {
                    self.session.record_gap(
                            builder,
                            step.entry,
                            SemanticGapSubject::Point,
                            SemanticCapability::CleanupControlFlow,
                            SemanticGapKind::Unsupported,
                            "monitor release effects are represented only as an opaque cleanup boundary",
                        )?;
                    self.session.record_gap(
                        builder,
                        step.entry,
                        SemanticGapSubject::Point,
                        SemanticCapability::ExceptionalControlFlow,
                        SemanticGapKind::Unsupported,
                        "monitor release failure behavior is not yet represented",
                    )?;
                    self.session
                        .add_target_edge(builder, step.entry, step.next)?;
                }
            }
        }
        self.session.add_target_edge(builder, from, plan.target())
    }

    fn metadata(&self, point: ProgramPointId) -> Result<PointMetadata, CSharpLoweringError> {
        self.session.metadata(point)
    }

    fn value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        kind: SemanticValueKind,
    ) -> Result<ValueId, CSharpLoweringError> {
        self.session.add_value(builder, point, kind)
    }

    fn append_effect(
        &self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        effect: SemanticEffect,
    ) -> Result<(), CSharpLoweringError> {
        self.session.append_effect(builder, point, effect)
    }
}

fn runtime_expression_children(node: Node<'_>) -> Vec<Node<'_>> {
    if node.kind() == "anonymous_object_creation_expression" {
        let children = node.children(&mut node.walk()).collect::<Vec<_>>();
        return children
            .iter()
            .enumerate()
            .filter_map(|(index, child)| {
                if !child.is_named() || is_comment_kind(child.kind()) {
                    return None;
                }
                let next = children
                    .iter()
                    .skip(index + 1)
                    .find(|n| !is_comment_kind(n.kind()));
                if child.kind() == "identifier" && next.is_some_and(|n| n.kind() == "=") {
                    None
                } else {
                    Some(*child)
                }
            })
            .collect();
    }
    let fields: &[&str] = match node.kind() {
        "member_access_expression" => &["expression"],
        "element_access_expression" => &["expression", "subscript"],
        "assignment_expression" | "binary_expression" => &["left", "right"],
        "cast_expression" => &["value"],
        "as_expression" | "is_expression" => &["left"],
        "is_pattern_expression" => &["expression"],
        _ => &[],
    };
    if !fields.is_empty() {
        let mut result = Vec::new();
        for field in fields {
            for child in children_by_field_name(node, field) {
                if is_type_syntax(child.kind()) || is_annotation_kind(child.kind()) {
                    continue;
                }
                if !result
                    .iter()
                    .any(|existing: &Node<'_>| existing.id() == child.id())
                {
                    result.push(child);
                }
            }
        }
        result.sort_by_key(Node::start_byte);
        return result;
    }

    named_children(node)
        .into_iter()
        .filter(|child| {
            !is_non_runtime_field(node, *child)
                && !is_type_syntax(child.kind())
                && !is_annotation_kind(child.kind())
                && !is_pattern_syntax(child.kind())
                && !matches!(
                    child.kind(),
                    "modifier"
                        | "attribute_list"
                        | "interpolation_alignment_clause"
                        | "interpolation_format_clause"
                        | "interpolation_brace"
                )
        })
        .collect()
}

fn csharp_tuple_parts(node: Node<'_>) -> Vec<Node<'_>> {
    match node.kind() {
        "tuple_expression" => named_children(node)
            .into_iter()
            .filter(|child| child.kind() == "argument")
            .map(|argument| first_argument_value(argument).expect("tuple argument has a value"))
            .collect(),
        "tuple_pattern" => named_children(node),
        _ => unreachable!("only tuple syntax has decomposition components"),
    }
}

fn csharp_tuple_leaf_pairs<'tree>(
    target: Node<'tree>,
    source: Node<'tree>,
) -> Option<Vec<(Node<'tree>, Node<'tree>)>> {
    let mut pending = vec![(target, source)];
    let mut leaves = Vec::new();
    while let Some((target, source)) = pending.pop() {
        if matches!(target.kind(), "tuple_expression" | "tuple_pattern") {
            if source.kind() != "tuple_expression" {
                return None;
            }
            let targets = csharp_tuple_parts(target);
            let sources = csharp_tuple_parts(source);
            if targets.len() != sources.len() {
                return None;
            }
            pending.extend(targets.into_iter().zip(sources).rev());
        } else {
            leaves.push((target, source));
        }
    }
    Some(leaves)
}

fn csharp_deconstruction_names(pattern: Node<'_>) -> Vec<Node<'_>> {
    let mut pending = vec![pattern];
    let mut names = Vec::new();
    while let Some(pattern) = pending.pop() {
        for child in named_children(pattern).into_iter().rev() {
            if child.kind() == "tuple_pattern" {
                pending.push(child);
            } else if child.kind() == "identifier" {
                names.push(child);
            }
        }
    }
    names.sort_by_key(Node::start_byte);
    names
}

/// A designation gets the selector itself only when no component projection
/// lies between it and the test. Logical wrappers do not project a new value.
fn csharp_pattern_input(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        let parent = node.parent()?;
        match parent.kind() {
            "parenthesized_pattern" | "negated_pattern" | "and_pattern" | "or_pattern" => {
                node = parent
            }
            "is_pattern_expression" => return parent.child_by_field_name("expression"),
            "switch_section" => {
                return brokk_bifrost_core::analyzer::tree_walk::find_ancestor(
                    parent,
                    |ancestor| ancestor.kind() == "switch_statement",
                )?
                .child_by_field_name("value");
            }
            "switch_expression_arm" => {
                return named_children(parent.parent()?)
                    .into_iter()
                    .find(|child| child.kind() != "switch_expression_arm");
            }
            _ => return None,
        }
    }
}

fn csharp_local_binding_names<'tree>(node: Node<'tree>, source: &str) -> Vec<Node<'tree>> {
    let mut names = match node.kind() {
        "variable_declarator" if is_local_variable_declarator(node) => {
            if let Some(name) = node.child_by_field_name("name") {
                if name.kind() == "identifier" {
                    return vec![name];
                }
                if name.kind() == "tuple_pattern" {
                    return csharp_deconstruction_names(name);
                }
            }
            named_children(node)
                .into_iter()
                .find(|child| child.kind() == "tuple_pattern")
                .map(csharp_deconstruction_names)
                .unwrap_or_default()
        }
        "declaration_expression"
        | "catch_declaration"
        | "foreach_statement"
        | "declaration_pattern"
        | "var_pattern"
        | "recursive_pattern"
        | "list_pattern"
        | "parenthesized_variable_designation" => {
            // The pinned grammar exposes single designations as name fields,
            // and a parenthesized designation can have several such fields.
            let field = if node.kind() == "foreach_statement" {
                "left"
            } else {
                "name"
            };
            children_by_field_name(node, field)
                .into_iter()
                .flat_map(|name| {
                    if name.kind() == "tuple_pattern" {
                        csharp_deconstruction_names(name)
                    } else if name.kind() == "identifier" {
                        vec![name]
                    } else {
                        Vec::new()
                    }
                })
                .collect()
        }
        _ => Vec::new(),
    };
    names.retain(|name| {
        (matches!(node.kind(), "catch_declaration" | "foreach_statement")
            || node_text(source, *name) != Some("_"))
            && (node.kind() != "declaration_expression"
                || brokk_bifrost_csharp::syntax::csharp_local_binder_name(*name))
    });
    names
}

fn first_runtime_named_child(node: Node<'_>) -> Option<Node<'_>> {
    named_children(node).into_iter().find(|child| {
        !is_non_runtime_field(node, *child)
            && !is_type_syntax(child.kind())
            && !is_annotation_kind(child.kind())
            && !is_pattern_syntax(child.kind())
            && child.kind() != "modifier"
    })
}

fn is_non_runtime_field(node: Node<'_>, child: Node<'_>) -> bool {
    [
        "name",
        "type",
        "returns",
        "operator",
        "parameters",
        "type_parameters",
        "pattern",
    ]
    .into_iter()
    .any(|field| field_matches(node, field, child))
}

fn is_type_syntax(kind: &str) -> bool {
    matches!(
        kind,
        "array_type"
            | "function_pointer_type"
            | "implicit_type"
            | "nullable_type"
            | "pointer_type"
            | "predefined_type"
            | "ref_type"
            | "scoped_type"
            | "tuple_type"
            | "type"
            | "type_argument_list"
            | "type_parameter"
            | "type_parameter_list"
            | "type_parameter_constraint"
            | "type_parameter_constraints_clause"
            | "base_list"
    )
}

fn is_annotation_kind(kind: &str) -> bool {
    matches!(
        kind,
        "attribute" | "attribute_argument" | "attribute_argument_list" | "attribute_list"
    )
}

fn is_pattern_syntax(kind: &str) -> bool {
    kind == "pattern"
        || kind.ends_with("_pattern")
        || matches!(
            kind,
            "discard"
                | "positional_pattern_clause"
                | "property_pattern_clause"
                | "subpattern"
                | "when_clause"
        )
}

/// The value kind of one expression. Decimal integer, Boolean and `null`
/// literals publish their value, which the scalar solver reads; every other
/// literal is an opaque constant.
fn expression_value_kind(source: &str, node: Node<'_>) -> SemanticValueKind {
    match node.kind() {
        "lambda_expression" | "anonymous_method_expression" => SemanticValueKind::Callable,
        "integer_literal" => csharp_integer_literal_value(source, node).map_or(
            SemanticValueKind::Constant,
            |value| {
                SemanticValueKind::UnsignedInteger(
                    u128::try_from(value).expect("an unsigned literal token is non-negative"),
                )
            },
        ),
        "boolean_literal" => match node_text(source, node) {
            Some("true") => SemanticValueKind::Boolean(true),
            Some("false") => SemanticValueKind::Boolean(false),
            _ => SemanticValueKind::Constant,
        },
        "null_literal" => SemanticValueKind::Null,
        "real_literal"
        | "character_literal"
        | "string_literal"
        | "verbatim_string_literal"
        | "raw_string_literal" => SemanticValueKind::Constant,
        _ => SemanticValueKind::Temporary,
    }
}

fn is_callable_kind(kind: &str) -> bool {
    matches!(
        kind,
        "method_declaration"
            | "constructor_declaration"
            | "local_function_statement"
            | "lambda_expression"
            | "anonymous_method_expression"
            | "accessor_declaration"
            | "operator_declaration"
            | "conversion_operator_declaration"
            | "destructor_declaration"
    )
}

fn is_csharp_nested_execution_boundary(node: Node<'_>) -> bool {
    is_callable_kind(node.kind())
        || matches!(
            node.kind(),
            "class_declaration"
                | "interface_declaration"
                | "struct_declaration"
                | "enum_declaration"
                | "record_declaration"
                | "record_struct_declaration"
        )
}

fn csharp_capture_references<'tree>(
    callable: Node<'tree>,
    source: &str,
) -> Vec<(Box<str>, Node<'tree>)> {
    if has_modifier(source, callable, "static") {
        return Vec::new();
    }
    let Some(body) = callable_body(callable).or_else(|| {
        named_children(callable)
            .into_iter()
            .find(|child| child.kind() == "block")
    }) else {
        return Vec::new();
    };
    let mut references: Vec<(Box<str>, Node<'tree>)> = Vec::new();
    let bindings = csharp_local_binding_inventory(callable, source, false);
    let mut stack = vec![body];
    while let Some(node) = stack.pop() {
        if node != body
            && is_csharp_nested_execution_boundary(node)
            && has_modifier(source, node, "static")
        {
            continue;
        }
        if node.kind() == "identifier"
            && let Some(name) = nonempty_node_text(source, node)
            && name != "this"
            && name != "base"
            && !csharp_capture_name_shadowed(callable, node, name, source, &bindings)
            && !references
                .iter()
                .any(|(existing, _)| existing.as_ref() == name)
        {
            references.push((Box::from(name), node));
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    references
}

fn csharp_bound_capture_references<'tree>(
    spec: &ProcedureSpec<'tree>,
    specs: &[ProcedureSpec<'tree>],
    source: &str,
) -> Vec<(Box<str>, Node<'tree>)> {
    let Some(parent) = spec.lexical_parent else {
        return Vec::new();
    };
    let mut parent_bindings = HashMap::default();
    let mut current = Some(parent);
    while let Some(id) = current {
        let Some(owner) = specs.iter().find(|candidate| candidate.id == id) else {
            break;
        };
        // Constructor-initializer expression variables remain visible in the
        // body, so the parent inventory must include the whole callable.
        parent_bindings.insert(
            id,
            csharp_local_binding_inventory(owner.callable, source, true),
        );
        current = owner.lexical_parent;
    }
    csharp_capture_references(spec.callable, source)
        .into_iter()
        .filter(|(name, reference)| {
            csharp_parent_has_binding(specs, &parent_bindings, parent, name, *reference, source)
        })
        .collect()
}

fn csharp_parent_has_binding(
    specs: &[ProcedureSpec<'_>],
    bindings: &HashMap<ProcedureId, CSharpLocalBindingInventory<'_>>,
    mut parent: ProcedureId,
    name: &str,
    reference: Node<'_>,
    source: &str,
) -> bool {
    loop {
        let Some(spec) = specs.iter().find(|spec| spec.id == parent) else {
            return false;
        };
        if formal_parameter_slots_for_owner(Language::CSharp, spec.callable, source).is_some_and(
            |layout| {
                layout
                    .slots
                    .iter()
                    .any(|slot| slot.names.iter().any(|candidate| candidate == name))
            },
        ) {
            return true;
        }
        if bindings.get(&spec.id).is_some_and(|bindings| {
            bindings.iter().any(|(candidate, node, _)| {
                candidate.as_ref() == name && csharp_local_declaration_in_scope(*node, reference)
            })
        }) {
            return true;
        }
        if has_modifier(source, spec.callable, "static") {
            return false;
        }
        let Some(next) = spec.lexical_parent else {
            return false;
        };
        parent = next;
    }
}

fn csharp_capture_name_shadowed(
    callable: Node<'_>,
    reference: Node<'_>,
    name: &str,
    source: &str,
    bindings: &[(Box<str>, Node<'_>, Node<'_>)],
) -> bool {
    if reference.parent().is_some_and(|parent| {
        parent.child_by_field_name("name") == Some(reference)
            || parent.child_by_field_name("type") == Some(reference)
    }) {
        return true;
    }
    let mut ancestor = Some(reference);
    while let Some(node) = ancestor {
        if is_callable_kind(node.kind())
            && formal_parameter_slots_for_owner(Language::CSharp, node, source).is_some_and(
                |layout| {
                    layout
                        .slots
                        .iter()
                        .any(|slot| slot.names.iter().any(|candidate| candidate == name))
                },
            )
        {
            return true;
        }
        if node == callable {
            break;
        }
        ancestor = node.parent();
    }
    bindings.iter().any(|(candidate, node, declaration)| {
        candidate.as_ref() == name
            && (declaration.id() == reference.id()
                || csharp_local_declaration_in_scope(*node, reference))
    })
}

type CSharpLocalBindingInventory<'tree> = Vec<(Box<str>, Node<'tree>, Node<'tree>)>;

fn csharp_local_binding_inventory<'tree>(
    root: Node<'tree>,
    source: &str,
    skip_nested: bool,
) -> CSharpLocalBindingInventory<'tree> {
    let mut bindings = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node != root && skip_nested && is_csharp_nested_execution_boundary(node) {
            continue;
        }
        for declaration in csharp_local_binding_names(node, source) {
            if let Some(name) = nonempty_node_text(source, declaration) {
                bindings.push((Box::from(name), node, declaration));
            }
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    bindings
}

fn csharp_local_declaration_in_scope(node: Node<'_>, reference: Node<'_>) -> bool {
    csharp_local_binding_range(node).is_some_and(|(visible_from, start, end)| {
        start <= reference.start_byte()
            && reference.end_byte() <= end
            && visible_from <= reference.start_byte()
    })
}

/// C# expression variables in an if condition belong to the enclosing block,
/// while case, arm and catch binders belong to their section, arm or clause.
/// Collection and capture publication must use the same visibility interval.
fn csharp_local_binding_range(node: Node<'_>) -> Option<(usize, usize, usize)> {
    if node.kind() == "foreach_statement" {
        return Some((
            node.child_by_field_name("left")?.end_byte(),
            node.start_byte(),
            node.end_byte(),
        ));
    }
    csharp_local_scope(node).map(|(start, end)| (node.end_byte(), start, end))
}

fn is_local_variable_declarator(node: Node<'_>) -> bool {
    node.parent()
        .filter(|parent| parent.kind() == "variable_declaration")
        .and_then(|declaration| declaration.parent())
        .is_none_or(|owner| !csharp_is_member_variable_owner_kind(owner.kind()))
}

fn csharp_local_scope(node: Node<'_>) -> Option<(usize, usize)> {
    brokk_bifrost_core::analyzer::tree_walk::find_ancestor(node, |parent| {
        matches!(
            parent.kind(),
            "block"
                | "for_statement"
                | "foreach_statement"
                | "switch_section"
                | "switch_expression_arm"
                | "using_statement"
                | "fixed_statement"
                | "catch_clause"
        ) || is_csharp_nested_execution_boundary(parent)
    })
    .map(|scope| (scope.start_byte(), scope.end_byte()))
}

fn is_statement_kind(kind: &str) -> bool {
    is_conditional_compilation_kind(kind)
        || matches!(
            kind,
            "block"
                | "break_statement"
                | "checked_statement"
                | "continue_statement"
                | "do_statement"
                | "empty_statement"
                | "expression_statement"
                | "fixed_statement"
                | "for_statement"
                | "foreach_statement"
                | "goto_statement"
                | "if_statement"
                | "labeled_statement"
                | "local_declaration_statement"
                | "local_function_statement"
                | "lock_statement"
                | "return_statement"
                | "switch_statement"
                | "throw_statement"
                | "try_statement"
                | "unsafe_statement"
                | "using_statement"
                | "while_statement"
                | "yield_statement"
        )
}

/// Procedure syntax roles for the C# lowering. Procedures are the callable
/// declarations and expressions `callable_shape` lowers; `foreach` iterates
/// and is not a conditional loop.
pub(crate) const PROCEDURE_SYNTAX_ROLES:
    brokk_bifrost_analysis::analyzer::languages::ProcedureSyntaxRoles =
    brokk_bifrost_analysis::analyzer::languages::ProcedureSyntaxRoles {
        statement_kind: csharp_statement_kind,
        loop_site: |node| {
            use brokk_bifrost_analysis::analyzer::loop_facts::LoopKind;

            use brokk_bifrost_analysis::analyzer::loop_facts::LoopSyntax;
            let kind = match node.kind() {
                "while_statement" => LoopKind::While,
                "for_statement" => LoopKind::For,
                "do_statement" => LoopKind::Do,
                _ => return None,
            };
            Some(LoopSyntax {
                kind,
                body: node.child_by_field_name("body"),
                condition: node.child_by_field_name("condition"),
            })
        },
        loop_site_with_source: None,
        procedure_matches: |_, node| is_csharp_procedure_node(node),
        nested_procedure: |node| {
            is_csharp_procedure_node(node) || node.kind() == "declaration_list"
        },
    };

fn is_csharp_procedure_node(node: Node<'_>) -> bool {
    match node.kind() {
        "method_declaration"
        | "constructor_declaration"
        | "local_function_statement"
        | "lambda_expression"
        | "anonymous_method_expression"
        | "accessor_declaration"
        | "operator_declaration"
        | "conversion_operator_declaration"
        | "destructor_declaration" => true,
        "property_declaration" | "indexer_declaration" => node
            .child_by_field_name("value")
            .is_some_and(|value| value.kind() == "arrow_expression_clause"),
        _ => false,
    }
}

/// Classify an executable C# statement. A local function is a nested
/// procedure, not a statement of its parent; preprocessor regions are not
/// statements.
fn csharp_statement_kind(node: Node<'_>) -> Option<&'static str> {
    Some(match node.kind() {
        "block" => "block",
        "expression_statement" => "expression",
        "local_declaration_statement" => "local_declaration",
        "return_statement" => "return",
        "throw_statement" => "throw",
        "yield_statement" => "yield",
        "break_statement" => "break",
        "continue_statement" => "continue",
        "goto_statement" => "goto",
        "labeled_statement" => "labeled",
        "if_statement" => "if",
        "while_statement" => "while",
        "do_statement" => "do",
        "for_statement" => "for",
        "foreach_statement" => "enhanced_for",
        "switch_statement" => "switch",
        "try_statement" => "try",
        "using_statement" => "using",
        "lock_statement" => "lock",
        "fixed_statement" => "fixed",
        "checked_statement" => "checked",
        "unsafe_statement" => "unsafe",
        "empty_statement" => "empty",
        _ => return None,
    })
}

fn is_conditional_compilation_kind(kind: &str) -> bool {
    matches!(
        kind,
        "preproc_if" | "preproc_elif" | "preproc_else" | "preproc_if_in_attribute_list"
    )
}

/// Whether a C# `for` statement is known to enter its body before its first
/// condition check.
///
/// This deliberately proves only the ordinary counted-loop shape. Unknown
/// expressions, multiple initializers or updates, and all other loop forms
/// retain the shared zero-trip approximation.
fn csharp_for_has_first_iteration(
    source: &str,
    initializers: &[Node<'_>],
    condition: Option<Node<'_>>,
    updates: &[Node<'_>],
) -> bool {
    if initializers.len() != 1 || updates.len() != 1 {
        return false;
    }
    let (Some(initializer), Some(condition)) = (initializers.first().copied(), condition) else {
        return false;
    };
    let update = updates[0];
    let Some(operator) = condition.child_by_field_name("operator") else {
        return false;
    };
    if initializer.kind() != "variable_declaration"
        || condition.kind() != "binary_expression"
        || !matches!(operator.kind(), "<" | ">")
        || !is_update_expression(update)
    {
        return false;
    }
    let declarators = named_children(initializer)
        .into_iter()
        .filter(|child| child.kind() == "variable_declarator")
        .collect::<Vec<_>>();
    let Some(declarator) = declarators.first().copied() else {
        return false;
    };
    if declarators.len() != 1 {
        return false;
    }
    let Some(name) = declarator.child_by_field_name("name") else {
        return false;
    };
    let Some(start) = variable_declarator_initializer(declarator)
        .and_then(|node| csharp_integer_literal_value(source, node))
    else {
        return false;
    };
    let Some(left) = condition
        .child_by_field_name("left")
        .filter(|node| node.kind() == "identifier")
    else {
        return false;
    };
    let Some(limit) = condition
        .child_by_field_name("right")
        .and_then(|node| csharp_integer_literal_value(source, node))
    else {
        return false;
    };
    let initially_enters_body = match operator.kind() {
        "<" => start < limit,
        ">" => start > limit,
        _ => unreachable!("the operator was checked above"),
    };
    let Some(incremented) = first_named_child(update).filter(|node| node.kind() == "identifier")
    else {
        return false;
    };
    node_text(source, name) == node_text(source, left)
        && node_text(source, name) == node_text(source, incremented)
        && initially_enters_body
}

/// The operator token of a prefix or postfix unary expression. The grammar
/// gives it no field name: it is the first child of a prefix expression and
/// the last child of a postfix one.
fn unary_operator(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "prefix_unary_expression" => node.child(0),
        "postfix_unary_expression" => node.child(node.child_count().checked_sub(1)?),
        _ => None,
    }
}

/// Decode only a numeric literal node selected by the grammar (C# 6.4.5.3).
fn csharp_numeric_literal_type(source: &str, node: Node<'_>) -> Option<CSharpPredefinedType> {
    use CSharpPredefinedType::*;
    let text = node_text(source, node)?;
    if node.kind() == "real_literal" {
        return Some(match text.as_bytes().last()?.to_ascii_lowercase() {
            b'f' => Float,
            b'm' => Decimal,
            _ => Double,
        });
    }
    let (value, suffix) = super::call_conversion::decode_integer_literal(text)?;
    Some(match suffix {
        "" if value <= i32::MAX as u64 => Int,
        "" | "u" if value <= u32::MAX as u64 => UInt,
        "" | "l" if value <= i64::MAX as u64 => Long,
        _ => ULong,
    })
}

/// The value of a constant array subscript: an integer literal in any
/// spelling C# allows (`1`, `0x1`, `0b1`, `1_0`, `1u`, `1L`). Element
/// locations are keyed by this value, so `values[1]` and `values[0x1]`
/// address one element. Any other subscript, constant or not, has no value
/// here and leaves its access unresolved.
fn constant_subscript_value(source: &str, node: Node<'_>) -> Option<u64> {
    if node.kind() != "integer_literal" {
        return None;
    }
    super::call_conversion::decode_integer_literal(node_text(source, node)?).map(|(value, _)| value)
}

fn csharp_integer_literal_value(source: &str, node: Node<'_>) -> Option<i64> {
    brokk_bifrost_analysis::analyzer::common::integer_literal_value(source, node)
}

/// The boolean value of a C# condition that bottoms out in a literal through
/// transparent parentheses or a prefix logical-not. The AST is the source of
/// truth here; every unsupported shape remains an opaque decision.
fn csharp_folded_boolean_constant(source: &str, node: Node<'_>) -> Option<bool> {
    let mut current = node;
    let mut negated = false;
    loop {
        match current.kind() {
            "parenthesized_expression" => current = first_runtime_named_child(current)?,
            "prefix_unary_expression" => {
                let operator = current.child(0)?;
                if operator.kind() != "!" {
                    return None;
                }
                current = first_named_child(current)?;
                negated = !negated;
            }
            _ => break,
        }
    }
    let value = match current.kind() {
        "boolean_literal" => match node_text(source, current)? {
            "true" => true,
            "false" => false,
            _ => return None,
        },
        _ => return None,
    };
    Some(value != negated)
}

/// The `(namespace, owner, method)` key an invocation names, when the owner is
/// spelled by a type name or implied by the enclosing type.
///
/// An unqualified call (`Relay(value)`) names a member of the type that
/// lexically encloses it, which is the same owner
/// [`primary_declaration_maps`] indexes; before #2661 only the
/// explicitly qualified `Owner.Relay(value)` spelling produced a key, so a
/// sibling static call resolved to nothing at all.
fn static_invocation_key(invocation: Node<'_>, source: &str) -> Option<TypeMemberKey> {
    let function = invocation.child_by_field_name("function")?;
    let (owner, name_node) = match function.kind() {
        "member_access_expression" => {
            let receiver = csharp_call_receiver(function)?;
            if receiver.kind() != "identifier" {
                return None;
            }
            (
                Box::<str>::from(nonempty_node_text(source, receiver)?),
                function.child_by_field_name("name")?,
            )
        }
        "identifier" | "generic_name" => {
            let owner_node = enclosing_type_node(invocation)?;
            // The index itself only records members of top-level types, so a
            // nested owner can never match one of its keys.
            if enclosing_type_node(owner_node).is_some() {
                return None;
            }
            (declaration_container_name(source, owner_node)?, function)
        }
        _ => return None,
    };
    let member = brokk_bifrost_csharp::syntax::csharp_member_name(name_node)?;
    if member.explicit_generic_arity.is_some() {
        return None;
    }
    Some(TypeMemberKey {
        namespace: enclosing_namespace_path(source, invocation),
        owner,
        name: Box::from(nonempty_node_text(source, member.identifier)?),
    })
}

fn receiver_name_is_lexically_shadowed(
    node: Node<'_>,
    name: &str,
    type_shadows: &TypeReceiverShadowIndex,
) -> bool {
    let mut current = node.parent();
    while let Some(parent) = current {
        if matches!(
            parent.kind(),
            "class_declaration"
                | "interface_declaration"
                | "struct_declaration"
                | "record_declaration"
                | "record_struct_declaration"
        ) {
            let shadows = type_shadows
                .get(&parent.start_byte())
                .expect("every enclosing C# type must have receiver-shadow evidence");
            if shadows.resolution_open || shadows.names.contains(name) {
                return true;
            }
        }
        current = parent.parent();
    }
    false
}

fn callable_type_parameter_names(node: Node<'_>, source: &str) -> HashSet<Box<str>> {
    let mut names = HashSet::default();
    let mut current = Some(node);
    while let Some(candidate) = current {
        if is_callable_kind(candidate.kind())
            && let Some(parameters) = candidate.child_by_field_name("type_parameters")
        {
            for parameter in named_children(parameters) {
                if parameter.kind() == "type_parameter"
                    && let Some(name) = parameter
                        .child_by_field_name("name")
                        .and_then(|name| nonempty_node_text(source, name))
                {
                    names.insert(Box::from(name));
                }
            }
        }
        current = candidate.parent();
    }
    names
}

fn record_type_receiver_shadow(
    shadows: &mut TypeReceiverShadowIndex,
    node: Node<'_>,
    source: &str,
) {
    let shadow_name = match node.kind() {
        "variable_declarator"
            if node
                .parent()
                .and_then(|declaration| declaration.parent())
                .is_some_and(|owner| {
                    matches!(
                        owner.kind(),
                        "field_declaration" | "event_field_declaration"
                    )
                }) =>
        {
            node.child_by_field_name("name")
        }
        "property_declaration"
        | "event_declaration"
        | "class_declaration"
        | "interface_declaration"
        | "struct_declaration"
        | "record_declaration"
        | "record_struct_declaration" => node.child_by_field_name("name"),
        "type_parameter"
            if node
                .parent()
                .and_then(|parameters| parameters.parent())
                .is_some_and(|owner| declaration_container_kind(owner).is_some()) =>
        {
            node.child_by_field_name("name")
        }
        _ => None,
    };
    // Only a base list or a shadowing name needs its owner. Every inventory
    // node reaches here, so an unconditional ancestor walk made enumeration
    // quadratic in nesting depth (#8579: 3,000 nested parentheses).
    if node.kind() != "base_list" && shadow_name.is_none() {
        return;
    }
    let enclosing_type = enclosing_type_node(node);
    if node.kind() == "base_list"
        && let Some(owner) = enclosing_type
        && let Some(evidence) = shadows.get_mut(&owner.start_byte())
    {
        evidence.resolution_open = true;
    }
    if let Some(name) = shadow_name.and_then(|name| nonempty_node_text(source, name))
        && let Some(owner) = enclosing_type
        && let Some(evidence) = shadows.get_mut(&owner.start_byte())
    {
        evidence.names.insert(Box::from(name));
    }
}

fn enclosing_type_node(node: Node<'_>) -> Option<Node<'_>> {
    brokk_bifrost_core::analyzer::structural::adapter_helpers::nearest_ancestor(node, |kind| {
        matches!(
            kind,
            "class_declaration"
                | "interface_declaration"
                | "struct_declaration"
                | "record_declaration"
                | "record_struct_declaration"
        )
    })
}

/// The innermost type whose *body* contains `node`: the type whose nested
/// types a name at `node` can see.
///
/// A type's header -- its attributes, base list, constraints and primary
/// constructor parameters -- is outside its body, so a name there sees the
/// enclosing type's members, not the declared type's own (C# 7.8.1). The
/// declared type always sits in its enclosing type's body.
fn scope_type_node(node: Node<'_>) -> Option<Node<'_>> {
    let owner = enclosing_type_node(node)?;
    let in_body = brokk_bifrost_core::analyzer::tree_walk::child_by_field_or_named_child_of_kinds(
        owner,
        "body",
        &["declaration_list"],
    )
    .is_some_and(|body| {
        body.start_byte() <= node.start_byte() && node.end_byte() <= body.end_byte()
    });
    if in_body {
        Some(owner)
    } else {
        enclosing_type_node(owner)
    }
}

/// The declared spelling of a type node, array ranks included.
///
/// `csharp_type_node_identity` unwraps an `array_type` to its element type, so
/// `int[]` and `int` share a spelling there. That collapse is wrong for the
/// value-identity question this module asks -- assigning an `int` to an
/// `int[]` is not an identity-preserving initialization -- so the ranks are
/// restored here. `var` names no declared type at all and yields `None`.
fn declared_type_spelling(node: Node<'_>, source: &str) -> Option<Box<str>> {
    brokk_bifrost_csharp::syntax::csharp_declared_type_spelling(
        node,
        &brokk_bifrost_csharp::syntax::csharp_type_node_identity(node, source),
    )
    .map(String::into_boxed_str)
}

fn is_intrinsic_object_construction(node: Node<'_>, source: &str) -> bool {
    node.kind() == "object_creation_expression"
        && call_arguments(node).is_empty()
        && object_initializer(node).is_none()
        && node.child_by_field_name("type").is_some_and(|type_node| {
            type_node.kind() == "predefined_type"
                && brokk_bifrost_csharp::syntax::csharp_type_node_identity(type_node, source)
                    == "object"
        })
}

fn switch_section_children(section: Node<'_>) -> (Vec<Node<'_>>, Vec<Node<'_>>) {
    let mut control = Vec::new();
    let mut statements = Vec::new();
    for child in named_children(section) {
        if is_statement_kind(child.kind()) {
            statements.push(child);
        } else {
            control.push(child);
        }
    }
    (control, statements)
}

const PATTERN_OPERATIONS_GAP: &str =
    "recursive, positional and list pattern operations and their exceptions are not lowered";

/// Simple type and var tests run no user conversions. Recursive and list
/// patterns can invoke getters, Deconstruct or indexers; they keep an open
/// operation boundary until those operations are lowered. Untyped positional
/// patterns with constant elements parse as a constant pattern whose direct
/// child is a tuple expression; a tuple cannot itself be a C# constant.
fn pattern_runs_user_operations(pattern: Node<'_>) -> bool {
    brokk_bifrost_core::analyzer::tree_walk::subtree_contains(pattern, |node| {
        matches!(
            node.kind(),
            "recursive_pattern" | "list_pattern" | "parenthesized_variable_designation"
        ) || is_untyped_positional_pattern(node)
    })
}

fn is_untyped_positional_pattern(node: Node<'_>) -> bool {
    node.kind() == "constant_pattern"
        && named_children(node)
            .iter()
            .any(|child| child.kind() == "tuple_expression")
}

fn switch_expression_arm_pattern(arm: Node<'_>) -> Node<'_> {
    named_children(arm)
        .into_iter()
        .find(|child| child.kind() != "when_clause" && is_pattern_syntax(child.kind()))
        .expect("switch-expression arm has a pattern")
}

fn switch_expression_arm_value(arm: Node<'_>) -> Option<Node<'_>> {
    named_children(arm)
        .into_iter()
        .rfind(|child| child.kind() != "when_clause" && !is_pattern_syntax(child.kind()))
}

fn csharp_call_receiver(function: Node<'_>) -> Option<Node<'_>> {
    match function.kind() {
        "member_access_expression" => function.child_by_field_name("expression"),
        "conditional_access_expression"
            if conditional_access_binding(function)
                .is_some_and(|binding| binding.kind() == "member_binding_expression") =>
        {
            function.child_by_field_name("condition")
        }
        _ => None,
    }
}

fn conditional_access_binding(node: Node<'_>) -> Option<Node<'_>> {
    let condition = node.child_by_field_name("condition")?;
    named_children(node)
        .into_iter()
        .find(|child| child.id() != condition.id())
}

/// The object creation whose initializer this assignment writes a member of.
///
/// `new S { N = value }` writes the member `N` of the object under
/// construction, not a local of that name. Only an assignment directly inside
/// the creation's own initializer names a member this way; a nested
/// collection, index, or `with` initializer is a different construct and keeps
/// the decline it had.
fn object_initializer_member_target<'tree>(node: Node<'tree>) -> Option<Node<'tree>> {
    let initializer = node.parent()?;
    if initializer.kind() != "initializer_expression" {
        return None;
    }
    let creation = initializer.parent()?;
    (creation.kind() == "object_creation_expression"
        && object_initializer(creation).is_some_and(|own| own.id() == initializer.id()))
    .then_some(creation)
}

fn object_initializer(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("initializer").or_else(|| {
        named_children(node)
            .into_iter()
            .find(|child| child.kind() == "initializer_expression")
    })
}

fn array_initializer_value(node: Node<'_>) -> bool {
    let creation_with_initializer = matches!(
        node.kind(),
        "array_creation_expression"
            | "implicit_array_creation_expression"
            | "stackalloc_expression"
            | "implicit_stackalloc_expression"
    ) && object_initializer(node).is_some();
    let local_array_initializer = node.kind() == "initializer_expression"
        && node.parent().is_some_and(|parent| {
            parent.kind() == "variable_declarator"
                && parent
                    .parent()
                    .is_some_and(|declaration| declaration.kind() == "variable_declaration")
        });
    creation_with_initializer || local_array_initializer
}

fn stackalloc_builtin_destination(node: Node<'_>) -> bool {
    // #8954: implicit_type is treated as contextual var here. The lowerer has
    // no workspace/external visibility inputs to rule out a type named var;
    // that issue covers this and the other inference sites.
    let Some(declarator) = node.parent().filter(|parent| {
        parent.kind() == "variable_declarator"
            && variable_declarator_initializer(*parent) == Some(node)
    }) else {
        return false;
    };
    declarator
        .parent()
        .filter(|declaration| declaration.kind() == "variable_declaration")
        .and_then(|declaration| declaration.child_by_field_name("type"))
        .is_some_and(|ty| matches!(ty.kind(), "implicit_type" | "pointer_type"))
}

#[derive(Clone, Copy)]
enum CSharpCallArgumentShape {
    Positional,
    Named,
    ByReference,
}

fn is_string_literal_kind(kind: &str) -> bool {
    matches!(
        kind,
        "string_literal" | "verbatim_string_literal" | "raw_string_literal"
    )
}

/// The subject and string-literal operands of an ordinal `string` equality
/// call: `string.Equals(subject, "lit")` (either argument order) or
/// `subject.Equals("lit")` / `"lit".Equals(subject)`. A `StringComparison`
/// argument, a named or by-reference argument, or any other callee is not
/// plain equality. The caller still proves the subject's static type.
fn string_equals_operands<'tree>(
    source: &str,
    invocation: Node<'tree>,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let function = invocation.child_by_field_name("function")?;
    if function.kind() != "member_access_expression"
        || node_text(source, function.child_by_field_name("name")?) != Some("Equals")
    {
        return None;
    }
    let receiver = function.child_by_field_name("expression")?;
    let mut operands = Vec::with_capacity(2);
    if !(receiver.kind() == "predefined_type" && node_text(source, receiver) == Some("string")) {
        operands.push(receiver);
    }
    for argument in call_arguments(invocation) {
        if !matches!(
            csharp_call_argument_shape(argument),
            CSharpCallArgumentShape::Positional
        ) {
            return None;
        }
        operands.push(first_argument_value(argument)?);
    }
    match operands[..] {
        [left, right]
            if is_string_literal_kind(right.kind()) && !is_string_literal_kind(left.kind()) =>
        {
            Some((left, right))
        }
        [left, right]
            if is_string_literal_kind(left.kind()) && !is_string_literal_kind(right.kind()) =>
        {
            Some((right, left))
        }
        _ => None,
    }
}

fn csharp_call_argument_shape(argument: Node<'_>) -> CSharpCallArgumentShape {
    if argument.kind() != "argument" {
        return CSharpCallArgumentShape::Positional;
    }
    if (0..argument.child_count()).any(|index| {
        argument
            .child(index)
            .is_some_and(|child| matches!(child.kind(), "ref" | "out" | "in"))
    }) {
        CSharpCallArgumentShape::ByReference
    } else if argument.child_by_field_name("name").is_some() {
        CSharpCallArgumentShape::Named
    } else {
        CSharpCallArgumentShape::Positional
    }
}

fn call_function_requires_evaluation(function: Node<'_>) -> bool {
    !matches!(
        function.kind(),
        "identifier"
            | "generic_name"
            | "qualified_name"
            | "alias_qualified_name"
            | "member_access_expression"
            | "conditional_access_expression"
    )
}

/// Whether an access expression is the target being written rather than a
/// value being read.
///
/// An assignment target is still scheduled as a child expression, so without
/// this a write would publish both its store and a spurious load of the very
/// location it overwrites. A compound assignment reads before writing,
/// so its target access must publish the load.
fn access_is_write_target(node: Node<'_>) -> bool {
    let mut target = node;
    while let Some(parent) = target.parent() {
        if matches!(parent.kind(), "argument" | "tuple_expression") {
            target = parent;
            continue;
        }
        return is_update_expression(parent)
            || (parent.kind() == "assignment_expression"
                && is_simple_assignment(parent)
                && parent.child_by_field_name("left") == Some(target));
    }
    false
}

/// Whether an access expression names the callee of an invocation.
///
/// `obj.Method()` reads no member: `Method` is a method group, and the call
/// site the invocation publishes already represents it.
fn access_is_call_target(node: Node<'_>) -> bool {
    parent_if_field(node, "invocation_expression", "function").is_some()
}

fn is_simple_assignment(node: Node<'_>) -> bool {
    node.child_by_field_name("operator")
        .is_some_and(|operator| {
            brokk_bifrost_analysis::analyzer::assignment_facts::is_plain_assignment_operator_kind(
                operator.kind(),
            )
        })
}

fn is_update_expression(node: Node<'_>) -> bool {
    brokk_bifrost_analysis::analyzer::assignment_facts::csharp_is_update_expression(node)
}

/// The named target of a C# `goto label;`. `goto case` and `goto default`
/// have no identifier target and stay on the unsupported non-local-control
/// path.
fn csharp_goto_label<'source>(node: Node<'_>, source: &'source str) -> Option<&'source str> {
    node.child_by_field_name("label")
        .filter(|label| label.kind() == "identifier")
        .or_else(|| first_named_child(node).filter(|child| child.kind() == "identifier"))
        .and_then(|label| node_text(source, label))
}

/// The label name and body of the C# `labeled_statement` grammar are both
/// named children. Keep the structural selection in the tree and only decode
/// the selected identifier's value here.
fn csharp_labeled_statement_name<'source>(
    node: Node<'_>,
    source: &'source str,
) -> Option<&'source str> {
    if node.kind() != "labeled_statement" {
        return None;
    }
    node.child_by_field_name("label")
        .filter(|label| label.kind() == "identifier")
        .or_else(|| {
            named_children(node)
                .into_iter()
                .find(|child| child.kind() == "identifier")
        })
        .and_then(|label| node_text(source, label))
}

/// A bare `catch { ... }` catches every C# exception and has no filter or
/// type-selection code to model. Typed, filtered, and multi-catch forms keep
/// the dispatcher and its explicit selection gap.
fn csharp_catch_is_unfiltered(node: Node<'_>) -> bool {
    node.kind() == "catch_clause"
        && named_children(node)
            .into_iter()
            .all(|child| !matches!(child.kind(), "catch_declaration" | "catch_filter_clause"))
}

/// Whether a type spelling names one of C#'s predefined types.
///
/// These are the types no user code can extend: a program cannot declare
/// `operator +` on `int`, nor an `implicit operator int`'s counterpart that
/// would change what an `int`-typed expression denotes. That closure is what
/// makes an operation over them provably built-in (#2661).
///
/// `string` and `object` are included deliberately. Both are sealed against
/// user-defined *operators* on the type itself, and `+` over `string` is the
/// language's own concatenation.
fn csharp_predefined_type(spelling: &str) -> bool {
    matches!(
        spelling,
        "bool"
            | "byte"
            | "char"
            | "decimal"
            | "double"
            | "float"
            | "int"
            | "long"
            | "nint"
            | "nuint"
            | "object"
            | "sbyte"
            | "short"
            | "string"
            | "uint"
            | "ulong"
            | "ushort"
            | "void"
    )
}

/// Whether an expression's value is a literal of a predefined type.
fn literal_is_predefined(kind: &str) -> bool {
    matches!(
        kind,
        "integer_literal"
            | "real_literal"
            | "string_literal"
            | "raw_string_literal"
            | "verbatim_string_literal"
            | "character_literal"
            | "boolean_literal"
            | "interpolated_string_expression"
    )
}

fn may_invoke_user_code(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "assignment_expression"
            | "binary_expression"
            | "prefix_unary_expression"
            | "postfix_unary_expression"
            | "cast_expression"
            | "as_expression"
            | "is_expression"
            | "is_pattern_expression"
            | "with_expression"
    )
}

fn named_children(node: Node<'_>) -> Vec<Node<'_>> {
    brokk_bifrost_core::analyzer::tree_walk::named_children_vec(node)
        .into_iter()
        .filter(|child| !is_comment_kind(child.kind()))
        .collect()
}

fn first_named_child(node: Node<'_>) -> Option<Node<'_>> {
    brokk_bifrost_core::analyzer::tree_walk::first_named_child_matching(node, |child| {
        !is_comment_kind(child.kind())
    })
}

fn required_field<'tree>(
    node: Node<'tree>,
    field: &str,
) -> Result<Node<'tree>, CSharpLoweringError> {
    brokk_bifrost_semantic::analyzer::semantic::lowering::required_field_or_else(
        node,
        field,
        missing_field,
    )
}

fn binary_operator(node: Node<'_>) -> Option<&'static str> {
    match node.child_by_field_name("operator")?.kind() {
        "&&" => Some("&&"),
        "||" => Some("||"),
        "??" => Some("??"),
        _ => None,
    }
}

/// An absent explicit context may inherit checked project compilation.
/// Checked/unchecked does not flow into a nested callable's body.
fn arithmetic_overflow_checks_apply(node: Node<'_>) -> bool {
    let mut ancestor = node.parent();
    while let Some(parent) = ancestor {
        if matches!(parent.kind(), "checked_expression" | "checked_statement") {
            return parent
                .child(0)
                .is_none_or(|keyword| keyword.kind() != "unchecked");
        }
        if matches!(
            parent.kind(),
            "method_declaration"
                | "constructor_declaration"
                | "local_function_statement"
                | "lambda_expression"
                | "anonymous_method_expression"
        ) {
            break;
        }
        ancestor = parent.parent();
    }
    true
}

fn operation_can_throw_implicitly(node: Node<'_>) -> bool {
    match node.kind() {
        "prefix_unary_expression"
        | "postfix_unary_expression"
        | "binary_expression"
        | "cast_expression"
        | "checked_expression"
        | "array_creation_expression"
        | "implicit_array_creation_expression"
        | "collection_expression"
        | "stackalloc_expression"
        | "implicit_stackalloc_expression" => true,
        "assignment_expression" => node.child_by_field_name("left").is_some_and(|left| {
            matches!(
                left.kind(),
                "member_access_expression" | "element_access_expression"
            )
        }),
        _ => false,
    }
}

fn is_runtime_leaf(kind: &str) -> bool {
    matches!(
        kind,
        "identifier"
            | "integer_literal"
            | "real_literal"
            | "boolean_literal"
            | "character_literal"
            | "string_literal"
            | "verbatim_string_literal"
            | "raw_string_literal"
            | "null_literal"
            | "this"
            | "base"
            // The type keyword receiver of `string.Equals(..)` or `int.Parse(..)`
            // names a type and evaluates nothing.
            | "predefined_type"
            | "discard"
            | "comment"
            | "line_comment"
            | "block_comment"
    )
}

#[cfg(test)]
mod primary_handoff_tests {

    use crate::analyzer::csharp::semantic::*;

    use brokk_bifrost_core::analyzer::model::LanguageDialect;

    use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSourceOrigin;

    use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxSource;
    use std::sync::Arc;

    #[test]
    fn structural_index_refusal_stops_csharp_lowering() {
        let source = format!(
            "class C {{ static void Run(int a) {{ {} }} }}",
            "a = a + 1; ".repeat(100)
        );
        let file = ProjectFile::new(std::env::temp_dir(), "Standalone.cs");
        let tree = brokk_bifrost_csharp::preprocessor::parse_csharp(&source).unwrap();
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::from(source.as_str())),
            tree,
            vec![0],
            LanguageDialect::for_path(Language::CSharp, file.rel_path()),
            PreparedSourceOrigin::Disk,
        )
        .with_preprocessor(Some(Arc::new(
            brokk_bifrost_csharp::preprocessor::scan_preprocessor(&source),
        )));
        let cancellation = CancellationToken::default();
        let index_work = match StructuralNodeIndex::for_source(
            &brokk_bifrost_csharp::structural::CSHARP_STRUCTURAL_SPEC,
            &prepared,
            usize::MAX,
            &SemanticBudget::producer(),
            &cancellation,
        )
        .unwrap()
        {
            StructuralNodeIndexOutcome::Complete { work_items, .. } => work_items,
            _ => panic!("fixture index must complete"),
        };
        let mut limits = SemanticBudget::default().limits();
        limits.nested_entries = index_work - 1;
        let limited = SemanticBudget::new(limits).unwrap();
        let primary =
            brokk_bifrost_csharp::declarations::parse_csharp_file(&file, &source, prepared.tree());
        let inventory = enumerate_procedures(
            &file,
            &prepared,
            &primary,
            &SemanticBudget::producer(),
            &cancellation,
        )
        .unwrap();
        let ProcedureEnumeration::Complete { initial_work, .. } = inventory else {
            panic!("fixture inventory must complete")
        };
        assert!(
            initial_work.nested_entries < index_work,
            "inventory {} must fit below index {}",
            initial_work.nested_entries,
            index_work
        );
        assert!(
            matches!(
                enumerate_procedures(&file, &prepared, &primary, &limited, &cancellation).unwrap(),
                ProcedureEnumeration::Complete { .. }
            ),
            "inventory must fit before the structural refusal"
        );
        let outcome = CSharpSemanticLowerer
            .lower(
                &file,
                &prepared,
                &limited,
                &cancellation,
                &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
            )
            .unwrap();
        assert!(
            matches!(outcome, SemanticOutcome::ExceededBudget { partial: None, exceeded, .. } if exceeded.dimension() == brokk_bifrost_analysis::analyzer::semantic::SemanticBudgetDimension::NestedEntries)
        );
    }

    #[test]
    fn standalone_csharp_lowering_admits_source_before_primary_construction() {
        let source = "class C { static int Run() { return 1; } }";
        let file = ProjectFile::new(std::env::temp_dir(), "Standalone.cs");
        let tree = brokk_bifrost_csharp::preprocessor::parse_csharp(source).unwrap();
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::from(source)),
            tree,
            vec![0],
            LanguageDialect::for_path(Language::CSharp, file.rel_path()),
            PreparedSourceOrigin::Disk,
        )
        .with_preprocessor(Some(Arc::new(
            brokk_bifrost_csharp::preprocessor::scan_preprocessor(source),
        )));
        let cancellation = CancellationToken::new();
        let result = CSharpSemanticLowerer
            .lower(
                &file,
                &prepared,
                &SemanticBudget::default(),
                &cancellation,
                &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
            )
            .unwrap();
        assert!(matches!(result, SemanticOutcome::Complete { value, .. } if value.len() == 1));
        let mut limits = SemanticBudget::default().limits();
        limits.source_bytes = source.len() - 1;
        let limited = SemanticBudget::new(limits).unwrap();
        let result = CSharpSemanticLowerer
            .lower(
                &file,
                &prepared,
                &limited,
                &cancellation,
                &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
            )
            .unwrap();
        assert!(matches!(result, SemanticOutcome::ExceededBudget { .. }));
    }
}

#[cfg(test)]
mod tests {

    use crate::analyzer::csharp::semantic::*;

    use brokk_bifrost_core::analyzer::model::LanguageDialect;

    use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSourceOrigin;

    use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxSource;

    use brokk_bifrost_core::text_utils::compute_line_starts;
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::Arc;

    /// The shared array-initializer cap holds for C#: an over-cap initializer
    /// still allocates its array and stores the first elements, and the rest
    /// is one write gap on the array (#8685; Java has the same test).
    #[test]
    fn array_initializer_past_the_element_cap_stores_the_cap_and_leaves_a_write_gap() {
        let elements = (0..=ARRAY_INITIALIZER_ELEMENT_CAP)
            .map(|index| index.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let source = format!("class C {{ static void F() {{ int[] table = {{ {elements} }}; }} }}");
        let procedures = lower(&source);
        let [procedure] = procedures.as_slice() else {
            panic!("one procedure");
        };
        let [allocation] = procedure.allocations.as_slice() else {
            panic!("one allocation: {:?}", procedure.allocations);
        };
        assert_eq!(allocation.kind, AllocationKind::Array);
        let stores = procedure
            .points
            .iter()
            .flat_map(|point| point.events.iter())
            .filter(|event| {
                matches!(
                    event.effect,
                    SemanticEffect::MemoryStore {
                        kind: MemoryAccessKind::Index,
                        ..
                    }
                )
            })
            .count();
        assert_eq!(stores, ARRAY_INITIALIZER_ELEMENT_CAP);
        let caps = procedure
            .gaps
            .iter()
            .filter(|gap| {
                &*gap.detail
                    == "array initializer elements past the per-initializer cap are not stored"
            })
            .collect::<Vec<_>>();
        let [gap] = caps.as_slice() else {
            panic!("one cap gap: {:?}", procedure.gaps);
        };
        assert_eq!(gap.subject, SemanticGapSubject::Value(allocation.result));
        assert_eq!(gap.capability, SemanticCapability::IndexMemory);
        assert_eq!(
            gap.impacts,
            SemanticGapImpacts::single(SemanticGapImpact::HeapWrite)
        );
    }

    #[test]
    #[hardwon("#8785: pattern binders must be established only after a successful match")]
    fn pattern_binding_is_only_on_matched_edge() {
        for (condition, matched_kind, can_fail) in [
            ("o is string n", ControlEdgeKind::ConditionalTrue, true),
            ("!(o is string n)", ControlEdgeKind::ConditionalFalse, true),
            ("o is not string n", ControlEdgeKind::ConditionalFalse, true),
            ("o is var n", ControlEdgeKind::ConditionalTrue, false),
        ] {
            let source =
                format!("class C {{ static void F(object o) {{ if ({condition}) return; }} }}");
            let procedures = lower(&source);
            let [procedure] = procedures.as_slice() else {
                panic!("one procedure");
            };
            let locals = procedure
                .values
                .iter()
                .filter(|value| value.kind == SemanticValueKind::Local)
                .collect::<Vec<_>>();
            let [local] = locals.as_slice() else {
                panic!("one pattern local: {locals:#?}");
            };
            let writes = procedure.points.iter().filter(|point| point.events.iter().any(|event| matches!(event.effect, SemanticEffect::Assignment { target, .. } if target == local.id))).collect::<Vec<_>>();
            let [write] = writes.as_slice() else {
                panic!("one establishment: {writes:#?}");
            };
            let incoming = procedure
                .control_edges
                .iter()
                .filter(|edge| edge.target_point == write.id)
                .collect::<Vec<_>>();
            let [matched] = incoming.as_slice() else {
                panic!("one matched predecessor: {incoming:#?}");
            };
            assert_eq!(matched.kind, matched_kind, "{source}");
            let other = procedure.control_edges.iter().find(|edge| {
                edge.source_point == matched.source_point && edge.target_point != write.id
            });
            assert_eq!(other.is_some(), can_fail, "{source}");
            let Some(other) = other else {
                continue;
            };
            let mut pending = vec![other.target_point];
            let mut seen = HashSet::default();
            while let Some(point) = pending.pop() {
                if seen.insert(point) {
                    assert_ne!(point, write.id, "failed match reaches binding: {source}");
                    pending.extend(
                        procedure
                            .control_edges
                            .iter()
                            .filter(|edge| edge.source_point == point)
                            .map(|edge| edge.target_point),
                    );
                }
            }
        }
    }

    /// #16612: the binding point after a successful pattern match has exactly
    /// one outgoing edge. The selected edge's guard fact covers the edge into
    /// the point, so the continuation is `Normal`; a conditional continuation
    /// is the fact-less conditional edge guarded paths reported as a gap.
    #[test]
    #[hardwon(
        "#16612: a C# `is` pattern with bindings left a fact-less conditional edge after the binding point"
    )]
    fn pattern_binding_point_continues_with_a_normal_edge() {
        for (form, source) in [
            (
                "if",
                "class C { static void F(object o) { if (o is string s) { } } }",
            ),
            (
                "negated wrapper",
                "class C { static void F(object o) { if (!(o is string s)) { } } }",
            ),
            (
                "negated pattern",
                "class C { static void F(object o) { if (o is not string s) { } } }",
            ),
            (
                "property pattern",
                "class C { string Text = \"\"; static void F(object o) { if (o is C { Text: var t }) { } } }",
            ),
            (
                "nested type pattern",
                "class C { string Text = \"\"; static void F(object o) { if (o is C { Text: string t }) { } } }",
            ),
            (
                "conjunction",
                "class C { static void F(object o) { if (o is string s && s.Length > 0) { } } }",
            ),
            (
                "disjunction",
                "class C { static void F(object o) { if (o is string s || s.Length > 0) { } } }",
            ),
            (
                "while",
                "class C { static void F(object o) { while (o is string s) { } } }",
            ),
            (
                "switch statement",
                "class C { static void F(object o) { switch (o) { case string s: break; } } }",
            ),
            (
                "switch expression",
                "class C { static int F(object o) { return o switch { string s => s.Length, _ => 0 }; } }",
            ),
        ] {
            let procedures = lower(source);
            let [procedure] = procedures.as_slice() else {
                panic!("one procedure for the {form} form: {procedures:#?}");
            };
            let locals = procedure
                .values
                .iter()
                .filter(|value| value.kind == SemanticValueKind::Local)
                .collect::<Vec<_>>();
            let [local] = locals.as_slice() else {
                panic!("one pattern local for the {form} form: {locals:#?}");
            };
            let writes = procedure.points.iter().filter(|point| point.events.iter().any(|event| matches!(event.effect, SemanticEffect::Assignment { target, .. } if target == local.id))).collect::<Vec<_>>();
            let [write] = writes.as_slice() else {
                panic!("one establishment for the {form} form: {writes:#?}");
            };
            let incoming = procedure
                .control_edges
                .iter()
                .filter(|edge| edge.target_point == write.id)
                .collect::<Vec<_>>();
            let [selected] = incoming.as_slice() else {
                panic!("one selected predecessor for the {form} form: {incoming:#?}");
            };
            let switch_form = matches!(form, "switch statement" | "switch expression");
            let expected_incoming = switch_form.then_some(ControlEdgeKind::SwitchCase);
            if let Some(expected) = expected_incoming {
                assert_eq!(selected.kind, expected, "{form}");
            } else {
                assert!(
                    matches!(
                        selected.kind,
                        ControlEdgeKind::ConditionalTrue | ControlEdgeKind::ConditionalFalse
                    ),
                    "{form}: {selected:#?}"
                );
                assert!(
                    procedure.guard_facts.iter().any(|guard| {
                        guard.point == selected.source_point
                            && [guard.true_arm, guard.false_arm]
                                .into_iter()
                                .flatten()
                                .any(|arm| arm.target_point == write.id)
                    }),
                    "{form}: the selected edge has a guard fact: {:#?}",
                    procedure.guard_facts
                );
            }
            let outgoing = procedure
                .control_edges
                .iter()
                .filter(|edge| edge.source_point == write.id)
                .collect::<Vec<_>>();
            let [continuation] = outgoing.as_slice() else {
                panic!("one continuation for the {form} form: {outgoing:#?}");
            };
            assert_eq!(
                continuation.kind,
                ControlEdgeKind::Normal,
                "{form}: the binding point continues normally: {source}"
            );
            if switch_form {
                // C# publishes no switch facts, so its dispatch edges are a
                // separate coverage gap and not this binding-point shape.
                continue;
            }
            // The guarded-path reader reports every conditional edge that no
            // guard fact names as an unlocated gap. Keep the invariant here
            // so a later lowering change cannot reintroduce one.
            let covered: HashSet<_> = procedure
                .guard_facts
                .iter()
                .flat_map(|guard| {
                    [guard.true_arm, guard.false_arm]
                        .into_iter()
                        .flatten()
                        .map(move |arm| (guard.point, arm.target_point, arm.kind))
                })
                .collect();
            for edge in procedure.control_edges.iter().filter(|edge| {
                matches!(
                    edge.kind,
                    ControlEdgeKind::ConditionalTrue | ControlEdgeKind::ConditionalFalse
                )
            }) {
                assert!(
                    covered.contains(&(edge.source_point, edge.target_point, edge.kind)),
                    "{form}: a conditional edge has no guard fact: {edge:#?}"
                );
            }
        }

        // A real two-way `is` decision keeps both guard arms, with or without
        // bindings. Only the binding point's continuation becomes normal.
        for (form, condition) in [
            ("bound two-way", "o is string s"),
            ("unbound two-way", "o is string"),
        ] {
            let source = format!(
                "class C {{ static void F(object o) {{ if ({condition}) {{ }} else {{ }} }} }}"
            );
            let procedures = lower(&source);
            let [procedure] = procedures.as_slice() else {
                panic!("one procedure for the {form} form: {procedures:#?}");
            };
            let [guard] = procedure.guard_facts.as_slice() else {
                panic!(
                    "one guard for the {form} form: {:#?}",
                    procedure.guard_facts
                );
            };
            let true_arm = guard.true_arm.expect("the two-way decision has a true arm");
            let false_arm = guard
                .false_arm
                .expect("the two-way decision has a false arm");
            assert_ne!(true_arm.target_point, false_arm.target_point, "{form}");
            for arm in [true_arm, false_arm] {
                assert!(
                    procedure.control_edges.iter().any(|edge| {
                        edge.source_point == guard.point
                            && edge.target_point == arm.target_point
                            && edge.kind == arm.kind
                    }),
                    "{form}: the guard arm names its edge: {arm:?}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#13158: switch sections without when silently skipped pattern selection gaps")]
    fn switch_section_pattern_gaps_distinguish_matching_from_guard_evaluation() {
        let selection = Some("switch pattern selection is not lowered");
        let operations = Some(PATTERN_OPERATIONS_GAP);
        for (label, normal, exceptional) in [
            ("case 1:", None, None),
            (r#"case "a":"#, None, None),
            ("case MyEnum.A:", None, None),
            ("case int n:", selection, None),
            ("case Point { X: var x }:", selection, operations),
            ("case (1, 2):", selection, operations),
            (
                "case string s when s.Length > 0:",
                Some("switch pattern and when-clause matching require type refinement"),
                Some("switch when-clause evaluation failures are not lowered"),
            ),
            ("default:", None, None),
        ] {
            let source = format!(
                "class C {{ static void F(object o) {{ switch (o) {{ {label} break; }} }} }}"
            );
            let procedures = lower(&source);
            let [procedure] = procedures.as_slice() else {
                panic!("one procedure for {label}");
            };
            for (capability, expected) in [
                (SemanticCapability::NormalControlFlow, normal),
                (SemanticCapability::ExceptionalControlFlow, exceptional),
            ] {
                let actual = procedure
                    .gaps
                    .iter()
                    .filter(|gap| gap.capability == capability)
                    .map(|gap| {
                        assert_eq!(gap.kind, SemanticGapKind::Unsupported, "{label}");
                        &*gap.detail
                    })
                    .collect::<Vec<_>>();
                assert_eq!(actual, expected.as_slice(), "{label} {capability:?}");
            }
        }
    }

    #[test]
    #[hardwon("#8785: case and arm binders must receive the selector only on selection")]
    fn switch_bindings_are_only_on_selected_edges() {
        for body in [
            "{ switch (o) { case string n: return; case int n: return; } }",
            "{ switch (o) { case string n: case int m: return; } }",
            "=> o switch { string n => n, int n => n };",
        ] {
            let returns = if body.starts_with("=>") {
                "object"
            } else {
                "void"
            };
            let source = format!("class C {{ static {returns} F(object o) {body} }}");
            let procedures = lower(&source);
            let [procedure] = procedures.as_slice() else {
                panic!("one procedure");
            };
            let locals = procedure
                .values
                .iter()
                .filter(|value| value.kind == SemanticValueKind::Local)
                .collect::<Vec<_>>();
            assert_eq!(locals.len(), 2, "{source}: {locals:#?}");
            for local in locals {
                let writes = procedure.points.iter().filter(|point| point.events.iter().any(|event| matches!(event.effect, SemanticEffect::Assignment { target, .. } if target == local.id))).collect::<Vec<_>>();
                let [write] = writes.as_slice() else {
                    panic!("one establishment: {writes:#?}");
                };
                let incoming = procedure
                    .control_edges
                    .iter()
                    .filter(|edge| edge.target_point == write.id)
                    .collect::<Vec<_>>();
                let [selected] = incoming.as_slice() else {
                    panic!("one selected predecessor: {incoming:#?}");
                };
                assert_eq!(selected.kind, ControlEdgeKind::SwitchCase, "{source}");
            }
        }
    }

    #[test]
    #[hardwon("#8785: a recovered multiplication argument must not invent an out-var local")]
    fn recovered_multiplication_argument_declares_no_local() {
        let source = "class C { int Width; int Height; void M() { Sink(Width?* Height); } }";
        let prepared = prepare(source);
        // The pinned grammar recovers `Width?* Height` as a declaration
        // expression whose pointer type is `Width?*` and whose name field is
        // `Height`, with no out, ref or in modifier. Without the
        // multiplication guard the local inventory would collect `Height` as
        // an out-var binder.
        let mut pending = vec![prepared.tree().root_node()];
        let mut declaration = None;
        while let Some(node) = pending.pop() {
            if node.kind() == "declaration_expression" {
                declaration = Some(node);
            }
            pending.extend(named_children(node));
        }
        let declaration = declaration.expect("the argument parses as a declaration expression");
        let name = declaration
            .child_by_field_name("name")
            .expect("the recovered declaration names a binder");
        assert_eq!(node_text(source, name), Some("Height"));
        let argument = declaration
            .parent()
            .expect("the declaration expression is an argument value");
        assert_eq!(argument.kind(), "argument");
        for modifier in ["out", "ref", "in"] {
            assert!(!has_direct_token(argument, modifier));
        }
        assert!(!brokk_bifrost_csharp::syntax::csharp_local_binder_name(
            name
        ));

        let procedures = lower(source);
        let [procedure] = procedures.as_slice() else {
            panic!("one procedure");
        };
        let locals = procedure
            .values
            .iter()
            .filter(|value| value.kind == SemanticValueKind::Local)
            .collect::<Vec<_>>();
        assert!(locals.is_empty(), "no local may be declared: {locals:#?}");
    }

    #[test]
    #[hardwon("#8785: an undecided pattern conversion must keep a typed Values gap")]
    fn undecided_pattern_conversion_keeps_a_typed_values_gap() {
        let procedures = lower(
            "class C { static int F(object o) { if (o is Missing.Thing t) return t.GetHashCode(); return 0; } }",
        );
        let [procedure] = procedures.as_slice() else {
            panic!("one procedure");
        };
        let locals = procedure
            .values
            .iter()
            .filter(|value| value.kind == SemanticValueKind::Local)
            .collect::<Vec<_>>();
        let [local] = locals.as_slice() else {
            panic!("one pattern local: {locals:#?}");
        };
        assert!(
            procedure.gaps.iter().any(|gap| {
                gap.subject == SemanticGapSubject::Value(local.id)
                    && gap.capability == SemanticCapability::Values
                    && gap.kind == SemanticGapKind::Unknown
            }),
            "{:#?}",
            procedure.gaps
        );
    }

    #[test]
    #[hardwon("#8339: a null literal published a Values gap")]
    fn null_literal_has_an_exact_value_without_an_identity_gap() {
        let procedures = lower("class Sample { static object F() { return null; } }");
        let [procedure] = procedures.as_slice() else {
            panic!("one fixture procedure: {procedures:#?}");
        };
        assert!(
            procedure
                .values
                .iter()
                .any(|value| matches!(value.kind, SemanticValueKind::Null)),
            "{:#?}",
            procedure.values
        );
        assert!(
            procedure
                .gaps
                .iter()
                .all(|gap| gap.capability != SemanticCapability::Values),
            "{:#?}",
            procedure.gaps
        );
    }

    #[test]
    #[hardwon("#7345: C# binary arithmetic var initializers had no primitive type")]
    fn binary_numeric_promotion_keeps_signedness_and_small_integral_rules() {
        use CSharpPredefinedType::*;
        for (left, right, expected) in [
            (Byte, Byte, Some(Int)),
            (Char, UShort, Some(Int)),
            (Short, Short, Some(Int)),
            (UInt, Int, Some(Long)),
            (UInt, Short, Some(Long)),
            (UInt, SByte, Some(Long)),
            (UInt, Byte, Some(UInt)),
            (UInt, Char, Some(UInt)),
            (ULong, Int, None),
            (ULong, Long, None),
            (ULong, Short, None),
            (ULong, Byte, Some(ULong)),
            (Long, UInt, Some(Long)),
            (Float, Long, Some(Float)),
            (Double, Float, Some(Double)),
            (Decimal, Int, Some(Decimal)),
            (Decimal, Float, None),
            (Decimal, Double, None),
            (Object, Int, None),
            (NInt, Int, None),
        ] {
            assert_eq!(
                binary_numeric_type("+", left, right),
                expected,
                "{left:?} + {right:?}"
            );
            assert_eq!(
                binary_numeric_type("+", right, left),
                expected,
                "{right:?} + {left:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#8308: a predefined-type receiver (`string.Equals`) ended control flow, so its guard lost the false arm"
    )]
    fn predefined_type_receiver_keeps_both_guard_arms() {
        let procedures = lower(
            "class S { void F(string t) { if (string.Equals(t, \"git\")) { G(); } } void G() {} }",
        );
        let guard = procedures[0]
            .guard_facts
            .first()
            .unwrap_or_else(|| panic!("the condition publishes a guard: {procedures:#?}"));
        assert!(
            matches!(
                guard.predicate,
                GuardPredicate::ConstantEquality { negated: false, .. }
            ) && guard.true_arm.is_some()
                && guard.false_arm.is_some(),
            "{guard:#?}"
        );
    }

    fn prepare(source: &str) -> PreparedSyntaxTree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_c_sharp::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::<str>::from(source)),
            tree,
            compute_line_starts(source),
            LanguageDialect::Standard(Language::CSharp),
            PreparedSourceOrigin::Disk,
        )
        .with_preprocessor(Some(Arc::new(
            brokk_bifrost_csharp::preprocessor::scan_preprocessor(source),
        )))
    }

    #[test]
    #[hardwon(
        "#9408: a qualified base clause resolved through the declared type's own nested types"
    )]
    fn qualified_base_clause_resolves_outside_the_declared_type_body() {
        // The base list is outside `X`'s body, so `Api.Net` there names the
        // namespace's `Api.Net`, whose `operator +` makes `this + value` user
        // code; `X.Api.Net` would make it look like built-in concatenation.
        let source = "namespace N\n{\n    class Api { public class Net { public static string operator +(Net left, string right) { return right; } } }\n    class X : Api.Net { public class Api { public class Net { } } }\n}\n";
        let start = |needle: &str| source.find(needle).expect("fixture text");
        let namespace_net = start("public class Net { public static");
        let nested_net = start("public class Net { }");
        let bases = base_types(source, start("class X"));
        assert_eq!(
            bases.as_slice(),
            [Some(CSharpTypeIdentity::Declared {
                start_byte: namespace_net,
                kind: CSharpDeclaredTypeKind::Reference,
            })],
            "nested Net starts at {nested_net}"
        );
    }

    #[test]
    #[hardwon("#9408: a qualified name bound a private nested type that C# lookup skips")]
    fn qualified_name_declines_a_private_nested_type_outside_its_container() {
        // From `User`, the private `Holder.Inner` is not a candidate, so C#
        // binds the inherited `Base.Inner.S`; the private `S` must not win.
        let source = "namespace N\n{\n    public class Base { public class Inner { public class S { } } }\n    public class Holder : Base { private class Inner { public class S { } } class Own : Inner.S { } }\n    public class User : Holder.Inner.S { }\n}\n";
        let start = |needle: &str| source.find(needle).expect("fixture text");
        let private_s =
            start("private class Inner { public class S") + "private class Inner { ".len();
        let private_s = Some(CSharpTypeIdentity::Declared {
            start_byte: private_s,
            kind: CSharpDeclaredTypeKind::Reference,
        });
        assert_ne!(base_types(source, start("public class User")), [private_s]);
        // Inside `Holder`, the private type is accessible and still binds.
        assert_eq!(base_types(source, start("class Own")), [private_s]);
    }

    fn base_types(source: &str, declaration: usize) -> Vec<Option<CSharpTypeIdentity>> {
        let prepared = prepare(source);
        let file = ProjectFile::new(std::env::temp_dir(), "base_clause.cs");
        let primary = brokk_bifrost_csharp::declarations::parse_csharp_file(
            &file,
            prepared.source(),
            prepared.tree(),
        );
        let ProcedureLoweringInput::Complete { value, .. } = enumerate_procedures(
            &file,
            &prepared,
            &primary,
            &SemanticBudget::default(),
            &CancellationToken::default(),
        )
        .unwrap()
        .into_lowering_input() else {
            panic!("fixture enumeration must complete");
        };
        value.type_index.base_types[&declaration].to_vec()
    }

    fn lower(source: &str) -> Vec<ProcedureSemanticsParts> {
        let prepared = prepare(source);
        let file = ProjectFile::new(std::env::temp_dir(), "initializer.cs");
        let SemanticOutcome::Complete {
            value: procedures, ..
        } = CSharpSemanticLowerer
            .lower(
                &file,
                &prepared,
                &SemanticBudget::default(),
                &CancellationToken::default(),
                &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
            )
            .unwrap()
        else {
            panic!("fixture lowering must complete");
        };
        procedures
    }

    #[test]
    #[hardwon("#22026: coalescing and aggregate values were silently omitted")]
    fn coalescing_transfers_branches_and_aggregate_records_value_gap() {
        let source = "class C { object F(string a, string b) { var x = new { name = a, b }; var y = (a, b); return a ?? b; } }";
        let prepared = prepare(source);
        let mut pending = vec![prepared.tree().root_node()];
        let mut anonymous = None;
        while let Some(node) = pending.pop() {
            if node.kind() == "anonymous_object_creation_expression" {
                anonymous = Some(node);
            }
            pending.extend(named_children(node));
        }
        let children = runtime_expression_children(anonymous.unwrap());
        let text = children
            .iter()
            .map(|node| node.utf8_text(source.as_bytes()).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(text, ["a", "b"]);
        let procedures = lower(source);
        let [procedure] = procedures.as_slice() else {
            panic!("one procedure")
        };
        assert_eq!(
            procedure
                .gaps
                .iter()
                .filter(|gap| gap.capability == SemanticCapability::Values
                    && gap.kind == SemanticGapKind::Unsupported
                    && &*gap.detail == "C# aggregate construction is not yet modeled")
                .count(),
            2
        );
        let mut targets = std::collections::HashMap::new();
        for effect in procedure
            .points
            .iter()
            .flat_map(|point| &point.events)
            .map(|event| &event.effect)
        {
            if let SemanticEffect::Assignment { target, .. } = effect {
                *targets.entry(*target).or_insert(0usize) += 1;
            }
        }
        assert!(
            targets.values().any(|count| *count >= 2),
            "the two coalescing branches transfer to the same result"
        );
    }

    #[test]
    #[hardwon(
        "#22026: dead coalescing arms and unmodeled conversion effects were incorrectly represented"
    )]
    fn coalescing_dead_arms_and_conversion_effects() {
        let source = "class C { string SideEffect() => \"x\"; string F(string b) { var x = \"clean\" ?? SideEffect(); return null ?? b; } }";
        let procedures = lower(source);
        let f = procedures
            .iter()
            .find(|p| {
                p.locator
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|s| s.name())
                    == Some("F")
            })
            .unwrap();
        // `coalescing_transparent_nullness_and_nested_chains` proves that control
        // never reaches a dead operand's call.
        assert_eq!(
            f.call_sites.len(),
            1,
            "dead RHS keeps its call site: {:?}",
            f.call_sites
        );
        assert!(
            !f.gaps
                .iter()
                .any(|g| (g.detail.contains("coalescing conversion")
                    || g.detail.contains("conditional-expression result identity"))
                    && mapping_text(f, source, g.source) == "null"),
            "dead left arm should publish no conversion gap: {:?}",
            f.gaps
        );

        let procedures =
            lower("class C { object F(A a, B b) { return a ?? b; } } class A {} class B {}");
        let [f] = procedures.as_slice() else {
            panic!("one procedure")
        };
        let gaps = f
            .gaps
            .iter()
            .filter(|g| g.detail.contains("coalescing conversion"))
            .collect::<Vec<_>>();
        assert!(!gaps.is_empty());
        for gap in gaps {
            for impact in [
                SemanticGapImpact::HeapRead,
                SemanticGapImpact::HeapWrite,
                SemanticGapImpact::Aliasing,
            ] {
                assert!(gap.impacts.contains(impact), "{gap:?}");
            }
            assert!(
                f.control_edges
                    .iter()
                    .any(|edge| edge.source_point == gap.point
                        && edge.kind == ControlEdgeKind::Exceptional),
                "{gap:?}"
            );
        }
    }

    #[test]
    #[hardwon("#22026: transparent coalescing operands lost nullness and conversion proofs")]
    fn coalescing_transparent_nullness_and_nested_chains() {
        for (expression, reachable) in [
            ("\"clean\" ?? SideEffect()", false),
            ("(\"clean\") ?? SideEffect()", false),
            ("checked(\"clean\") ?? SideEffect()", false),
            ("(a ?? \"clean\") ?? SideEffect()", false),
            ("new object() ?? Other()", false),
            ("a ?? SideEffect()", true),
        ] {
            let source = format!(
                "class C {{ string SideEffect() => \"x\"; object Other() => new object(); object F(string a) {{ return {expression}; }} }}"
            );
            let procedures = lower(&source);
            let f = procedures
                .iter()
                .find(|p| {
                    p.locator
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|s| s.name())
                        == Some("F")
                })
                .unwrap();
            let [call] = f.call_sites.as_slice() else {
                panic!("{expression}: one call site, got {:?}", f.call_sites)
            };
            let is_entry = |point: &&ProgramPoint| {
                (point.events.iter()).any(|event| matches!(event.effect, SemanticEffect::Entry))
            };
            let mut reached = vec![f.points.iter().find(is_entry).expect("entry point").id];
            let mut next = 0;
            while let Some(&point) = reached.get(next) {
                next += 1;
                for edge in &f.control_edges {
                    if edge.source_point == point && !reached.contains(&edge.target_point) {
                        reached.push(edge.target_point);
                    }
                }
            }
            assert_eq!(reached.contains(&call.point), reachable, "{expression}");
        }
        for expression in [
            "(null) ?? b",
            "default(string) ?? b",
            "s ?? (null)",
            "(\"clean\") ?? (null)",
        ] {
            let source =
                format!("class C {{ string F(string s, string b) {{ return {expression}; }} }}");
            let procedures = lower(&source);
            let [f] = procedures.as_slice() else {
                panic!("one procedure")
            };
            assert!(
                !f.gaps
                    .iter()
                    .any(|g| g.detail.contains("coalescing conversion")),
                "{expression}: {:?}",
                f.gaps
            );
        }
        let unequal =
            lower("class A {} class B {} class C { object F(B b) { return default(A) ?? b; } }");
        let f = unequal
            .iter()
            .find(|p| {
                p.locator
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|s| s.name())
                    == Some("F")
            })
            .unwrap();
        assert!(
            f.gaps
                .iter()
                .any(|g| g.detail.contains("coalescing conversion"))
        );
        let unknown = lower(
            "class A { public static implicit operator string(A a) => \"x\"; } class C { string F(A a) { return (\"clean\") ?? a; } }",
        );
        let f = unknown
            .iter()
            .find(|p| {
                p.locator
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|s| s.name())
                    == Some("F")
            })
            .unwrap();
        let gap = f
            .gaps
            .iter()
            .find(|g| g.detail.contains("coalescing conversion"))
            .expect("unknown conversion must remain open");
        assert!(
            f.control_edges
                .iter()
                .any(|e| e.source_point == gap.point && e.kind == ControlEdgeKind::Exceptional)
        );
        let inferred = lower(
            "class C { string F(string b, string c) { var x = (null) ?? b; return x ?? c; } }",
        );
        assert!(
            !inferred
                .iter()
                .flat_map(|p| &p.gaps)
                .any(|g| g.detail.contains("coalescing conversion"))
        );
        for chain in [
            std::iter::repeat_n("a", 64)
                .collect::<Vec<_>>()
                .join(" ?? "),
            (0..63).fold("a".to_string(), |e, _| format!("({e} ?? a)")),
        ] {
            let source = format!("class C {{ string F(string a) {{ return {chain}; }} }}");
            let procedures = lower(&source);
            assert!(
                !procedures
                    .iter()
                    .flat_map(|p| &p.gaps)
                    .any(|g| g.detail.contains("coalescing conversion"))
            );
        }
    }

    #[test]
    #[hardwon(
        "#22026: coalesce throw arms and unresolved Index range endpoints must stay proof-based"
    )]
    fn coalesce_throw_arms_and_unresolved_index_endpoints_stay_proof_based() {
        for expr in [
            "s ?? throw new System.Exception()",
            "\"clean\" ?? throw new System.Exception()",
            "null ?? throw new System.Exception()",
        ] {
            let procedures = lower(&format!(
                "class C {{ string F(string s) {{ return {expr}; }} }}"
            ));
            assert!(
                !procedures.iter().flat_map(|p| &p.gaps).any(|g| {
                    g.detail.contains("coalescing conversion")
                        || g.detail.contains("coalescing operand unwrapping")
                }),
                "{expr}: {procedures:#?}"
            );
        }
        // Nullable value types and unresolved types in `x ?? throw ...` do not
        // run user conversions or synthetic conversion aborts, and must not
        // alias the unwrapped result directly to `x`.
        for source in [
            "struct S { public string Field; } class C { S F(S? s) { return s ?? throw new System.Exception(); } }",
            "class C { int F(int? n) { return n ?? throw new System.Exception(); } }",
        ] {
            let procedures = lower(source);
            let f = procedures
                .iter()
                .find(|p| p.locator.declaration().last_segment_name() == Some("F"))
                .expect("procedure F");
            let unwrap_gap = f
                .gaps
                .iter()
                .find(|g| g.detail.contains("coalescing operand unwrapping"))
                .expect("nullable value coalesce-throw must emit value unwrapping gap");
            assert_eq!(unwrap_gap.capability, SemanticCapability::Values);
            assert!(
                matches!(unwrap_gap.subject, SemanticGapSubject::Value(_)),
                "{unwrap_gap:?}"
            );
            assert!(
                !f.gaps.iter().any(|g| {
                    g.subject == SemanticGapSubject::Point
                        && g.capability == SemanticCapability::Calls
                }),
                "nullable value coalesce-throw must not emit synthetic conversion Calls gap: {:?}",
                f.gaps
            );
            assert!(
                !f.control_edges.iter().any(|e| {
                    e.source_point == unwrap_gap.point && e.kind == ControlEdgeKind::Exceptional
                }),
                "nullable value coalesce-throw must not emit a conversion abort edge at the unwrapping point"
            );
        }
        // Unresolved System.Index and global::System.Index spellings cannot prove
        // framework identity without binding resolution, so they fail closed.
        for source in [
            "namespace N { class C { void F(System.Index a, System.Index b) { _ = a..b; } } }",
            "class C { void F(System.Index a, System.Index b) { _ = a..b; } }",
            "class C { void F(global::System.Index a, global::System.Index b) { _ = a..b; } }",
            "using System = Other; class C { void F(System.Index a) { _ = a..; } }",
            "struct Index { public static implicit operator System.Index(Index x) => default(System.Index); } class C { void F(Index a) { _ = a..; } }",
        ] {
            let procedures = lower(source);
            assert!(
                procedures.iter().any(|f| f.gaps.iter().any(|g| g
                    .detail
                    .contains("range endpoint conversion")
                    && f.control_edges.iter().any(
                        |e| e.source_point == g.point && e.kind == ControlEdgeKind::Exceptional
                    ))),
                "{source}"
            );
        }
    }

    #[test]
    #[hardwon("#22026: infallible range endpoints entered a false catch")]
    fn range_endpoint_literal_and_default_conversions_are_infallible() {
        for expression in ["(0x1)..(0b10)", "default(int)..2"] {
            let source = format!("class C {{ void F() {{ _ = {expression}; }} }}");
            let procedures = lower(&source);
            let [f] = procedures.as_slice() else {
                panic!("one procedure")
            };
            assert!(
                !f.gaps
                    .iter()
                    .any(|g| g.detail.contains("range endpoint conversion")),
                "{expression}: {:?}",
                f.gaps
            );
            assert!(
                !f.control_edges
                    .iter()
                    .any(|e| e.kind == ControlEdgeKind::Exceptional),
                "{expression}: {:?}",
                f.control_edges
            );
        }
        let from_end = lower("class C { void F() { _ = 1..^1; } }");
        assert!(
            !from_end
                .iter()
                .flat_map(|p| &p.gaps)
                .any(|g| g.detail.contains("range endpoint conversion"))
        );
        for expression in ["(-1)..2", "x..y"] {
            let source = format!("class C {{ void F(int x, int y) {{ _ = {expression}; }} }}");
            let procedures = lower(&source);
            let [f] = procedures.as_slice() else {
                panic!("one procedure")
            };
            assert!(
                f.control_edges
                    .iter()
                    .any(|e| e.kind == ControlEdgeKind::Exceptional),
                "{expression}"
            );
        }
    }

    #[test]
    #[hardwon("#22026: aggregate field reads must depend on the incompletely modeled aggregate")]
    fn aggregate_projection_reads_the_gapped_value() {
        for expression in ["new { name = a }.name", "(a, b).Item1"] {
            let source =
                format!("class C {{ object F(string a, string b) {{ return {expression}; }} }}");
            let procedures = lower(&source);
            let [f] = procedures.as_slice() else {
                panic!("one procedure")
            };
            let gap = f
                .gaps
                .iter()
                .find(|g| &*g.detail == "C# aggregate construction is not yet modeled")
                .expect("aggregate gap");
            let SemanticGapSubject::Value(aggregate) = gap.subject else {
                panic!("value gap")
            };
            assert!(f.points.iter().flat_map(|p| &p.events).any(|event| match event.effect {
                SemanticEffect::MemoryLoad { location, .. } => matches!(f.memory_locations[location.index()].kind, MemoryLocationKind::Field { base, .. } if base == aggregate),
                _ => false,
            }), "{expression}: aggregate {aggregate:?}, locations {:?}", f.memory_locations);
        }
    }

    #[test]
    #[hardwon("#22026: right-associative coalescing chains must cache operand type identity")]
    fn coalescing_chain_reuses_cached_binary_types() {
        let chain = std::iter::repeat_n("a", 64)
            .collect::<Vec<_>>()
            .join(" ?? ");
        let source = format!("class C {{ string F(string a) {{ return {chain}; }} }}");
        let procedures = lower(&source);
        let [f] = procedures.as_slice() else {
            panic!("one procedure")
        };
        assert!(
            !f.gaps
                .iter()
                .any(|gap| gap.detail.contains("coalescing conversion")),
            "proven string coalescing chain must stay complete: {:?}",
            f.gaps
        );
        let assignments = f
            .points
            .iter()
            .flat_map(|point| &point.events)
            .filter(|event| matches!(event.effect, SemanticEffect::Assignment { .. }))
            .count();
        assert_eq!(assignments, 63 * 2);

        let inferred = lower(
            "class C { string F(string a, string b, string c) { var x = a ?? b; return x ?? c; } }",
        );
        let [inferred_f] = inferred.as_slice() else {
            panic!("one procedure")
        };
        assert!(
            !inferred_f
                .gaps
                .iter()
                .any(|gap| gap.detail.contains("coalescing conversion")),
            "implicit var resolution must invalidate stale cached types: {:?}",
            inferred_f.gaps
        );
    }

    #[test]
    #[hardwon("#22026: range endpoint conversions can mutate heap and throw before later operands")]
    fn range_endpoint_conversion_records_effects_and_abort_in_order() {
        let source = r#"class E {
            public static implicit operator System.Index(E e) => new System.Index(0);
        }
        class C {
            static int Side() => 1;
            void User(E a) {
                try { _ = a..Side(); } catch { }
            }
            void Builtin(int x, byte y) {
                _ = x..y;
            }
            void All() {
                _ = ..;
            }
        }"#;
        let procedures = lower(source);
        let find_proc = |name: &str| {
            procedures
                .iter()
                .find(|p| {
                    p.locator
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|s| s.name())
                        == Some(name)
                })
                .unwrap_or_else(|| panic!("missing procedure {name}"))
        };

        let user = find_proc("User");
        let conv_gap = user
            .gaps
            .iter()
            .find(|gap| gap.detail.contains("range endpoint conversion"))
            .expect("user-typed endpoint must emit conversion Calls gap");
        assert_eq!(conv_gap.capability, SemanticCapability::Calls);
        for impact in [
            SemanticGapImpact::HeapRead,
            SemanticGapImpact::HeapWrite,
            SemanticGapImpact::Aliasing,
        ] {
            assert!(conv_gap.impacts.contains(impact), "{conv_gap:?}");
        }
        assert!(
            user.control_edges.iter().any(|edge| {
                edge.source_point == conv_gap.point && edge.kind == ControlEdgeKind::Exceptional
            }),
            "user-typed range endpoint conversion must have an exceptional edge"
        );
        assert!(
            user.control_edges.iter().any(|edge| {
                edge.source_point == conv_gap.point
                    && edge.kind == ControlEdgeKind::Normal
                    && mapping_text(user, source, user.points[edge.target_point.index()].source)
                        == "Side()"
            }),
            "first endpoint conversion point must feed normal continuation to second endpoint Side()"
        );

        let builtin = find_proc("Builtin");
        assert!(
            !builtin
                .gaps
                .iter()
                .any(|gap| gap.detail.contains("range endpoint conversion")),
            "built-in integral endpoints must not emit user conversion gaps: {:?}",
            builtin.gaps
        );
        assert!(
            builtin
                .control_edges
                .iter()
                .any(|edge| edge.kind == ControlEdgeKind::Exceptional),
            "signed int endpoint must retain negative-index exceptional edge"
        );

        let all = find_proc("All");
        assert!(
            !all.gaps
                .iter()
                .any(|gap| gap.detail.contains("range endpoint conversion")),
            "Range.All must not emit endpoint conversion gaps: {:?}",
            all.gaps
        );
        assert!(
            !all.control_edges
                .iter()
                .any(|edge| edge.kind == ControlEdgeKind::Exceptional),
            "Range.All must not emit endpoint exceptional edges: {:?}",
            all.control_edges
        );
    }

    #[test]
    #[hardwon("#4271: decrementing counted loops prove the first body entry")]
    fn decrementing_counted_for_proves_first_iteration() {
        let source = "class Fixture { static void Run() { for (int i = 1; i > 0; i--) { } } }";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_c_sharp::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let mut pending = vec![tree.root_node()];
        let mut for_statement = None;
        while let Some(node) = pending.pop() {
            if node.kind() == "for_statement" {
                for_statement = Some(node);
                break;
            }
            pending.extend(named_children(node));
        }
        let for_statement = for_statement.expect("fixture contains a for statement");
        let initializers = children_by_field_name(for_statement, "initializer")
            .into_iter()
            .filter(Node::is_named)
            .collect::<Vec<_>>();
        let condition = for_statement.child_by_field_name("condition");
        let updates = children_by_field_name(for_statement, "update")
            .into_iter()
            .filter(Node::is_named)
            .collect::<Vec<_>>();

        assert!(csharp_for_has_first_iteration(
            source,
            &initializers,
            condition,
            &updates,
        ));
    }

    #[test]
    fn object_initializer_writes_member_despite_same_named_local() {
        let source = "public struct S { public string N; } public class Program { public static void Run() { string N = \"local\"; S value = new S { N = \"member\" }; } }";
        let procedures = lower(source);
        let run = procedures
            .iter()
            .find(|procedure| {
                procedure
                    .locator
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("Run")
            })
            .unwrap();
        assert!(
            run.points
                .iter()
                .flat_map(|point| &point.events)
                .any(|event| matches!(
                    event.effect,
                    SemanticEffect::MemoryStore {
                        kind: MemoryAccessKind::Field,
                        ..
                    }
                )),
            "an object initializer must publish the field store"
        );
    }

    #[test]
    fn by_reference_struct_arguments_keep_their_storage() {
        let procedures = lower(
            "struct S { public int Value; }
             class C {
                 static void Read(in S x) {}
                 static void Update(ref S x) {}
                 static void Write(out S x) { x = default; }
                 static void Run(S x) { Read(in x); Update(ref x); Write(out x); }
             }",
        );
        let run = procedures.iter().find(|p| p.call_sites.len() == 3).unwrap();
        for call in &run.call_sites {
            let argument = &call.arguments[0];
            assert_eq!(
                *argument,
                SemanticCallArgument::unclassified(argument.value)
            );
        }
        assert!(
            !run.points
                .iter()
                .flat_map(|p| &p.events)
                .any(|event| matches!(
                    event.effect,
                    SemanticEffect::ValueFlow { kind: ValueFlowKind::Transfer(transfer), .. }
                        if transfer.kind == TransferKind::AggregateCopy
                ))
        );
    }

    #[test]
    fn exact_struct_argument_has_its_own_copied_storage() {
        let procedures = lower(
            "public struct S { public string N; } public static class Program { public static void Change(S value) { value.N = \"changed\"; } public static void Run(S original) { Change(original); } }",
        );
        let run = procedures
            .iter()
            .find(|procedure| {
                procedure
                    .locator
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("Run")
            })
            .unwrap();
        let call = run
            .call_sites
            .iter()
            .find(|call| !call.arguments.is_empty())
            .unwrap();
        let argument = call.arguments[0].value;
        let copied = run
            .points
            .iter()
            .flat_map(|point| &point.events)
            .find_map(|event| match event.effect {
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Local,
                    source,
                    target,
                } if target == argument => Some(source),
                _ => None,
            })
            .expect("the argument reads the copy at invocation");
        assert!(run.points.iter().flat_map(|point| &point.events).any(|event| matches!(event.effect,
            SemanticEffect::ValueFlow { kind: ValueFlowKind::Transfer(transfer), source, target }
            if transfer.kind == TransferKind::AggregateCopy && target == copied && source != target
        )), "a by-value struct argument must bind a fresh copy");
        assert!(
            run.memory_locations
                .iter()
                .any(|location| matches!(location.kind,
                    MemoryLocationKind::Field { base, .. } if base == copied
                )),
            "the argument copy must carry its declared field storage"
        );
    }

    #[test]
    #[hardwon(
        "#10394: a struct copy above the slot cap published an invalid budget gap, so the whole file failed to materialize"
    )]
    fn aggregate_copy_over_the_slot_cap_keeps_the_file_semantically_materialized() {
        let fields = (0..=CSHARP_MAX_COPIED_SLOTS)
            .map(|index| format!("public string F{index};"))
            .collect::<String>();
        let source = format!(
            "struct Big {{ {fields} }} class C {{ Big Run(Big input) {{ Big copy = input; return copy; }} }}"
        );
        let project = crate::inline_project::InlineTestProject::with_language(Language::CSharp)
            .file("Fixture.cs", source)
            .build();
        let workspace = project
            .workspace_analyzer(brokk_bifrost_core::analyzer::config::AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("Fixture.cs"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("C# semantic materialization")
            .available_value()
            .cloned()
            .expect("the artifact passes IR validation");
        let run = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("Run")
            })
            .unwrap();
        let gap = run
            .gaps()
            .iter()
            .find(|gap| {
                gap.detail
                    .starts_with("value-type copy holds more declared slots")
            })
            .expect("the over-cap copy keeps a typed decline");
        let exceeded = gap
            .budget
            .expect("an exceeded-budget gap carries structured budget data");
        assert_eq!(
            exceeded.dimension(),
            SemanticBudgetDimension::MemoryLocations
        );
        assert_eq!(exceeded.limit(), CSHARP_MAX_COPIED_SLOTS);
        assert_eq!(exceeded.attempted(), CSHARP_MAX_COPIED_SLOTS + 1);
    }

    fn mapping_text<'s>(
        procedure: &ProcedureSemanticsParts,
        source: &'s str,
        mapping: SourceMappingId,
    ) -> &'s str {
        brokk_bifrost_analysis::analyzer::test_support::source_mapping_text(
            &procedure.source_mappings[mapping.index()],
            source,
        )
    }

    #[test]
    #[hardwon("#7394: unknown compilation overflow settings were treated as unchecked")]
    fn integral_arithmetic_uses_conservative_compilation_overflow_checks() {
        let source = r#"class Fixture {
            static int Default(int a, int b) {
                a += b; a -= b; a *= b; return a + b - a * b;
            }
            static int Checked(int a, int b) {
                checked { a += b; a -= b; a *= b; return a + b - a * b; }
            }
            static int Unchecked(int a, int b) {
                unchecked { a += b; a -= b; a *= b; return unchecked(a + b - a * b); }
            }
            static string Text(string a, string b) { return unchecked(a + b); }
        }"#;
        let procedures = lower(source);
        for (name, can_throw, count) in [
            ("Default", true, 6),
            ("Checked", true, 6),
            ("Unchecked", false, 6),
            ("Text", true, 1),
        ] {
            let procedure = procedures
                .iter()
                .find(|procedure| {
                    procedure
                        .locator
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some(name)
                })
                .expect("arithmetic fixture method");
            let operations = procedure
                .points
                .iter()
                .filter(|point| {
                    point.events.iter().any(|event| {
                        matches!(
                            event.effect,
                            SemanticEffect::ValueFlow {
                                kind: ValueFlowKind::LanguageDefined,
                                ..
                            }
                        )
                    })
                })
                .collect::<Vec<_>>();
            assert_eq!(
                operations.len(),
                count,
                "{name}: arithmetic or concatenation operations: {operations:?}"
            );
            for operation in operations {
                let exceptional = procedure.control_edges.iter().any(|edge| {
                    edge.source_point == operation.id && edge.kind == ControlEdgeKind::Exceptional
                });
                assert_eq!(
                    exceptional,
                    can_throw,
                    "{name}: {}",
                    mapping_text(procedure, source, operation.source)
                );
            }
            if !can_throw {
                assert!(
                    procedure
                        .control_edges
                        .iter()
                        .all(|edge| edge.kind != ControlEdgeKind::Exceptional),
                    "unchecked context wrappers must not add their own exception edges: {:?}",
                    procedure.control_edges
                );
            }
        }
    }

    #[test]
    #[hardwon("#2731: checked increments lacked normal-edge assignment updates")]
    fn integral_updates_write_their_binding_after_the_throwing_operation() {
        let source = "class Fixture { static int Run(int x, double d, ref int r) { int a = x++; int b = ++x; x--; --x; d++; r++; return a + b; } }";
        let procedures = lower(source);
        let run = procedures
            .iter()
            .find(|procedure| {
                procedure
                    .locator
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("Run")
            })
            .unwrap();
        let value_text =
            |value: ValueId| mapping_text(run, source, run.values[value.index()].source);
        fn events(point: &ProgramPoint) -> impl Iterator<Item = SemanticEffect> + '_ {
            point.events.iter().map(|event| event.effect.clone())
        }
        for (expression, negative, yields_old) in [
            ("x++", false, true),
            ("++x", false, false),
            ("x--", true, true),
            ("--x", true, false),
        ] {
            let (write, old, computed) = run
                .points
                .iter()
                .find_map(|point| {
                    events(point).find_map(|effect| match effect {
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::IntegerOffset { offset },
                            source: old,
                            target: computed,
                        } if mapping_text(run, source, point.source) == expression => {
                            assert_eq!(
                                offset,
                                SignedIntegerMagnitude::new(negative, 1),
                                "{expression}"
                            );
                            Some((point, old, computed))
                        }
                        _ => None,
                    })
                })
                .unwrap_or_else(|| panic!("{expression} publishes an integer offset"));
            assert_eq!(value_text(old), "x", "{expression} reads its operand");
            let parameter = run
                .values
                .iter()
                .find(|value| matches!(&value.kind, SemanticValueKind::Parameter { name: Some(name), .. } if name.as_ref() == "x"))
                .unwrap()
                .id;
            let yielded = if yields_old { old } else { computed };
            let result = run
                .values
                .iter()
                .find(|value| value_text(value.id) == expression && value.id != computed)
                .unwrap()
                .id;
            let expected = [
                SemanticEffect::Assignment {
                    target: parameter,
                    value: computed,
                },
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Parameter,
                    source: computed,
                    target: parameter,
                },
                SemanticEffect::Assignment {
                    target: result,
                    value: yielded,
                },
            ];
            for effect in &expected {
                assert!(
                    events(write).any(|candidate| candidate == *effect),
                    "{expression}: {effect:?} missing from {:?}",
                    write.events
                );
            }
            // A checked context throws before the store: the exceptional edge
            // leaves the operation point, whose normal successor writes.
            let leaving = |point: ProgramPointId, kind: ControlEdgeKind| {
                run.control_edges
                    .iter()
                    .filter(|edge| edge.source_point == point && edge.kind == kind)
                    .map(|edge| edge.target_point)
                    .collect::<Vec<_>>()
            };
            assert!(
                leaving(write.id, ControlEdgeKind::Exceptional).is_empty(),
                "{expression}"
            );
            let operations = run
                .control_edges
                .iter()
                .filter(|edge| {
                    edge.target_point == write.id && edge.kind == ControlEdgeKind::Normal
                })
                .map(|edge| edge.source_point)
                .collect::<Vec<_>>();
            let [operation] = operations[..] else {
                panic!("{expression} has one operation predecessor: {operations:?}");
            };
            assert_eq!(
                mapping_text(run, source, run.points[operation.index()].source),
                expression
            );
            assert!(
                run.points[operation.index()].events.is_empty(),
                "{expression}"
            );
            assert_eq!(
                leaving(operation, ControlEdgeKind::Exceptional).len(),
                1,
                "{expression}"
            );
        }
        // A `ref` formal keeps the assignment gap after operand evaluation.
        // A floating binding has a built-in update and a certain write (#8098).
        let gapped = run
            .gaps
            .iter()
            .filter(|gap| gap.capability == SemanticCapability::Assignments)
            .map(|gap| mapping_text(run, source, gap.source))
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(gapped, ["r++"].into_iter().collect(), "{:?}", run.gaps);
    }

    #[test]
    #[hardwon("#18913: untyped positional patterns omitted user operation gaps")]
    fn untyped_positional_pattern_operations_are_gapped() {
        let source = r#"class C {
            static int Expr(object x) => x switch { (1, 2) => 1, _ => 0 };
            static bool Is(object x) => x is (1, 2);
            static object BinderVar(object x) { if (x is (var a, var b)) return a; return null; }
            static object BinderTyped(object x) { if (x is (int a, _)) return a; return null; }
            static int Statement(object x) { switch (x) { case (1, 2): return 1; default: return 0; } }
            static int Constant(object x) => x switch { 1 => 1, _ => 0 };
            static bool Discard(object x) => x is _;
            static bool Var(object x) => x is var y;
            static bool Parenthesized(object x) => x is (1);
            static bool Relational(object x) => x is > (1 + 2);
        }"#;
        let project = crate::inline_project::InlineTestProject::with_language(Language::CSharp)
            .file("Fixture.cs", source)
            .build();
        let workspace = project
            .workspace_analyzer(brokk_bifrost_core::analyzer::config::AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("Fixture.cs"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("C# semantic materialization")
            .available_value()
            .cloned()
            .expect("the artifact passes IR validation");
        for name in [
            "Expr",
            "Is",
            "Statement",
            "Constant",
            "Discard",
            "Var",
            "Parenthesized",
            "Relational",
        ] {
            let procedure = artifact
                .procedures()
                .iter()
                .find(|p| {
                    p.locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|s| s.name())
                        == Some(name)
                })
                .unwrap();
            let gaps = procedure
                .gaps()
                .iter()
                .filter(|g| g.detail.contains(PATTERN_OPERATIONS_GAP))
                .collect::<Vec<_>>();
            if ["Expr", "Is", "Statement"].contains(&name) {
                assert_eq!(gaps.len(), 2, "{name}: {gaps:?}");
                assert_eq!(gaps[0].point, gaps[1].point, "{name}");
                for capability in [
                    SemanticCapability::Calls,
                    SemanticCapability::ExceptionalControlFlow,
                ] {
                    assert_eq!(
                        gaps.iter()
                            .filter(|g| g.capability == capability
                                && g.subject == SemanticGapSubject::Point)
                            .count(),
                        1,
                        "{name}: {gaps:?}"
                    );
                }
                if name == "Expr" {
                    assert!(
                        gaps.iter().any(|g| g
                            .detail
                            .starts_with("non-exhaustive switch-expression failure")),
                        "{gaps:?}"
                    );
                    assert!(procedure.gaps().iter().any(|g| {
                        g.point == gaps[0].point
                            && g.detail
                                .contains("switch-expression pattern and when-clause selection")
                    }));
                } else {
                    assert!(gaps.iter().all(|g| &*g.detail == PATTERN_OPERATIONS_GAP));
                }
            } else {
                assert!(gaps.is_empty(), "{name}: {gaps:?}");
            }
        }
    }

    #[test]
    #[hardwon("#18662: switch expression pattern operations duplicated the dispatch exception gap")]
    fn switch_expression_pattern_gaps_validate_at_dispatch() {
        let source = r#"class C {
            static int Property(string x) => x switch { { Length: > 0 } => 1, _ => 0 };
            static int Positional(object x) => x switch { (int first, var second) => 1, _ => 0 };
            static int List(int[] x) => x switch { [1, ..] => 1, _ => 0 };
            static int Two(string x) => x switch { { Length: 1 } => 1, { Length: 2 } => 2, _ => 0 };
        }"#;
        let project = crate::inline_project::InlineTestProject::with_language(Language::CSharp)
            .file("Fixture.cs", source)
            .build();
        let workspace = project
            .workspace_analyzer(brokk_bifrost_core::analyzer::config::AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("Fixture.cs"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("C# semantic materialization")
            .available_value()
            .cloned()
            .expect("the artifact passes IR validation");
        for name in ["Property", "Positional", "List", "Two"] {
            let procedure = artifact
                .procedures()
                .iter()
                .find(|p| {
                    p.locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|s| s.name())
                        == Some(name)
                })
                .unwrap();
            let dispatch = procedure.gaps().iter().find(|gap| {
                &*gap.detail == "switch-expression pattern and when-clause selection require type refinement"
            }).expect("switch dispatch gap").point;
            for (capability, detail) in [
                (
                    SemanticCapability::ExceptionalControlFlow,
                    format!(
                        "non-exhaustive switch-expression failure and filter exceptions are only bounded here; {PATTERN_OPERATIONS_GAP}"
                    ),
                ),
                (
                    SemanticCapability::Calls,
                    PATTERN_OPERATIONS_GAP.to_string(),
                ),
            ] {
                let gaps = procedure
                    .gaps()
                    .iter()
                    .filter(|gap| {
                        gap.point == dispatch
                            && gap.subject == SemanticGapSubject::Point
                            && gap.capability == capability
                    })
                    .collect::<Vec<_>>();
                assert_eq!(gaps.len(), 1, "{name}: {gaps:?}");
                assert_eq!(&*gaps[0].detail, detail, "{name}");
            }
        }
    }

    /// A conditional access nested inside another shares its entry point:
    /// `a?.b?.c` nests directly, and the grammar parses `a?.b ?? c?.d` as
    /// `(a?.b ?? c)?.d`. Each access publishes its own gap at its own binding
    /// point, so the artifact passes the IR gap contract.
    #[test]
    fn nested_conditional_accesses_publish_one_gap_each_and_validate() {
        let source = "class S { public S Next; public string Name; string F(S a, S b) { return a?.Name ?? b?.Name; } string G(S a) { return a?.Next?.Name; } }";
        let project = crate::inline_project::InlineTestProject::with_language(Language::CSharp)
            .file("Fixture.cs", source)
            .build();
        let workspace = project
            .workspace_analyzer(brokk_bifrost_core::analyzer::config::AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("Fixture.cs"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("C# semantic materialization")
            .available_value()
            .cloned()
            .expect("the artifact passes IR validation");
        for (name, accesses) in [("F", 2), ("G", 2)] {
            let procedure = artifact
                .procedures()
                .iter()
                .find(|procedure| {
                    procedure
                        .locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some(name)
                })
                .unwrap();
            let gaps = procedure
                .gaps()
                .iter()
                .filter(|gap| {
                    gap.detail
                        .starts_with("conditional-access value propagation")
                })
                .map(|gap| gap.point)
                .collect::<Vec<_>>();
            assert_eq!(gaps.len(), accesses, "{name}: {gaps:?}");
            let distinct = gaps.iter().collect::<std::collections::HashSet<_>>();
            assert_eq!(distinct.len(), accesses, "{name}: {gaps:?}");
        }
        for procedure in lower(source) {
            assert!(
                procedure.strict_temporary_census().is_empty(),
                "{:?}: {:?}",
                procedure.locator,
                procedure.strict_temporary_census()
            );
        }
    }
    #[test]
    #[hardwon(
        "#22167: C# consumed deconstructing assignment omitted result value and DataDependency Values gap"
    )]
    fn deconstructing_assignment_result_gap_has_expression_span() {
        for (expression, unsupported) in [("(a, b) = (x, y)", false), ("(a, b) = pair", true)] {
            let source = format!(
                "class C {{ void F(string a, string b, string x, string y, (string, string) pair) {{ var r = {expression}; }} }}"
            );
            let procedures = lower(&source);
            let [procedure] = procedures.as_slice() else {
                panic!("one procedure");
            };
            let gaps: Vec<_> = procedure
                .gaps
                .iter()
                .filter(|gap| {
                    &*gap.detail == "C# deconstructing assignment tuple result is not yet modeled"
                })
                .collect();
            let [gap] = gaps.as_slice() else {
                panic!("one result gap: {:?}", procedure.gaps);
            };
            let SemanticGapSubject::Value(result) = gap.subject else {
                panic!("value subject: {gap:?}");
            };
            assert_eq!(gap.capability, SemanticCapability::Values);
            assert_eq!(gap.kind, SemanticGapKind::Unsupported);
            assert_eq!(gap.discharge, SemanticGapDischarge::DataDependency);
            assert_eq!(mapping_text(procedure, &source, gap.source), expression);
            assert_eq!(
                mapping_text(procedure, &source, procedure.values[result.index()].source),
                expression
            );
            if unsupported {
                assert!(procedure.gaps.iter().any(
                    |g| g.point == gap.point && g.capability == SemanticCapability::Assignments
                ));
                assert!(
                    procedure
                        .gaps
                        .iter()
                        .any(|g| g.point == gap.point && g.capability == SemanticCapability::Calls)
                );
            }
            assert!(
                procedure.strict_temporary_census().is_empty(),
                "{:?}",
                procedure.strict_temporary_census()
            );
        }
    }

    #[test]
    #[hardwon(
        "#22167: C# consumed deconstructing assignment omitted result value and DataDependency Values gap"
    )]
    fn deconstructing_assignment_expression_grammar_shapes() {
        let source = "class C { void F(string a, string b, string x, string y) { var result = ((a, b) = (x, y)); (var c, string d) = (x, y); var (e, f) = (x, y); } }";
        let prepared = prepare(source);
        let root = prepared.tree().root_node();
        assert!(!root.has_error(), "{}", root.to_sexp());
        let mut pending = vec![root];
        let mut lefts = Vec::new();
        let mut tuple_patterns = 0;
        while let Some(node) = pending.pop() {
            if node.kind() == "assignment_expression" {
                lefts.push(required_field(node, "left").unwrap().kind());
            }
            if node.kind() == "tuple_pattern" {
                tuple_patterns += 1;
            }
            pending.extend(named_children(node));
        }
        assert_eq!(lefts, ["tuple_expression", "tuple_expression"]);
        assert!(tuple_patterns > 0);
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_c_sharp::LANGUAGE.into())
            .unwrap();
        let invalid = parser
            .parse(
                "class C { void F(string x, string y) { Observe(var (a, b) = (x, y)); } }",
                None,
            )
            .unwrap();
        assert!(
            invalid.root_node().has_error(),
            "{}",
            invalid.root_node().to_sexp()
        );
    }

    #[test]
    #[hardwon(
        "#22167: C# consumed deconstructing assignment omitted result value and DataDependency Values gap"
    )]
    fn deconstructing_declaration_does_not_create_result_gap() {
        let procedures = lower("class C { void F(string x, string y) { var (a, b) = (x, y); } }");
        let [procedure] = procedures.as_slice() else {
            panic!("one procedure");
        };
        assert!(
            procedure
                .points
                .iter()
                .flat_map(|point| &point.events)
                .any(|event| matches!(event.effect, SemanticEffect::Assignment { .. }))
        );
        assert!(
            !procedure.gaps.iter().any(|gap| &*gap.detail
                == "C# deconstructing assignment tuple result is not yet modeled")
        );
        assert!(
            procedure.strict_temporary_census().is_empty(),
            "{:?}",
            procedure.strict_temporary_census()
        );
    }
}

#[cfg(test)]
mod structural_dependency_tests {
    use super::*;

    #[test]
    fn csharp_plain_and_trial_identity_follow_their_format() {
        let legacy = DependencyFingerprint::hash_bytes(b"no-intrafile-dependencies");
        let base = StructuralFormatIdentity::new(61, None);
        let a = StructuralFormatIdentity::new(61, Some([1; 32]));
        for trial in [false, true] {
            let before = csharp_identity_for_format(trial, base);
            let after = csharp_identity_for_format(trial, a);
            let config = if trial {
                b"csharp-intrafile-execution-defaults-v1-native-trial".as_slice()
            } else {
                b"csharp-intrafile-execution-defaults-v1".as_slice()
            };
            let old =
                SemanticAdapterIdentity::for_adapter("csharp", adapter_version(), config, legacy);
            assert_eq!(before.adapter, old.adapter);
            assert_eq!(before.configuration, old.configuration);
            assert_eq!(before.dependencies, old.dependencies);
            assert_eq!(before.adapter, after.adapter);
            assert_eq!(before.configuration, after.configuration);
            assert_ne!(after.dependencies, legacy);
            assert_ne!(
                legacy,
                csharp_identity_for_format(trial, StructuralFormatIdentity::new(62, None))
                    .dependencies
            );
            let lowerer = CSharpSemanticLowerer { trial };
            assert_eq!(
                lowerer.identity().dependencies,
                csharp_identity_for_format(trial, structural_format_identity(Language::CSharp))
                    .dependencies
            );
        }
        assert_ne!(
            csharp_identity_for_format(false, base).configuration,
            csharp_identity_for_format(true, base).configuration
        );
    }
}
