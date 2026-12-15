use crate::query::QueryValueKind;
use crate::structural::{
    ContractCaseKind, ContractConstructorVariant, ContractErrorOriginKind, GuardedPathAsyncMode,
    GuardedPathContinuationKind, GuardedPathDirection, GuardedPathEventKind,
    GuardedPathFeasibility, GuardedPathRaiseCertainty, ValueTransferDirection,
    ValueTransferEndpointKind, ValueTransferPort, ValueTransferProof,
};
use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;
use serde::{Deserialize, Serialize};
/// The scalar type of one stable, addressable CodeQuery row field.
///
/// These types deliberately exclude source ranges and rendered text. Ranges
/// are locations rather than identities, and presentation strings are not
/// safe correlation keys for policy evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CodeQueryRowScalarType {
    StableId,
    String,
    StringList,
    IntegerList,
    Integer,
    Boolean,
    ConstrainedEnum,
    DeclarationIdentity,
    /// A decoded written string or canonical signed integer constant.
    SiteValue,
}

impl CodeQueryRowScalarType {
    /// Whether a literal of the given scalar type can address this field.
    /// String literals can address identity-bearing scalar values by spelling.
    pub const fn accepts_literal_type(self, literal_type: Self) -> bool {
        matches!(
            (self, literal_type),
            (
                Self::String | Self::StableId | Self::DeclarationIdentity,
                Self::String
            ) | (Self::StringList, Self::StringList)
                | (Self::IntegerList, Self::IntegerList)
                | (Self::Integer, Self::Integer)
                | (Self::Boolean, Self::Boolean)
                | (
                    Self::SiteValue,
                    Self::String | Self::Boolean | Self::SiteValue
                )
                | (Self::ConstrainedEnum, Self::ConstrainedEnum)
        )
    }

    /// Stable public spelling used by row-schema catalogs and diagnostics.
    pub const fn label(self) -> &'static str {
        match self {
            Self::StableId => "stable_id",
            Self::String => "string",
            Self::StringList => "string_list",
            Self::IntegerList => "integer_list",
            Self::Integer => "integer",
            Self::Boolean => "boolean",
            Self::ConstrainedEnum => "constrained_enum",
            Self::DeclarationIdentity => "declaration_identity",
            Self::SiteValue => "site_value",
        }
    }
}

/// The value domain of one `ConstrainedEnum` row field: every label the
/// producing vocabulary can write.
///
/// A relational policy compares an enum-typed column against a bare label. With
/// the domain published, an unknown label is an authoring error the loader
/// rejects, instead of a filter that matches nothing and reports a clean run
/// forever (issue #2515).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CodeQueryEnumDomain {
    /// Every label the producer can write, in the producing vocabulary's own
    /// declaration order.
    Labels(&'static [&'static str]),
    /// Labels whose source property has not been decided.
    Undecided {
        labels: &'static [&'static str],
        members: &'static [&'static str],
    },
    /// The producer's vocabulary is genuinely not a finite enumerated set, so
    /// no literal can be rejected. The reason is recorded so the exemption is a
    /// decision rather than an omission.
    Unenumerable(&'static str),
}

impl CodeQueryEnumDomain {
    /// The labels a literal is checked against, or `None` when the domain is
    /// explicitly not enumerable.
    pub const fn labels(self) -> Option<&'static [&'static str]> {
        match self {
            Self::Labels(labels) | Self::Undecided { labels, .. } => Some(labels),
            Self::Unenumerable(_) => None,
        }
    }

    pub fn is_undecided(self, label: &str) -> bool {
        matches!(self, Self::Undecided { members, .. } if members.contains(&label))
    }

    /// Whether `label` is a value this field can actually hold.
    pub fn admits(self, label: &str) -> bool {
        match self {
            Self::Labels(labels) | Self::Undecided { labels, .. } => labels.contains(&label),
            Self::Unenumerable(_) => true,
        }
    }
}

/// Which file an identifier field's value is unique within (#15052).
///
/// Many row ids are digests of a file's content identity and a node or range
/// (`ast_id`, the call-shape, receiver and dispatch site ids, and every id
/// derived from them). Byte-identical files at different paths therefore
/// render equal values for different entities. A consumer that joins or
/// groups on such a field must also compare the row's file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CodeQueryIdentityScope {
    /// Not an identifier field.
    NotAnIdentifier,
    /// Unique only within the row's own file. This is the default for every
    /// `StableId` field, so a new field is compared with its file unless it
    /// opts out below.
    RowFile,
    /// Already folds the path or another workspace-unique identity, so equal
    /// values are the same entity in any file.
    PathScoped,
    /// The scalar folds the row's own file into its identity. Equal values
    /// prove the rows share a file without comparing a separate path.
    RowFilePathScoped,
    /// Names an entity that may lie in another file than the row (a callee,
    /// a model member, a later witness hop). The row's file cannot qualify it;
    /// the string says what it names.
    CrossFile(&'static str),
}

/// How an audited field establishes a key for a keyed join.
///
/// A key identifies the CodeUnit, not an individual source declaration:
/// multiple source items that collapse to that unit legitimately match it.
/// Each producer still has to prove its source is complete and its unit is
/// named and materialized; a callee additionally needs resolved, unbounded
/// target evidence. A missing or unproved identity is unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CodeQueryJoinKey {
    Declaration,
    Caller,
    Callee,
    SiteValue,
}

/// Declarative schema for one addressable field on a detailed result domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CodeQueryRowField {
    pub name: &'static str,
    pub scalar_type: CodeQueryRowScalarType,
    pub nullable: bool,
    /// Present exactly for a [`CodeQueryRowScalarType::ConstrainedEnum`] field,
    /// which is enforced at compile time by the constructors below.
    pub value_domain: Option<CodeQueryEnumDomain>,
    /// Which file a `StableId` value is unique within; see
    /// [`CodeQueryIdentityScope`].
    pub identity_scope: CodeQueryIdentityScope,
    /// The scalar is a same-file program-point wire ID.
    pub program_point_wire_id: bool,
    /// A specifically audited join-key producer, or no join capability.
    pub join_key: Option<CodeQueryJoinKey>,
    /// A derived field read only by an explicit predicate or projection.
    pub explicit_only: bool,
    /// Resolve this field from the retained row path envelope.
    pub row_envelope_path: bool,
}

impl CodeQueryRowField {
    /// Short editor help for Python facts added to the queryable row schema.
    /// The source parser attaches this text to matching `filter` field names.
    pub fn rql_help_for_name(name: &str) -> Option<&'static str> {
        match name {
            "site.value" => Some(
                "Typed literal value of the selected expression; dynamic or unavailable values are unknown.",
            ),
            "reason_codes" => Some(
                "Ordered Open reason codes. RQL compares the whole list; per-code membership filtering is not supported yet. Inspect the JSON open_reasons for typed per-code data.",
            ),
            "base_branch_definition_count" => Some(
                "Number of distinct same-name member declarations found under resolved direct base branches.",
            ),
            "has_strict_ordering" => {
                Some("Whether the class's effective C3 method set defines __lt__ or __gt__.")
            }
            "has_non_strict_ordering" => {
                Some("Whether the class's effective C3 method set defines __le__ or __ge__.")
            }
            "total_ordering_decorator" => Some(
                "Whether the class has a directly recognized functools.total_ordering decorator.",
            ),
            "inherited_ne_present" => {
                Some("Whether the class inherits an effective __ne__ implementation.")
            }
            "inherited_ne_delegates" => Some(
                "Whether every effective inherited __ne__ implementation is recognized as delegating to __eq__.",
            ),
            "returns_receiver" => Some(
                "Whether the selected iterator return expression is exactly the receiver parameter.",
            ),
            "target_non_trivial" => Some(
                "Whether the lifecycle target method has a non-trivial body under CodeQL's MethodCallOrder predicate.",
            ),
            "target_reads_self" => Some(
                "Whether the dispatched subclass override reads its receiver as an attribute receiver or call argument.",
            ),
            "special_method_status" => {
                Some("Arity compatibility status for a recognized Python special-method protocol.")
            }
            _ => None,
        }
    }

    /// A required field of a scalar type that carries no value domain.
    ///
    /// The assertion runs during const evaluation, so an enum-typed field
    /// declared through this constructor fails to compile rather than reaching
    /// policy validation with no domain to check against.
    pub const fn required(name: &'static str, scalar_type: CodeQueryRowScalarType) -> Self {
        assert!(
            !matches!(scalar_type, CodeQueryRowScalarType::ConstrainedEnum),
            "a ConstrainedEnum row field must declare its value domain"
        );
        Self {
            name,
            scalar_type,
            nullable: false,
            value_domain: None,
            identity_scope: default_identity_scope(scalar_type),
            program_point_wire_id: false,
            join_key: None,
            explicit_only: false,
            row_envelope_path: false,
        }
    }

    pub const fn optional(name: &'static str, scalar_type: CodeQueryRowScalarType) -> Self {
        assert!(
            !matches!(scalar_type, CodeQueryRowScalarType::ConstrainedEnum),
            "a ConstrainedEnum row field must declare its value domain"
        );
        Self {
            name,
            scalar_type,
            nullable: true,
            value_domain: None,
            identity_scope: default_identity_scope(scalar_type),
            program_point_wire_id: false,
            join_key: None,
            explicit_only: false,
            row_envelope_path: false,
        }
    }

    /// A required enum field over a finite label set.
    pub const fn required_enum(name: &'static str, labels: &'static [&'static str]) -> Self {
        Self::required_constrained_enum(name, CodeQueryEnumDomain::Labels(labels))
    }

    const fn required_constrained_enum(
        name: &'static str,
        value_domain: CodeQueryEnumDomain,
    ) -> Self {
        Self {
            name,
            scalar_type: CodeQueryRowScalarType::ConstrainedEnum,
            nullable: false,
            value_domain: Some(value_domain),
            identity_scope: CodeQueryIdentityScope::NotAnIdentifier,
            program_point_wire_id: false,
            join_key: None,
            explicit_only: false,
            row_envelope_path: false,
        }
    }

    /// An optional enum field over a finite label set.
    pub const fn optional_enum(name: &'static str, labels: &'static [&'static str]) -> Self {
        Self::optional_constrained_enum(name, CodeQueryEnumDomain::Labels(labels))
    }

    const fn optional_constrained_enum(
        name: &'static str,
        value_domain: CodeQueryEnumDomain,
    ) -> Self {
        Self {
            name,
            scalar_type: CodeQueryRowScalarType::ConstrainedEnum,
            nullable: true,
            value_domain: Some(value_domain),
            identity_scope: CodeQueryIdentityScope::NotAnIdentifier,
            program_point_wire_id: false,
            join_key: None,
            explicit_only: false,
            row_envelope_path: false,
        }
    }

    /// A required enum field whose producer's vocabulary cannot be enumerated.
    /// `reason` states why, and no literal over it is ever rejected.
    pub const fn required_open_enum(name: &'static str, reason: &'static str) -> Self {
        Self::required_constrained_enum(name, CodeQueryEnumDomain::Unenumerable(reason))
    }

    /// An optional enum field whose producer's vocabulary cannot be enumerated.
    pub const fn optional_open_enum(name: &'static str, reason: &'static str) -> Self {
        Self::optional_constrained_enum(name, CodeQueryEnumDomain::Unenumerable(reason))
    }

    pub const fn from_row_envelope_path(mut self) -> Self {
        self.row_envelope_path = true;
        self
    }

    /// Omit an on-demand field from default whole-row projections.
    pub const fn explicit_only(mut self) -> Self {
        self.explicit_only = true;
        self
    }

    /// Opt an audited producer into keyed joins.
    pub const fn join_key(self, producer: CodeQueryJoinKey) -> Self {
        assert!(
            matches!(
                (self.scalar_type, producer),
                (
                    CodeQueryRowScalarType::DeclarationIdentity,
                    CodeQueryJoinKey::Declaration
                        | CodeQueryJoinKey::Caller
                        | CodeQueryJoinKey::Callee
                ) | (
                    CodeQueryRowScalarType::SiteValue,
                    CodeQueryJoinKey::SiteValue
                )
            ),
            "join capability must match its scalar type"
        );
        Self {
            join_key: Some(producer),
            ..self
        }
    }

    /// Opt a `StableId` field out of row-file scoping: its value already folds
    /// the path or a workspace-unique identity.
    pub const fn path_scoped(self) -> Self {
        assert!(
            matches!(self.scalar_type, CodeQueryRowScalarType::StableId),
            "only a StableId field has an identity scope"
        );
        Self {
            identity_scope: CodeQueryIdentityScope::PathScoped,
            ..self
        }
    }

    /// Mark a `StableId` whose scalar already includes the row's own file.
    pub const fn row_file_path_scoped(self) -> Self {
        assert!(
            matches!(self.scalar_type, CodeQueryRowScalarType::StableId),
            "only a StableId field has an identity scope"
        );
        Self {
            identity_scope: CodeQueryIdentityScope::RowFilePathScoped,
            ..self
        }
    }

    /// Mark a row-file-scoped program-point wire ID for cross-domain joins.
    pub const fn program_point_wire_id(self) -> Self {
        assert!(matches!(
            self.identity_scope,
            CodeQueryIdentityScope::RowFilePathScoped
        ));
        Self {
            program_point_wire_id: true,
            ..self
        }
    }

    /// Opt a `StableId` field out of row-file scoping because it names an
    /// entity that may lie in another file; `names` says which.
    pub const fn cross_file(self, names: &'static str) -> Self {
        assert!(
            matches!(self.scalar_type, CodeQueryRowScalarType::StableId),
            "only a StableId field has an identity scope"
        );
        Self {
            identity_scope: CodeQueryIdentityScope::CrossFile(names),
            ..self
        }
    }
}

/// Every `StableId` field is scoped to its row's file unless it opts out.
const fn default_identity_scope(scalar_type: CodeQueryRowScalarType) -> CodeQueryIdentityScope {
    if matches!(scalar_type, CodeQueryRowScalarType::StableId) {
        CodeQueryIdentityScope::RowFile
    } else {
        CodeQueryIdentityScope::NotAnIdentifier
    }
}

/// The published value domain of every enum-typed row field, named once here so
/// the registry below reads as data (issue #2515).
///
/// Each name resolves to the vocabulary its *producer* writes from. Where the
/// producer is a typed enum, that enum's own `LABELS` const is used, so the
/// registry cannot drift from the values a row can hold. Where the producer
/// mints bare strings at a render site, the exact literal set is recorded
/// beside that site and re-exported here rather than restated.
mod value_domain {
    use super::NormalizedKind;
    use crate::query::{FailureUseConsumer, FailureUseProvenance};
    use brokk_bifrost_analysis::analyzer::CodeUnitType;
    use brokk_bifrost_analysis::analyzer::semantic::CandidateCoverage;
    use brokk_bifrost_analysis::analyzer::semantic::capabilities::SemanticCapability;
    use brokk_bifrost_analysis::analyzer::semantic::provider::SemanticBudgetLane;
    use brokk_bifrost_analysis::analyzer::semantic::{
        ControlEdgeKind, DispatchBoundaryKind, EvidenceCompleteness, ExecutionTiming,
        ProcedureKind, ProofStatus,
    };
    use brokk_bifrost_analysis::analyzer::structural::materialization::SourceExportBindingKind;
    use brokk_bifrost_analysis::analyzer::usages::call_binding::{
        CallBindingCoverage, CallBindingKind, CallBindingMapping, CallBindingReason,
    };
    use brokk_bifrost_analysis::analyzer::usages::effects::{
        EffectCertainty, EffectClassification, EffectCoverage, EffectDerivation, EffectProof,
        EffectReason, EffectTiming,
    };
    use brokk_bifrost_analysis::analyzer::usages::get_definition::trace::TraceCompleteness;
    use brokk_bifrost_analysis::analyzer::usages::receiver_query::ReceiverQueryOperation;
    use brokk_bifrost_core::analyzer::model::{Language, LanguageDialect};
    use brokk_bifrost_core::analyzer::structural::callable::{
        ApplicabilityVerdict, ArgumentConversion, ArgumentListKind, CallKind, CallShapeCoverage,
        CallableRejectionReason, DeclarationRole, InvocationPhase, ReceiverContract,
        SelectionResolution, SignatureCoverage,
    };
    use brokk_bifrost_core::analyzer::structural::control_relation::{
        ControlExitPartition, ControlRelationKind,
    };
    use brokk_bifrost_core::analyzer::structural::edges::{OwnerRelation, SiteClass};
    use brokk_bifrost_core::analyzer::structural::flow_state::{
        FlowCertainty, FlowRelation, FlowSubjectKind, StateEventClass, StateEventReadCause,
    };
    use brokk_bifrost_core::analyzer::structural::materialization::{
        DeclarationOrigin, ExportForm, GenerationInputClass, GenerationKind,
    };
    use brokk_bifrost_core::analyzer::structural::occurrences::{
        Namespace, OccurrenceClass, OccurrenceRole,
    };
    use brokk_bifrost_core::analyzer::structural::resolution::{
        BindingKind, BoundaryStatus, CandidateOutcome, DeclaredVisibility, HierarchyRelation,
        HoistingClass, MemberDispatchTier, MemberFamilyCapability, MemberFamilyOutcome,
        MemberFamilyReason, MethodFamilyRelation, PrecedenceTier, RejectionReason,
    };
    use brokk_bifrost_core::analyzer::structural::rewrite_path::{
        RewriteDomainKind, RewriteOutcomeKind,
    };
    use brokk_bifrost_core::analyzer::structural::routes::SegmentResolutionStatus;
    use brokk_bifrost_core::analyzer::usages::model::UsageHitKind;
    use brokk_bifrost_flow_api::type_flow::result::AbsentMemberProof;
    use brokk_bifrost_flow_api::type_flow::result::ClassSetStatus;

    pub(super) const LANGUAGE: &[&str] = Language::CONFIG_LABELS;
    pub(super) const LANGUAGE_DIALECT: &[&str] = LanguageDialect::STABLE_LABELS;
    pub(super) const STRUCTURAL_KIND: &[&str] = NormalizedKind::LABELS;
    pub(super) const PYTHON_IMPORT_FORM: &[&str] = &["import", "from"];
    pub(super) const PYTHON_IMPORT_TARGET_STATUS: &[&str] = &[
        "resolved_local",
        "no_workspace_target",
        "ambiguous",
        "unavailable",
        "mixed",
    ];
    pub(super) const PYTHON_IMPORT_EXPORT_STATE: &[&str] = &[
        "not_wildcard",
        "absent",
        "listed",
        "unreadable",
        "unresolved",
        "ambiguous",
        "unavailable",
        "mixed",
    ];
    pub(super) const PYTHON_IMPORT_CYCLE_STATE: &[&str] = &["cyclic", "incomplete"];
    pub(super) const CODE_UNIT_KIND: &[&str] = CodeUnitType::DISPLAY_LOWERCASE_LABELS;

    /// `declaration.kind` is refined to a normalized declaration kind when the
    /// seed's own span matched the declaration exactly, and otherwise falls
    /// back to the code unit's coarse type. Keep this domain to the values
    /// those two producers can emit, not every normalized syntax kind.
    pub(super) const DECLARATION_KIND: &[&str] = &[
        "callable",
        "function",
        "method",
        "constructor",
        "lambda",
        "class",
        "import",
        "parameter",
        "module",
        "field",
        "macro",
        "file scope",
    ];

    /// The five shapes of `occurrence.target`, decided in the projector itself
    /// because the public row carries the target as a tagged union rather than
    /// as a label.
    pub(super) const OCCURRENCE_TARGET_KIND: &[&str] = &[
        "none",
        "resolved",
        "lexical",
        "modeled_external",
        "unresolved",
        "not_derived",
    ];

    pub(super) const PROCEDURE_KIND: &[&str] = ProcedureKind::LABELS;
    pub(super) const CONTROL_EDGE_KIND: &[&str] = ControlEdgeKind::LABELS;
    pub(super) const FLOW_STATUS: &[&str] =
        crate::structural::labels::CODE_QUERY_FLOW_STATUS_LABELS;
    pub(super) const SEMANTIC_CAPABILITY: &[&str] = SemanticCapability::LABELS;
    pub(super) const SEMANTIC_BUDGET_LANE: &[&str] = SemanticBudgetLane::LABELS;

    pub(super) const USAGE_KIND: &[&str] = UsageHitKind::WIRE_LABELS;
    pub(super) const USAGE_PROOF: &[&str] = crate::query::schema::USAGE_PROOF_LABELS;
    pub(super) const CALL_SYNTAX_KIND: &[&str] = crate::structural::labels::CALL_SYNTAX_KIND_LABELS;
    pub(super) const CALL_RECEIVER_KIND: &[&str] = &["implicit", "this", "explicit", "unknown"];
    pub(super) const EXPRESSION_INPUT_KIND: &[&str] =
        crate::structural::labels::EXPRESSION_INPUT_KIND_LABELS;
    pub(super) const JSX_ELEMENT_IDENTITY: &[&str] = &["intrinsic", "component", "unknown"];
    pub(super) const JSX_ATTRIBUTE_KIND: &[&str] = &["jsx_attribute", "jsx_spread_attribute"];
    pub(super) const JSX_VALUE_COVERAGE: &[&str] = &["complete", "incomplete"];

    pub(super) const RECEIVER_ANALYSIS_KIND: &[&str] = ReceiverQueryOperation::LABELS;
    pub(super) const RECEIVER_OUTCOME: &[&str] = crate::structural::labels::RECEIVER_OUTCOME_LABELS;
    pub(super) const RECEIVER_COVERAGE: &[&str] =
        crate::structural::labels::RECEIVER_COVERAGE_LABELS;
    pub(super) const RECEIVER_EVIDENCE_KIND: &[&str] =
        crate::structural::labels::RECEIVER_EVIDENCE_KIND_LABELS;
    pub(super) const RECEIVER_EVIDENCE_PROOF: &[&str] =
        crate::structural::labels::RECEIVER_EVIDENCE_PROOF_LABELS;
    pub(super) const FIELD_WRITE_PROOF: &[&str] = &["precise"];
    pub(super) const FIELD_WRITE_COMPLETENESS: &[&str] = &["complete"];
    pub(super) const FIELD_WRITE_COVERAGE: &[&str] = &["exhaustive"];
    pub(super) const RUNTIME_KEY_KIND: &[&str] = &["property", "index", "unknown"];
    pub(super) const RUNTIME_SOURCE_ORIGIN: &[&str] =
        &["pristine_runtime_input", "mutated", "indeterminate"];
    pub(super) const RUNTIME_READ_OUTCOME: &[&str] =
        &["endpoint", "conclusive_exclusion", "incomplete"];
    pub(super) const RUNTIME_READ_PROOF: &[&str] = ProofStatus::LABELS;
    pub(super) const RUNTIME_READ_COMPLETENESS: &[&str] = EvidenceCompleteness::LABELS;

    pub(super) const DISPATCH_OUTCOME: &[&str] = crate::structural::labels::DISPATCH_OUTCOME_LABELS;
    pub(super) const DISPATCH_ARM: &[&str] = crate::structural::labels::DISPATCH_ARM_LABELS;
    pub(super) const CANDIDATE_COVERAGE: &[&str] = CandidateCoverage::LABELS;
    pub(super) const EVIDENCE_PROOF: &[&str] = ProofStatus::LABELS;
    pub(super) const EVIDENCE_COMPLETENESS: &[&str] = EvidenceCompleteness::LABELS;
    pub(super) const MODEL_ORIGIN: &[&str] = &[
        "workspace_source",
        "exact_generated_output",
        "dependency_source",
        "dependency_binary",
        "prebuilt_api_index",
        "declarative_model",
    ];
    pub(super) const MODEL_PROOF: &[&str] = &["authored_anchor", "exact_artifact", "pack_fact"];
    pub(super) const MODEL_COMPLETENESS: &[&str] = &["partial", "complete"];
    pub(super) const TARGET_ORIGIN: &[&str] = &["source", "semantic_model", "language_intrinsic"];
    pub(super) const SELECTOR_PROOF: &[&str] =
        &["derived", "authored_summary", "resolver_declaration"];
    pub(super) const DISPATCH_BOUNDARY_KIND: &[&str] = DispatchBoundaryKind::LABELS;
    pub(super) const DISPATCH_BOUNDARY_REASON: &[&str] =
        brokk_bifrost_analysis::analyzer::semantic::DispatchBoundaryPartialCause::LABELS;

    pub(super) const MEMBER_FAMILY_OUTCOME: &[&str] = MemberFamilyOutcome::LABELS;
    pub(super) const MEMBER_FAMILY_REASON: &[&str] = MemberFamilyReason::LABELS;
    pub(super) const MEMBER_FAMILY_CAPABILITY: &[&str] = MemberFamilyCapability::LABELS;
    pub(super) const MEMBER_FAMILY_COVERAGE: &[&str] =
        crate::structural::labels::MEMBER_FAMILY_COVERAGE_LABELS;
    pub(super) const MEMBER_FAMILY_RELATION: &[&str] = MethodFamilyRelation::LABELS;
    pub(super) const MEMBER_FAMILY_EDGE_PROOF: &[&str] =
        crate::structural::labels::MEMBER_FAMILY_EDGE_PROOF_LABELS;
    pub(super) const MEMBER_FAMILY_EDGE_COMPLETENESS: &[&str] =
        crate::structural::labels::MEMBER_FAMILY_EDGE_COMPLETENESS_LABELS;
    pub(super) const PYTHON_HIERARCHY_FACT_KIND: &[&str] =
        crate::structural::labels::PYTHON_HIERARCHY_FACT_KIND_LABELS;
    pub(super) const PYTHON_HIERARCHY_OUTCOME: &[&str] =
        crate::structural::labels::PYTHON_HIERARCHY_OUTCOME_LABELS;
    pub(super) const PYTHON_HIERARCHY_REASON: &[&str] =
        crate::structural::labels::PYTHON_HIERARCHY_REASON_LABELS;
    pub(super) const PYTHON_BASE_RESOLUTION: &[&str] =
        crate::structural::labels::PYTHON_BASE_RESOLUTION_LABELS;
    pub(super) const PYTHON_HIERARCHY_COVERAGE: &[&str] =
        crate::structural::labels::PYTHON_HIERARCHY_COVERAGE_LABELS;
    pub(super) const PYTHON_SPECIAL_METHOD_STATUS: &[&str] = &[
        "compatible",
        "too_few",
        "too_many",
        "required_optional_second",
        "required_optional_third",
        "placeholder",
        "incomplete",
    ];

    pub(super) const CALL_KIND: &[&str] = CallKind::LABELS;
    pub(super) const CALL_SHAPE_COVERAGE: &[&str] = CallShapeCoverage::LABELS;
    pub(super) const ARGUMENT_LIST_KIND: &[&str] = ArgumentListKind::LABELS;
    pub(super) const CALL_BINDING_KIND: &[&str] = CallBindingKind::LABELS;
    pub(super) const CALL_BINDING_MAPPING: &[&str] = CallBindingMapping::LABELS;
    pub(super) const CALL_BINDING_REASON: &[&str] = CallBindingReason::LABELS;
    pub(super) const CALL_BINDING_COVERAGE: &[&str] = CallBindingCoverage::LABELS;

    pub(super) const EFFECT_CLASSIFICATION: &[&str] = EffectClassification::LABELS;
    pub(super) const EFFECT_TIMING: &[&str] = EffectTiming::LABELS;
    pub(super) const EXECUTION_TIMING: &[&str] = ExecutionTiming::LABELS;
    pub(super) const EFFECT_CERTAINTY: &[&str] = EffectCertainty::LABELS;
    pub(super) const EFFECT_PROOF: &[&str] = EffectProof::LABELS;
    pub(super) const EFFECT_DERIVATION: &[&str] = EffectDerivation::LABELS;
    pub(super) const EFFECT_REASON: &[&str] = EffectReason::LABELS;
    pub(super) const EFFECT_COVERAGE: &[&str] = EffectCoverage::LABELS;
    pub(super) const RESULT_CONTRACT_PREDICATE: &[&str] = &[
        "null",
        "non_null",
        "true",
        "false",
        "eof",
        "nonzero",
        "minus_one",
    ];
    pub(super) const PYTHON_RULE_RELATION: &[&str] = &[
        "documentation",
        "useless_class",
        "attribute_shadows_method",
        "modification_of_default_value",
        "procedure_return_profile",
        "assertion_context",
        "implicit_string_concatenation",
        "undefined_placeholder_variable",
        "call_result_use",
        "tuple_return_groups",
        "lambda_forwarding",
        "iterator_return_protocol",
        "builtin_identity",
        "raise_not_implemented",
        "illegal_raise",
        "unexpected_raise_in_special_method",
        "str_format_missing_argument",
        "str_format_missing_named_argument",
        "str_format_mixed_fields",
        "str_format_surplus_argument",
        "str_format_surplus_named_argument",
        "percent_format_wrong_arguments",
        "percent_format_unsupported_character",
        "percent_format_not_mapping",
        "url_construction",
        "unsafe_cyclic_import",
        "commented_out_code_block",
        "overly_complex_delete",
        "lexical_variable",
        "lexical_variable_definition",
        "lexical_variable_use",
        "lexical_variable_peer",
        "nested_loop_same_variable",
    ];
    pub(super) const RUST_POINTER_RELATION: &[&str] =
        &["access_after_lifetime_ended", "access_invalid_pointer"];
    pub(super) const RUST_POINTER_ORIGIN_KIND: &[&str] = &["stack_place", "allocation"];
    pub(super) const RUST_POINTER_INVALIDATION_CAUSE: &[&str] = &[
        "deallocated",
        "owner_dropped",
        "ownership_transferred",
        "possible_reallocation",
        "pointee_dropped",
    ];
    pub(super) const RUST_POINTER_ACCESS_KIND: &[&str] = &["read", "write", "read_write"];
    pub(super) const RUST_POINTER_STRENGTH: &[&str] = &["must", "may"];
    pub(super) const RUST_POINTER_BOUNDS: &[&str] = &[
        "in_bounds",
        "out_of_bounds",
        "may_be_out_of_bounds",
        "incomplete",
    ];
    pub(super) const RUST_POINTER_PROOF: &[&str] = &["proven", "unproven"];
    pub(super) const RUST_POINTER_COMPLETENESS: &[&str] = &["complete", "partial"];
    pub(super) const PYTHON_RULE_OUTCOME: &[&str] = &[
        "mixed_returns",
        "uniform_returns",
        "mixed_tuple_arities",
        "uniform_tuple_arities",
        "forwarded",
        "changed",
        "consumed",
        "discarded",
        "may_be_uninitialized",
        "iterator",
        "non_iterator",
        "builtin",
        "shadowed",
        "legal",
        "illegal",
        "allowed",
        "unexpected",
        "issue",
        "no_issue",
        "full_control",
        "partial_control",
        "unknown",
        "open",
        "excluded",
        "variable",
        "definition",
        "use",
        "peer",
        "loop_pair",
        "code",
    ];
    pub(super) const PYTHON_RULE_PROOF: &[&str] = &["proven", "best_effort", "none"];
    pub(super) const PYTHON_RULE_COMPLETENESS: &[&str] = &["complete", "partial"];
    pub(super) const PYTHON_TRI_STATE: &[&str] = &["yes", "no", "unknown"];
    pub(super) const PYTHON_CALLABLE_EVALUATION_TIME: &[&str] =
        &["stable_at_creation", "invocation", "unknown"];
    pub(super) const PYTHON_VARIABLE_SCOPE_KIND: &[&str] =
        &["module", "function", "class", "comprehension"];
    pub(super) const PYTHON_VARIABLE_DEFINITION_KIND: &[&str] = &[
        "assignment",
        "parameter",
        "loop_target",
        "import",
        "augmented",
        "del",
        "with_target",
        "except_target",
        "function_declaration",
        "class_declaration",
        "pattern_target",
    ];
    pub(super) const PYTHON_VARIABLE_REACHABILITY: &[&str] = &["reachable", "unreachable", "open"];
    pub(super) const PYTHON_VARIABLE_ACCESS_KIND: &[&str] = &["read", "write"];
    pub(super) const PYTHON_RETURN_CONTRACT: &[&str] = &[
        "always_none",
        "explicit_none",
        "may_return_value",
        "same_constant",
        "varying",
        "no_value",
        "no_normal_return",
        "unknown",
    ];
    pub(super) const PYTHON_RESULT_USE: &[&str] = &["consumed", "discarded", "unknown"];
    pub(super) const RESULT_USE_VALIDATION: &[&str] =
        &["unused", "satisfied", "violated", "unknown"];
    pub(super) const RESULT_OBLIGATION_KIND: &[&str] = &[
        "pure_transformation_value",
        "fallible_status",
        "must_use_value",
    ];
    pub(super) const RESULT_OBLIGATION_PROVENANCE: &[&str] = &["reviewed", "native"];
    pub(super) const RESULT_OBLIGATION_BASIS: &[&str] = &[
        "static_signature",
        "dispatch_agreement",
        "builtin_receiver_assumption",
        "libc_standard_declaration",
        "python_stdlib_function",
        "exact_literal_receiver",
    ];
    pub(super) const RESULT_OBLIGATION_USE: &[&str] = &[
        "discarded",
        "other_context",
        "consumed",
        "intentional_discard",
        "open",
        "unknown",
    ];
    pub(super) const RESULT_OBLIGATION_RESULT_USE_DETAIL: &[&str] = &[
        "go_blank_assignment",
        "rust_let_underscore",
        "rust_drop",
        "cpp_void_cast",
        "javascript_void",
        "csharp_discard_assignment",
        "missing_call",
        "ambiguous_call",
        "recovered_syntax",
        "deferred_context",
        "unsupported_syntax",
        "unclassified_syntax",
        "missing_result_port",
    ];
    pub(super) const RESULT_OBLIGATION_REASON: &[&str] = &[
        "unsupported_language",
        "result_use_unclassified",
        "go_blank_assignment",
        "rust_let_underscore",
        "rust_drop",
        "cpp_void_cast",
        "javascript_void",
        "csharp_discard_assignment",
        "missing_call",
        "ambiguous_call",
        "recovered_syntax",
        "deferred_context",
        "unsupported_syntax",
        "unclassified_syntax",
        "missing_result_port",
        "dispatch_unresolved",
        "dispatch_interrupted",
        "dispatch_truncated",
        "dispatch_open",
        "target_unresolved",
        "artifact_unselected",
        "model_unavailable",
        "model_conflict",
        "model_input_unavailable",
        "obligation_unavailable",
        "obligation_conflict",
        "native_signature_unknown",
        "native_target_unknown",
        "native_rust_analyzer",
        "native_target_language",
        "native_target_source",
        "native_target_declaration",
        "native_trait_signature_unknown",
        "native_trait_signature_source",
        "native_trait_signature_declaration",
        "native_return_type_depth",
        "native_return_type_source",
        "native_return_type_declaration",
        "native_return_type_unknown",
        "native_return_type_unresolved",
        "native_std_type_unmodeled",
        "native_excluded_stdlib_never_error",
    ];
    pub(super) const RESULT_SUBJECT_OUTCOME: &[&str] =
        crate::structural::labels::CODE_QUERY_RESULT_SUBJECT_OUTCOME_LABELS;
    pub(super) const RESULT_CONTRACT_USE_KIND: &[&str] = &[
        "dereference",
        "field",
        "index",
        "receiver_call",
        "call_argument",
    ];
    pub(super) const RESULT_CONTRACT_USE_TIMING: &[&str] = &["direct", "deferred", "captured"];
    pub(super) const OPERATION_APPLICABILITY: &[&str] = &["required", "not_required", "unknown"];
    pub(super) const RESULT_USE_GUARD: &[&str] =
        &["guarded", "unguarded", "not_applicable", "unknown"];
    pub(super) const FAILURE_USE_PROVENANCE: &[&str] = FailureUseProvenance::LABELS;
    pub(super) const FAILURE_USE_CONSUMER: &[&str] = FailureUseConsumer::LABELS;
    pub(super) const NILNESS_FACT: &[&str] = &[
        "unreachable",
        "nil",
        "non_nil",
        "maybe_nil",
        "true",
        "false",
        "either_boolean",
        "exact_integer",
        "non_exact_integer",
        "unknown",
    ];
    pub(super) const NILNESS_ORIGIN: &[&str] = &["result_contract", "scalar_refinement"];
    pub(super) const NILNESS_PROOF: &[&str] = &["exact", "unknown"];
    pub(super) const NILNESS_REASON: &[&str] =
        &["scalar_fact_unknown", "nil_path_condition_undecided"];
    pub(super) const SWITCH_KIND: &[&str] = &["expression", "expressionless", "type"];
    pub(super) const SWITCH_SELECTOR_DOMAIN: &[&str] = &["boolean", "open"];
    pub(super) const SWITCH_VERDICT: &[&str] = &["exhaustive", "non_exhaustive", "unknown"];
    pub(super) const CLASS_SET_STATUS: &[&str] = ClassSetStatus::LABELS;
    pub(super) const ABSENT_MEMBER_PROOF: &[&str] = AbsentMemberProof::LABELS;
    pub(super) const ABSENT_MEMBER_WITNESS_STATUS: &[&str] =
        &["available", "truncated", "unavailable"];
    pub(super) const SWITCH_PROOF: &[&str] = &["exact", "unknown"];
    pub(super) const SWITCH_REASON: &[&str] = &[
        "type_switch",
        "boolean_case_missing",
        "case_domain_open",
        "selector_domain_open",
        "expressionless_without_default",
    ];
    pub(super) const ASSIGNMENT_RELATION_KIND: &[&str] = &[
        "self_assignment",
        "self_initializer",
        "failed_swap",
        "overwritten_unread",
        "dead_write",
    ];
    pub(super) const BINDING_NAME_UNKNOWN_REASON: &[&str] = &[
        "target_unresolved",
        "target_unnamed",
        "source_mapping_inexact",
        "binder_missing",
        "binder_ambiguous",
        "syntax_unavailable",
    ];
    pub(super) const ASSIGNMENT_STORAGE_KIND: &[&str] = &[
        "ordinary_local",
        "nonlocal",
        "volatile",
        "atomic",
        "compound",
        "indirect",
        "member",
        "element",
        "unknown",
    ];
    pub(super) const ASSIGNMENT_VERDICT: &[&str] = &[
        "self_assignment",
        "self_initializer",
        "failed_swap",
        "overwritten_unread",
        "dead",
        "live",
        "different",
        "excluded",
        "unknown",
    ];
    pub(super) const ASSIGNMENT_PROOF: &[&str] = &["exact", "unknown"];
    pub(super) const DETACHED_TRANSFER_ROLE: &[&str] = &["receiver", "argument", "capture"];
    pub(super) const DETACHED_TRANSFER_TIMING: &[&str] = &["different_task"];
    pub(super) const DETACHED_TRANSFER_PROOF: &[&str] = &["exact", "unknown"];
    pub(super) const DETACHED_TRANSFER_COVERAGE: &[&str] = &["exhaustive", "open"];
    pub(super) const OBJECT_CARDINALITY: &[&str] = &["singleton", "summary", "unknown"];
    pub(super) const DETACHED_TRANSFER_REASON: &[&str] = &[
        "heap_provider_failed",
        "heap_result_unavailable",
        "object_set_open",
        "object_identity_absent",
        "object_identity_ambiguous",
        "object_identity_unproven",
    ];

    pub(super) const SIGNATURE_COVERAGE: &[&str] = SignatureCoverage::LABELS;
    pub(super) const LITERAL_OCCURRENCE_KIND: &[&str] = &[
        "string",
        "integer",
        "boolean",
        "null",
        "numeric",
        "character",
        "collection",
        "unsupported",
    ];
    pub(super) const LITERAL_OCCURRENCE_SCOPE_KIND: &[&str] = &["file", "module", "callable"];
    pub(super) const LITERAL_OCCURRENCE_COVERAGE: &[&str] = &["exact", "incomplete"];
    pub(super) const CALLABLE_METRICS_COVERAGE: &[&str] = &["exact", "incomplete", "unrecorded"];
    pub(super) const PYTHON_METHOD_KIND: &[&str] = &["instance", "static", "class", "unknown"];
    pub(super) const DECORATOR_BINDING_STATUS: &[&str] = crate::structural::labels::BINDING_STATUS;
    pub(super) const DECORATOR_COMPLETION: &[&str] = crate::structural::labels::COMPLETION;
    pub(super) const DECORATOR_COVERAGE: &[&str] = crate::structural::labels::COVERAGE;
    pub(super) const DECORATOR_BOUNDARY: &[&str] = BoundaryStatus::LABELS;
    pub(super) const DECLARATION_ROLE: &[&str] = DeclarationRole::LABELS;
    pub(super) const RECEIVER_CONTRACT: &[&str] = ReceiverContract::LABELS;
    pub(super) const APPLICABILITY_VERDICT: &[&str] = ApplicabilityVerdict::LABELS;
    pub(super) const CALLABLE_REJECTION_REASON: &[&str] = CallableRejectionReason::LABELS;
    pub(super) const INVOCATION_PHASE: &[&str] = InvocationPhase::LABELS;
    pub(super) const ARGUMENT_CONVERSION: &[&str] = ArgumentConversion::LABELS;
    pub(super) const PRECEDENCE_TIER: &[&str] = PrecedenceTier::LABELS;
    pub(super) const SELECTION_RESOLUTION: &[&str] = SelectionResolution::LABELS;

    pub(super) const MEMBER_SELECTION_OUTCOME: &[&str] =
        crate::structural::labels::MEMBER_SELECTION_OUTCOME_LABELS;
    pub(super) const MEMBER_SELECTION_TRACE_COMPLETENESS: &[&str] =
        crate::structural::labels::MEMBER_SELECTION_TRACE_COMPLETENESS_LABELS;
    pub(super) const MEMBER_SELECTION_COVERAGE: &[&str] =
        crate::structural::labels::MEMBER_SELECTION_COVERAGE_LABELS;

    pub(super) const OCCURRENCE_CLASS: &[&str] = OccurrenceClass::LABELS;
    pub(super) const OCCURRENCE_ROLE: &[&str] = OccurrenceRole::LABELS;
    pub(super) const NAMESPACE: &[&str] = Namespace::LABELS;

    pub(super) const BINDING_KIND: &[&str] = BindingKind::LABELS;
    pub(super) const HOISTING_CLASS: &[&str] = HoistingClass::LABELS;
    pub(super) const DECLARED_VISIBILITY: &[&str] = DeclaredVisibility::LABELS;

    pub(super) const CANDIDATE_OUTCOME: &[&str] = CandidateOutcome::LABELS;
    pub(super) const REJECTION_REASON: &[&str] = RejectionReason::LABELS;
    pub(super) const BOUNDARY_STATUS: &[&str] = BoundaryStatus::LABELS;
    pub(super) const TRACE_COMPLETENESS: &[&str] = TraceCompleteness::LABELS;
    pub(super) const CANDIDATE_KIND: &[&str] =
        crate::structural::labels::CODE_QUERY_CANDIDATE_REF_LABELS;
    pub(super) const MEMBER_DISPATCH_TIER: &[&str] = MemberDispatchTier::LABELS;
    pub(super) const HIERARCHY_RELATION: &[&str] = HierarchyRelation::LABELS;

    pub(super) const GENERATION_KIND: &[&str] = GenerationKind::LABELS;
    pub(super) const GENERATION_INPUT: &[&str] = GenerationInputClass::LABELS;
    pub(super) const EXPORT_FORM: &[&str] = ExportForm::LABELS;
    pub(super) const EXPORT_DEFINITION_STATUS: &[&str] = &["defined", "undefined", "unknown"];
    pub(super) const EXPORT_BINDING_KIND: &[&str] = SourceExportBindingKind::LABELS;
    pub(super) const DECLARATION_ORIGIN: &[&str] = DeclarationOrigin::LABELS;
    pub(super) const SEGMENT_RESOLUTION_STATUS: &[&str] = SegmentResolutionStatus::LABELS;

    pub(super) const SITE_CLASS: &[&str] = SiteClass::LABELS;
    pub(super) const OWNER_RELATION: &[&str] = OwnerRelation::LABELS;
    pub(super) const EDGE_PROVENANCE: &[&str] =
        brokk_bifrost_core::analyzer::structural::edges::EdgeProvenance::LABELS;

    pub(super) const STATE_EVENT_CLASS: &[&str] = StateEventClass::LABELS;
    pub(super) const STATE_EVENT_READ_CAUSE: &[&str] = StateEventReadCause::LABELS;
    pub(super) const BINDING_INITIALIZER_CALL_ROLE: &[&str] = &["result", "receiver"];
    pub(super) const FLOW_SUBJECT: &[&str] = FlowSubjectKind::LABELS;
    pub(super) const FLOW_RELATION: &[&str] = FlowRelation::LABELS;
    pub(super) const FLOW_CERTAINTY: &[&str] = FlowCertainty::LABELS;
    pub(super) const FLOW_STATE_COMPLETENESS: &[&str] =
        crate::structural::labels::FLOW_STATE_COMPLETENESS_LABELS;

    /// The four guard predicates the semantic IR publishes (#2443). The
    /// producer is the IR enum itself, so a row column cannot drift from the
    /// value a lowerer writes.
    pub(super) const GUARD_PREDICATE: &[&str] =
        brokk_bifrost_analysis::analyzer::semantic::GuardPredicate::LABELS;

    pub(super) const BRANCH_RELATION: &[&str] = &[
        "identical_bodies",
        "repeated_condition",
        "contradictory_condition",
        "subsumed_condition",
        "redundant_boolean_return",
        "empty_arm",
    ];
    pub(super) const BRANCH_VERDICT: &[&str] = &["proven", "distinct", "open"];
    pub(super) const LOOP_KIND: &[&str] = &["while", "for", "do"];
    pub(super) const LOOP_VERDICT: &[&str] = &["proven", "excluded", "open"];
    pub(super) const STATEMENT_KIND: &[&str] = &[
        "block",
        "expression",
        "local_declaration",
        "constructor_invocation",
        "return",
        "throw",
        "yield",
        "break",
        "continue",
        "if",
        "while",
        "do",
        "for",
        "enhanced_for",
        "for_in",
        "switch",
        "try",
        "try_with_resources",
        "synchronized",
        "labeled",
        "assert",
        "empty",
        "with",
        "delete",
        "import",
        "debugger",
        "goto",
        "using",
        "lock",
        "fixed",
        "checked",
        "unsafe",
        "fallthrough",
        "defer",
        "go",
        "declaration",
        "attributed",
        "next",
        "redo",
        "retry",
    ];
    pub(super) const STATEMENT_VERDICT: &[&str] = &["reachable", "unreachable", "open"];
    pub(super) const REGION_FIRST: &[&str] = &["first", "not_first", "open"];
    pub(super) const BRANCH_REASON: &[&str] = &[
        "syntax_recovery",
        "missing_branch_field",
        "lexical_binding_unavailable",
        "non_local_reference",
        "distinct_binding",
        "effectful_body",
        "effectful_condition",
        "unsupported_condition",
        "comparison_budget",
        "member_resolution_unavailable",
        "ambiguous_member",
        "deferred_body",
        "snapshot_mismatch",
        "source_limit",
        "cancelled",
        "syntax_unavailable",
        "unsupported_predicate",
        "unproven_guard",
        "partial_guard",
        "missing_arm",
        "unreachable_decision",
        "unknown_scalar",
        "partial_procedure",
        "partial_producer",
        "inexact_source",
        "stale_source",
        "work_limit",
        "no_enclosing_procedure",
        "ambiguous_procedure",
        "ambiguous_guard",
        "incomplete_condition",
        "unqualified_continuation",
        "unproven_activation",
    ];
    pub(super) const BRANCH_ORIENTATION: &[&str] = &[
        "condition",
        "negated_condition",
        "always_false",
        "always_true",
    ];
    pub(super) const CONTROL_RELATION: &[&str] = ControlRelationKind::LABELS;
    pub(super) const CONTROL_EXIT_PARTITION: &[&str] = ControlExitPartition::LABELS;
    pub(super) const CONTROL_RELATION_COMPLETENESS: &[&str] =
        crate::structural::labels::CONTROL_RELATION_COMPLETENESS_LABELS;

    /// The configuration-fact vocabularies the row surface publishes
    /// (#3277). Each folds the exact labels its producing enum writes, so a
    /// row column cannot drift from the value ingestion produces.
    pub(super) const CONFIGURATION_FORMAT: &[&str] =
        &["yaml", "toml", "json", "xml", "properties", "hocon"];
    pub(super) const CONFIGURATION_NODE_KIND: &[&str] = &[
        "document", "object", "section", "sequence", "member", "scalar",
    ];
    pub(super) const CONFIGURATION_ROLE: &[&str] = &[
        "object-member",
        "table-entry",
        "property",
        "xml-attribute",
        "xml-namespace-declaration",
        "xml-element",
    ];
    pub(super) const CONFIGURATION_SCALAR_KIND: &[&str] = &[
        "string", "boolean", "integer", "decimal", "null", "url", "duration", "opaque",
    ];
    pub(super) const CONFIGURATION_PROVENANCE: &[&str] = &["authored"];
    pub(super) const CONFIGURATION_VALUE_UNKNOWN_CAUSE: &[&str] =
        &["undecodable", "unresolved_interpolation"];
    pub(super) const CONFIGURATION_COMPLETENESS: &[&str] = &["complete", "incomplete"];
    pub(super) const CROSS_DOMAIN_OPERATOR: &[&str] =
        crate::structural::labels::CROSS_DOMAIN_OPERATOR_LABELS;
    pub(super) const CROSS_DOMAIN_ROW_DOMAIN: &[&str] =
        crate::structural::labels::CROSS_DOMAIN_ROW_DOMAIN_LABELS;
    pub(super) const CROSS_DOMAIN_RELATION: &[&str] =
        crate::structural::labels::CROSS_DOMAIN_RELATION_LABELS;
    pub(super) const CROSS_DOMAIN_BINDING: &[&str] =
        crate::structural::labels::CROSS_DOMAIN_BINDING_LABELS;
    /// The three boundary roles plus the `interior` label an absent boundary
    /// renders as; the producer is the row projector, and the exact literal set
    /// lives beside the enum it extends rather than being restated here.
    pub(super) const PROGRAM_POINT_BOUNDARY: &[&str] =
        crate::structural::labels::CODE_QUERY_PROGRAM_POINT_BOUNDARY_LABELS;

    /// The two topology vocabularies the row surface publishes (#2448). Both
    /// come from the frozen topology types, so a row column cannot drift from
    /// the value its producer writes.
    pub(super) const TOPOLOGY_COMPLETENESS: &[&str] =
        brokk_bifrost_analysis::analyzer::topology::TopologyCompleteness::LABELS;
    pub(super) const DEPENDENCY_SCOPE: &[&str] =
        brokk_bifrost_analysis::analyzer::topology::DependencyScope::LABELS;

    /// The build-configuration vocabularies (#9048), declared beside the row.
    pub(super) const BUILD_SETTING_SOURCE: &[&str] =
        crate::structural::labels::BUILD_SETTING_SOURCE_LABELS;
    pub(super) const BUILD_FILE_STATUS: &[&str] =
        crate::structural::labels::BUILD_FILE_STATUS_LABELS;
    pub(super) const BUILD_TARGET_SCOPE: &[&str] =
        crate::structural::labels::BUILD_TARGET_SCOPE_LABELS;

    pub(super) const REWRITE_DOMAIN: &[&str] = RewriteDomainKind::LABELS;
    pub(super) const REWRITE_OUTCOME: &[&str] = RewriteOutcomeKind::LABELS;
    pub(super) const REWRITE_PATH_COMPLETENESS: &[&str] =
        crate::structural::labels::REWRITE_PATH_COMPLETENESS_LABELS;
    pub const OWNER_RELATION_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: OWNER_RELATION,
            members: &["unknown"],
        };
    pub const EXPORT_DEFINITION_STATUS_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: EXPORT_DEFINITION_STATUS,
            members: &["unknown"],
        };
    pub const DECLARED_VISIBILITY_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: DECLARED_VISIBILITY,
            members: &["unknown"],
        };
    pub const APPLICABILITY_VERDICT_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: APPLICABILITY_VERDICT,
            members: &["unknown"],
        };
    pub const CALL_RECEIVER_KIND_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: CALL_RECEIVER_KIND,
            members: &["unknown"],
        };
    pub const JSX_ELEMENT_IDENTITY_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: JSX_ELEMENT_IDENTITY,
            members: &["unknown"],
        };
    pub const RUNTIME_KEY_KIND_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: RUNTIME_KEY_KIND,
            members: &["unknown"],
        };
    pub const PYTHON_METHOD_KIND_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: PYTHON_METHOD_KIND,
            members: &["unknown"],
        };
    pub const EFFECT_TIMING_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: EFFECT_TIMING,
            members: &["unknown"],
        };
    pub const EXECUTION_TIMING_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: EXECUTION_TIMING,
            members: &["unknown"],
        };
    pub const PYTHON_TRI_STATE_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: PYTHON_TRI_STATE,
            members: &["unknown"],
        };
    pub const PYTHON_CALLABLE_EVALUATION_TIME_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: PYTHON_CALLABLE_EVALUATION_TIME,
            members: &["unknown"],
        };
    pub const PYTHON_RETURN_CONTRACT_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: PYTHON_RETURN_CONTRACT,
            members: &["unknown"],
        };
    pub const PYTHON_RESULT_USE_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: PYTHON_RESULT_USE,
            members: &["unknown"],
        };
    pub const RESULT_USE_VALIDATION_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: RESULT_USE_VALIDATION,
            members: &["unknown"],
        };
    pub const OPERATION_APPLICABILITY_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: OPERATION_APPLICABILITY,
            members: &["unknown"],
        };
    pub const RESULT_USE_GUARD_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: RESULT_USE_GUARD,
            members: &["unknown"],
        };
    pub const NILNESS_FACT_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: NILNESS_FACT,
            members: &["unknown"],
        };
    pub const SWITCH_VERDICT_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: SWITCH_VERDICT,
            members: &["unknown"],
        };
    pub const ASSIGNMENT_STORAGE_KIND_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: ASSIGNMENT_STORAGE_KIND,
            members: &["unknown"],
        };
    pub const ASSIGNMENT_VERDICT_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: ASSIGNMENT_VERDICT,
            members: &["unknown"],
        };
    pub const OBJECT_CARDINALITY_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: OBJECT_CARDINALITY,
            members: &["unknown"],
        };
    pub const BUILD_FILE_STATUS_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: BUILD_FILE_STATUS,
            members: &["unknown"],
        };
    pub const BUILD_TARGET_SCOPE_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: BUILD_TARGET_SCOPE,
            members: &["unknown"],
        };
    pub const PYTHON_VARIABLE_REACHABILITY_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: PYTHON_VARIABLE_REACHABILITY,
            members: &["open"],
        };
    pub const SWITCH_SELECTOR_DOMAIN_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: SWITCH_SELECTOR_DOMAIN,
            members: &["open"],
        };
    pub const BRANCH_VERDICT_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: BRANCH_VERDICT,
            members: &["open"],
        };
    pub const LOOP_VERDICT_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: LOOP_VERDICT,
            members: &["open"],
        };
    pub const STATEMENT_VERDICT_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: STATEMENT_VERDICT,
            members: &["open"],
        };
    pub const REGION_FIRST_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: REGION_FIRST,
            members: &["open"],
        };
    pub const RUNTIME_SOURCE_ORIGIN_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: RUNTIME_SOURCE_ORIGIN,
            members: &["indeterminate"],
        };
    pub const PYTHON_SPECIAL_METHOD_STATUS_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: PYTHON_SPECIAL_METHOD_STATUS,
            members: &["incomplete"],
        };
    pub const PYTHON_RULE_OUTCOME_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: PYTHON_RULE_OUTCOME,
            members: &["unknown", "open"],
        };
    pub const RESULT_OBLIGATION_USE_DOMAIN: super::CodeQueryEnumDomain =
        super::CodeQueryEnumDomain::Undecided {
            labels: RESULT_OBLIGATION_USE,
            members: &["open", "unknown"],
        };
}

macro_rules! code_query_row_fields {
    ($($field:expr),* $(,)?) => {{
        const FIELDS: &[CodeQueryRowField] = &[$($field),*];
        FIELDS
    }};
}

macro_rules! detailed_query_kind_pattern {
    ($kind:ident, RuntimeKeyedReadValue) => {
        $kind::KeyedReadValue
    };
    ($kind:ident, $variant:ident) => {
        $kind::$variant
    };
}

/// Declare one detailed row domain, once (issue #2498).
///
/// Adding a domain used to mean editing roughly eleven exhaustive-match sites
/// across four crates. Two of them drifted silently: the hand-mirrored
/// `ALL_DETAILED_CODE_QUERY_DOMAINS` slice, and the `(domain, provenance
/// identities)` allow-list, which a new domain missed without a compile error
/// and failed only at run time inside a detailed query that returned the row.
///
/// One entry below now derives all of it: the enum variant, the mirror slice,
/// the label, the `QueryValueKind` mapping, the addressable field surface, the
/// display anchor, the domain a typed key addresses, and the terminal identity
/// shape.
///
/// What it deliberately does not derive is per-domain *data*. The projector's
/// field expressions, `detailed_semantic_identity` and `semantic_wire_id` each
/// read fields that differ per row, and each is an exhaustive match that a new
/// domain cannot pass without a compile error. Collapsing them into this macro
/// would trade a mechanical list for a table of expressions, which is not the
/// drift this removes.
///
/// `display_range` takes its binding from the caller because macro hygiene
/// would otherwise hide a binding the macro introduced from the caller's
/// expression.
macro_rules! detailed_row_domains {
    (
        // The five declared types the registry ties together, named so a test
        // can instantiate the whole registry over a toy domain and prove that
        // one entry really is the only declaration site.
        domain: $domain:ident,
        all: $all:ident,
        key: $key:ident,
        row: $row:ident,
        kind: $kind:ident,
        $(
        $variant:ident => $label:literal {
            display_range: |$value:pat_param| $range:expr,
            identities: $identities:ident,
            fields: [$($field:expr),* $(,)?],
        },
        )+
    ) => {
        /// One addressable public result shape. Every detailed evidence row,
        /// typed key, and relational row relation is scoped by one of these.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $domain {
            $($variant,)+
        }

        /// Every domain, in declaration order.
        pub const $all: &[$domain] = &[$($domain::$variant,)+];

        impl $domain {
            pub const fn from_query_value_kind(kind: $kind) -> Self {
                #[allow(unreachable_patterns)]
                match kind {
                    $(detailed_query_kind_pattern!($kind, $variant) => Self::$variant,)+
                    _ => panic!("query-local pairs have no static detailed row domain"),
                }
            }

            /// The query planner's typed endpoint corresponding to this public
            /// row domain.
            pub const fn query_value_kind(self) -> $kind {
                match self {
                    $(Self::$variant => detailed_query_kind_pattern!($kind, $variant),)+
                }
            }

            pub const fn label(self) -> &'static str {
                match self {
                    $(Self::$variant => $label,)+
                }
            }

            /// The complete stable scalar surface addressable by relational
            /// policy evaluation for this domain.
            pub fn row_fields(self) -> &'static [CodeQueryRowField] {
                #[allow(unused_imports)]
                use CodeQueryRowScalarType as Scalar;
                match self {
                    $(Self::$variant => code_query_row_fields![$($field),*],)+
                }
            }

            /// Default whole-row projection excludes explicitly demanded fields.
            pub fn default_row_fields(self) -> impl Iterator<Item = &'static CodeQueryRowField> {
                self.stored_unit_row_fields().filter(|field| !field.explicit_only)
            }

            /// Fields retained separately from the row's path envelope.
            pub fn stored_unit_row_fields(self) -> impl Iterator<Item = &'static CodeQueryRowField> {
                self.row_fields().iter().filter(|field| !field.row_envelope_path)
            }

            pub fn is_row_envelope_path_field(self, name: &str) -> bool {
                self.row_fields().iter().any(|field| field.name == name && field.row_envelope_path)
            }

        }
    };
}
/// Canonical row registry shared by the schema and concrete row implementations.
macro_rules! rql_detailed_row_registry {
    ($consumer:ident) => {
        $consumer! {
    domain: DetailedCodeQueryDomain,
    all: ALL_DETAILED_CODE_QUERY_DOMAINS,
    key: DetailedCodeQueryKey,
    row: CodeQueryResultValue,
    kind: QueryValueKind,

    StructuralMatch => "structural_match" {
        display_range: |value| value.node_range,
        identities: Primary,
        fields: [
                    CodeQueryRowField::required("path", Scalar::String).from_row_envelope_path(),
                    CodeQueryRowField::optional("id", Scalar::StableId).row_file_path_scoped(),
                    CodeQueryRowField::optional("ast_id", Scalar::StableId),
                    CodeQueryRowField::optional("parent_ast_id", Scalar::StableId),
                    CodeQueryRowField::optional("left_ast_id", Scalar::StableId),
                    CodeQueryRowField::optional("right_ast_id", Scalar::StableId),
                    CodeQueryRowField::optional("object_ast_id", Scalar::StableId),
                    CodeQueryRowField::optional("object_name", Scalar::String),
                    CodeQueryRowField::optional("callee_ast_id", Scalar::StableId),
                    CodeQueryRowField::optional("receiver_ast_id", Scalar::StableId),
                    CodeQueryRowField::optional("enclosing_callable_ast_id", Scalar::StableId),
                    CodeQueryRowField::optional("name", Scalar::String),
                    CodeQueryRowField::optional("string_value", Scalar::String),
                    CodeQueryRowField::optional("construct", Scalar::String),
                    CodeQueryRowField::optional_enum("occurrence_role", value_domain::OCCURRENCE_ROLE),
                    CodeQueryRowField::optional("element_index", Scalar::Integer),
                    CodeQueryRowField::optional("element_count", Scalar::Integer),
                    CodeQueryRowField::optional("is_last_element", Scalar::Boolean),
                    CodeQueryRowField::optional("parameter_index", Scalar::Integer),
                    CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
                    CodeQueryRowField::required_enum("kind", value_domain::STRUCTURAL_KIND),
                    CodeQueryRowField::optional("python_import_complete", Scalar::Boolean),
                    CodeQueryRowField::optional_enum("python_import_form", value_domain::PYTHON_IMPORT_FORM),
                    CodeQueryRowField::optional("python_import_module", Scalar::String),
                    CodeQueryRowField::optional("python_import_name", Scalar::String),
                    CodeQueryRowField::optional("python_import_alias", Scalar::String),
                    CodeQueryRowField::optional("python_import_modules", Scalar::StringList),
                    CodeQueryRowField::optional("python_import_names", Scalar::StringList),
                    CodeQueryRowField::optional("python_import_aliases", Scalar::StringList),
                    CodeQueryRowField::optional("python_import_wildcard", Scalar::Boolean),
                    CodeQueryRowField::optional("python_import_module_scope", Scalar::Boolean),
                    CodeQueryRowField::optional("python_import_source_order", Scalar::Integer),
                    CodeQueryRowField::optional("python_import_in_import_error_handler", Scalar::Boolean),
                    CodeQueryRowField::optional("python_import_in_main_guard", Scalar::Boolean),
                    CodeQueryRowField::optional("python_import_target_paths", Scalar::StringList),
                    CodeQueryRowField::optional_enum("python_import_target_status", value_domain::PYTHON_IMPORT_TARGET_STATUS),
                    CodeQueryRowField::optional("python_import_repeated", Scalar::Boolean),
                    CodeQueryRowField::optional("python_import_duplicate", Scalar::Boolean),
                    CodeQueryRowField::optional("python_import_mixed_form", Scalar::Boolean),
                    CodeQueryRowField::optional("python_import_own_module", Scalar::Boolean),
                    CodeQueryRowField::optional("python_import_polluting", Scalar::Boolean),
                    CodeQueryRowField::optional_enum("python_import_export_state", value_domain::PYTHON_IMPORT_EXPORT_STATE),
                    CodeQueryRowField::optional_enum("python_import_cycle_state", value_domain::PYTHON_IMPORT_CYCLE_STATE),
        ],
    },
    Declaration => "declaration" {
        display_range: |value| value.node_range,
        identities: Primary,
        fields: [
                    CodeQueryRowField::required("path", Scalar::String).from_row_envelope_path(),
                    CodeQueryRowField::optional("id", Scalar::DeclarationIdentity).join_key(CodeQueryJoinKey::Declaration),
                    CodeQueryRowField::optional("site_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
                    CodeQueryRowField::required_enum("kind", value_domain::DECLARATION_KIND),
                    CodeQueryRowField::required("fq_name", Scalar::String),
        ],
    },
    Procedure => "procedure" {
        display_range: |value| Some(value.range),
        identities: Primary,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("artifact_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
                    CodeQueryRowField::required_enum("dialect", value_domain::LANGUAGE_DIALECT),
                    CodeQueryRowField::required_enum("procedure_kind", value_domain::PROCEDURE_KIND),
        ],
    },
    ProgramPoint => "program_point" {
        display_range: |value| Some(value.range),
        identities: Primary,
        // `boundary` is required and total (#2443): a point with no boundary
        // role is `interior`, so a policy can name the entry point or exclude
        // the exits without reading a null.
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("procedure_id", Scalar::StableId).row_file_path_scoped(),
                    CodeQueryRowField::required_enum(
                        "boundary",
                        value_domain::PROGRAM_POINT_BOUNDARY
                    ),
                    CodeQueryRowField::required("event_count", Scalar::Integer),
        ],
    },
    ControlEdge => "control_edge" {
        display_range: |value| Some(value.range),
        identities: Primary,
        // `source_id`/`target_id` are the endpoint points' own wire ids, which
        // the row already renders inline; publishing them as columns is what
        // lets an edge row and a control-relation row join by id (#2443).
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("procedure_id", Scalar::StableId).row_file_path_scoped(),
                    CodeQueryRowField::required_enum("edge_kind", value_domain::CONTROL_EDGE_KIND),
                    CodeQueryRowField::required("source_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("target_id", Scalar::StableId).path_scoped(),
        ],
    },
    TypestateFinding => "typestate_finding" {
        display_range: |value| Some(value.range),
        identities: Primary,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("protocol_ref", Scalar::StableId).cross_file("the protocol the finding checks"),
                    CodeQueryRowField::required("path_proven", Scalar::Boolean),
                    CodeQueryRowField::required("path_complete", Scalar::Boolean),
                    CodeQueryRowField::required("analysis_complete", Scalar::Boolean),
                    CodeQueryRowField::required("abstained", Scalar::Boolean),
        ],
    },
    TypestateWitness => "typestate_witness" {
        display_range: |value| Some(value.range),
        identities: Primary,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("finding_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("witness_index", Scalar::Integer),
                    CodeQueryRowField::required("truncated", Scalar::Boolean),
        ],
    },
    FlowEndpoint => "flow_endpoint" {
        display_range: |value| Some(value.range),
        identities: Primary,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("plan_ref", Scalar::StableId).cross_file("the flow plan"),
                    CodeQueryRowField::required("ambiguous", Scalar::Boolean),
                    CodeQueryRowField::required_enum("status", value_domain::FLOW_STATUS),
                    CodeQueryRowField::optional("reason", Scalar::String),
        ],
    },
    FlowWitness => "flow_witness" {
        display_range: |value| Some(value.range),
        identities: Primary,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("endpoint_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("witness_index", Scalar::Integer),
                    CodeQueryRowField::required("truncated", Scalar::Boolean),
        ],
    },
    ClassSetRow => "class_set_row" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("member", Scalar::String),
                    CodeQueryRowField::optional("class", Scalar::String),
                    CodeQueryRowField::optional("guard_only", Scalar::Boolean),
                    CodeQueryRowField::required_open_enum(
                        "origin",
                        "an unknown origin embeds the engine's unknown:<reason> label, and the type-flow reason vocabulary grows with the language adapters"
                    ),
                    CodeQueryRowField::required_enum("status", value_domain::CLASS_SET_STATUS),
        ],
    },
    AbsentMemberFinding => "absent_member_finding" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("member", Scalar::String),
                    CodeQueryRowField::required("class", Scalar::String),
                    CodeQueryRowField::required("caller", Scalar::String),
                    CodeQueryRowField::required("witness_steps", Scalar::Integer),
                    CodeQueryRowField::required_enum("proof", value_domain::ABSENT_MEMBER_PROOF),
                    CodeQueryRowField::optional("condition", Scalar::String),
                    CodeQueryRowField::required("also_fails_at", Scalar::StringList),
        ],
    },
    AbsentMemberWitness => "absent_member_witness" {
        display_range: |value| Some(value.range),
        identities: Primary,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("finding_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("witness_index", Scalar::Integer),
                    CodeQueryRowField::required("retained_bytes", Scalar::Integer),
                    CodeQueryRowField::required("truncated", Scalar::Boolean),
                    CodeQueryRowField::required("omitted_steps_lower_bound", Scalar::Integer),
                    CodeQueryRowField::required("alternatives_truncated", Scalar::Boolean),
                    CodeQueryRowField::required("retention_truncated", Scalar::Boolean),
                    CodeQueryRowField::required_enum(
                        "witness_status",
                        value_domain::ABSENT_MEMBER_WITNESS_STATUS
                    ),
                    CodeQueryRowField::optional("unavailable_reason", Scalar::String),
        ],
    },
    TaintFinding => "taint_finding" {
        display_range: |value| Some(value.range),
        identities: Primary,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("sink_event_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("origins_truncated", Scalar::Boolean),
                    CodeQueryRowField::required("witnesses_truncated", Scalar::Boolean),
                    CodeQueryRowField::required("ambiguous", Scalar::Boolean),
        ],
    },
    DependencyEvidence => "dependency_evidence" {
        display_range: |value| value.range,
        identities: None,
        fields: [
            CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
            CodeQueryRowField::required("path", Scalar::String),
            CodeQueryRowField::required("ecosystem", Scalar::String),
            CodeQueryRowField::required("package", Scalar::String),
            CodeQueryRowField::required("evidence_kind", Scalar::String),
            CodeQueryRowField::optional("version_requirement", Scalar::String),
            CodeQueryRowField::optional("exact_version", Scalar::String),
            CodeQueryRowField::optional("source", Scalar::String),
            CodeQueryRowField::optional("locator", Scalar::String),
            CodeQueryRowField::optional("declared_by", Scalar::StableId).cross_file("the manifest that declares the dependency"),
            CodeQueryRowField::required("scope", Scalar::String),
            CodeQueryRowField::required("source_digest", Scalar::String),
            CodeQueryRowField::required("start_byte", Scalar::Integer),
            CodeQueryRowField::required("end_byte", Scalar::Integer),
            CodeQueryRowField::required("complete", Scalar::Boolean),
        ],
    },
    ConfigurationFact => "configuration_fact" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("fact_id", Scalar::StableId),
                    CodeQueryRowField::optional("parent_id", Scalar::StableId),
                    CodeQueryRowField::optional("value_id", Scalar::StableId),
                    CodeQueryRowField::required("path", Scalar::String),
                    CodeQueryRowField::required("directory", Scalar::String),
                    CodeQueryRowField::required_enum("format", value_domain::CONFIGURATION_FORMAT),
                    CodeQueryRowField::required_enum("node_kind", value_domain::CONFIGURATION_NODE_KIND),
                    CodeQueryRowField::optional_enum("role", value_domain::CONFIGURATION_ROLE),
                    CodeQueryRowField::optional_enum("scalar_kind", value_domain::CONFIGURATION_SCALAR_KIND),
                    CodeQueryRowField::optional("value", Scalar::String),
                    CodeQueryRowField::optional_enum("value_unknown_cause", value_domain::CONFIGURATION_VALUE_UNKNOWN_CAUSE),
                    CodeQueryRowField::required_enum("provenance", value_domain::CONFIGURATION_PROVENANCE),
                    CodeQueryRowField::required_enum("completeness", value_domain::CONFIGURATION_COMPLETENESS),
                    CodeQueryRowField::optional("key", Scalar::String),
                    CodeQueryRowField::optional("occurrence", Scalar::Integer),
                    CodeQueryRowField::optional("index", Scalar::Integer),
                    CodeQueryRowField::required("route", Scalar::String),
                    CodeQueryRowField::required("ordinal", Scalar::Integer),
                    CodeQueryRowField::optional("target_count", Scalar::Integer),
        ],
    },
    CrossDomain => "cross_domain" {
        display_range: |value| value.range,
        identities: None,
        // Issue #3284. `domain` is the required discriminator; the code and
        // configuration columns are present exactly when the row carries
        // that side. `configuration_id` equals the configuration fact row's
        // `id`, so a plan can join the two by stable key.
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required_enum("operator", value_domain::CROSS_DOMAIN_OPERATOR),
                    CodeQueryRowField::required_enum("domain", value_domain::CROSS_DOMAIN_ROW_DOMAIN),
                    CodeQueryRowField::optional_enum("relation", value_domain::CROSS_DOMAIN_RELATION),
                    CodeQueryRowField::optional_enum("binding", value_domain::CROSS_DOMAIN_BINDING),
                    CodeQueryRowField::optional("key", Scalar::String),
                    CodeQueryRowField::optional("code_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::optional("code_path", Scalar::String),
                    CodeQueryRowField::optional("configuration_id", Scalar::StableId).cross_file("the configuration side of the pairing"),
                    CodeQueryRowField::optional("configuration_path", Scalar::String),
                    CodeQueryRowField::optional("mitigated", Scalar::Boolean),
                    CodeQueryRowField::optional("dependency_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::optional("owner", Scalar::StableId).cross_file("the configuration side of the pairing"),
                    CodeQueryRowField::optional("mapping_id", Scalar::StableId).cross_file("the configuration side of the pairing"),
                    CodeQueryRowField::required("path", Scalar::String),
        ],
    },
    File => "file" {
        display_range: |_value| None,
        identities: None,
        fields: [
                    CodeQueryRowField::required("path", Scalar::String),
                    CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
                    CodeQueryRowField::optional("package_fq", Scalar::String),
                    CodeQueryRowField::optional("package_syntactic", Scalar::Boolean),
        ],
    },
    ReferenceSite => "reference_site" {
        display_range: |value| Some(value.range),
        identities: ReferenceTarget,
        fields: [
                    CodeQueryRowField::optional("target_id", Scalar::DeclarationIdentity),
                    CodeQueryRowField::required_enum("usage_kind", value_domain::USAGE_KIND),
                    CodeQueryRowField::required_enum("proof", value_domain::USAGE_PROOF),
        ],
    },
    CallSite => "call_site" {
        display_range: |value| Some(value.range),
        identities: Call,
        fields: [
                    CodeQueryRowField::required("path", Scalar::String).from_row_envelope_path(),
                    CodeQueryRowField::optional("site_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::optional("program_point_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::optional("caller_id", Scalar::DeclarationIdentity).join_key(CodeQueryJoinKey::Caller),
                    CodeQueryRowField::optional("callee_id", Scalar::DeclarationIdentity).join_key(CodeQueryJoinKey::Callee),
                    CodeQueryRowField::optional("target_id", Scalar::StableId).cross_file("the callee declaration"),
                    CodeQueryRowField::optional("target_fq_name", Scalar::String),
                    CodeQueryRowField::optional_enum("boundary_kind", value_domain::DISPATCH_BOUNDARY_KIND),
                    CodeQueryRowField::optional("target_reason", Scalar::String),
                    CodeQueryRowField::required_enum("completeness", value_domain::EVIDENCE_COMPLETENESS),
                    CodeQueryRowField::required_enum("coverage", value_domain::CANDIDATE_COVERAGE),
                    CodeQueryRowField::required_enum("call_kind", value_domain::CALL_SYNTAX_KIND),
                    CodeQueryRowField::required_enum("proof", value_domain::USAGE_PROOF),
                    CodeQueryRowField::required_constrained_enum(
                        "self_recursion_bound",
                        CodeQueryEnumDomain::Undecided {
                            labels: &["not-a-self-call", "proven", "not-proven", "unknown"],
                            members: &["unknown"],
                        },
                    ).explicit_only(),
                    CodeQueryRowField::required_constrained_enum(
                        "receiver_kind",
                        value_domain::CALL_RECEIVER_KIND_DOMAIN
                    ),
                    CodeQueryRowField::optional("argument_identity", Scalar::StableId).cross_file("a semantic value identity"),
                    CodeQueryRowField::optional("caller_parameter_identity", Scalar::StableId).cross_file("a semantic value identity"),
        ],
    },
    ExpressionSite => "expression_site" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required_enum("input_kind", value_domain::EXPRESSION_INPUT_KIND),
                    CodeQueryRowField::optional("parameter_index", Scalar::Integer),
                    CodeQueryRowField::optional("parameter_name", Scalar::String),
                    CodeQueryRowField::optional("site.value", Scalar::SiteValue).join_key(CodeQueryJoinKey::SiteValue),
        ],
    },
    JsxAttributeValue => "jsx_attribute_value" {
        display_range: |value| Some(value.range),
        identities: Primary,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::required("ast_id", Scalar::StableId),
                    CodeQueryRowField::required_constrained_enum("element_identity", value_domain::JSX_ELEMENT_IDENTITY_DOMAIN),
                    CodeQueryRowField::optional("element_name", Scalar::String),
                    CodeQueryRowField::required_enum("attribute_kind", value_domain::JSX_ATTRIBUTE_KIND),
                    CodeQueryRowField::optional("attribute_name", Scalar::String),
                    CodeQueryRowField::optional("property_name", Scalar::String),
                    CodeQueryRowField::required_enum("coverage", value_domain::JSX_VALUE_COVERAGE),
                    CodeQueryRowField::optional("reason", Scalar::String),
                    CodeQueryRowField::optional("component_id", Scalar::DeclarationIdentity),
                    CodeQueryRowField::optional("attribute_target_id", Scalar::DeclarationIdentity),
        ],
    },
    ReceiverAnalysis => "receiver_analysis" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("site_id", Scalar::StableId),
                    CodeQueryRowField::optional("site_ast_id", Scalar::StableId),
                    CodeQueryRowField::required_enum(
                        "analysis_kind",
                        value_domain::RECEIVER_ANALYSIS_KIND
                    ),
                    CodeQueryRowField::required_enum("outcome", value_domain::RECEIVER_OUTCOME),
                    CodeQueryRowField::optional("capture", Scalar::String),
        ],
    },
    MemberTargetAnalysis => "member_target_analysis" {
        display_range: |value| Some(value.receiver_range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("site_id", Scalar::StableId),
                    CodeQueryRowField::optional("site_ast_id", Scalar::StableId),
                    CodeQueryRowField::required_enum("outcome", value_domain::RECEIVER_OUTCOME),
                    CodeQueryRowField::optional("capture", Scalar::String),
                    CodeQueryRowField::required_enum("coverage", value_domain::RECEIVER_COVERAGE),
                    CodeQueryRowField::required("target_count", Scalar::Integer),
        ],
    },
    ReceiverOutcome => "receiver_outcome" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::required("site_id", Scalar::StableId),
                    CodeQueryRowField::optional("site_ast_id", Scalar::StableId),
                    CodeQueryRowField::required_enum(
                        "analysis_kind",
                        value_domain::RECEIVER_ANALYSIS_KIND
                    ),
                    CodeQueryRowField::required_enum("outcome", value_domain::RECEIVER_OUTCOME),
                    CodeQueryRowField::required_enum("coverage", value_domain::RECEIVER_COVERAGE),
                    CodeQueryRowField::required("candidate_count", Scalar::Integer),
                    CodeQueryRowField::required("candidates_truncated", Scalar::Boolean),
                    CodeQueryRowField::optional_enum(
                        "semantic_unsupported",
                        value_domain::SEMANTIC_CAPABILITY
                    ),
        ],
    },
    FieldWriteValue => "field_write_value" {
        display_range: |value| Some(value.range),
        identities: Primary,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::required("write_site_id", Scalar::StableId),
                    CodeQueryRowField::required("assignment_ast_id", Scalar::StableId),
                    CodeQueryRowField::required("left_ast_id", Scalar::StableId),
                    CodeQueryRowField::required("receiver_ast_id", Scalar::StableId),
                    CodeQueryRowField::required("member_ast_id", Scalar::StableId),
                    CodeQueryRowField::required("rhs_ast_id", Scalar::StableId),
                    CodeQueryRowField::required("receiver_identity_id", Scalar::StableId).cross_file("the receiver's proven identity"),
                    CodeQueryRowField::required("member_target_id", Scalar::StableId).cross_file("the written member's declaration"),
                    CodeQueryRowField::required_enum("proof", value_domain::FIELD_WRITE_PROOF),
                    CodeQueryRowField::required_enum(
                        "completeness",
                        value_domain::FIELD_WRITE_COMPLETENESS
                    ),
                    CodeQueryRowField::required_enum(
                        "coverage",
                        value_domain::FIELD_WRITE_COVERAGE
                    ),
        ],
    },
    FieldWrite => "field_write" {
        display_range: |value| Some(value.range),
        // A field write is identified by its own content-scoped digest;
        // it is not artifact-backed, so it carries no semantic identity.
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
                    CodeQueryRowField::required("field_id", Scalar::StableId).cross_file("the field declaration"),
                    CodeQueryRowField::required("member_fq_name", Scalar::String),
                    CodeQueryRowField::required("enclosing", Scalar::String),
                    CodeQueryRowField::required("procedure_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("program_point_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required_enum("proof", value_domain::EVIDENCE_PROOF),
                    CodeQueryRowField::required_enum(
                        "completeness",
                        value_domain::EVIDENCE_COMPLETENESS
                    ),
                    CodeQueryRowField::required("strong_update", Scalar::Boolean),
        ],
    },
    FieldRead => "field_read" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
                    CodeQueryRowField::required("field_id", Scalar::StableId).cross_file("the field declaration"),
                    CodeQueryRowField::required("member_fq_name", Scalar::String),
                    CodeQueryRowField::required("enclosing", Scalar::String),
                    CodeQueryRowField::required("procedure_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("program_point_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required_enum("proof", value_domain::EVIDENCE_PROOF),
                    CodeQueryRowField::required_enum(
                        "completeness",
                        value_domain::EVIDENCE_COMPLETENESS
                    ),
        ],
    },
    RuntimeKeyedReadValue => "keyed_read_value" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("runtime", Scalar::String),
                    CodeQueryRowField::required("global", Scalar::String),
                    CodeQueryRowField::required("container", Scalar::String),
                    CodeQueryRowField::required_constrained_enum("key_kind", value_domain::RUNTIME_KEY_KIND_DOMAIN),
                    CodeQueryRowField::optional("property", Scalar::String),
                    CodeQueryRowField::optional("index", Scalar::Integer),
                    CodeQueryRowField::required_constrained_enum("source_origin", value_domain::RUNTIME_SOURCE_ORIGIN_DOMAIN),
                    CodeQueryRowField::required_enum("outcome", value_domain::RUNTIME_READ_OUTCOME),
                    CodeQueryRowField::required_enum("proof", value_domain::RUNTIME_READ_PROOF),
                    CodeQueryRowField::required_enum("completeness", value_domain::RUNTIME_READ_COMPLETENESS),
                    CodeQueryRowField::optional("active_model_set_hash", Scalar::String),
                    CodeQueryRowField::optional("refinement_identity", Scalar::String),
                    CodeQueryRowField::optional("exposure_id", Scalar::StableId).cross_file("a runtime model exposure or behavior"),
                    CodeQueryRowField::optional("behavior_id", Scalar::StableId).cross_file("a runtime model exposure or behavior"),
                    CodeQueryRowField::required("conclusive_exclusion", Scalar::Boolean),
                    CodeQueryRowField::required("terminal", Scalar::Boolean),
        ],
    },
    CallShape => "call_shape" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("path", Scalar::String).from_row_envelope_path(),
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::required("site_id", Scalar::StableId),
                    CodeQueryRowField::required("site_ast_id", Scalar::StableId),
                    CodeQueryRowField::optional("callee_name", Scalar::String),
                    CodeQueryRowField::optional("resolved_external_callee", Scalar::String),
                    CodeQueryRowField::required_constrained_enum("callee_provenance", CodeQueryEnumDomain::Undecided { labels: &["caller_supplied", "local_closure", "declared", "unknown", "unsupported"], members: &["unknown"] }),
                    CodeQueryRowField::optional("callee_supplier", Scalar::String),
                    CodeQueryRowField::required_constrained_enum("callee_type_shape", CodeQueryEnumDomain::Undecided { labels: brokk_bifrost_core::analyzer::structural::callable::CalleeTypeShape::LABELS, members: &["unknown"] }),
                    CodeQueryRowField::required("callee_bounds", Scalar::StringList),
                    CodeQueryRowField::required_enum("call_kind", value_domain::CALL_KIND),
                    CodeQueryRowField::required_enum("coverage", value_domain::CALL_SHAPE_COVERAGE),
                    CodeQueryRowField::required("group_count", Scalar::Integer),
                    CodeQueryRowField::required("argument_count", Scalar::Integer),
        ],
    },
    CallResult => "call_result" {
        display_range: |value| Some(value.range),
        identities: Primary,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("site_id", Scalar::StableId),
                    CodeQueryRowField::required("site_ast_id", Scalar::StableId),
                    CodeQueryRowField::required("call_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("procedure_id", Scalar::StableId).row_file_path_scoped(),
                    CodeQueryRowField::required("point_id", Scalar::StableId).row_file_path_scoped(),
                    CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
                    CodeQueryRowField::required("ordinal", Scalar::Integer),
                    CodeQueryRowField::required("value_id", Scalar::Integer),
                    CodeQueryRowField::required_enum("proof", value_domain::EVIDENCE_PROOF),
                    CodeQueryRowField::required_enum(
                        "completeness",
                        value_domain::EVIDENCE_COMPLETENESS
                    ),
        ],
    },
    CallArgumentGroup => "call_argument_group" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::required("site_id", Scalar::StableId),
                    CodeQueryRowField::required("group_index", Scalar::Integer),
                    CodeQueryRowField::required_enum("kind", value_domain::ARGUMENT_LIST_KIND),
                    CodeQueryRowField::required("argument_count", Scalar::Integer),
        ],
    },
    CallArgument => "call_argument" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::required("group_id", Scalar::StableId),
                    CodeQueryRowField::required("site_id", Scalar::StableId),
                    CodeQueryRowField::required("argument_index", Scalar::Integer),
                    CodeQueryRowField::optional("name", Scalar::String),
                    CodeQueryRowField::optional("literal_value", Scalar::String),
                    CodeQueryRowField::required("spread", Scalar::Boolean),
                    CodeQueryRowField::optional("site.value", Scalar::SiteValue).join_key(CodeQueryJoinKey::SiteValue),
        ],
    },
    CallBinding => "call_binding" {
        display_range: |value| Some(value.range),
        identities: None,
        // Issue #2438, completed by #2499. The surface carries every column
        // the relation was specified with, including `conversion`, which no
        // language adapter publishes yet: a language that gains the fact
        // adds a value, not a column.
        fields: [
                    CodeQueryRowField::required("path", Scalar::String).from_row_envelope_path(),
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::required("site_id", Scalar::StableId),
                    CodeQueryRowField::required("site_ast_id", Scalar::StableId),
                    // Same-file invoke point, asserted at semantic lookup.
                    CodeQueryRowField::optional("program_point_id", Scalar::StableId).row_file_path_scoped().program_point_wire_id(),
                    CodeQueryRowField::optional("group_id", Scalar::StableId),
                    CodeQueryRowField::optional("argument_id", Scalar::StableId),
                    CodeQueryRowField::optional("binding_id", Scalar::StableId),
                    CodeQueryRowField::optional("literal_value", Scalar::String),
                    CodeQueryRowField::optional("path_identity", Scalar::String),
                    CodeQueryRowField::optional("target_id", Scalar::DeclarationIdentity),
                    CodeQueryRowField::optional("declared_target_id", Scalar::StableId).cross_file("the bound callee, signature or model identity"),
                    CodeQueryRowField::optional("semantic_target_id", Scalar::StableId).cross_file("the bound callee, signature or model identity"),
                    CodeQueryRowField::optional_enum("target_origin", value_domain::TARGET_ORIGIN),
                    CodeQueryRowField::required_enum("dispatch_outcome", value_domain::DISPATCH_OUTCOME),
                    CodeQueryRowField::required_enum("dispatch_coverage", value_domain::CANDIDATE_COVERAGE),
                    CodeQueryRowField::optional_enum("dispatch_proof", value_domain::EVIDENCE_PROOF),
                    CodeQueryRowField::optional_enum(
                        "dispatch_completeness",
                        value_domain::EVIDENCE_COMPLETENESS,
                    ),
                    CodeQueryRowField::required("dispatch_target_count", Scalar::Integer),
                    CodeQueryRowField::required("dispatch_targets_truncated", Scalar::Boolean),
                    CodeQueryRowField::required("selector_exact", Scalar::Boolean),
                    CodeQueryRowField::optional_enum("selector_proof", value_domain::SELECTOR_PROOF),
                    CodeQueryRowField::optional("selector_summary_id", Scalar::String),
                    CodeQueryRowField::optional("selector_summary_model_id", Scalar::String),
                    CodeQueryRowField::optional("selector_summary_pack_id", Scalar::String),
                    CodeQueryRowField::optional("selector_summary_active_set_hash", Scalar::String),
                    CodeQueryRowField::optional("selector_summary_pack_digest", Scalar::String),
                    CodeQueryRowField::optional("selector_summary_pack_version", Scalar::String),
                    CodeQueryRowField::optional("selector_summary_record_id", Scalar::String),
                    CodeQueryRowField::optional_enum("selector_summary_origin", value_domain::MODEL_ORIGIN),
                    CodeQueryRowField::optional_enum("selector_summary_model_proof", value_domain::MODEL_PROOF),
                    CodeQueryRowField::optional_enum("selector_summary_completeness", value_domain::MODEL_COMPLETENESS),
                    CodeQueryRowField::optional("selector_summary_producer", Scalar::String),
                    CodeQueryRowField::optional("selector_summary_producer_version", Scalar::String),
                    CodeQueryRowField::optional("signature_id", Scalar::StableId).cross_file("the bound callee, signature or model identity"),
                    CodeQueryRowField::optional("model_callable_id", Scalar::StableId).cross_file("the bound callee, signature or model identity"),
                    CodeQueryRowField::optional("formal_layout_id", Scalar::StableId).cross_file("the bound callee, signature or model identity"),
                    CodeQueryRowField::optional("model_id", Scalar::String),
                    CodeQueryRowField::optional("receiver_type_id", Scalar::StableId).cross_file("the bound callee, signature or model identity"),
                    CodeQueryRowField::optional("pack_id", Scalar::String),
                    CodeQueryRowField::optional("model_active_set_hash", Scalar::String),
                    CodeQueryRowField::optional("model_pack_digest", Scalar::String),
                    CodeQueryRowField::optional("model_pack_version", Scalar::String),
                    CodeQueryRowField::optional("model_record_id", Scalar::String),
                    CodeQueryRowField::optional("model_activation_status", Scalar::String),
                    CodeQueryRowField::optional("model_activation_reason", Scalar::String),
                    CodeQueryRowField::optional("model_activation_source_kind", Scalar::String),
                    CodeQueryRowField::optional("model_activation_source_id", Scalar::String),
                    CodeQueryRowField::optional_enum("model_origin", value_domain::MODEL_ORIGIN),
                    CodeQueryRowField::optional_enum("model_proof", value_domain::MODEL_PROOF),
                    CodeQueryRowField::optional_enum(
                        "model_completeness",
                        value_domain::MODEL_COMPLETENESS,
                    ),
                    CodeQueryRowField::optional("model_ambiguous", Scalar::Boolean),
                    CodeQueryRowField::optional("model_producer", Scalar::String),
                    CodeQueryRowField::optional("model_producer_version", Scalar::String),
                    CodeQueryRowField::optional("actual_index", Scalar::Integer),
                    CodeQueryRowField::optional("actual_name", Scalar::String),
                    CodeQueryRowField::optional("formal_index", Scalar::Integer),
                    CodeQueryRowField::optional("formal_name", Scalar::String),
                    CodeQueryRowField::optional_enum("binding_kind", value_domain::CALL_BINDING_KIND),
                    CodeQueryRowField::optional_enum(
                        "conversion",
                        brokk_bifrost_analysis::analyzer::usages::call_conversion::ConversionKind::LABELS,
                    ),
                    CodeQueryRowField::required_enum(
                        "conversion_status", &["proven", "unknown", "not_applicable"],
                    ),
                    CodeQueryRowField::optional_enum(
                        "conversion_reason",
                        brokk_bifrost_analysis::analyzer::usages::call_conversion::ConversionUnknown::LABELS,
                    ),
                    CodeQueryRowField::required_enum("mapping", value_domain::CALL_BINDING_MAPPING),
                    CodeQueryRowField::optional_enum("reason", value_domain::CALL_BINDING_REASON),
                    CodeQueryRowField::required_enum("coverage", value_domain::CALL_BINDING_COVERAGE),
                    CodeQueryRowField::required("actual_count", Scalar::Integer),
                    CodeQueryRowField::required("bound_count", Scalar::Integer),
                    CodeQueryRowField::required("terminal", Scalar::Boolean),
                    CodeQueryRowField::optional("site.value", Scalar::SiteValue).join_key(CodeQueryJoinKey::SiteValue),
        ],
    },
    CallEffect => "call_effect" {
        display_range: |value| Some(value.range),
        // An effect row is identified by its own content-scoped digest
        // over the site or procedure identity and the effect id, so it
        // carries no semantic-artifact identity candidate (#2437).
        identities: None,
        // Issue #2437. One row per (call site, dispatch arm, declared
        // effect), plus the mandatory terminal row that states a site whose
        // effects could not be established. `coverage` is the site's, so a
        // single row is enough to reject an absence claim.
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::required("site_id", Scalar::StableId),
                    CodeQueryRowField::required("site_ast_id", Scalar::StableId),
                    CodeQueryRowField::optional("target_id", Scalar::StableId).cross_file("the effect's callee"),
                    CodeQueryRowField::optional("callee_id", Scalar::DeclarationIdentity),
                    CodeQueryRowField::optional("callee_symbol", Scalar::String),
                    CodeQueryRowField::optional("effect_id", Scalar::String),
                    CodeQueryRowField::required_enum(
                        "classification",
                        value_domain::EFFECT_CLASSIFICATION
                    ),
                    CodeQueryRowField::optional_constrained_enum("timing", value_domain::EFFECT_TIMING_DOMAIN),
                    CodeQueryRowField::optional_constrained_enum(
                        "execution_timing",
                        value_domain::EXECUTION_TIMING_DOMAIN
                    ),
                    CodeQueryRowField::optional_enum("certainty", value_domain::EFFECT_CERTAINTY),
                    CodeQueryRowField::optional_enum("proof", value_domain::EFFECT_PROOF),
                    CodeQueryRowField::required_enum("derivation", value_domain::EFFECT_DERIVATION),
                    CodeQueryRowField::optional_enum("reason", value_domain::EFFECT_REASON),
                    CodeQueryRowField::required_enum("coverage", value_domain::EFFECT_COVERAGE),
                    CodeQueryRowField::optional("pack_id", Scalar::String),
                    CodeQueryRowField::optional("model_id", Scalar::String),
                    CodeQueryRowField::optional("summary_id", Scalar::String),
                    CodeQueryRowField::required("arm_count", Scalar::Integer),
                    CodeQueryRowField::required("modeled_arm_count", Scalar::Integer),
                    CodeQueryRowField::required("terminal", Scalar::Boolean),
        ],
    },
    CallResultContract => "call_result_contract" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::required("site_id", Scalar::StableId),
                    CodeQueryRowField::required("site_ast_id", Scalar::StableId),
                    CodeQueryRowField::optional("target_id", Scalar::StableId).cross_file("the contract's callee"),
                    CodeQueryRowField::optional("callee_id", Scalar::DeclarationIdentity),
                    CodeQueryRowField::optional("callee_symbol", Scalar::String),
                    CodeQueryRowField::optional("result_ordinal", Scalar::Integer),
                    CodeQueryRowField::optional("condition_result_ordinal", Scalar::Integer),
                    CodeQueryRowField::optional_enum(
                        "predicate",
                        value_domain::RESULT_CONTRACT_PREDICATE
                    ),
                    CodeQueryRowField::optional_enum(
                        "result_success_predicate",
                        value_domain::RESULT_CONTRACT_PREDICATE
                    ),
                    CodeQueryRowField::optional_enum("proof", value_domain::EFFECT_PROOF),
                    CodeQueryRowField::required_enum("coverage", value_domain::EFFECT_COVERAGE),
                    CodeQueryRowField::optional_enum("reason", value_domain::EFFECT_REASON),
                    CodeQueryRowField::optional("pack_id", Scalar::String),
                    CodeQueryRowField::optional("model_id", Scalar::String),
                    CodeQueryRowField::optional("summary_id", Scalar::String),
                    CodeQueryRowField::required("arm_count", Scalar::Integer),
                    CodeQueryRowField::required("modeled_arm_count", Scalar::Integer),
                    CodeQueryRowField::required("terminal", Scalar::Boolean),
                    CodeQueryRowField::optional("result_use_count", Scalar::Integer),
                    CodeQueryRowField::optional(
                        "unguarded_result_use_count",
                        Scalar::Integer
                    ),
                    CodeQueryRowField::optional_constrained_enum(
                        "use_validation",
                        value_domain::RESULT_USE_VALIDATION_DOMAIN
                    ),
                    CodeQueryRowField::optional_enum(
                        "use_validation_coverage",
                        value_domain::EFFECT_COVERAGE
                    ),
                    CodeQueryRowField::required("success_guard_count", Scalar::Integer),
                    CodeQueryRowField::required("fresh_allocation", Scalar::Boolean),
                    CodeQueryRowField::required("member_contract_count", Scalar::Integer),
        ],
    },
    CallResultObligation => "call_result_obligation" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
            CodeQueryRowField::required("id", Scalar::StableId),
            CodeQueryRowField::required("site_id", Scalar::StableId),
            CodeQueryRowField::required("site_ast_id", Scalar::StableId),
            CodeQueryRowField::optional("result_ordinal", Scalar::Integer),
            CodeQueryRowField::optional_enum("obligation_kind", value_domain::RESULT_OBLIGATION_KIND),
            CodeQueryRowField::optional_enum("failure_predicate", value_domain::RESULT_CONTRACT_PREDICATE),
            CodeQueryRowField::optional_enum("provenance", value_domain::RESULT_OBLIGATION_PROVENANCE),
            CodeQueryRowField::optional_enum("obligation_basis", value_domain::RESULT_OBLIGATION_BASIS),
            CodeQueryRowField::required_constrained_enum("result_use", value_domain::RESULT_OBLIGATION_USE_DOMAIN),
            CodeQueryRowField::optional_enum(
                "result_use_detail",
                value_domain::RESULT_OBLIGATION_RESULT_USE_DETAIL,
            ),
            CodeQueryRowField::required_enum("coverage", value_domain::EFFECT_COVERAGE),
            CodeQueryRowField::optional_enum("reason", value_domain::RESULT_OBLIGATION_REASON),
            CodeQueryRowField::optional("pack_id", Scalar::String),
            CodeQueryRowField::optional("model_id", Scalar::String),
            CodeQueryRowField::optional("summary_id", Scalar::String),
            CodeQueryRowField::required("arm_count", Scalar::Integer),
            CodeQueryRowField::required("modeled_arm_count", Scalar::Integer),
            CodeQueryRowField::required("terminal", Scalar::Boolean),
        ],
    },
    ResultSubjectUse => "result_subject_use" {
        display_range: |value| value.receiver_range,
        identities: None,
        fields: [
            CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
            CodeQueryRowField::optional("origin_id", Scalar::StableId).path_scoped(),
            CodeQueryRowField::optional("subject_id", Scalar::StableId).path_scoped(),
            CodeQueryRowField::optional("artifact_id", Scalar::StableId).path_scoped(),
            CodeQueryRowField::optional("procedure_id", Scalar::StableId).path_scoped(),
            CodeQueryRowField::optional("receiver_call_id", Scalar::StableId).path_scoped(),
            CodeQueryRowField::optional("receiver_site_id", Scalar::StableId),
            CodeQueryRowField::optional("receiver_site_ast_id", Scalar::StableId),
            CodeQueryRowField::optional("receiver_point_id", Scalar::StableId).path_scoped(),
            CodeQueryRowField::required("path", Scalar::String),
            CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
            CodeQueryRowField::required_enum("proof", value_domain::EVIDENCE_PROOF),
            CodeQueryRowField::required_enum("completeness", value_domain::EVIDENCE_COMPLETENESS),
            CodeQueryRowField::required_enum("outcome", value_domain::RESULT_SUBJECT_OUTCOME),
            CodeQueryRowField::optional_open_enum("reason", "normal-result subject outcome reasons"),
        ],
    },
    ResultContractUse => "result_contract_use" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("acquisition_id", Scalar::StableId).cross_file("the acquisition, which may be in another procedure's file"),
                    CodeQueryRowField::required("acquisition_site_id", Scalar::StableId).cross_file("the acquisition, which may be in another procedure's file"),
                    CodeQueryRowField::required("acquisition_site_ast_id", Scalar::StableId).cross_file("the acquisition, which may be in another procedure's file"),
                    CodeQueryRowField::required("operation_point_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::optional("operation_site_id", Scalar::StableId),
                    CodeQueryRowField::optional("operation_site_ast_id", Scalar::StableId),
                    CodeQueryRowField::optional("ast_id", Scalar::StableId),
                    CodeQueryRowField::required("result_ordinal", Scalar::Integer),
                    CodeQueryRowField::optional("condition_result_ordinal", Scalar::Integer),
                    CodeQueryRowField::optional_enum(
                        "acquisition_predicate",
                        value_domain::RESULT_CONTRACT_PREDICATE
                    ),
                    CodeQueryRowField::optional_enum(
                        "result_success_predicate",
                        value_domain::RESULT_CONTRACT_PREDICATE
                    ),
                    CodeQueryRowField::optional_enum(
                        "required_predicate",
                        value_domain::RESULT_CONTRACT_PREDICATE
                    ),
                    CodeQueryRowField::required_enum(
                        "use_kind",
                        value_domain::RESULT_CONTRACT_USE_KIND
                    ),
                    CodeQueryRowField::required_enum(
                        "timing",
                        value_domain::RESULT_CONTRACT_USE_TIMING
                    ),
                    CodeQueryRowField::required_constrained_enum(
                        "applicability",
                        value_domain::OPERATION_APPLICABILITY_DOMAIN
                    ),
                    CodeQueryRowField::required_constrained_enum(
                        "guard",
                        value_domain::RESULT_USE_GUARD_DOMAIN
                    ),
                    CodeQueryRowField::required_enum("coverage", value_domain::EFFECT_COVERAGE),
                    CodeQueryRowField::optional("member", Scalar::String),
                    CodeQueryRowField::optional("parameter_count", Scalar::Integer),
                    CodeQueryRowField::optional("parameter_ordinal", Scalar::Integer),
                    CodeQueryRowField::optional("pack_id", Scalar::String),
                    CodeQueryRowField::optional("model_id", Scalar::String),
                    CodeQueryRowField::optional("summary_id", Scalar::String),
        ],
    },
    ResultContractFailureUse => "result_contract_failure_use" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).row_file_path_scoped(),
                    // Wording copied from ResultContractUse.acquisition_id. All current
                    // producers are same-file (asserted in result_contract_failure_use_expansion);
                    // id folds consumer_point_id, a program_point_wire_id of that procedure.
                    CodeQueryRowField::required("acquisition_id", Scalar::StableId).cross_file("the acquisition, which may be in another procedure's file"),
                    CodeQueryRowField::required("acquisition_site_id", Scalar::StableId).cross_file("the acquisition, which may be in another procedure's file"),
                    CodeQueryRowField::required("acquisition_site_ast_id", Scalar::StableId).cross_file("the acquisition, which may be in another procedure's file"),
                    CodeQueryRowField::required("procedure_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("condition_result_ordinal", Scalar::Integer),
                    CodeQueryRowField::optional("condition_value_id", Scalar::Integer),
                    CodeQueryRowField::optional("failure_edge_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("consumer_point_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::optional("consumer_call_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::optional("consumer_site_id", Scalar::StableId),
                    CodeQueryRowField::optional("consumer_site_ast_id", Scalar::StableId),
                    CodeQueryRowField::optional("ast_id", Scalar::StableId),
                    CodeQueryRowField::required("operand_value_id", Scalar::Integer),
                    CodeQueryRowField::optional("binding_value_id", Scalar::Integer),
                    CodeQueryRowField::optional("establishment_point_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::optional("establishment_value_id", Scalar::Integer),
                    CodeQueryRowField::required_enum(
                        "failure_provenance",
                        value_domain::FAILURE_USE_PROVENANCE
                    ),
                    CodeQueryRowField::required_enum(
                        "consumer",
                        value_domain::FAILURE_USE_CONSUMER
                    ),
                    CodeQueryRowField::optional("argument_ordinal", Scalar::Integer),
                    CodeQueryRowField::required_enum("proof", value_domain::EFFECT_PROOF),
                    CodeQueryRowField::required_enum("coverage", value_domain::EFFECT_COVERAGE),
                    CodeQueryRowField::optional("pack_id", Scalar::String),
                    CodeQueryRowField::optional("model_id", Scalar::String),
                    CodeQueryRowField::optional("summary_id", Scalar::String),
        ],
    },
    NilnessOperation => "nilness_operation" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).row_file_path_scoped(),
                    CodeQueryRowField::required("procedure_id", Scalar::StableId).row_file_path_scoped(),
                    CodeQueryRowField::required("operation_point_id", Scalar::StableId).row_file_path_scoped(),
                    CodeQueryRowField::required("subject_value_id", Scalar::Integer),
                    CodeQueryRowField::optional("ast_id", Scalar::StableId),
                    CodeQueryRowField::required_enum(
                        "use_kind",
                        value_domain::RESULT_CONTRACT_USE_KIND
                    ),
                    CodeQueryRowField::required_constrained_enum("fact", value_domain::NILNESS_FACT_DOMAIN),
                    CodeQueryRowField::required_enum("origin", value_domain::NILNESS_ORIGIN),
                    CodeQueryRowField::required_enum("proof", value_domain::NILNESS_PROOF),
                    CodeQueryRowField::required_enum("certainty", value_domain::EFFECT_CERTAINTY),
                    CodeQueryRowField::required_enum("coverage", value_domain::EFFECT_COVERAGE),
                    CodeQueryRowField::optional_enum("reason", value_domain::NILNESS_REASON),
        ],
    },
    SwitchCoverage => "switch_coverage" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("procedure_id", Scalar::StableId).row_file_path_scoped(),
                    CodeQueryRowField::required("switch_fact_id", Scalar::Integer),
                    CodeQueryRowField::optional("ast_id", Scalar::StableId),
                    CodeQueryRowField::required_enum("kind", value_domain::SWITCH_KIND),
                    CodeQueryRowField::optional("selector_value_id", Scalar::Integer),
                    CodeQueryRowField::required_constrained_enum(
                        "selector_domain",
                        value_domain::SWITCH_SELECTOR_DOMAIN_DOMAIN
                    ),
                    CodeQueryRowField::required("case_count", Scalar::Integer),
                    CodeQueryRowField::required("has_true_case", Scalar::Boolean),
                    CodeQueryRowField::required("has_false_case", Scalar::Boolean),
                    CodeQueryRowField::required("default_present", Scalar::Boolean),
                    CodeQueryRowField::required_constrained_enum("verdict", value_domain::SWITCH_VERDICT_DOMAIN),
                    CodeQueryRowField::required_enum("proof", value_domain::SWITCH_PROOF),
                    CodeQueryRowField::optional_enum("reason", value_domain::SWITCH_REASON),
        ],
    },
    AssignmentRelation => "assignment_relation" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).row_file_path_scoped(),
                    CodeQueryRowField::required("procedure_id", Scalar::StableId).row_file_path_scoped(),
                    CodeQueryRowField::optional("assignment_point_id", Scalar::StableId).row_file_path_scoped(),
                    CodeQueryRowField::optional("target_value_id", Scalar::Integer),
                    CodeQueryRowField::optional("rhs_value_id", Scalar::Integer),
                    CodeQueryRowField::optional("ast_id", Scalar::StableId),
                    CodeQueryRowField::optional("name", Scalar::String),
                    CodeQueryRowField::optional_enum("name_reason", value_domain::BINDING_NAME_UNKNOWN_REASON),
                    CodeQueryRowField::required_enum("relation_kind", value_domain::ASSIGNMENT_RELATION_KIND),
                    CodeQueryRowField::required_constrained_enum("storage_kind", value_domain::ASSIGNMENT_STORAGE_KIND_DOMAIN),
                    CodeQueryRowField::required_constrained_enum("verdict", value_domain::ASSIGNMENT_VERDICT_DOMAIN),
                    CodeQueryRowField::required_enum("proof", value_domain::ASSIGNMENT_PROOF),
                    CodeQueryRowField::required_enum("coverage", value_domain::EFFECT_COVERAGE),
                    CodeQueryRowField::optional("reason", Scalar::String),
                    CodeQueryRowField::required("reason_codes", Scalar::StringList),
        ],
    },
    DetachedTaskTransfer => "detached_task_transfer" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("procedure_id", Scalar::StableId).row_file_path_scoped(),
                    CodeQueryRowField::required("call_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("call_point_id", Scalar::StableId).row_file_path_scoped(),
                    CodeQueryRowField::optional("ast_id", Scalar::StableId),
                    CodeQueryRowField::required_enum(
                        "role",
                        value_domain::DETACHED_TRANSFER_ROLE
                    ),
                    CodeQueryRowField::optional("ordinal", Scalar::Integer),
                    CodeQueryRowField::required("value_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::optional("object_id", Scalar::String),
                    CodeQueryRowField::optional_constrained_enum(
                        "object_cardinality",
                        value_domain::OBJECT_CARDINALITY_DOMAIN
                    ),
                    CodeQueryRowField::required_enum(
                        "timing",
                        value_domain::DETACHED_TRANSFER_TIMING
                    ),
                    CodeQueryRowField::required_enum(
                        "proof",
                        value_domain::DETACHED_TRANSFER_PROOF
                    ),
                    CodeQueryRowField::required_enum(
                        "coverage",
                        value_domain::DETACHED_TRANSFER_COVERAGE
                    ),
                    CodeQueryRowField::optional_enum(
                        "reason",
                        value_domain::DETACHED_TRANSFER_REASON
                    ),
        ],
    },
    ProcedureEffect => "procedure_effect" {
        display_range: |value| Some(value.range),
        identities: None,
        // Issue #2437. One row per (procedure, effect id), plus the
        // mandatory terminal row. The witness columns are a bounded,
        // deterministic chain of `call_shape` site identities, so a policy
        // reaches the exact direct effect by joining ids.
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("procedure_id", Scalar::DeclarationIdentity),
                    CodeQueryRowField::required("site_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("procedure_name", Scalar::String),
                    CodeQueryRowField::optional("effect_id", Scalar::String),
                    CodeQueryRowField::optional_enum(
                        "classification",
                        value_domain::EFFECT_CLASSIFICATION
                    ),
                    CodeQueryRowField::optional_enum("certainty", value_domain::EFFECT_CERTAINTY),
                    CodeQueryRowField::optional_constrained_enum("timing", value_domain::EFFECT_TIMING_DOMAIN),
                    CodeQueryRowField::optional_constrained_enum(
                        "execution_timing",
                        value_domain::EXECUTION_TIMING_DOMAIN
                    ),
                    CodeQueryRowField::optional("depth", Scalar::Integer),
                    CodeQueryRowField::required_enum("derivation", value_domain::EFFECT_DERIVATION),
                    CodeQueryRowField::optional_enum("reason", value_domain::EFFECT_REASON),
                    CodeQueryRowField::required_enum("coverage", value_domain::EFFECT_COVERAGE),
                    CodeQueryRowField::required("witness_available", Scalar::Boolean),
                    CodeQueryRowField::required("witness_steps", Scalar::Integer),
                    CodeQueryRowField::optional("witness_site_id", Scalar::StableId).cross_file("a later hop of the effect witness, possibly in another file"),
                    CodeQueryRowField::optional("witness_effect_site_id", Scalar::StableId).cross_file("a later hop of the effect witness, possibly in another file"),
                    CodeQueryRowField::optional("witness_chain", Scalar::String),
                    CodeQueryRowField::required("witness_truncated", Scalar::Boolean),
                    CodeQueryRowField::optional("pack_id", Scalar::String),
                    CodeQueryRowField::optional("model_id", Scalar::String),
                    CodeQueryRowField::optional("summary_id", Scalar::String),
                    CodeQueryRowField::required("terminal", Scalar::Boolean),
        ],
    },
    CallableSignature => "callable_signature" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::optional("declaration_id", Scalar::DeclarationIdentity),
                    CodeQueryRowField::required("site_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("ordinal", Scalar::Integer),
                    CodeQueryRowField::required_enum("coverage", value_domain::SIGNATURE_COVERAGE),
                    CodeQueryRowField::required_enum("role", value_domain::DECLARATION_ROLE),
                    CodeQueryRowField::optional("first_parameter", Scalar::String),
                    CodeQueryRowField::optional("required_arity", Scalar::Integer),
                    CodeQueryRowField::optional("total_arity", Scalar::Integer),
                    CodeQueryRowField::required("repeated", Scalar::Boolean),
                    CodeQueryRowField::required("generic_arity", Scalar::Integer),
                    CodeQueryRowField::optional_enum(
                        "receiver_contract",
                        value_domain::RECEIVER_CONTRACT
                    ),
                    CodeQueryRowField::optional_constrained_enum(
                        "python_method_kind",
                        value_domain::PYTHON_METHOD_KIND_DOMAIN
                    ),
                    CodeQueryRowField::optional("python_owner_is_metaclass", Scalar::Boolean),
                    CodeQueryRowField::optional("python_owner_is_zope_interface", Scalar::Boolean),
                    CodeQueryRowField::optional("python_used_in_class_body", Scalar::Boolean),
                    CodeQueryRowField::optional("python_no_args_with_decorator", Scalar::Boolean),
                    CodeQueryRowField::optional("return_type", Scalar::String),
                    CodeQueryRowField::required("declaration_only", Scalar::Boolean),
                    CodeQueryRowField::required("parameter_count", Scalar::Integer),
                    CodeQueryRowField::optional_constrained_enum(
                        "special_method_status",
                        value_domain::PYTHON_SPECIAL_METHOD_STATUS_DOMAIN
                    ),
        ],
    },
    LiteralOccurrence => "literal_occurrence" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::required("scope_id", Scalar::StableId),
                    CodeQueryRowField::required_enum(
                        "scope_kind",
                        value_domain::LITERAL_OCCURRENCE_SCOPE_KIND
                    ),
                    CodeQueryRowField::required("path", Scalar::String),
                    CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
                    CodeQueryRowField::required_enum(
                        "kind",
                        value_domain::LITERAL_OCCURRENCE_KIND
                    ),
                    CodeQueryRowField::optional("identity", Scalar::String),
                    CodeQueryRowField::required_enum(
                        "coverage",
                        value_domain::LITERAL_OCCURRENCE_COVERAGE
                    ),
                    CodeQueryRowField::required("trivial", Scalar::Boolean),
                    CodeQueryRowField::optional("parent_call_id", Scalar::StableId),
                    CodeQueryRowField::optional("argument_index", Scalar::Integer),
        ],
    },
    CallableMetrics => "callable_metrics" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::optional("callable_id", Scalar::DeclarationIdentity),
                    CodeQueryRowField::required("site_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("path", Scalar::String),
                    CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
                    CodeQueryRowField::required_enum("coverage", value_domain::CALLABLE_METRICS_COVERAGE),
                    CodeQueryRowField::optional("max_nesting", Scalar::Integer),
                    CodeQueryRowField::optional("cognitive_complexity", Scalar::Integer),
                    CodeQueryRowField::optional("owned_body_span_lines", Scalar::Integer),
        ],
    },
    SignatureParameter => "signature_parameter" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("signature_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("parameter_index", Scalar::Integer),
                    CodeQueryRowField::required("label", Scalar::String),
                    CodeQueryRowField::optional("declared_type", Scalar::String),
                    CodeQueryRowField::optional("optional", Scalar::Boolean),
                    CodeQueryRowField::optional("repeated", Scalar::Boolean),
        ],
    },
    DecoratedParameter => "decorated_parameter" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::required("parameter_id", Scalar::StableId),
                    CodeQueryRowField::optional("decorator_id", Scalar::StableId),
                    CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
                    CodeQueryRowField::optional("owner_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::optional("procedure_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::optional("value_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::optional("parameter_ordinal", Scalar::Integer),
                    CodeQueryRowField::optional("port_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("decorator_name", Scalar::String),
                    CodeQueryRowField::optional("annotation_type_id", Scalar::StableId).cross_file("the annotation's type"),
                    CodeQueryRowField::optional("annotation_type_name", Scalar::String),
                    CodeQueryRowField::optional_enum(
                        "annotation_route",
                        brokk_bifrost_analysis::analyzer::i_analyzer::JavaAnnotationTypeRoute::LABELS
                    ),
                    CodeQueryRowField::optional("local_name", Scalar::String),
                    CodeQueryRowField::optional("imported_name", Scalar::String),
                    CodeQueryRowField::optional("module", Scalar::String),
                    CodeQueryRowField::required_enum(
                        "binding_status",
                        value_domain::DECORATOR_BINDING_STATUS
                    ),
                    CodeQueryRowField::required_enum(
                        "boundary",
                        value_domain::DECORATOR_BOUNDARY
                    ),
                    CodeQueryRowField::required_enum(
                        "completion",
                        value_domain::DECORATOR_COMPLETION
                    ),
                    CodeQueryRowField::required_enum(
                        "coverage",
                        value_domain::DECORATOR_COVERAGE
                    ),
                    CodeQueryRowField::optional("reason", Scalar::String),
                    CodeQueryRowField::required("terminal", Scalar::Boolean),
        ],
    },
    CallableApplicability => "callable_applicability" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::required("site_ast_id", Scalar::StableId),
                    CodeQueryRowField::required("ordinal", Scalar::Integer),
                    CodeQueryRowField::required_constrained_enum("verdict", value_domain::APPLICABILITY_VERDICT_DOMAIN),
                    CodeQueryRowField::optional_enum("reason", value_domain::CALLABLE_REJECTION_REASON),
                    CodeQueryRowField::optional_enum("phase", value_domain::INVOCATION_PHASE),
                    CodeQueryRowField::optional("failing_argument", Scalar::Integer),
                    CodeQueryRowField::optional_enum(
                        "failing_conversion",
                        value_domain::ARGUMENT_CONVERSION
                    ),
                    CodeQueryRowField::optional_enum("tier", value_domain::PRECEDENCE_TIER),
                    CodeQueryRowField::required("selected", Scalar::Boolean),
                    // The candidate declaration's identity, so an applicability row
                    // joins to the `callable_signature` row of the very callable it
                    // judged. Absent when the resolver weighed something that is not
                    // an indexed declaration (a lexical binder, an import route, an
                    // external target), exactly as the `candidates` domain reports.
                    CodeQueryRowField::optional("candidate_id", Scalar::DeclarationIdentity),
        ],
    },
    OverloadSelection => "overload_selection" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::required("site_ast_id", Scalar::StableId),
                    CodeQueryRowField::required_enum("resolution", value_domain::SELECTION_RESOLUTION),
                    CodeQueryRowField::required("supported", Scalar::Boolean),
                    CodeQueryRowField::required("considered_count", Scalar::Integer),
                    CodeQueryRowField::required("applicable_count", Scalar::Integer),
                    CodeQueryRowField::required("inapplicable_count", Scalar::Integer),
                    CodeQueryRowField::required("unknown_count", Scalar::Integer),
        ],
    },
    ReceiverEvidence => "receiver_evidence" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::required("site_id", Scalar::StableId),
                    CodeQueryRowField::optional("site_ast_id", Scalar::StableId),
                    CodeQueryRowField::optional("parent_evidence_id", Scalar::StableId),
                    CodeQueryRowField::required("ordinal", Scalar::Integer),
                    CodeQueryRowField::required("chain_hop", Scalar::Integer),
                    CodeQueryRowField::required_enum(
                        "evidence_kind",
                        value_domain::RECEIVER_EVIDENCE_KIND
                    ),
                    CodeQueryRowField::optional("declaration_id", Scalar::DeclarationIdentity),
                    CodeQueryRowField::optional("model_id", Scalar::String),
                    CodeQueryRowField::optional("pack_id", Scalar::String),
                    CodeQueryRowField::optional("factory_id", Scalar::DeclarationIdentity),
                    CodeQueryRowField::required_enum("proof", value_domain::RECEIVER_EVIDENCE_PROOF),
                    CodeQueryRowField::required_enum("completeness", value_domain::RECEIVER_COVERAGE),
        ],
    },
    PointsToCandidate => "points_to_candidate" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::required("site_id", Scalar::StableId),
                    CodeQueryRowField::optional("program_point_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("candidate_index", Scalar::Integer),
                    CodeQueryRowField::optional("object_id", Scalar::String),
                    CodeQueryRowField::optional_constrained_enum(
                        "object_cardinality",
                        value_domain::OBJECT_CARDINALITY_DOMAIN
                    ),
                    CodeQueryRowField::required_enum("proof", value_domain::EVIDENCE_PROOF),
                    CodeQueryRowField::required_enum(
                        "completeness",
                        value_domain::EVIDENCE_COMPLETENESS
                    ),
                    CodeQueryRowField::required_enum("coverage", value_domain::CANDIDATE_COVERAGE),
        ],
    },
    MemberSelection => "member_selection" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::required("site_ast_id", Scalar::StableId),
                    CodeQueryRowField::required("member", Scalar::String),
                    CodeQueryRowField::required_enum("role", value_domain::OCCURRENCE_ROLE),
                    CodeQueryRowField::required_enum("outcome", value_domain::MEMBER_SELECTION_OUTCOME),
                    CodeQueryRowField::required("selected_count", Scalar::Integer),
                    CodeQueryRowField::required("candidate_count", Scalar::Integer),
                    CodeQueryRowField::required_enum(
                        "trace_completeness",
                        value_domain::MEMBER_SELECTION_TRACE_COMPLETENESS
                    ),
                    CodeQueryRowField::required_enum(
                        "coverage",
                        value_domain::MEMBER_SELECTION_COVERAGE
                    ),
        ],
    },
    DispatchOutcome => "dispatch_outcome" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::required("site_id", Scalar::StableId),
                    CodeQueryRowField::optional("site_ast_id", Scalar::StableId),
                    CodeQueryRowField::required_enum("outcome", value_domain::DISPATCH_OUTCOME),
                    CodeQueryRowField::required_enum("coverage", value_domain::CANDIDATE_COVERAGE),
                    CodeQueryRowField::required("call_site_count", Scalar::Integer),
                    CodeQueryRowField::required("target_count", Scalar::Integer),
                    CodeQueryRowField::required("targets_truncated", Scalar::Boolean),
                    CodeQueryRowField::optional_enum(
                        "semantic_unsupported",
                        value_domain::SEMANTIC_CAPABILITY
                    ),
                    CodeQueryRowField::optional_enum(
                        "exceeded_limit",
                        value_domain::SEMANTIC_BUDGET_LANE
                    ),
        ],
    },
    DispatchTarget => "dispatch_target" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::required("site_id", Scalar::StableId),
                    CodeQueryRowField::required("root_id", Scalar::StableId),
                    CodeQueryRowField::optional("site_ast_id", Scalar::StableId),
                    CodeQueryRowField::required("ordinal", Scalar::Integer),
                    CodeQueryRowField::optional("target_count", Scalar::Integer),
                    CodeQueryRowField::required("target_id", Scalar::StableId).cross_file("the dispatch target declaration"),
                    CodeQueryRowField::optional("target_fq_name", Scalar::String),
                    CodeQueryRowField::optional("target_declaration_id", Scalar::DeclarationIdentity),
                    CodeQueryRowField::required_enum("proof", value_domain::EVIDENCE_PROOF),
                    CodeQueryRowField::required_enum(
                        "completeness",
                        value_domain::EVIDENCE_COMPLETENESS
                    ),
                    CodeQueryRowField::required_enum("coverage", value_domain::CANDIDATE_COVERAGE),
                    CodeQueryRowField::required_enum("dispatch", value_domain::DISPATCH_ARM),
                    CodeQueryRowField::optional_enum(
                        "boundary_kind",
                        value_domain::DISPATCH_BOUNDARY_KIND
                    ),
                    CodeQueryRowField::optional_enum(
                        "boundary_reason",
                        value_domain::DISPATCH_BOUNDARY_REASON
                    ),
        ],
    },
    MemberFamily => "member_family" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).cross_file("a member family keyed by canonical member identity across files"),
                    CodeQueryRowField::required("member_id", Scalar::StableId).cross_file("a member family keyed by canonical member identity across files"),
                    CodeQueryRowField::required_enum("outcome", value_domain::MEMBER_FAMILY_OUTCOME),
                    CodeQueryRowField::optional_enum("reason", value_domain::MEMBER_FAMILY_REASON),
                    CodeQueryRowField::required("unread_ancestors", Scalar::StringList),
                    CodeQueryRowField::required_enum("ancestor_coverage", value_domain::MEMBER_FAMILY_COVERAGE),
                    CodeQueryRowField::optional_enum("ancestor_reason", value_domain::MEMBER_FAMILY_REASON),
                    CodeQueryRowField::required_enum("descendant_coverage", value_domain::MEMBER_FAMILY_COVERAGE),
                    CodeQueryRowField::optional_enum("descendant_reason", value_domain::MEMBER_FAMILY_REASON),
                    CodeQueryRowField::required_enum(
                        "capability",
                        value_domain::MEMBER_FAMILY_CAPABILITY
                    ),
                    CodeQueryRowField::required_enum("coverage", value_domain::MEMBER_FAMILY_COVERAGE),
                    CodeQueryRowField::optional("family_id", Scalar::StableId).cross_file("a member family keyed by canonical member identity across files"),
                    CodeQueryRowField::required("overrides_count", Scalar::Integer),
                    CodeQueryRowField::required("implements_count", Scalar::Integer),
                    CodeQueryRowField::required("overridden_by_count", Scalar::Integer),
                    CodeQueryRowField::required("implemented_by_count", Scalar::Integer),
                    CodeQueryRowField::required("edge_count", Scalar::Integer),
                    CodeQueryRowField::required("root_count", Scalar::Integer),
                    CodeQueryRowField::optional("member_declaration_id", Scalar::DeclarationIdentity),
        ],
    },
    MemberFamilyEdge => "member_family_edge" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).cross_file("a member family keyed by canonical member identity across files"),
                    CodeQueryRowField::required("member_id", Scalar::StableId).cross_file("a member family keyed by canonical member identity across files"),
                    CodeQueryRowField::required("ordinal", Scalar::Integer),
                    CodeQueryRowField::required("target_id", Scalar::StableId).cross_file("a member family keyed by canonical member identity across files"),
                    CodeQueryRowField::required_enum("relation", value_domain::MEMBER_FAMILY_RELATION),
                    CodeQueryRowField::optional("family_id", Scalar::StableId).cross_file("a member family keyed by canonical member identity across files"),
                    CodeQueryRowField::required("hierarchy_depth", Scalar::Integer),
                    CodeQueryRowField::required_enum("proof", value_domain::MEMBER_FAMILY_EDGE_PROOF),
                    CodeQueryRowField::required_enum(
                        "completeness",
                        value_domain::MEMBER_FAMILY_EDGE_COMPLETENESS
                    ),
                    CodeQueryRowField::required_enum("coverage", value_domain::MEMBER_FAMILY_COVERAGE),
                    CodeQueryRowField::optional("target_declaration_id", Scalar::DeclarationIdentity),
        ],
    },
    PythonHierarchyFact => "python_hierarchy_fact" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).cross_file("a hierarchy fact keyed by declaration identities across files"),
                    CodeQueryRowField::required("root_id", Scalar::StableId).cross_file("a hierarchy fact keyed by declaration identities across files"),
                    CodeQueryRowField::required_enum("fact_kind", value_domain::PYTHON_HIERARCHY_FACT_KIND),
                    CodeQueryRowField::required_enum("outcome", value_domain::PYTHON_HIERARCHY_OUTCOME),
                    CodeQueryRowField::optional_enum("reason", value_domain::PYTHON_HIERARCHY_REASON),
                    CodeQueryRowField::required_enum("coverage", value_domain::PYTHON_HIERARCHY_COVERAGE),
                    CodeQueryRowField::optional("ordinal", Scalar::Integer),
                    CodeQueryRowField::optional("base_spelling", Scalar::String),
                    CodeQueryRowField::optional_enum("base_resolution", value_domain::PYTHON_BASE_RESOLUTION),
                    CodeQueryRowField::optional("root_declaration_id", Scalar::StableId).cross_file("a hierarchy fact keyed by declaration identities across files"),
                    CodeQueryRowField::optional("declaration_id", Scalar::StableId).cross_file("a hierarchy fact keyed by declaration identities across files"),
                    CodeQueryRowField::optional("owner_id", Scalar::StableId).cross_file("a hierarchy fact keyed by declaration identities across files"),
                    CodeQueryRowField::optional("target_id", Scalar::StableId).cross_file("a hierarchy fact keyed by declaration identities across files"),
                    CodeQueryRowField::optional("target_owner_id", Scalar::StableId).cross_file("a hierarchy fact keyed by declaration identities across files"),
                    CodeQueryRowField::optional("member_name", Scalar::String),
                    CodeQueryRowField::optional("mro_rank", Scalar::Integer),
                    CodeQueryRowField::optional("target_non_trivial", Scalar::Boolean),
                    CodeQueryRowField::optional("target_reads_self", Scalar::Boolean),
                    CodeQueryRowField::optional("base_branch_definition_count", Scalar::Integer),
                    CodeQueryRowField::optional("has_strict_ordering", Scalar::Boolean),
                    CodeQueryRowField::optional("has_non_strict_ordering", Scalar::Boolean),
                    CodeQueryRowField::optional("total_ordering_decorator", Scalar::Boolean),
                    CodeQueryRowField::optional("inherited_ne_present", Scalar::Boolean),
                    CodeQueryRowField::optional("inherited_ne_delegates", Scalar::Boolean),
        ],
    },
    Occurrence => "occurrence" {
        display_range: |value| Some(value.range),
        // An occurrence's identity is its own content-scoped digest,
        // carried in the typed key rather than in a semantic-artifact
        // identity candidate. The three lexical-environment domains
        // are identified the same way, for the same reason.
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::required("ast_id", Scalar::StableId),
                    CodeQueryRowField::required_enum("class", value_domain::OCCURRENCE_CLASS),
                    CodeQueryRowField::required_enum("role", value_domain::OCCURRENCE_ROLE),
                    CodeQueryRowField::required_enum("namespace", value_domain::NAMESPACE),
                    CodeQueryRowField::required_enum(
                        "target_kind",
                        value_domain::OCCURRENCE_TARGET_KIND
                    ),
                    CodeQueryRowField::optional("target_id", Scalar::DeclarationIdentity),
                    CodeQueryRowField::optional("target_fq_name", Scalar::String),
                    // Absent when the query ran with identity-only occurrence
                    // derivation: a row whose targets were never derived has no
                    // target count, and the registry must not promise one. The
                    // always-on projection check found this registration lying
                    // (issue #2498).
                    CodeQueryRowField::optional("target_count", Scalar::Integer),
        ],
    },
    LexicalScope => "lexical_scope" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::optional("ast_id", Scalar::StableId),
                    CodeQueryRowField::required("index", Scalar::Integer),
                    CodeQueryRowField::optional_enum("kind", value_domain::STRUCTURAL_KIND),
                    CodeQueryRowField::optional("parent_index", Scalar::Integer),
        ],
    },
    Binding => "binding" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::optional("ast_id", Scalar::StableId),
                    CodeQueryRowField::optional("reached_from_ast_id", Scalar::StableId),
                    CodeQueryRowField::required("name", Scalar::String),
                    CodeQueryRowField::optional("immediate_parent_kind", Scalar::String),
                    CodeQueryRowField::required("whole_let_initializer", Scalar::Boolean),
                    CodeQueryRowField::required("whole_match_arm_identifier", Scalar::Boolean),
                    CodeQueryRowField::required_enum("kind", value_domain::BINDING_KIND),
                    CodeQueryRowField::required_enum("hoisting", value_domain::HOISTING_CLASS),
                    CodeQueryRowField::required_enum("namespace", value_domain::NAMESPACE),
                    CodeQueryRowField::required("declaring_scope_index", Scalar::Integer),
                    CodeQueryRowField::required_constrained_enum("visibility", value_domain::DECLARED_VISIBILITY_DOMAIN),
                    CodeQueryRowField::required("shadowed", Scalar::Boolean),
        ],
    },
    ResolutionCandidate => "resolution_candidate" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::required("ast_id", Scalar::StableId),
                    CodeQueryRowField::required("ordinal", Scalar::Integer),
                    CodeQueryRowField::optional_enum("tier", value_domain::PRECEDENCE_TIER),
                    CodeQueryRowField::required_enum("outcome", value_domain::CANDIDATE_OUTCOME),
                    CodeQueryRowField::optional_enum(
                        "rejection_reason",
                        value_domain::REJECTION_REASON
                    ),
                    CodeQueryRowField::required_enum("boundary", value_domain::BOUNDARY_STATUS),
                    CodeQueryRowField::required_constrained_enum("visibility", value_domain::DECLARED_VISIBILITY_DOMAIN),
                    CodeQueryRowField::required_enum(
                        "trace_completeness",
                        value_domain::TRACE_COMPLETENESS
                    ),
                    CodeQueryRowField::required_enum("candidate_kind", value_domain::CANDIDATE_KIND),
                    CodeQueryRowField::optional("candidate_id", Scalar::DeclarationIdentity),
                    CodeQueryRowField::optional("canonical_member_id", Scalar::StableId).cross_file("the canonical member a candidate resolves to"),
                    CodeQueryRowField::optional("owner_id", Scalar::DeclarationIdentity),
                    CodeQueryRowField::optional("hierarchy_depth", Scalar::Integer),
                    CodeQueryRowField::optional_enum(
                        "dispatch_tier",
                        value_domain::MEMBER_DISPATCH_TIER
                    ),
                    CodeQueryRowField::optional_constrained_enum(
                        "applicability",
                        value_domain::APPLICABILITY_VERDICT_DOMAIN
                    ),
        ],
    },
    CandidateHop => "candidate_hop" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::required("candidate_id", Scalar::StableId),
                    CodeQueryRowField::required("ast_id", Scalar::StableId),
                    CodeQueryRowField::required("hop", Scalar::Integer),
                    CodeQueryRowField::required_enum("relation", value_domain::HIERARCHY_RELATION),
                    CodeQueryRowField::optional("from_id", Scalar::DeclarationIdentity),
                    CodeQueryRowField::optional("to_id", Scalar::DeclarationIdentity),
        ],
    },
    GenerationSite => "generation_site" {
        display_range: |value| Some(value.range),
        // The three materialization domains are identified by their
        // own content-scoped digests too (#1476).
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::optional("ast_id", Scalar::StableId),
                    CodeQueryRowField::required("path", Scalar::String),
                    CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
                    CodeQueryRowField::required_enum("kind", value_domain::GENERATION_KIND),
                    CodeQueryRowField::required_enum("input", value_domain::GENERATION_INPUT),
                    CodeQueryRowField::required("generated_count", Scalar::Integer),
        ],
    },
    Export => "export" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::optional("ast_id", Scalar::StableId),
                    CodeQueryRowField::required("path", Scalar::String),
                    CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
                    CodeQueryRowField::required_enum("form", value_domain::EXPORT_FORM),
                    CodeQueryRowField::required("exported_name", Scalar::String),
                    CodeQueryRowField::optional("target_fq_name", Scalar::String),
                    CodeQueryRowField::optional_constrained_enum(
                        "definition_status",
                        value_domain::EXPORT_DEFINITION_STATUS_DOMAIN
                    ),
                    CodeQueryRowField::optional("definition_binding_name", Scalar::String),
                    CodeQueryRowField::optional_enum(
                        "definition_binding_kind",
                        value_domain::EXPORT_BINDING_KIND
                    ),
                    CodeQueryRowField::optional("definition_binding_start_byte", Scalar::Integer),
                    CodeQueryRowField::optional("definition_binding_end_byte", Scalar::Integer),
                    CodeQueryRowField::optional("definition_binding_start_line", Scalar::Integer),
                    CodeQueryRowField::optional("definition_binding_start_column", Scalar::Integer),
                    CodeQueryRowField::optional("definition_binding_end_line", Scalar::Integer),
                    CodeQueryRowField::optional("definition_binding_end_column", Scalar::Integer),
        ],
    },
    DeclarationState => "declaration_state" {
        display_range: |value| value.range,
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::optional("ast_id", Scalar::StableId),
                    CodeQueryRowField::required("path", Scalar::String),
                    CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
                    CodeQueryRowField::required("fq_name", Scalar::String),
                    CodeQueryRowField::required_enum("unit_kind", value_domain::CODE_UNIT_KIND),
                    CodeQueryRowField::required_enum("origin", value_domain::DECLARATION_ORIGIN),
                    CodeQueryRowField::required("declaration_only", Scalar::Boolean),
                    CodeQueryRowField::required("config_gated", Scalar::Boolean),
        ],
    },
    ReferenceEdge => "reference_edge" {
        display_range: |value| Some(value.range),
        // The identity-route domains carry their digests the same
        // way (#1475).
        // A reference edge's identity is its own content-scoped
        // digest, carried in the typed key like the environment
        // domains above.
        identities: None,
        // Issue #2751. Both source-side columns come from `EdgeSite`, which
        // every producer fills: `path` is the site file the reference is
        // spelled in, and `source_id` is the identity of the declaration
        // lexically enclosing it, absent exactly when the producer could not
        // name one. Without them a relational plan can read which declaration
        // an edge points at but nothing about where the reference lives, so no
        // plan could fold edges by referencing file or referencing declaration.
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::optional("ast_id", Scalar::StableId),
                    CodeQueryRowField::required("path", Scalar::String),
                    CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
                    CodeQueryRowField::optional("source_id", Scalar::DeclarationIdentity),
                    CodeQueryRowField::optional("target_id", Scalar::DeclarationIdentity),
                    CodeQueryRowField::required_enum("proof", value_domain::USAGE_PROOF),
                    CodeQueryRowField::required_enum("usage_kind", value_domain::USAGE_KIND),
                    CodeQueryRowField::required_enum("site_class", value_domain::SITE_CLASS),
                    CodeQueryRowField::required_constrained_enum("owner_relation", value_domain::OWNER_RELATION_DOMAIN),
                    CodeQueryRowField::required_enum("edge_provenance", value_domain::EDGE_PROVENANCE),
                    CodeQueryRowField::required("generation", Scalar::Integer),
        ],
    },
    StateEvent => "state_event" {
        display_range: |value| Some(value.range),
        // A state event and a flow relation are identified by their
        // own content-scoped digests in the typed key too; neither is
        // artifact-backed, so neither carries a semantic identity
        // (#1480).
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::optional("ast_id", Scalar::StableId),
                    CodeQueryRowField::required("procedure_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
                    CodeQueryRowField::required_enum("event_class", value_domain::STATE_EVENT_CLASS),
                    CodeQueryRowField::optional_enum(
                        "read_cause",
                        value_domain::STATE_EVENT_READ_CAUSE,
                    ),
                    CodeQueryRowField::required_enum("subject", value_domain::FLOW_SUBJECT),
                    CodeQueryRowField::optional("member", Scalar::String),
                    CodeQueryRowField::required("subject_value", Scalar::Integer),
                    CodeQueryRowField::required("program_point", Scalar::Integer),
                    CodeQueryRowField::required("program_point_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("value", Scalar::Integer),
                    CodeQueryRowField::required_enum(
                        "completeness",
                        value_domain::FLOW_STATE_COMPLETENESS
                    ),
                    CodeQueryRowField::required("generation", Scalar::Integer),
        ],
    },
    BindingInitializerCall => "binding_initializer_call" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("establishment_event_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("site_ast_id", Scalar::StableId),
                    CodeQueryRowField::required_enum("initializer_role", value_domain::BINDING_INITIALIZER_CALL_ROLE),
                    CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
        ],
    },
    FlowRelation => "flow_relation" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("procedure_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
                    CodeQueryRowField::required_enum("relation", value_domain::FLOW_RELATION),
                    CodeQueryRowField::required_enum("certainty", value_domain::FLOW_CERTAINTY),
                    CodeQueryRowField::required("source_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("target_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::optional("source_ast_id", Scalar::StableId).cross_file("a flow endpoint, which may lie in another file"),
                    CodeQueryRowField::optional("target_ast_id", Scalar::StableId).cross_file("a flow endpoint, which may lie in another file"),
                    CodeQueryRowField::required_enum(
                        "completeness",
                        value_domain::FLOW_STATE_COMPLETENESS
                    ),
                    CodeQueryRowField::required("generation", Scalar::Integer),
        ],
    },
    ControlRelation => "control_relation" {
        display_range: |value| Some(value.range),
        // A control relation is identified by its own content-scoped digest
        // over the procedure, the relation and the endpoint wire ids; it is not
        // artifact-backed, so it carries no semantic identity candidate.
        identities: None,
        // Issue #2443. `source_id` and `target_id` are `program_point` row ids
        // and `controlling_edge_id` is a `control_edge` row id, so every join
        // this domain takes part in is id equality. `exit_partition` states the
        // exit universe a backward claim was computed against.
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("procedure_id", Scalar::StableId).row_file_path_scoped(),
                    CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
                    CodeQueryRowField::required_enum("relation", value_domain::CONTROL_RELATION),
                    CodeQueryRowField::required_enum("certainty", value_domain::FLOW_CERTAINTY),
                    CodeQueryRowField::required_enum(
                        "exit_partition",
                        value_domain::CONTROL_EXIT_PARTITION
                    ),
                    // Both endpoints are wire IDs of the row's procedure, asserted at projection.
                    CodeQueryRowField::required("source_id", Scalar::StableId).row_file_path_scoped().program_point_wire_id(),
                    CodeQueryRowField::required("target_id", Scalar::StableId).row_file_path_scoped().program_point_wire_id(),
                    CodeQueryRowField::required_enum(
                        "source_boundary",
                        value_domain::PROGRAM_POINT_BOUNDARY
                    ),
                    CodeQueryRowField::required_enum(
                        "target_boundary",
                        value_domain::PROGRAM_POINT_BOUNDARY
                    ),
                    CodeQueryRowField::optional("controlling_edge_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required_enum(
                        "completeness",
                        value_domain::CONTROL_RELATION_COMPLETENESS
                    ),
                    CodeQueryRowField::required("generation", Scalar::Integer),
        ],
    },
    FailureHandlerState => "failure_handler_state" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
            CodeQueryRowField::required_constrained_enum("selection", CodeQueryEnumDomain::Undecided { labels: &["narrowed", "other", "unknown", "not_applicable"], members: &["unknown"] }),
            CodeQueryRowField::required_constrained_enum("try_has_else", CodeQueryEnumDomain::Undecided { labels: &["yes", "no", "unknown", "not_applicable"], members: &["unknown"] }),
            CodeQueryRowField::required("id", Scalar::StableId).row_file_path_scoped(),
            CodeQueryRowField::required("catch_ast_id", Scalar::StableId),
            CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
            CodeQueryRowField::required_constrained_enum("verdict", CodeQueryEnumDomain::Undecided { labels: &["empty", "nonempty", "unknown"], members: &["unknown"] }),
            CodeQueryRowField::required_enum("proof", &["exact", "unknown"]),
            CodeQueryRowField::required_enum("coverage", &["exhaustive", "incomplete"]),
            CodeQueryRowField::optional_enum("reason", &[
                "unsupported_language", "syntax_unavailable", "source_limit",
                "snapshot_mismatch", "cancelled", "syntax_recovery", "missing_body",
                "missing_try_body", "handler_identity_unproven", "caught_type_unresolved", "caught_type_ambiguous",
                "caught_type_hierarchy_unknown", "unproven_activation"
            ]),
            CodeQueryRowField::optional("caught_type", Scalar::DeclarationIdentity),
            CodeQueryRowField::optional_constrained_enum(
                "caught_type_relation",
                CodeQueryEnumDomain::Undecided { labels: &["system_exception", "not_system_exception", "unknown"], members: &["unknown"] },
            ),
            CodeQueryRowField::optional_constrained_enum("throw_relation", CodeQueryEnumDomain::Undecided { labels: &["caught_variable", "bare", "other", "no_owner", "unknown"], members: &["unknown"] }),
            CodeQueryRowField::optional("has_filter", Scalar::Boolean),
            CodeQueryRowField::optional_constrained_enum(
                "rethrow_kind",
                CodeQueryEnumDomain::Undecided { labels: &["none", "bare", "caught_variable", "both", "unknown"], members: &["unknown"] },
            ),
        ],
    },
    BranchRelation => "branch_relation" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
            CodeQueryRowField::required("id", Scalar::StableId).row_file_path_scoped(),
            CodeQueryRowField::required("owner_id", Scalar::StableId),
            CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
            CodeQueryRowField::required_enum("relation", value_domain::BRANCH_RELATION),
            CodeQueryRowField::required_constrained_enum("verdict", value_domain::BRANCH_VERDICT_DOMAIN),
            CodeQueryRowField::optional_enum("reason", value_domain::BRANCH_REASON),
            CodeQueryRowField::optional_enum("orientation", value_domain::BRANCH_ORIENTATION),
            CodeQueryRowField::required("earlier_ordinal", Scalar::Integer),
            CodeQueryRowField::required("later_ordinal", Scalar::Integer),
            CodeQueryRowField::optional("intervening_arms", Scalar::Integer),
            CodeQueryRowField::optional("run_start_ordinal", Scalar::Integer),
        ],
    },
    ContractCase => "contract_case" {
        display_range: |value| value.exit.range,
        identities: None,
        fields: [
            CodeQueryRowField::required_enum("kind", ContractCaseKind::LABELS),
            CodeQueryRowField::optional_enum("variant", ContractConstructorVariant::LABELS),
            CodeQueryRowField::required_enum("origin_kind", ContractErrorOriginKind::LABELS),
            CodeQueryRowField::required("operand_count", Scalar::Integer),
            CodeQueryRowField::required("open_operand_count", Scalar::Integer),
            CodeQueryRowField::required("guard_count", Scalar::Integer),
            CodeQueryRowField::required_enum("feasibility", GuardedPathFeasibility::LABELS),
            CodeQueryRowField::required("open_count", Scalar::Integer),
            CodeQueryRowField::required("complete", Scalar::Boolean),
        ],
    },
    ValueTransfer => "value_transfer" {
        display_range: |value| value.selected_port.site.as_ref().and_then(|site| site.range),
        identities: None,
        fields: [
            CodeQueryRowField::required_enum("direction", ValueTransferDirection::LABELS),
            CodeQueryRowField::required_enum("port", ValueTransferPort::LABELS),
            CodeQueryRowField::required_enum("source_kind", ValueTransferEndpointKind::LABELS),
            CodeQueryRowField::required_enum("proof", ValueTransferProof::LABELS),
            CodeQueryRowField::required("transfer_count", Scalar::Integer),
            CodeQueryRowField::required("guard_count", Scalar::Integer),
            CodeQueryRowField::required_enum("feasibility", GuardedPathFeasibility::LABELS),
            CodeQueryRowField::required("open_count", Scalar::Integer),
            CodeQueryRowField::required("complete", Scalar::Boolean),
        ],
    },
    GuardedPath => "guarded_path" {
        display_range: |value| value.event.range,
        identities: None,
        fields: [
            CodeQueryRowField::required_enum("direction", GuardedPathDirection::LABELS),
            CodeQueryRowField::required("depth", Scalar::Integer),
            CodeQueryRowField::required("procedure_name", Scalar::String),
            CodeQueryRowField::required("entry_name", Scalar::String),
            CodeQueryRowField::required_enum("event_kind", GuardedPathEventKind::LABELS),
            CodeQueryRowField::optional("event_target", Scalar::String),
            CodeQueryRowField::optional("event_file", Scalar::String),
            CodeQueryRowField::optional_enum("event_async_mode", GuardedPathAsyncMode::LABELS),
            CodeQueryRowField::optional_enum("raise_certainty", GuardedPathRaiseCertainty::LABELS),
            CodeQueryRowField::required_enum("continuation_kind", GuardedPathContinuationKind::LABELS),
            CodeQueryRowField::required_enum("feasibility", GuardedPathFeasibility::LABELS),
            CodeQueryRowField::required("guard_count", Scalar::Integer),
            CodeQueryRowField::required("guard_count_max", Scalar::Integer),
            CodeQueryRowField::required("collapsed_branch_count", Scalar::Integer),
            CodeQueryRowField::required("alternatives_count", Scalar::Integer),
            // Absent on a budget-exceeded fallback anchor, which has no route
            // witness; composition keeps it absent.
            CodeQueryRowField::optional("route_count", Scalar::Integer),
            CodeQueryRowField::required("call_count", Scalar::Integer),
            CodeQueryRowField::required("prior_count", Scalar::Integer),
            CodeQueryRowField::required("prior_count_max", Scalar::Integer),
            CodeQueryRowField::required("may_prior_count", Scalar::Integer),
            CodeQueryRowField::required("held_count_min", Scalar::Integer),
            CodeQueryRowField::required("held_count_max", Scalar::Integer),
            CodeQueryRowField::required("loop_count", Scalar::Integer),
            CodeQueryRowField::required("open_count", Scalar::Integer),
            CodeQueryRowField::required("complete", Scalar::Boolean),
        ],
    },
    LoopRelation => "loop_relation" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
            CodeQueryRowField::required("id", Scalar::StableId).row_file_path_scoped(),
            CodeQueryRowField::required("procedure_id", Scalar::StableId).row_file_path_scoped(),
            CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
            CodeQueryRowField::required_enum("loop_kind", value_domain::LOOP_KIND),
            CodeQueryRowField::required_constrained_enum("verdict", value_domain::LOOP_VERDICT_DOMAIN),
            CodeQueryRowField::optional("repeat_edge_id", Scalar::StableId).path_scoped(),
        ],
    },
    Directive => "directive" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
            CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
            CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
            CodeQueryRowField::required("directive", Scalar::String),
            CodeQueryRowField::required_enum("scope", &["module", "function"]),
            CodeQueryRowField::optional("enclosing_callable_ast_id", Scalar::StableId),
        ],
    },
    CppExpression => "cpp_expression" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
            CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
            CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
            CodeQueryRowField::required_open_enum(
                "kind",
                "C++ expression kinds are adapter-owned and may grow with grammar support"
            ),
            CodeQueryRowField::optional("name", Scalar::String),
            CodeQueryRowField::optional("type_text", Scalar::String),
            CodeQueryRowField::required_open_enum(
                "type_form",
                "C++ written type forms are adapter-owned"
            ),
            CodeQueryRowField::required_open_enum(
                "signedness",
                "C++ signedness is exact only for selected scalar spellings"
            ),
            CodeQueryRowField::optional("width_bits", Scalar::Integer),
            CodeQueryRowField::optional("literal_text", Scalar::String),
            CodeQueryRowField::optional("integer_value", Scalar::String),
            CodeQueryRowField::optional("array_extent", Scalar::Integer),
            CodeQueryRowField::optional("array_is_reference", Scalar::Boolean),
            CodeQueryRowField::optional("parameter_by_value", Scalar::Boolean),
            CodeQueryRowField::optional("bit_field_width", Scalar::Integer),
            CodeQueryRowField::optional("bit_field_anonymous", Scalar::Boolean),
            CodeQueryRowField::optional("enum_scoped", Scalar::Boolean),
            CodeQueryRowField::optional("enum_ordinal", Scalar::Integer),
            CodeQueryRowField::optional("enum_value", Scalar::String),
            CodeQueryRowField::optional("has_initializer", Scalar::Boolean),
            CodeQueryRowField::optional(
                "enum_has_implicit_before_nonreference",
                Scalar::Boolean
            ),
            CodeQueryRowField::optional("return_top_level_const", Scalar::Boolean),
            CodeQueryRowField::optional("member_function", Scalar::Boolean),
            CodeQueryRowField::optional("member_function_const", Scalar::Boolean),
            CodeQueryRowField::optional("type_size_bytes", Scalar::Integer),
            CodeQueryRowField::optional("type_size_exact", Scalar::Boolean),
            CodeQueryRowField::optional_enum(
                "sizeof_operand_kind",
                &["type", "expression"]
            ),
            CodeQueryRowField::optional("sizeof_operand_is_parameter", Scalar::Boolean),
            CodeQueryRowField::optional("sizeof_has_side_effect", Scalar::Boolean),
            CodeQueryRowField::optional("loop_has_short_ancestor", Scalar::Boolean),
            CodeQueryRowField::required_enum(
                "completeness",
                &["complete", "open"]
            ),
            CodeQueryRowField::optional("completeness_reason", Scalar::String),
        ],
    },
    StatementReachability => "statement_reachability" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
            CodeQueryRowField::required("id", Scalar::StableId).row_file_path_scoped(),
            CodeQueryRowField::required("procedure_id", Scalar::StableId).row_file_path_scoped(),
            CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
            CodeQueryRowField::required_enum("statement_kind", value_domain::STATEMENT_KIND),
            CodeQueryRowField::required_constrained_enum("verdict", value_domain::STATEMENT_VERDICT_DOMAIN),
            CodeQueryRowField::optional_constrained_enum("region_first", value_domain::REGION_FIRST_DOMAIN),
            CodeQueryRowField::optional("reason", Scalar::String),
        ],
    },
    PendingCleanupFlow => "pending_cleanup_flow" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
            CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
            CodeQueryRowField::required("procedure_id", Scalar::StableId).row_file_path_scoped(),
            CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
            CodeQueryRowField::required("cleanup_id", Scalar::StableId).path_scoped(),
            CodeQueryRowField::required_enum(
                "cleanup_kind",
                &["finally", "ensure", "defer", "using", "with", "raii_drop"],
            ),
            CodeQueryRowField::required_enum(
                "pending_kind",
                &["return", "throw", "break", "continue"],
            ),
            CodeQueryRowField::required("source_id", Scalar::StableId).path_scoped(),
            CodeQueryRowField::required("target_id", Scalar::StableId).path_scoped(),
            CodeQueryRowField::required_constrained_enum(
                "verdict",
                CodeQueryEnumDomain::Undecided { labels: &["overrides", "preserves", "unknown"], members: &["unknown"] },
            ),
            CodeQueryRowField::required_enum("proof", &["exact", "unknown"]),
            CodeQueryRowField::required_enum("coverage", &["exhaustive", "incomplete"]),
            CodeQueryRowField::optional("reason", Scalar::String),
        ],
    },
    PythonRuleFact => "python_rule_fact" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
            CodeQueryRowField::required("id", Scalar::StableId).row_file_path_scoped(),
            CodeQueryRowField::required_enum("relation", value_domain::PYTHON_RULE_RELATION),
            CodeQueryRowField::optional("owner_id", Scalar::StableId).cross_file("the owning or targeted declaration"),
            CodeQueryRowField::required("path", Scalar::String),
            CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
            CodeQueryRowField::required_constrained_enum("outcome", value_domain::PYTHON_RULE_OUTCOME_DOMAIN),
            CodeQueryRowField::required_enum("proof", value_domain::PYTHON_RULE_PROOF),
            CodeQueryRowField::required_enum("completeness", value_domain::PYTHON_RULE_COMPLETENESS),
            CodeQueryRowField::optional("reason", Scalar::String),
            CodeQueryRowField::optional("explicit_value_returns", Scalar::Integer),
            CodeQueryRowField::optional("none_returns", Scalar::Integer),
            CodeQueryRowField::optional("explicit_return_statements", Scalar::Integer),
            CodeQueryRowField::optional("fallthrough_none_returns", Scalar::Integer),
            CodeQueryRowField::optional("mixed_returns", Scalar::Boolean),
            CodeQueryRowField::optional("normal_returns", Scalar::Integer),
            CodeQueryRowField::optional("return_constant", Scalar::String),
            CodeQueryRowField::optional("is_async", Scalar::Boolean),
            CodeQueryRowField::optional("is_generator", Scalar::Boolean),
            CodeQueryRowField::optional_constrained_enum("test_scope", value_domain::PYTHON_TRI_STATE_DOMAIN),
            CodeQueryRowField::optional_constrained_enum(
                "terminal_elif_else",
                value_domain::PYTHON_TRI_STATE_DOMAIN,
            ),
            CodeQueryRowField::optional("tuple_return_count", Scalar::Integer),
            CodeQueryRowField::optional("distinct_tuple_arities", Scalar::Integer),
            CodeQueryRowField::optional("tuple_return_arities", Scalar::IntegerList),
            CodeQueryRowField::optional("assignment_target_count", Scalar::Integer),
            CodeQueryRowField::optional_constrained_enum(
                "assignment_arity_match",
                value_domain::PYTHON_TRI_STATE_DOMAIN,
            ),
            CodeQueryRowField::optional("mixed_tuple_arities", Scalar::Boolean),
            CodeQueryRowField::optional("annotated", Scalar::Boolean),
            CodeQueryRowField::optional_constrained_enum("return_contract", value_domain::PYTHON_RETURN_CONTRACT_DOMAIN),
            CodeQueryRowField::optional_constrained_enum("result_use", value_domain::PYTHON_RESULT_USE_DOMAIN),
            CodeQueryRowField::optional("forwarded", Scalar::Boolean),
            CodeQueryRowField::optional_constrained_enum(
                "callable_evaluation_time",
                value_domain::PYTHON_CALLABLE_EVALUATION_TIME_DOMAIN,
            ),
            CodeQueryRowField::optional_constrained_enum("default_equivalent", value_domain::PYTHON_TRI_STATE_DOMAIN),
            CodeQueryRowField::optional("target_id", Scalar::StableId).cross_file("the owning or targeted declaration"),
            CodeQueryRowField::optional("returns_receiver", Scalar::Boolean),
            CodeQueryRowField::optional("parameter_count", Scalar::Integer),
            CodeQueryRowField::optional("scope_is_public", Scalar::Boolean),
            CodeQueryRowField::optional("docstring_present", Scalar::Boolean),
            CodeQueryRowField::optional("docstring_value", Scalar::String),
            CodeQueryRowField::optional("comment_block_text", Scalar::String),
            CodeQueryRowField::optional("comment_block_lines", Scalar::StringList),
            CodeQueryRowField::optional("lines_of_code", Scalar::Integer),
            CodeQueryRowField::optional("decorator_count", Scalar::Integer),
            CodeQueryRowField::optional("is_override", Scalar::Boolean),
            CodeQueryRowField::optional("is_property_accessor", Scalar::Boolean),
            CodeQueryRowField::optional_constrained_enum("entry_point", value_domain::PYTHON_TRI_STATE_DOMAIN),
            CodeQueryRowField::optional_constrained_enum("script_module", value_domain::PYTHON_TRI_STATE_DOMAIN),
            CodeQueryRowField::optional("public_method_count", Scalar::Integer),
            CodeQueryRowField::optional("has_inheritance", Scalar::Boolean),
            CodeQueryRowField::optional("has_subclasses", Scalar::Boolean),
            CodeQueryRowField::optional("has_special_method", Scalar::Boolean),
            CodeQueryRowField::optional("is_decorated", Scalar::Boolean),
            CodeQueryRowField::optional("is_probable_mixin", Scalar::Boolean),
            CodeQueryRowField::optional("is_stateful", Scalar::Boolean),
            CodeQueryRowField::optional("is_top_level", Scalar::Boolean),
            CodeQueryRowField::optional("cyclomatic_complexity", Scalar::Integer),
            CodeQueryRowField::optional("url_prefix", Scalar::String),
            CodeQueryRowField::optional("variable_id", Scalar::StableId).path_scoped(),
            CodeQueryRowField::optional("name", Scalar::String),
            CodeQueryRowField::optional_enum("scope_kind", value_domain::PYTHON_VARIABLE_SCOPE_KIND),
            CodeQueryRowField::optional("is_global", Scalar::Boolean),
            CodeQueryRowField::optional("is_nonlocal", Scalar::Boolean),
            CodeQueryRowField::optional("is_builtin", Scalar::Boolean),
            CodeQueryRowField::optional("call_callee", Scalar::Boolean),
            CodeQueryRowField::optional("has_read", Scalar::Boolean),
            CodeQueryRowField::optional_enum(
                "definition_kind",
                value_domain::PYTHON_VARIABLE_DEFINITION_KIND,
            ),
            CodeQueryRowField::optional("definition_order", Scalar::Integer),
            CodeQueryRowField::optional("first_definition", Scalar::Boolean),
            CodeQueryRowField::optional("definition_is_unused", Scalar::Boolean),
            CodeQueryRowField::optional("annotation_only", Scalar::Boolean),
            CodeQueryRowField::optional("annotated_assignment", Scalar::Boolean),
            CodeQueryRowField::optional("is_abstract", Scalar::Boolean),
            CodeQueryRowField::optional("is_overriding_method", Scalar::Boolean),
            CodeQueryRowField::optional("is_overridden_method", Scalar::Boolean),
            CodeQueryRowField::optional_constrained_enum(
                "reachability",
                value_domain::PYTHON_VARIABLE_REACHABILITY_DOMAIN,
            ),
            CodeQueryRowField::optional_enum(
                "access_kind",
                value_domain::PYTHON_VARIABLE_ACCESS_KIND,
            ),
            CodeQueryRowField::optional("nested_scope", Scalar::Boolean),
            CodeQueryRowField::optional("in_main_guard", Scalar::Boolean),
            CodeQueryRowField::optional("optimizing_parameter", Scalar::Boolean),
            CodeQueryRowField::optional("self_assignment", Scalar::Boolean),
            CodeQueryRowField::optional_enum(
                "related_scope_kind",
                value_domain::PYTHON_VARIABLE_SCOPE_KIND,
            ),
            CodeQueryRowField::optional("related_has_definition_outside_main", Scalar::Boolean),
            CodeQueryRowField::optional("related_has_deletion", Scalar::Boolean),
            CodeQueryRowField::optional("related_has_import", Scalar::Boolean),
            CodeQueryRowField::optional("related_is_pytest_fixture", Scalar::Boolean),
            CodeQueryRowField::optional("loop_has_body_read", Scalar::Boolean),
            CodeQueryRowField::optional("loop_policy_excluded", Scalar::Boolean),
            CodeQueryRowField::optional("nested_loop_reused", Scalar::Boolean),
            CodeQueryRowField::optional("nested_loop_has_outer_use", Scalar::Boolean),
        ],
    },
    RustMarkerImpl => "rust_marker_impl" {
        display_range: |value| Some(value.range),
        identities: Primary,
        fields: [
            CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
            CodeQueryRowField::required("path", Scalar::String),
            CodeQueryRowField::required("language", Scalar::String),
            CodeQueryRowField::required("trait", Scalar::String),
            CodeQueryRowField::required("trait_proof", Scalar::String),
            CodeQueryRowField::required("self_proof", Scalar::String),
            CodeQueryRowField::required("impl_coverage", Scalar::String),
            CodeQueryRowField::required("mapping_proof", Scalar::String),
            CodeQueryRowField::required("has_send_bound", Scalar::Boolean),
            CodeQueryRowField::required("has_sync_bound", Scalar::Boolean),
            CodeQueryRowField::required("bounds", Scalar::StringList),
            CodeQueryRowField::required("bounds_proof", Scalar::String),
            CodeQueryRowField::required("stored", Scalar::Boolean),
            CodeQueryRowField::required("shared_ref_only", Scalar::Boolean),
            CodeQueryRowField::required("shared_access", Scalar::String),
            CodeQueryRowField::required("uses_proof", Scalar::String),
            CodeQueryRowField::required("completeness", Scalar::String),
            CodeQueryRowField::optional("parameter", Scalar::String),
            CodeQueryRowField::optional("declaration_parameter_ordinal", Scalar::Integer),
        ],
    },
    RustPointerFinding => "rust_pointer_finding" {
        display_range: |value| Some(value.range),
        identities: Primary,
        fields: [
            CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
            CodeQueryRowField::required("path", Scalar::String),
            CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
            CodeQueryRowField::required_enum("relation", value_domain::RUST_POINTER_RELATION),
            CodeQueryRowField::required("origin_id", Scalar::StableId).cross_file("the pointer origin, which can be in a different procedure and file from the access"),
            CodeQueryRowField::required_enum("origin_kind", value_domain::RUST_POINTER_ORIGIN_KIND),
            CodeQueryRowField::optional_enum("invalidation_cause", value_domain::RUST_POINTER_INVALIDATION_CAUSE),
            CodeQueryRowField::required_enum("access_kind", value_domain::RUST_POINTER_ACCESS_KIND),
            CodeQueryRowField::required_enum("strength", value_domain::RUST_POINTER_STRENGTH),
            CodeQueryRowField::required("path_proven", Scalar::Boolean),
            CodeQueryRowField::required_enum("bounds", value_domain::RUST_POINTER_BOUNDS),
            CodeQueryRowField::optional("byte_offset", Scalar::String),
            CodeQueryRowField::optional("byte_extent", Scalar::String),
            CodeQueryRowField::optional("access_width", Scalar::String),
            CodeQueryRowField::required_enum("proof", value_domain::RUST_POINTER_PROOF),
            CodeQueryRowField::required_enum("completeness", value_domain::RUST_POINTER_COMPLETENESS),
            CodeQueryRowField::optional("reason", Scalar::String),
        ],
    },
    LockHeld => "lock_held" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
            CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
            CodeQueryRowField::required("procedure_id", Scalar::StableId).row_file_path_scoped(),
            CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
            CodeQueryRowField::required_enum("mode", crate::structural::CodeQueryLockMode::LABELS),
            CodeQueryRowField::required_enum("hold", crate::structural::CodeQueryLockHold::LABELS),
            CodeQueryRowField::required("completeness", Scalar::String),
            CodeQueryRowField::optional_enum("cause", crate::structural::CodeQueryLockHoldUnknown::LABELS),
            CodeQueryRowField::optional("lock_class", Scalar::String),
            CodeQueryRowField::required("lock_inline", Scalar::Boolean),
        ],
    },
    Guard => "guard" {
        display_range: |value| Some(value.range),
        // A guard is identified by its own content-scoped digest over the
        // procedure and the program point it sits on; the IR row it projects
        // is addressed by that point, not by a semantic identity of its own.
        identities: None,
        // Issue #2443 slice 2. `point_id` is a `program_point` row id and both
        // edge columns are `control_edge` row ids, so every join this domain
        // takes part in is id equality. An absent edge column is the honest
        // shape of a folded arm: the predicate still states the condition was
        // constant, and the missing successor is why that matters.
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).row_file_path_scoped(),
                    CodeQueryRowField::required("procedure_id", Scalar::StableId).row_file_path_scoped(),
                    CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
                    CodeQueryRowField::required("point_id", Scalar::StableId).row_file_path_scoped(),
                    CodeQueryRowField::required_enum("predicate", value_domain::GUARD_PREDICATE),
                    CodeQueryRowField::optional("constant", Scalar::Boolean),
                    CodeQueryRowField::optional("null_on_true", Scalar::Boolean),
                    CodeQueryRowField::optional("null_target_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::optional("equality_negated", Scalar::Boolean),
                    CodeQueryRowField::optional_enum(
                        "integer_relation",
                        &["less_than", "less_than_or_equal", "greater_than", "greater_than_or_equal"]
                    ),
                    CodeQueryRowField::optional("constant_value", Scalar::Integer),
                    CodeQueryRowField::optional("left_value", Scalar::Integer),
                    CodeQueryRowField::optional("right_value", Scalar::Integer),
                    CodeQueryRowField::optional("guarded_value", Scalar::Integer),
                    CodeQueryRowField::optional("classes_value", Scalar::Integer),
                    CodeQueryRowField::optional("member_value", Scalar::Integer),
                    CodeQueryRowField::optional("opaque_digest", Scalar::Integer),
                    CodeQueryRowField::optional("subject_value", Scalar::Integer),
                    CodeQueryRowField::optional("true_edge_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::optional("true_target_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::optional("false_edge_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::optional("false_target_id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required_enum("proof", value_domain::EVIDENCE_PROOF),
                    CodeQueryRowField::required_enum(
                        "completeness",
                        value_domain::EVIDENCE_COMPLETENESS
                    ),
        ],
    },
    RewritePath => "rewrite_path" {
        display_range: |value| Some(value.range),
        // A rewrite path is identified by its own content-scoped
        // digest over the domain, origin and derivation (#1480).
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
                    CodeQueryRowField::required_enum("domain", value_domain::REWRITE_DOMAIN),
                    CodeQueryRowField::required("origin_specifier", Scalar::String),
                    CodeQueryRowField::required("declared_bound", Scalar::Integer),
                    CodeQueryRowField::required("step_count", Scalar::Integer),
                    CodeQueryRowField::required_enum("outcome", value_domain::REWRITE_OUTCOME),
                    CodeQueryRowField::optional("fixed_point", Scalar::String),
                    CodeQueryRowField::required_enum(
                        "completeness",
                        value_domain::REWRITE_PATH_COMPLETENESS
                    ),
                    CodeQueryRowField::required("generation", Scalar::Integer),
        ],
    },
    QualifiedPath => "qualified_path" {
        display_range: |value| Some(value.range),
        // A path and its segments are likewise identified by their
        // own content-scoped digests in the typed key.
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::required("ast_id", Scalar::StableId),
                    CodeQueryRowField::required("segment_count", Scalar::Integer),
        ],
    },
    PathSegment => "path_segment" {
        display_range: |value| Some(value.range),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId),
                    CodeQueryRowField::optional("ast_id", Scalar::StableId),
                    CodeQueryRowField::required("path_ast_id", Scalar::StableId),
                    CodeQueryRowField::required("ordinal", Scalar::Integer),
                    CodeQueryRowField::required("text", Scalar::String),
                    CodeQueryRowField::optional_enum("namespace", value_domain::NAMESPACE),
                    CodeQueryRowField::optional("generic_arity", Scalar::Integer),
                    CodeQueryRowField::optional_enum(
                        "resolution_status",
                        value_domain::SEGMENT_RESOLUTION_STATUS
                    ),
                    CodeQueryRowField::optional("target_count", Scalar::Integer),
        ],
    },
    // The three project-topology domains (#2448). All three are statements a
    // build file makes, and the topology vocabulary records no position inside
    // that file, so all three anchor at its first line: naming a region inside
    // the pom would mean guessing where the declaration sits, which is the
    // lexical inference the topology module exists to refuse. `build_file` is
    // the column that carries the claim. None is artifact-backed, so none
    // carries a semantic identity candidate.
    SourceSet => "source_set" {
        display_range: |_value| Some(BUILD_FILE_ANCHOR_RANGE),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("name", Scalar::String),
                    CodeQueryRowField::optional("target_id", Scalar::StableId).cross_file("the build target"),
                    CodeQueryRowField::required("build_file", Scalar::String),
                    CodeQueryRowField::required_enum(
                        "completeness",
                        value_domain::TOPOLOGY_COMPLETENESS
                    ),
        ],
    },
    BuildTarget => "build_target" {
        display_range: |_value| Some(BUILD_FILE_ANCHOR_RANGE),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("name", Scalar::String),
                    CodeQueryRowField::optional("build_project_id", Scalar::StableId).cross_file("the build project"),
                    CodeQueryRowField::required("build_file", Scalar::String),
                    CodeQueryRowField::required_enum(
                        "completeness",
                        value_domain::TOPOLOGY_COMPLETENESS
                    ),
        ],
    },
    TopologyEdge => "topology_edge" {
        display_range: |_value| Some(BUILD_FILE_ANCHOR_RANGE),
        identities: None,
        // `from_id` and `to_id` are `build_target` row ids, so an architecture
        // rule joins a target to its dependencies by id equality. `scope` is
        // the same seven-label vocabulary a resolved external dependency
        // carries.
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("from_id", Scalar::StableId).cross_file("a topology endpoint, possibly a build file elsewhere"),
                    CodeQueryRowField::optional("to_id", Scalar::StableId).cross_file("a topology endpoint, possibly a build file elsewhere"),
                    CodeQueryRowField::required("from_name", Scalar::String),
                    CodeQueryRowField::required("to_name", Scalar::String),
                    CodeQueryRowField::required_enum("scope", value_domain::DEPENDENCY_SCOPE),
                    CodeQueryRowField::required("build_file", Scalar::String),
                    CodeQueryRowField::required_enum(
                        "completeness",
                        value_domain::TOPOLOGY_COMPLETENESS
                    ),
        ],
    },
    // A file's standing under its selected build configuration (#9048). The
    // claim is about the whole file, so it anchors at the file's first line
    // like the topology rows anchor at their build file's.
    BuildConfiguration => "build_configuration" {
        display_range: |_value| Some(BUILD_FILE_ANCHOR_RANGE),
        identities: None,
        fields: [
                    CodeQueryRowField::required("id", Scalar::StableId).path_scoped(),
                    CodeQueryRowField::required("configuration_id", Scalar::StableId).cross_file("the shared build configuration"),
                    CodeQueryRowField::required_enum("language", value_domain::LANGUAGE),
                    CodeQueryRowField::required("path", Scalar::String),
                    CodeQueryRowField::optional("target", Scalar::String),
                    CodeQueryRowField::optional("os", Scalar::String),
                    CodeQueryRowField::optional_enum(
                        "os_source",
                        value_domain::BUILD_SETTING_SOURCE
                    ),
                    CodeQueryRowField::optional("arch", Scalar::String),
                    CodeQueryRowField::optional_enum(
                        "arch_source",
                        value_domain::BUILD_SETTING_SOURCE
                    ),
                    CodeQueryRowField::required_constrained_enum(
                        "file_status",
                        value_domain::BUILD_FILE_STATUS_DOMAIN
                    ),
                    CodeQueryRowField::optional("constraint", Scalar::String),
                    CodeQueryRowField::required_constrained_enum(
                        "os_scope",
                        value_domain::BUILD_TARGET_SCOPE_DOMAIN
                    ),
                    CodeQueryRowField::optional("os_values", Scalar::String),
                    CodeQueryRowField::required_constrained_enum(
                        "arch_scope",
                        value_domain::BUILD_TARGET_SCOPE_DOMAIN
                    ),
                    CodeQueryRowField::optional("arch_values", Scalar::String),
        ],
    },
    FileTargetOwnership => "file_target_ownership" {
        display_range: |_value| None,
        identities: None,
        fields: [
            CodeQueryRowField::required("path", Scalar::String).from_row_envelope_path(),
            CodeQueryRowField::required("target_id", Scalar::StableId).cross_file("the build target"),
            CodeQueryRowField::required("build_project_id", Scalar::StableId).cross_file("the build project"),
            CodeQueryRowField::required("build_file", Scalar::String),
        ],
    },
        }
    };
}

pub(crate) use rql_detailed_row_registry;

rql_detailed_row_registry!(detailed_row_domains);

#[cfg(test)]
mod registry {
    use super::*;

    #[test]
    fn only_audited_fields_offer_join_keys() {
        let actual: Vec<_> = ALL_DETAILED_CODE_QUERY_DOMAINS
            .iter()
            .flat_map(|domain| {
                domain.row_fields().iter().filter_map(move |field| {
                    field
                        .join_key
                        .map(|identity| (*domain, field.name, identity))
                })
            })
            .collect();
        assert_eq!(
            actual,
            vec![
                (
                    DetailedCodeQueryDomain::Declaration,
                    "id",
                    CodeQueryJoinKey::Declaration
                ),
                (
                    DetailedCodeQueryDomain::CallSite,
                    "caller_id",
                    CodeQueryJoinKey::Caller
                ),
                (
                    DetailedCodeQueryDomain::CallSite,
                    "callee_id",
                    CodeQueryJoinKey::Callee
                ),
                (
                    DetailedCodeQueryDomain::ExpressionSite,
                    "site.value",
                    CodeQueryJoinKey::SiteValue
                ),
                (
                    DetailedCodeQueryDomain::CallArgument,
                    "site.value",
                    CodeQueryJoinKey::SiteValue
                ),
                (
                    DetailedCodeQueryDomain::CallBinding,
                    "site.value",
                    CodeQueryJoinKey::SiteValue
                ),
            ],
        );
    }

    /// #2956: the class-set Unknown reasons (`unknown:<label>` origins) are
    /// row values behind a registered open enum, so renaming `budget` to
    /// `solver_budget` and adding `semantic_budget`/`incomplete_root` moves
    /// no query's parse and the RQL schema version stays 1. Closing this enum
    /// would be the schema-version event.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2956: class-set origin reasons are extensible while status stays closed"
    )]
    fn class_set_row_origin_is_an_open_enum_and_status_stays_closed() {
        use brokk_bifrost_flow_api::type_flow::result::ClassSetStatus;

        let fields = DetailedCodeQueryDomain::ClassSetRow.row_fields();
        let origin = fields
            .iter()
            .find(|field| field.name == "origin")
            .expect("class_set_row registers its origin field");
        assert!(
            matches!(
                origin.value_domain,
                Some(CodeQueryEnumDomain::Unenumerable(_))
            ),
            "the unknown:<reason> vocabulary grows with the language adapters: {origin:?}",
        );
        let status = fields
            .iter()
            .find(|field| field.name == "status")
            .expect("class_set_row registers its status field");
        assert_eq!(
            status.value_domain,
            Some(CodeQueryEnumDomain::Labels(ClassSetStatus::LABELS)),
            "the closed status vocabulary is unchanged",
        );
    }
}

#[cfg(test)]
mod toy_domain {
    use super::*;

    #[derive(Debug, Clone, Copy)]
    pub enum ToyKind {
        Widget,
    }

    detailed_row_domains! {
        domain: ToyDomain,
        all: ALL_TOY_DOMAINS,
        key: ToyKey,
        row: ToyRow,
        kind: ToyKind,

        Widget => "widget" {
            display_range: |value| Some(value.range),
            identities: None,
            fields: [
                CodeQueryRowField::required("id", Scalar::StableId),
                CodeQueryRowField::required_enum("kind", &["round", "square"]),
            ],
        },
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2498: separate domain tables drifted when adding a row domain"
    )]
    fn one_declaration_site_derives_every_registry_table() {
        assert_eq!(ALL_TOY_DOMAINS, &[ToyDomain::Widget]);
        assert_eq!(ToyDomain::Widget.label(), "widget");
        assert_eq!(
            ToyDomain::from_query_value_kind(ToyKind::Widget),
            ToyDomain::Widget
        );
        assert!(matches!(
            ToyDomain::Widget.query_value_kind(),
            ToyKind::Widget
        ));
        let fields = ToyDomain::Widget.row_fields();
        assert_eq!(
            fields.iter().map(|field| field.name).collect::<Vec<_>>(),
            ["id", "kind"]
        );
        assert_eq!(
            ToyDomain::Widget
                .default_row_fields()
                .map(|field| field.name)
                .collect::<Vec<_>>(),
            ["id", "kind"]
        );
        assert_eq!(ToyDomain::Widget.stored_unit_row_fields().count(), 2);
        assert!(!ToyDomain::Widget.is_row_envelope_path_field("id"));
        assert_eq!(
            fields[1].value_domain,
            Some(CodeQueryEnumDomain::Labels(&["round", "square"])),
            "an enum field carries its value domain through the same entry"
        );
    }
}
