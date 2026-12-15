use super::CallPathEvidence;
use super::CodeQueryCandidateRef;
use super::CodeQueryOccurrenceTarget;
use super::CodeQueryProgramPointBoundary;
use super::CodeQueryRange;
use super::CodeQueryResultItem;
use super::CodeQueryResultValue;
use crate::structural::rows::CodeQueryRowField;
use crate::structural::rows::CodeQueryRowScalarType;
use crate::structural::rows::DetailedCodeQueryDomain;
use brokk_bifrost_analysis::analyzer::semantic::SemanticBudgetCharge;
use brokk_bifrost_analysis::analyzer::semantic::SemanticExecutionBudgetCharge;
use brokk_bifrost_analysis::analyzer::semantic::SemanticExecutionBudgetSnapshot;
use brokk_bifrost_analysis::analyzer::semantic::{
    DurablePortIdentity, ProcedureLocalLocator, RuntimeKeyedReadEndpoint,
    SemanticArtifactLeaseCharge, ValueId,
};
use brokk_bifrost_core::analyzer::ProjectFile;
use serde::Deserialize;
use serde::Serialize;
use std::sync::Arc;

/// Identity-preserving semantic charge produced by an opted-in detailed
/// query.
///
/// Policy compilation is a semantic consumer after endpoint selection. It
/// needs the budget's artifact/file identities; flattening this value to
/// public work counters would make the compiler pay those materializations
/// again. Receipt-enabled result-contract windows also retain the exact
/// artifact dependency allocations and selected-proof owners behind usable rows.
/// Partial artifacts retained by a positive source proof keep their original
/// provider quality; a lease is allocation accounting, not Complete evidence. The policy
/// consumer must either atomically admit those dependencies under its own
/// physical-memory authority or drop the receipt.
pub struct CodeQuerySemanticReceipt {
    budget: SemanticBudgetCharge,
    execution_before: SemanticExecutionBudgetSnapshot,
    execution_charge: SemanticExecutionBudgetCharge,
    artifact_charge: SemanticArtifactLeaseCharge,
}

impl CodeQuerySemanticReceipt {
    pub fn new(
        budget: SemanticBudgetCharge,
        execution_before: SemanticExecutionBudgetSnapshot,
        execution_charge: SemanticExecutionBudgetCharge,
        artifact_charge: SemanticArtifactLeaseCharge,
    ) -> Self {
        Self {
            budget,
            execution_before,
            execution_charge,
            artifact_charge,
        }
    }

    pub fn budget_charge(&self) -> &SemanticBudgetCharge {
        &self.budget
    }

    pub fn into_parts(
        self,
    ) -> (
        SemanticBudgetCharge,
        SemanticExecutionBudgetSnapshot,
        SemanticExecutionBudgetCharge,
        SemanticArtifactLeaseCharge,
    ) {
        (
            self.budget,
            self.execution_before,
            self.execution_charge,
            self.artifact_charge,
        )
    }
}

impl std::fmt::Debug for CodeQuerySemanticReceipt {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CodeQuerySemanticReceipt")
            .field("budget", &self.budget)
            .field("execution_before", &self.execution_before)
            .field("execution_charge", &self.execution_charge)
            .field("artifact_dependency_count", &self.artifact_charge.len())
            .field(
                "artifact_dependency_retained_bytes",
                &self.artifact_charge.retained_bytes(),
            )
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailedCodeQueryEvidence {
    /// Query-local language-rule admission. Never serialized or reused as a unit product.
    pub selected_pattern_source: SelectedPatternSourceEvidence,
    pub call_path_evidence: Option<CallPathEvidence>,
    pub result_index: usize,
    pub domain: DetailedCodeQueryDomain,
    pub key: DetailedCodeQueryKey,
    pub file: ProjectFile,
    pub byte_span: Option<std::ops::Range<usize>>,
    pub stable_owner_candidate: Option<CodeQueryStableOwnerCandidate>,
    pub identities: DetailedCodeQueryProvenanceIdentities,
    pub source_slice_sha256: Option<[u8; 32]>,
    pub provenance: Vec<DetailedCodeQueryProvenanceEvidence>,
    /// Producer-certified number of byte-identical candidate slices that
    /// precede this row's source slice in its anchor scope, counted over every
    /// candidate before any filtering or withholding. A finding anchor joins a
    /// positive count to its basis, so a sibling that a predicate drops or an
    /// incomplete procedure never emits cannot shift another row's identity.
    /// `None` when the producer certifies none.
    pub source_occurrence: Option<u32>,
    /// Runtime-only semantic identity for one exact decorated-parameter row.
    ///
    /// The locator and durable port identity retain no artifact materialization
    /// or other runtime allocation. The corresponding artifact dependency is
    /// carried by `CodeQuerySemanticReceipt` when this is populated.
    pub decorated_parameter: Option<DetailedCodeQueryDecoratedParameterEvidence>,
    /// Runtime-only exact endpoint retained for policy matched-value binding.
    /// This is never serialized or carried by a reusable unit product.
    pub runtime_keyed_read: Option<RuntimeKeyedReadEndpoint>,
}

/// Runtime-only selected-field authority from the language rule that emitted
/// this exact row. A conflict cannot fall back to an ordinary matched source.
#[derive(Clone, Default)]
pub enum SelectedPatternSourceEvidence {
    #[default]
    NotRequired,
    Admitted(Arc<brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::SelectedPatternObservation>),
    Conflict,
}

impl std::fmt::Debug for SelectedPatternSourceEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotRequired => "NotRequired",
            Self::Admitted(_) => "Admitted",
            Self::Conflict => "Conflict",
        })
    }
}

impl PartialEq for SelectedPatternSourceEvidence {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::NotRequired, Self::NotRequired) | (Self::Conflict, Self::Conflict) => true,
            (Self::Admitted(left), Self::Admitted(right)) => Arc::ptr_eq(left, right),
            _ => false,
        }
    }
}
impl Eq for SelectedPatternSourceEvidence {}

impl SelectedPatternSourceEvidence {
    /// Merge only after the pipeline has established identical output keys.
    /// Allocation equality is deliberately conservative: independently produced
    /// proofs are conflicting, even if their source spans or receipts match.
    pub fn merge(&mut self, other: &Self) {
        *self = match (&*self, other) {
            (Self::Conflict, _) | (_, Self::Conflict) => Self::Conflict,
            (Self::NotRequired, value) | (value, Self::NotRequired) => value.clone(),
            (Self::Admitted(left), Self::Admitted(right)) if Arc::ptr_eq(left, right) => {
                Self::Admitted(Arc::clone(left))
            }
            (Self::Admitted(_), Self::Admitted(_)) => Self::Conflict,
        };
    }
}

/// Exact semantic selection evidence for a decorated parameter.
///
/// This is intentionally outside the serializable row model. A policy
/// consumer may use the procedure-local value locator and port identity after
/// continuing the semantic artifact receipt; it must not join the row through
/// ranges, names, decorator text, or syntax ordinals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailedCodeQueryDecoratedParameterEvidence {
    pub procedure_id: String,
    pub value_id: String,
    pub port_id: String,
    pub value_locator: ProcedureLocalLocator<ValueId>,
    pub port: DurablePortIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailedCodeQueryProvenanceEvidence {
    pub branch: Vec<usize>,
    pub seed: DetailedCodeQueryProvenanceRefEvidence,
    pub steps: Vec<DetailedCodeQueryProvenanceStepEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailedCodeQueryProvenanceStepEvidence {
    pub op: String,
    pub result: DetailedCodeQueryProvenanceRefEvidence,
    pub via: Option<DetailedCodeQueryProvenanceRefEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailedCodeQueryProvenanceRefEvidence {
    pub domain: DetailedCodeQueryDomain,
    pub key: DetailedCodeQueryKey,
    pub file: ProjectFile,
    pub byte_span: Option<std::ops::Range<usize>>,
    pub display_range: Option<CodeQueryRange>,
    pub identities: DetailedCodeQueryProvenanceIdentities,
    pub source_slice_sha256: Option<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetailedCodeQueryProvenanceIdentities {
    None,
    Primary(Option<DetailedCodeQueryIdentityCandidate>),
    ReferenceTarget(Option<DetailedCodeQueryIdentityCandidate>),
    Call {
        caller: Option<DetailedCodeQueryIdentityCandidate>,
        callee: Option<DetailedCodeQueryIdentityCandidate>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailedCodeQueryIdentityCandidate {
    pub file: ProjectFile,
    pub candidate: CodeQueryStableOwnerCandidate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum CodeQueryStableOwnerCandidate {
    Declaration {
        namespace: String,
        id: String,
    },
    Derived {
        namespace: String,
        derivation: CodeQueryStableOwnerDerivation,
        semantic_key: String,
    },
}

impl<'de> Deserialize<'de> for CodeQueryStableOwnerCandidate {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct DeclarationWire {
            namespace: String,
            id: String,
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct DerivedWire {
            namespace: String,
            derivation: CodeQueryStableOwnerDerivation,
            semantic_key: String,
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Wire {
            Declaration(DeclarationWire),
            Derived(DerivedWire),
        }

        match Wire::deserialize(deserializer)? {
            Wire::Declaration(wire) => Ok(Self::Declaration {
                namespace: wire.namespace,
                id: wire.id,
            }),
            Wire::Derived(wire) => Ok(Self::Derived {
                namespace: wire.namespace,
                derivation: wire.derivation,
                semantic_key: wire.semantic_key,
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CodeQueryStableOwnerDerivation {
    CanonicalAstIdentity,
    SemanticWireId,
}

/// One borrowed scalar projected from a public CodeQuery result row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeQueryRowScalarRef<'a> {
    StableId(&'a str),
    String(&'a str),
    StringList(&'a [String]),
    IntegerList(&'a [u64]),
    Integer(u64),
    Boolean(bool),
    ConstrainedEnum(&'a str),
    DeclarationIdentity(&'a str),
    SiteValue(SiteConstantRef<'a>),
}

/// A written constant, distinct from raw strings and declaration identities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SiteConstantRef<'a> {
    Str(&'a str),
    Int { negative: bool, magnitude: &'a str },
    Bool(bool),
    Null,
}

impl<'a> SiteConstantRef<'a> {
    /// Normalize an already-decoded decimal value, never source syntax.
    pub fn integer(decimal: &'a str, negative: bool) -> Option<Self> {
        let (signed_negative, digits) = if let Some(rest) = decimal.strip_prefix('-') {
            (true, rest)
        } else {
            (false, decimal.strip_prefix('+').unwrap_or(decimal))
        };
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let trimmed = digits.trim_start_matches('0');
        let magnitude = if trimmed.is_empty() {
            &digits[digits.len() - 1..]
        } else {
            trimmed
        };
        Some(Self::Int {
            negative: (negative || signed_negative) && magnitude != "0",
            magnitude,
        })
    }

    pub fn to_owned(self) -> SiteConstant {
        match self {
            Self::Str(value) => SiteConstant::Str(value.into()),
            Self::Bool(value) => SiteConstant::Bool(value),
            Self::Null => SiteConstant::Null,
            Self::Int {
                negative,
                magnitude,
            } => SiteConstant::Int {
                negative,
                magnitude: magnitude.into(),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum SiteConstant {
    Str(Box<str>),
    Int { negative: bool, magnitude: Box<str> },
    Bool(bool),
    Null,
}

impl SiteConstant {
    pub fn borrowed(&self) -> SiteConstantRef<'_> {
        match self {
            Self::Str(value) => SiteConstantRef::Str(value),
            Self::Bool(value) => SiteConstantRef::Bool(*value),
            Self::Null => SiteConstantRef::Null,
            Self::Int {
                negative,
                magnitude,
            } => SiteConstantRef::Int {
                negative: *negative,
                magnitude,
            },
        }
    }
}

impl CodeQueryRowScalarRef<'_> {
    pub const fn scalar_type(self) -> CodeQueryRowScalarType {
        match self {
            Self::StableId(_) => CodeQueryRowScalarType::StableId,
            Self::String(_) => CodeQueryRowScalarType::String,
            Self::StringList(_) => CodeQueryRowScalarType::StringList,
            Self::IntegerList(_) => CodeQueryRowScalarType::IntegerList,
            Self::Integer(_) => CodeQueryRowScalarType::Integer,
            Self::Boolean(_) => CodeQueryRowScalarType::Boolean,
            Self::ConstrainedEnum(_) => CodeQueryRowScalarType::ConstrainedEnum,
            Self::DeclarationIdentity(_) => CodeQueryRowScalarType::DeclarationIdentity,
            Self::SiteValue(_) => CodeQueryRowScalarType::SiteValue,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeQueryRowFieldError {
    domain: Option<DetailedCodeQueryDomain>,
    field: String,
    unknown_reason: Option<CodeQueryRowFieldUnknownReason>,
}

/// Missing evidence for a registered field is not an absent optional value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeQueryRowFieldUnknownReason {
    CallConversion(brokk_bifrost_analysis::analyzer::usages::call_conversion::ConversionUnknown),
    BindingName(super::BindingNameUnknownReason),
    SiteValue(Box<SiteValueUnknownReason>),
    SelfRecursionBoundUnavailable,
    ConfigurationValue(super::ConfigurationValueUnknownCause),
}

/// Owned counterpart of the public site-value cause; all public payload is kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SiteValueUnknownReason {
    NotConstant,
    ConstantPayloadUnavailable,
    NoSourceNode,
    NotAnalyzed { cause: SiteValueNotAnalyzedReason },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SiteValueNotAnalyzedReason {
    Unsupported {
        capability: Box<str>,
    },
    Unknown,
    ExceededBudget {
        lane: Box<str>,
        limit: usize,
        attempted: usize,
    },
    Cancelled,
    ProviderFailed {
        error: brokk_bifrost_analysis::site_context::ProviderErrorKind,
        message: Box<str>,
    },
}

impl From<&brokk_bifrost_analysis::site_context::UnknownValueCauseView> for SiteValueUnknownReason {
    fn from(value: &brokk_bifrost_analysis::site_context::UnknownValueCauseView) -> Self {
        use brokk_bifrost_analysis::site_context::{
            NotAnalyzedCauseView as N, UnknownValueCauseView as U,
        };
        match value {
            U::NotConstant => Self::NotConstant,
            U::ConstantPayloadUnavailable => Self::ConstantPayloadUnavailable,
            U::NoSourceNode => Self::NoSourceNode,
            U::NotAnalyzed { cause } => Self::NotAnalyzed {
                cause: match cause {
                    N::Unsupported { capability } => SiteValueNotAnalyzedReason::Unsupported {
                        capability: capability.as_ref().into(),
                    },
                    N::Unknown => SiteValueNotAnalyzedReason::Unknown,
                    N::ExceededBudget {
                        lane,
                        limit,
                        attempted,
                    } => SiteValueNotAnalyzedReason::ExceededBudget {
                        lane: lane.as_ref().into(),
                        limit: *limit,
                        attempted: *attempted,
                    },
                    N::Cancelled => SiteValueNotAnalyzedReason::Cancelled,
                    N::ProviderFailed { error, message } => {
                        SiteValueNotAnalyzedReason::ProviderFailed {
                            error: *error,
                            message: message.as_ref().into(),
                        }
                    }
                },
            },
        }
    }
}

impl From<brokk_bifrost_analysis::site_context::UnknownValueCauseRef<'_>>
    for SiteValueUnknownReason
{
    fn from(value: brokk_bifrost_analysis::site_context::UnknownValueCauseRef<'_>) -> Self {
        use brokk_bifrost_analysis::site_context::{
            self, NotAnalyzedCause as N, UnknownValueCauseRef as U,
        };
        match value {
            U::NotConstant => Self::NotConstant,
            U::ConstantPayloadUnavailable => Self::ConstantPayloadUnavailable,
            U::NoSourceNode => Self::NoSourceNode,
            U::NotAnalyzed(cause) => Self::NotAnalyzed {
                cause: match cause {
                    N::Unsupported(capability) => SiteValueNotAnalyzedReason::Unsupported {
                        capability: capability.label().into(),
                    },
                    N::Unknown => SiteValueNotAnalyzedReason::Unknown,
                    N::ExceededBudget(exceeded) => SiteValueNotAnalyzedReason::ExceededBudget {
                        lane: exceeded.dimension().public_lane().label().into(),
                        limit: exceeded.limit(),
                        attempted: exceeded.attempted(),
                    },
                    N::Cancelled => SiteValueNotAnalyzedReason::Cancelled,
                    N::ProviderFailed(error) => SiteValueNotAnalyzedReason::ProviderFailed {
                        error: site_context::provider_error_kind(error),
                        message: error.to_string().into(),
                    },
                },
            },
        }
    }
}

impl CodeQueryRowFieldError {
    /// The refusal any reader of a row's field surface raises for a field the
    /// row's domain does not declare.
    ///
    /// Named here rather than built at each reader, because a projection of a
    /// row must refuse exactly what the row itself refuses.
    pub fn unregistered(domain: DetailedCodeQueryDomain, field: &str) -> Self {
        Self {
            domain: Some(domain),
            field: field.to_string(),
            unknown_reason: None,
        }
    }

    pub fn unknown(
        domain: DetailedCodeQueryDomain,
        field: &str,
        reason: CodeQueryRowFieldUnknownReason,
    ) -> Self {
        Self {
            domain: Some(domain),
            field: field.to_owned(),
            unknown_reason: Some(reason),
        }
    }

    pub fn unknown_reason(&self) -> Option<CodeQueryRowFieldUnknownReason> {
        self.unknown_reason.clone()
    }

    pub const fn domain(&self) -> Option<DetailedCodeQueryDomain> {
        self.domain
    }

    /// Refuse a query-local pair field that is not present on either side.
    pub fn unregistered_pair(field: &str) -> Self {
        Self {
            domain: None,
            field: field.to_owned(),
            unknown_reason: None,
        }
    }

    pub fn field(&self) -> &str {
        &self.field
    }
}

impl std::fmt::Display for CodeQueryRowFieldError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(reason) = &self.unknown_reason {
            return write!(
                formatter,
                "field `{}.{}` has unknown evidence: {reason:?}",
                self.domain.map_or("pair", DetailedCodeQueryDomain::label),
                self.field,
            );
        }
        write!(
            formatter,
            "field `{}` is not registered for CodeQuery domain `{}`",
            self.field,
            self.domain.map_or("pair", DetailedCodeQueryDomain::label)
        )
    }
}

impl std::error::Error for CodeQueryRowFieldError {}

/// A typed borrowed view over one public CodeQuery result row.
#[derive(Debug, Clone, Copy)]
pub struct CodeQueryRowRef<'a> {
    value: &'a CodeQueryResultValue,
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
macro_rules! detailed_row_impls {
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
            /// The provenance identities every terminal row of this domain
            /// carries. Declared with the domain, so a new domain cannot reach
            /// a run-time assertion with no entry.
            const fn terminal_identities(domain: $domain) -> DetailedTerminalIdentities {
                match domain {
                    $($domain::$variant => DetailedTerminalIdentities::$identities,)+
                }
            }

        impl $key {
            /// The domain this typed key addresses.
            pub const fn domain(&self) -> $domain {
                match self {
                    $(Self::$variant { .. } => $domain::$variant,)+
                }
            }
        }

        impl $row {
            /// The exact display region of this row's own source anchor. `None`
            /// when the row has no source region of its own (a file row, or an
            /// evidence row whose location is its site's outcome row).
            pub fn display_range(&self) -> Option<CodeQueryRange> {
                match self {
                    $(Self::$variant { value: $value } => $range,)+
                    Self::Pair { value } => value.left.value.display_range(),
                }
            }

            pub const fn detailed_domain(&self) -> Option<$domain> {
                match self {
                    $(Self::$variant { .. } => Some($domain::$variant),)+
                    Self::Pair { .. } => None,
                }
            }
        }
    };
}

/// The display anchor of a row whose claim is about a whole build file
/// (#2448): its first line.
///
/// A topology row states what one build file declares. The topology vocabulary
/// deliberately records no position inside that file, and recovering one would
/// mean locating the declaration by scanning the build file's text -- the
/// lexical inference the module exists to refuse. The first line names the file
/// without claiming a position within it, and `BUILD_FILE_ANCHOR_SPAN` is the
/// matching empty byte span, so a finding on a topology row is a file-level
/// finding that still carries a location a renderer can print.
pub const BUILD_FILE_ANCHOR_RANGE: CodeQueryRange = CodeQueryRange {
    start_line: 1,
    start_column: 1,
    end_line: 1,
    end_column: 1,
};

/// The byte span that pairs with [`BUILD_FILE_ANCHOR_RANGE`].
pub const BUILD_FILE_ANCHOR_SPAN: std::ops::Range<usize> = 0..0;

/// Which provenance identities a terminal row of one domain carries.
///
/// This is the shape only; the identity values themselves travel on the row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DetailedTerminalIdentities {
    None,
    Primary,
    ReferenceTarget,
    Call,
}

impl DetailedTerminalIdentities {
    fn of(identities: &DetailedCodeQueryProvenanceIdentities) -> Self {
        match identities {
            DetailedCodeQueryProvenanceIdentities::None => Self::None,
            DetailedCodeQueryProvenanceIdentities::Primary(_) => Self::Primary,
            DetailedCodeQueryProvenanceIdentities::ReferenceTarget(_) => Self::ReferenceTarget,
            DetailedCodeQueryProvenanceIdentities::Call { .. } => Self::Call,
        }
    }
}

crate::structural::rows::rql_detailed_row_registry!(detailed_row_impls);

impl CodeQueryResultValue {
    pub fn row(&self) -> CodeQueryRowRef<'_> {
        CodeQueryRowRef { value: self }
    }
}

impl<'a> CodeQueryRowRef<'a> {
    pub const fn domain(self) -> Option<DetailedCodeQueryDomain> {
        self.value.detailed_domain()
    }

    pub fn fields(self) -> &'static [CodeQueryRowField] {
        self.domain()
            .map_or(&[], DetailedCodeQueryDomain::row_fields)
    }

    /// Read a scalar, preserving the distinction between an absent optional
    /// value (`Ok(None)`) and unavailable proof (`Err` with `unknown_reason`).
    pub fn field(
        self,
        name: &str,
    ) -> Result<Option<CodeQueryRowScalarRef<'a>>, CodeQueryRowFieldError> {
        if let CodeQueryResultValue::Pair { value } = self.value {
            let (side, field) = name
                .split_once('.')
                .ok_or_else(|| CodeQueryRowFieldError::unregistered_pair(name))?;
            let item = match side {
                "left" => &value.left,
                "right" => &value.right,
                _ => return Err(CodeQueryRowFieldError::unregistered_pair(name)),
            };
            let source = if item.row_projection.is_empty() {
                field
            } else {
                item.row_projection
                    .iter()
                    .find(|column| column.name == field)
                    .map(|column| column.source.as_str())
                    .ok_or_else(|| CodeQueryRowFieldError::unregistered_pair(name))?
            };
            return item.value.row().field(source);
        }
        let domain = self.domain().expect("non-pair result has a native domain");
        checked_row_scalar(domain, name, || {
            if name == "site.value" {
                let site = match self.value {
                    CodeQueryResultValue::ExpressionSite { value } => Some(&value.site),
                    CodeQueryResultValue::CallArgument { value } => Some(&value.site),
                    CodeQueryResultValue::CallBinding { value } => value.site.as_ref(),
                    _ => unreachable!("site.value is registered only for site rows"),
                };
                return site.map_or(Ok(None), |site| project_site_value(&site.value).map(Some));
            }
            if name == "self_recursion_bound"
                && let CodeQueryResultValue::CallSite { value } = self.value
                && value.self_recursion_bound.is_none()
            {
                return Err(CodeQueryRowFieldUnknownReason::SelfRecursionBoundUnavailable);
            }
            if name == "conversion"
                && let CodeQueryResultValue::CallBinding { value } = self.value
                && let Some(reason) = value.conversion_reason
            {
                return Err(CodeQueryRowFieldUnknownReason::CallConversion(reason));
            }
            if name == "value"
                && let CodeQueryResultValue::ConfigurationFact { value } = self.value
                && let Some(cause) = value.value_unknown_cause
            {
                return Err(CodeQueryRowFieldUnknownReason::ConfigurationValue(cause));
            }
            if name == "name"
                && let CodeQueryResultValue::AssignmentRelation { value } = self.value
                && let Some(reason) = value.name_reason
            {
                return Err(CodeQueryRowFieldUnknownReason::BindingName(reason));
            }
            Ok(project_code_query_row_field(self.value, name))
        })
    }
}

fn project_site_value(
    value: &brokk_bifrost_analysis::site_context::SiteValueView,
) -> Result<CodeQueryRowScalarRef<'_>, CodeQueryRowFieldUnknownReason> {
    use brokk_bifrost_analysis::site_context::{KnownValueView, SiteValueView};
    let constant = match value {
        SiteValueView::Known {
            value: KnownValueView::Str { value },
        } => SiteConstantRef::Str(value),
        SiteValueView::Known {
            value: KnownValueView::Int { value },
        } => SiteConstantRef::integer(value, false).ok_or_else(|| {
            CodeQueryRowFieldUnknownReason::SiteValue(Box::new(
                SiteValueUnknownReason::ConstantPayloadUnavailable,
            ))
        })?,
        SiteValueView::Known {
            value: KnownValueView::Bool { value },
        } => SiteConstantRef::Bool(*value),
        SiteValueView::Known {
            value: KnownValueView::Null,
        } => SiteConstantRef::Null,
        SiteValueView::Unknown { cause } => {
            return Err(CodeQueryRowFieldUnknownReason::SiteValue(Box::new(
                cause.into(),
            )));
        }
    };
    Ok(CodeQueryRowScalarRef::SiteValue(constant))
}

/// Validate every scalar producer against the one registered row surface.
/// Native execution and already presented rows preserve the same distinction
/// between absent optional data and evidence that is unavailable.
pub fn checked_row_scalar<'a>(
    domain: DetailedCodeQueryDomain,
    name: &str,
    project: impl FnOnce() -> Result<Option<CodeQueryRowScalarRef<'a>>, CodeQueryRowFieldUnknownReason>,
) -> Result<Option<CodeQueryRowScalarRef<'a>>, CodeQueryRowFieldError> {
    let Some(schema) = domain.row_fields().iter().find(|field| field.name == name) else {
        return Err(CodeQueryRowFieldError::unregistered(domain, name));
    };
    let value =
        project().map_err(|reason| CodeQueryRowFieldError::unknown(domain, name, reason))?;
    debug_assert!(
        value.is_none() || value.is_some_and(|value| value.scalar_type() == schema.scalar_type),
        "registered CodeQuery row field projector returned the wrong scalar type"
    );
    debug_assert!(
        schema.nullable || value.is_some(),
        "required CodeQuery row field `{}.{}` projected no value",
        domain.label(),
        schema.name
    );
    debug_assert!(
        field_value_is_in_domain(*schema, value),
        "CodeQuery row field `{}.{}` projected a value outside its registered domain: {value:?}",
        domain.label(),
        schema.name
    );
    Ok(value)
}

/// Whether one projected scalar respects the value domain its field declares.
///
/// Enum-typed fields are the only ones with a domain, and an absent optional
/// value is always in domain. This is the producer-side half of issue #2515:
/// the loader rejects a policy literal that no row can hold, and this rejects a
/// producer that writes a label the registry does not publish.
pub fn field_value_is_in_domain(
    field: CodeQueryRowField,
    value: Option<CodeQueryRowScalarRef<'_>>,
) -> bool {
    let (Some(domain), Some(CodeQueryRowScalarRef::ConstrainedEnum(label))) =
        (field.value_domain, value)
    else {
        return true;
    };
    domain.admits(label)
}

#[allow(clippy::too_many_lines)]
fn project_code_query_row_field<'a>(
    value: &'a CodeQueryResultValue,
    name: &str,
) -> Option<CodeQueryRowScalarRef<'a>> {
    use CodeQueryRowScalarRef as Scalar;
    match (value, name) {
        (CodeQueryResultValue::StructuralMatch { value }, "path") => {
            Some(Scalar::String(&value.path))
        }
        (CodeQueryResultValue::Declaration { value }, "path") => Some(Scalar::String(&value.path)),
        (CodeQueryResultValue::CallSite { value }, "path") => Some(Scalar::String(&value.path)),
        (CodeQueryResultValue::CallShape { value }, "path") => Some(Scalar::String(&value.path)),
        (CodeQueryResultValue::CallBinding { value }, "path") => Some(Scalar::String(&value.path)),
        (CodeQueryResultValue::StructuralMatch { value }, "id") => {
            value.id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::StructuralMatch { value }, "ast_id") => {
            value.ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::StructuralMatch { value }, "parent_ast_id") => value
            .relations
            .as_deref()
            .and_then(|relations| relations.parent_ast_id.as_deref())
            .map(Scalar::StableId),
        (CodeQueryResultValue::StructuralMatch { value }, "left_ast_id") => value
            .relations
            .as_deref()
            .and_then(|relations| relations.left_ast_id.as_deref())
            .map(Scalar::StableId),
        (CodeQueryResultValue::StructuralMatch { value }, "right_ast_id") => value
            .relations
            .as_deref()
            .and_then(|relations| relations.right_ast_id.as_deref())
            .map(Scalar::StableId),
        (CodeQueryResultValue::StructuralMatch { value }, "object_ast_id") => value
            .relations
            .as_deref()
            .and_then(|relations| relations.object_ast_id.as_deref())
            .map(Scalar::StableId),
        (CodeQueryResultValue::StructuralMatch { value }, "object_name") => value
            .relations
            .as_deref()
            .and_then(|relations| relations.object_name.as_deref())
            .map(Scalar::String),
        (CodeQueryResultValue::StructuralMatch { value }, "callee_ast_id") => value
            .relations
            .as_deref()
            .and_then(|relations| relations.callee_ast_id.as_deref())
            .map(Scalar::StableId),
        (CodeQueryResultValue::StructuralMatch { value }, "receiver_ast_id") => value
            .relations
            .as_deref()
            .and_then(|relations| relations.receiver_ast_id.as_deref())
            .map(Scalar::StableId),
        (CodeQueryResultValue::StructuralMatch { value }, "enclosing_callable_ast_id") => value
            .relations
            .as_deref()
            .and_then(|relations| relations.enclosing_callable_ast_id.as_deref())
            .map(Scalar::StableId),
        (CodeQueryResultValue::StructuralMatch { value }, "name") => value
            .relations
            .as_deref()
            .and_then(|relations| relations.name.as_deref())
            .map(Scalar::String),
        (CodeQueryResultValue::StructuralMatch { value }, "string_value") => value
            .relations
            .as_deref()
            .and_then(|relations| relations.string_value.as_deref())
            .map(Scalar::String),
        (CodeQueryResultValue::StructuralMatch { value }, "construct") => value
            .relations
            .as_deref()
            .and_then(|relations| relations.construct.as_deref())
            .map(Scalar::String),
        (CodeQueryResultValue::StructuralMatch { value }, "occurrence_role") => value
            .relations
            .as_deref()
            .and_then(|relations| relations.occurrence_role)
            .map(Scalar::ConstrainedEnum),
        (CodeQueryResultValue::StructuralMatch { value }, "element_index") => value
            .relations
            .as_deref()
            .and_then(|relations| relations.element_index)
            .map(|index| Scalar::Integer(index as u64)),
        (CodeQueryResultValue::StructuralMatch { value }, "element_count") => value
            .relations
            .as_deref()
            .and_then(|relations| relations.element_count)
            .map(|count| Scalar::Integer(count as u64)),
        (CodeQueryResultValue::StructuralMatch { value }, "is_last_element") => value
            .relations
            .as_deref()
            .and_then(|relations| relations.is_last_element)
            .map(Scalar::Boolean),
        (CodeQueryResultValue::StructuralMatch { value }, "parameter_index") => value
            .relations
            .as_deref()
            .and_then(|relations| relations.parameter_index)
            .map(|index| Scalar::Integer(index as u64)),
        (CodeQueryResultValue::StructuralMatch { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::StructuralMatch { value }, "kind") => {
            Some(Scalar::ConstrainedEnum(value.kind))
        }
        (CodeQueryResultValue::StructuralMatch { value }, "python_import_complete") => value
            .python_import
            .as_ref()
            .map(|site| Scalar::Boolean(site.complete)),
        (CodeQueryResultValue::StructuralMatch { value }, "python_import_form") => value
            .python_import
            .as_ref()
            .and_then(|site| site.form.map(Scalar::ConstrainedEnum)),
        (CodeQueryResultValue::StructuralMatch { value }, "python_import_module") => value
            .python_import
            .as_ref()
            .and_then(|site| site.module.as_deref().map(Scalar::String)),
        (CodeQueryResultValue::StructuralMatch { value }, "python_import_name") => value
            .python_import
            .as_ref()
            .and_then(|site| site.name.as_deref().map(Scalar::String)),
        (CodeQueryResultValue::StructuralMatch { value }, "python_import_alias") => value
            .python_import
            .as_ref()
            .and_then(|site| site.alias.as_deref().map(Scalar::String)),
        (CodeQueryResultValue::StructuralMatch { value }, "python_import_modules") => value
            .python_import
            .as_ref()
            .map(|site| Scalar::StringList(&site.modules)),
        (CodeQueryResultValue::StructuralMatch { value }, "python_import_names") => value
            .python_import
            .as_ref()
            .map(|site| Scalar::StringList(&site.names)),
        (CodeQueryResultValue::StructuralMatch { value }, "python_import_aliases") => value
            .python_import
            .as_ref()
            .map(|site| Scalar::StringList(&site.aliases)),
        (CodeQueryResultValue::StructuralMatch { value }, "python_import_wildcard") => value
            .python_import
            .as_ref()
            .map(|site| Scalar::Boolean(site.wildcard)),
        (CodeQueryResultValue::StructuralMatch { value }, "python_import_module_scope") => value
            .python_import
            .as_ref()
            .and_then(|site| site.module_scope.map(Scalar::Boolean)),
        (CodeQueryResultValue::StructuralMatch { value }, "python_import_source_order") => value
            .python_import
            .as_ref()
            .map(|site| Scalar::Integer(site.source_order)),
        (CodeQueryResultValue::StructuralMatch { value }, "python_import_target_paths") => value
            .python_import
            .as_ref()
            .map(|site| Scalar::StringList(&site.target_paths)),
        (CodeQueryResultValue::StructuralMatch { value }, "python_import_target_status") => value
            .python_import
            .as_ref()
            .map(|site| Scalar::ConstrainedEnum(site.target_status)),
        (CodeQueryResultValue::StructuralMatch { value }, "python_import_repeated") => value
            .python_import
            .as_ref()
            .map(|site| Scalar::Boolean(site.repeated)),
        (CodeQueryResultValue::StructuralMatch { value }, "python_import_duplicate") => value
            .python_import
            .as_ref()
            .and_then(|site| site.duplicate.map(Scalar::Boolean)),
        (
            CodeQueryResultValue::StructuralMatch { value },
            "python_import_in_import_error_handler",
        ) => value
            .python_import
            .as_ref()
            .and_then(|site| site.in_import_error_handler.map(Scalar::Boolean)),
        (CodeQueryResultValue::StructuralMatch { value }, "python_import_in_main_guard") => value
            .python_import
            .as_ref()
            .and_then(|site| site.in_main_guard.map(Scalar::Boolean)),
        (CodeQueryResultValue::StructuralMatch { value }, "python_import_mixed_form") => value
            .python_import
            .as_ref()
            .map(|site| Scalar::Boolean(site.mixed_form)),
        (CodeQueryResultValue::StructuralMatch { value }, "python_import_own_module") => value
            .python_import
            .as_ref()
            .and_then(|site| site.own_module.map(Scalar::Boolean)),
        (CodeQueryResultValue::StructuralMatch { value }, "python_import_polluting") => value
            .python_import
            .as_ref()
            .and_then(|site| site.polluting.map(Scalar::Boolean)),
        (CodeQueryResultValue::StructuralMatch { value }, "python_import_export_state") => value
            .python_import
            .as_ref()
            .map(|site| Scalar::ConstrainedEnum(site.export_state)),
        (CodeQueryResultValue::StructuralMatch { value }, "python_import_cycle_state") => value
            .python_import
            .as_ref()
            .and_then(|site| site.cycle_state.map(Scalar::ConstrainedEnum)),
        (CodeQueryResultValue::Declaration { value }, "id") => {
            value.id.as_deref().map(Scalar::DeclarationIdentity)
        }
        (CodeQueryResultValue::Declaration { value }, "site_id") => {
            value.site_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::Declaration { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::Declaration { value }, "kind") => {
            Some(Scalar::ConstrainedEnum(value.kind))
        }
        (CodeQueryResultValue::Declaration { value }, "fq_name") => {
            Some(Scalar::String(&value.fq_name))
        }
        (CodeQueryResultValue::Procedure { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::Procedure { value }, "artifact_id") => {
            Some(Scalar::StableId(&value.artifact_id))
        }
        (CodeQueryResultValue::Procedure { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::Procedure { value }, "dialect") => {
            Some(Scalar::ConstrainedEnum(value.dialect))
        }
        (CodeQueryResultValue::Procedure { value }, "procedure_kind") => {
            Some(Scalar::ConstrainedEnum(value.procedure_kind))
        }
        (CodeQueryResultValue::ProgramPoint { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::ProgramPoint { value }, "procedure_id") => {
            Some(Scalar::StableId(&value.procedure_id))
        }
        (CodeQueryResultValue::ProgramPoint { value }, "boundary") => Some(
            Scalar::ConstrainedEnum(CodeQueryProgramPointBoundary::row_label(value.boundary)),
        ),
        (CodeQueryResultValue::ControlEdge { value }, "source_id") => {
            Some(Scalar::StableId(&value.source.id))
        }
        (CodeQueryResultValue::ControlEdge { value }, "target_id") => {
            Some(Scalar::StableId(&value.target.id))
        }
        (CodeQueryResultValue::ProgramPoint { value }, "event_count") => {
            Some(Scalar::Integer(value.event_count as u64))
        }
        (CodeQueryResultValue::ControlEdge { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::ControlEdge { value }, "procedure_id") => {
            Some(Scalar::StableId(&value.procedure_id))
        }
        (CodeQueryResultValue::ControlEdge { value }, "edge_kind") => {
            Some(Scalar::ConstrainedEnum(value.edge_kind))
        }
        (CodeQueryResultValue::TypestateFinding { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::TypestateFinding { value }, "protocol_ref") => {
            Some(Scalar::StableId(&value.protocol_ref))
        }
        (CodeQueryResultValue::TypestateFinding { value }, "path_proven") => {
            Some(Scalar::Boolean(value.path_proven))
        }
        (CodeQueryResultValue::TypestateFinding { value }, "path_complete") => {
            Some(Scalar::Boolean(value.path_complete))
        }
        (CodeQueryResultValue::TypestateFinding { value }, "analysis_complete") => {
            Some(Scalar::Boolean(value.analysis_complete))
        }
        (CodeQueryResultValue::TypestateFinding { value }, "abstained") => {
            Some(Scalar::Boolean(value.abstained))
        }
        (CodeQueryResultValue::TypestateWitness { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::TypestateWitness { value }, "finding_id") => {
            Some(Scalar::StableId(&value.finding_id))
        }
        (CodeQueryResultValue::TypestateWitness { value }, "witness_index") => {
            Some(Scalar::Integer(value.witness_index as u64))
        }
        (CodeQueryResultValue::TypestateWitness { value }, "truncated") => {
            Some(Scalar::Boolean(value.truncated))
        }
        (CodeQueryResultValue::FlowEndpoint { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::FlowEndpoint { value }, "plan_ref") => {
            Some(Scalar::StableId(&value.plan_ref))
        }
        (CodeQueryResultValue::FlowEndpoint { value }, "ambiguous") => {
            Some(Scalar::Boolean(value.ambiguous))
        }
        (CodeQueryResultValue::FlowEndpoint { value }, "status") => {
            Some(Scalar::ConstrainedEnum(value.status.label()))
        }
        (CodeQueryResultValue::FlowEndpoint { value }, "reason") => {
            value.reason.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::FlowWitness { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::FlowWitness { value }, "endpoint_id") => {
            Some(Scalar::StableId(&value.endpoint_id))
        }
        (CodeQueryResultValue::FlowWitness { value }, "witness_index") => {
            Some(Scalar::Integer(value.witness_index as u64))
        }
        (CodeQueryResultValue::FlowWitness { value }, "truncated") => {
            Some(Scalar::Boolean(value.truncated))
        }
        (CodeQueryResultValue::ClassSetRow { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::ClassSetRow { value }, "member") => {
            Some(Scalar::String(&value.member))
        }
        (CodeQueryResultValue::ClassSetRow { value }, "class") => {
            value.class.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::ClassSetRow { value }, "origin") => {
            Some(Scalar::ConstrainedEnum(&value.origin))
        }
        (CodeQueryResultValue::ClassSetRow { value }, "guard_only") => {
            value.guard_only.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::ClassSetRow { value }, "status") => {
            Some(Scalar::ConstrainedEnum(value.status))
        }
        (CodeQueryResultValue::AbsentMemberFinding { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::AbsentMemberFinding { value }, "member") => {
            Some(Scalar::String(&value.member))
        }
        (CodeQueryResultValue::AbsentMemberFinding { value }, "class") => {
            Some(Scalar::String(&value.class))
        }
        (CodeQueryResultValue::AbsentMemberFinding { value }, "caller") => {
            Some(Scalar::String(&value.caller))
        }
        (CodeQueryResultValue::AbsentMemberFinding { value }, "witness_steps") => {
            Some(Scalar::Integer(value.witness_steps as u64))
        }
        (CodeQueryResultValue::AbsentMemberFinding { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::AbsentMemberFinding { value }, "condition") => {
            value.condition.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::AbsentMemberFinding { value }, "also_fails_at") => {
            Some(Scalar::StringList(&value.also_fails_at))
        }
        (CodeQueryResultValue::AbsentMemberWitness { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::AbsentMemberWitness { value }, "finding_id") => {
            Some(Scalar::StableId(&value.finding_id))
        }
        (CodeQueryResultValue::AbsentMemberWitness { value }, "witness_index") => {
            Some(Scalar::Integer(value.witness_index as u64))
        }
        (CodeQueryResultValue::AbsentMemberWitness { value }, "retained_bytes") => {
            Some(Scalar::Integer(value.retained_bytes as u64))
        }
        (CodeQueryResultValue::AbsentMemberWitness { value }, "truncated") => {
            Some(Scalar::Boolean(value.truncated))
        }
        (CodeQueryResultValue::AbsentMemberWitness { value }, "omitted_steps_lower_bound") => {
            Some(Scalar::Integer(value.omitted_steps_lower_bound as u64))
        }
        (CodeQueryResultValue::AbsentMemberWitness { value }, "alternatives_truncated") => {
            Some(Scalar::Boolean(value.alternatives_truncated))
        }
        (CodeQueryResultValue::AbsentMemberWitness { value }, "retention_truncated") => {
            Some(Scalar::Boolean(value.retention_truncated))
        }
        (CodeQueryResultValue::AbsentMemberWitness { value }, "witness_status") => {
            Some(Scalar::ConstrainedEnum(value.witness_status.as_str()))
        }
        (CodeQueryResultValue::AbsentMemberWitness { value }, "unavailable_reason") => {
            value.unavailable_reason.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::TaintFinding { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::TaintFinding { value }, "sink_event_id") => {
            Some(Scalar::StableId(&value.sink_event_id))
        }
        (CodeQueryResultValue::TaintFinding { value }, "origins_truncated") => {
            Some(Scalar::Boolean(value.origins_truncated))
        }
        (CodeQueryResultValue::TaintFinding { value }, "witnesses_truncated") => {
            Some(Scalar::Boolean(value.witnesses_truncated))
        }
        (CodeQueryResultValue::TaintFinding { value }, "ambiguous") => {
            Some(Scalar::Boolean(value.ambiguous))
        }
        (CodeQueryResultValue::File { value }, "path") => Some(Scalar::String(&value.path)),
        (CodeQueryResultValue::File { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::File { value }, "package_fq") => {
            value.package_fq.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::File { value }, "package_syntactic") => {
            value.package_syntactic.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::ReferenceSite { value }, "target_id") => {
            value.target.id.as_deref().map(Scalar::DeclarationIdentity)
        }
        (CodeQueryResultValue::ReferenceSite { value }, "usage_kind") => {
            Some(Scalar::ConstrainedEnum(value.usage_kind))
        }
        (CodeQueryResultValue::ReferenceSite { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::CallSite { value }, "caller_id") => {
            value.caller.id.as_deref().map(Scalar::DeclarationIdentity)
        }
        (CodeQueryResultValue::CallSite { value }, "site_id") => {
            value.site_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::CallSite { value }, "program_point_id") => {
            value.program_point_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::CallSite { value }, "callee_id") => value
            .callee
            .as_ref()
            .and_then(|callee| callee.id.as_deref())
            .map(Scalar::DeclarationIdentity),
        (CodeQueryResultValue::CallSite { value }, "target_id") => {
            value.target_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::CallSite { value }, "target_fq_name") => {
            value.target_fq_name.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallSite { value }, "boundary_kind") => {
            value.boundary_kind.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallSite { value }, "target_reason") => {
            value.target_reason.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallSite { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::CallSite { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::CallSite { value }, "call_kind") => {
            Some(Scalar::ConstrainedEnum(value.call_kind))
        }
        (CodeQueryResultValue::CallSite { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::CallSite { value }, "self_recursion_bound") => value
            .self_recursion_bound
            .map(|verdict| Scalar::ConstrainedEnum(verdict.label())),
        (CodeQueryResultValue::CallSite { value }, "receiver_kind") => {
            Some(Scalar::ConstrainedEnum(value.receiver_kind))
        }
        (CodeQueryResultValue::CallSite { value }, "argument_identity") => {
            value.argument_identity.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::CallSite { value }, "caller_parameter_identity") => value
            .caller_parameter_identity
            .as_deref()
            .map(Scalar::StableId),
        (CodeQueryResultValue::ExpressionSite { value }, "input_kind") => {
            Some(Scalar::ConstrainedEnum(value.input_kind))
        }
        (CodeQueryResultValue::ExpressionSite { value }, "parameter_index") => value
            .parameter_index
            .map(|index| Scalar::Integer(index as u64)),
        (CodeQueryResultValue::ExpressionSite { value }, "parameter_name") => {
            value.parameter_name.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::JsxAttributeValue { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::JsxAttributeValue { value }, "ast_id") => {
            Some(Scalar::StableId(&value.ast_id))
        }
        (CodeQueryResultValue::JsxAttributeValue { value }, "element_identity") => {
            Some(Scalar::ConstrainedEnum(value.element_identity))
        }
        (CodeQueryResultValue::JsxAttributeValue { value }, "element_name") => {
            value.element_name.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::JsxAttributeValue { value }, "attribute_kind") => {
            Some(Scalar::ConstrainedEnum(value.attribute_kind))
        }
        (CodeQueryResultValue::JsxAttributeValue { value }, "attribute_name") => {
            value.attribute_name.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::JsxAttributeValue { value }, "property_name") => {
            value.property_name.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::JsxAttributeValue { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::JsxAttributeValue { value }, "reason") => {
            value.reason.map(Scalar::String)
        }
        (CodeQueryResultValue::JsxAttributeValue { value }, "component_id") => value
            .component
            .as_ref()
            .and_then(|target| target.id.as_deref())
            .map(Scalar::DeclarationIdentity),
        (CodeQueryResultValue::JsxAttributeValue { value }, "attribute_target_id") => value
            .attribute_target
            .as_ref()
            .and_then(|target| target.id.as_deref())
            .map(Scalar::DeclarationIdentity),
        (CodeQueryResultValue::ReceiverAnalysis { value }, "analysis_kind") => {
            Some(Scalar::ConstrainedEnum(value.analysis_kind))
        }
        (CodeQueryResultValue::ReceiverAnalysis { value }, "site_id") => {
            Some(Scalar::StableId(&value.site_id))
        }
        (CodeQueryResultValue::ReceiverAnalysis { value }, "site_ast_id") => {
            value.site_ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ReceiverAnalysis { value }, "outcome") => {
            Some(Scalar::ConstrainedEnum(value.outcome))
        }
        (CodeQueryResultValue::ReceiverAnalysis { value }, "capture") => {
            value.capture.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::MemberTargetAnalysis { value }, "site_id") => {
            Some(Scalar::StableId(&value.site_id))
        }
        (CodeQueryResultValue::MemberTargetAnalysis { value }, "site_ast_id") => {
            value.site_ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::MemberTargetAnalysis { value }, "outcome") => {
            Some(Scalar::ConstrainedEnum(value.outcome))
        }
        (CodeQueryResultValue::MemberTargetAnalysis { value }, "capture") => {
            value.capture.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::MemberTargetAnalysis { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::MemberTargetAnalysis { value }, "target_count") => {
            Some(Scalar::Integer(value.member_targets.len() as u64))
        }
        (CodeQueryResultValue::ReceiverOutcome { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::ReceiverOutcome { value }, "site_id") => {
            Some(Scalar::StableId(&value.site_id))
        }
        (CodeQueryResultValue::ReceiverOutcome { value }, "site_ast_id") => {
            value.site_ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ReceiverOutcome { value }, "analysis_kind") => {
            Some(Scalar::ConstrainedEnum(value.analysis_kind))
        }
        (CodeQueryResultValue::ReceiverOutcome { value }, "outcome") => {
            Some(Scalar::ConstrainedEnum(value.outcome))
        }
        (CodeQueryResultValue::ReceiverOutcome { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::ReceiverOutcome { value }, "candidate_count") => {
            Some(Scalar::Integer(value.candidate_count as u64))
        }
        (CodeQueryResultValue::ReceiverOutcome { value }, "candidates_truncated") => {
            Some(Scalar::Boolean(value.candidates_truncated))
        }
        (CodeQueryResultValue::ReceiverOutcome { value }, "semantic_unsupported") => {
            value.semantic_unsupported.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::FieldWriteValue { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::FieldWriteValue { value }, "write_site_id") => {
            Some(Scalar::StableId(&value.write_site_id))
        }
        (CodeQueryResultValue::FieldWriteValue { value }, "assignment_ast_id") => {
            Some(Scalar::StableId(&value.assignment_ast_id))
        }
        (CodeQueryResultValue::FieldWriteValue { value }, "left_ast_id") => {
            Some(Scalar::StableId(&value.left_ast_id))
        }
        (CodeQueryResultValue::FieldWriteValue { value }, "receiver_ast_id") => {
            Some(Scalar::StableId(&value.receiver_ast_id))
        }
        (CodeQueryResultValue::FieldWriteValue { value }, "member_ast_id") => {
            Some(Scalar::StableId(&value.member_ast_id))
        }
        (CodeQueryResultValue::FieldWriteValue { value }, "rhs_ast_id") => {
            Some(Scalar::StableId(&value.rhs_ast_id))
        }
        (CodeQueryResultValue::FieldWriteValue { value }, "receiver_identity_id") => {
            Some(Scalar::StableId(&value.receiver_identity_id))
        }
        (CodeQueryResultValue::FieldWriteValue { value }, "member_target_id") => {
            Some(Scalar::StableId(&value.member_target_id))
        }
        (CodeQueryResultValue::FieldWriteValue { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::FieldWriteValue { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::FieldWriteValue { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::FieldWrite { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::FieldWrite { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::FieldWrite { value }, "field_id") => {
            Some(Scalar::StableId(&value.field_id))
        }
        (CodeQueryResultValue::FieldWrite { value }, "member_fq_name") => {
            Some(Scalar::String(&value.member_fq_name))
        }
        (CodeQueryResultValue::FieldWrite { value }, "enclosing") => {
            Some(Scalar::String(&value.enclosing))
        }
        (CodeQueryResultValue::FieldWrite { value }, "procedure_id") => {
            Some(Scalar::StableId(&value.procedure_id))
        }
        (CodeQueryResultValue::FieldWrite { value }, "program_point_id") => {
            Some(Scalar::StableId(&value.program_point_id))
        }
        (CodeQueryResultValue::FieldWrite { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::FieldWrite { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::FieldWrite { value }, "strong_update") => {
            Some(Scalar::Boolean(value.strong_update))
        }
        (CodeQueryResultValue::FieldRead { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::FieldRead { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::FieldRead { value }, "field_id") => {
            Some(Scalar::StableId(&value.field_id))
        }
        (CodeQueryResultValue::FieldRead { value }, "member_fq_name") => {
            Some(Scalar::String(&value.member_fq_name))
        }
        (CodeQueryResultValue::FieldRead { value }, "enclosing") => {
            Some(Scalar::String(&value.enclosing))
        }
        (CodeQueryResultValue::FieldRead { value }, "procedure_id") => {
            Some(Scalar::StableId(&value.procedure_id))
        }
        (CodeQueryResultValue::FieldRead { value }, "program_point_id") => {
            Some(Scalar::StableId(&value.program_point_id))
        }
        (CodeQueryResultValue::FieldRead { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::FieldRead { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::RuntimeKeyedReadValue { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::RuntimeKeyedReadValue { value }, "runtime") => {
            Some(Scalar::String(&value.runtime))
        }
        (CodeQueryResultValue::RuntimeKeyedReadValue { value }, "global") => {
            Some(Scalar::String(&value.global))
        }
        (CodeQueryResultValue::RuntimeKeyedReadValue { value }, "container") => {
            Some(Scalar::String(&value.container))
        }
        (CodeQueryResultValue::RuntimeKeyedReadValue { value }, "key_kind") => {
            Some(Scalar::ConstrainedEnum(value.key_kind))
        }
        (CodeQueryResultValue::RuntimeKeyedReadValue { value }, "property") => {
            value.property.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::RuntimeKeyedReadValue { value }, "index") => {
            value.index.map(Scalar::Integer)
        }
        (CodeQueryResultValue::RuntimeKeyedReadValue { value }, "source_origin") => {
            Some(Scalar::ConstrainedEnum(value.source_origin))
        }
        (CodeQueryResultValue::RuntimeKeyedReadValue { value }, "outcome") => {
            Some(Scalar::ConstrainedEnum(value.outcome))
        }
        (CodeQueryResultValue::RuntimeKeyedReadValue { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::RuntimeKeyedReadValue { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::RuntimeKeyedReadValue { value }, "active_model_set_hash") => {
            value.active_model_set_hash.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::RuntimeKeyedReadValue { value }, "refinement_identity") => {
            value.refinement_identity.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::RuntimeKeyedReadValue { value }, "exposure_id") => {
            value.exposure_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::RuntimeKeyedReadValue { value }, "behavior_id") => {
            value.behavior_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::RuntimeKeyedReadValue { value }, "conclusive_exclusion") => {
            Some(Scalar::Boolean(value.conclusive_exclusion))
        }
        (CodeQueryResultValue::RuntimeKeyedReadValue { value }, "terminal") => {
            Some(Scalar::Boolean(value.terminal))
        }
        (CodeQueryResultValue::CallShape { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::CallShape { value }, "site_id") => {
            Some(Scalar::StableId(&value.site_id))
        }
        (CodeQueryResultValue::CallShape { value }, "site_ast_id") => {
            Some(Scalar::StableId(&value.site_ast_id))
        }
        (CodeQueryResultValue::CallShape { value }, "callee_provenance") => {
            Some(Scalar::ConstrainedEnum(value.callee_provenance))
        }
        (CodeQueryResultValue::CallShape { value }, "callee_supplier") => {
            value.callee_supplier.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallShape { value }, "callee_type_shape") => {
            Some(Scalar::ConstrainedEnum(value.callee_type_shape))
        }
        (CodeQueryResultValue::CallShape { value }, "callee_bounds") => {
            Some(Scalar::StringList(&value.callee_bounds))
        }
        (CodeQueryResultValue::CallShape { value }, "call_kind") => {
            Some(Scalar::ConstrainedEnum(value.call_kind))
        }
        (CodeQueryResultValue::CallShape { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::CallShape { value }, "group_count") => {
            Some(Scalar::Integer(value.group_count as u64))
        }
        (CodeQueryResultValue::CallShape { value }, "callee_name") => {
            value.callee_name.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallShape { value }, "resolved_external_callee") => value
            .resolved_external_callee
            .as_deref()
            .map(Scalar::String),
        (CodeQueryResultValue::CallShape { value }, "argument_count") => {
            Some(Scalar::Integer(value.argument_count as u64))
        }
        (CodeQueryResultValue::CallResult { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::CallResult { value }, "site_id") => {
            Some(Scalar::StableId(&value.site_id))
        }
        (CodeQueryResultValue::CallResult { value }, "site_ast_id") => {
            Some(Scalar::StableId(&value.site_ast_id))
        }
        (CodeQueryResultValue::CallResult { value }, "call_id") => {
            Some(Scalar::StableId(&value.call_id))
        }
        (CodeQueryResultValue::CallResult { value }, "procedure_id") => {
            Some(Scalar::StableId(&value.procedure_id))
        }
        (CodeQueryResultValue::CallResult { value }, "point_id") => {
            Some(Scalar::StableId(&value.point_id))
        }
        (CodeQueryResultValue::CallResult { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::CallResult { value }, "ordinal") => {
            Some(Scalar::Integer(value.ordinal))
        }
        (CodeQueryResultValue::CallResult { value }, "value_id") => {
            Some(Scalar::Integer(value.value_id))
        }
        (CodeQueryResultValue::CallResult { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::CallResult { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::CallArgumentGroup { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::CallArgumentGroup { value }, "site_id") => {
            Some(Scalar::StableId(&value.site_id))
        }
        (CodeQueryResultValue::CallArgumentGroup { value }, "group_index") => {
            Some(Scalar::Integer(value.group_index as u64))
        }
        (CodeQueryResultValue::CallArgumentGroup { value }, "kind") => {
            Some(Scalar::ConstrainedEnum(value.kind))
        }
        (CodeQueryResultValue::CallArgumentGroup { value }, "argument_count") => {
            Some(Scalar::Integer(value.argument_count as u64))
        }
        (CodeQueryResultValue::CallArgument { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::CallArgument { value }, "group_id") => {
            Some(Scalar::StableId(&value.group_id))
        }
        (CodeQueryResultValue::CallArgument { value }, "site_id") => {
            Some(Scalar::StableId(&value.site_id))
        }
        (CodeQueryResultValue::CallArgument { value }, "argument_index") => {
            Some(Scalar::Integer(value.argument_index as u64))
        }
        (CodeQueryResultValue::CallArgument { value }, "name") => {
            value.name.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallArgument { value }, "literal_value") => {
            value.literal_value.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallableSignature { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::CallableSignature { value }, "declaration_id") => value
            .declaration
            .id
            .as_deref()
            .map(Scalar::DeclarationIdentity),
        (CodeQueryResultValue::CallableSignature { value }, "site_id") => {
            Some(Scalar::StableId(&value.site_id))
        }
        (CodeQueryResultValue::CallableSignature { value }, "ordinal") => {
            Some(Scalar::Integer(value.ordinal as u64))
        }
        (CodeQueryResultValue::CallableSignature { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::CallableSignature { value }, "role") => {
            Some(Scalar::ConstrainedEnum(value.role))
        }
        (CodeQueryResultValue::CallableSignature { value }, "first_parameter") => {
            value.first_parameter.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallableSignature { value }, "required_arity") => value
            .required_arity
            .map(|arity| Scalar::Integer(arity as u64)),
        (CodeQueryResultValue::CallableSignature { value }, "total_arity") => {
            value.total_arity.map(|arity| Scalar::Integer(arity as u64))
        }
        (CodeQueryResultValue::CallableSignature { value }, "repeated") => {
            Some(Scalar::Boolean(value.repeated))
        }
        (CodeQueryResultValue::CallableSignature { value }, "generic_arity") => {
            Some(Scalar::Integer(value.generic_arity as u64))
        }
        (CodeQueryResultValue::CallableSignature { value }, "receiver_contract") => {
            value.receiver_contract.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallableSignature { value }, "python_method_kind") => {
            value.python_method_kind.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallableSignature { value }, "python_owner_is_metaclass") => {
            value.python_owner_is_metaclass.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::CallableSignature { value }, "python_owner_is_zope_interface") => {
            value.python_owner_is_zope_interface.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::CallableSignature { value }, "python_used_in_class_body") => {
            value.python_used_in_class_body.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::CallableSignature { value }, "python_no_args_with_decorator") => {
            value.python_no_args_with_decorator.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::CallableSignature { value }, "return_type") => {
            value.return_type.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallableSignature { value }, "declaration_only") => {
            Some(Scalar::Boolean(value.declaration_only))
        }
        (CodeQueryResultValue::CallableSignature { value }, "parameter_count") => {
            Some(Scalar::Integer(value.parameter_count as u64))
        }
        (CodeQueryResultValue::CallableSignature { value }, "special_method_status") => {
            value.special_method_status.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::LiteralOccurrence { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::LiteralOccurrence { value }, "scope_id") => {
            Some(Scalar::StableId(&value.scope_id))
        }
        (CodeQueryResultValue::LiteralOccurrence { value }, "scope_kind") => {
            Some(Scalar::ConstrainedEnum(value.scope_kind))
        }
        (CodeQueryResultValue::LiteralOccurrence { value }, "path") => {
            Some(Scalar::String(&value.path))
        }
        (CodeQueryResultValue::LiteralOccurrence { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::LiteralOccurrence { value }, "kind") => {
            Some(Scalar::ConstrainedEnum(value.kind))
        }
        (CodeQueryResultValue::LiteralOccurrence { value }, "identity") => {
            value.identity.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::LiteralOccurrence { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::LiteralOccurrence { value }, "trivial") => {
            Some(Scalar::Boolean(value.trivial))
        }
        (CodeQueryResultValue::LiteralOccurrence { value }, "parent_call_id") => {
            value.parent_call_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::LiteralOccurrence { value }, "argument_index") => value
            .argument_index
            .map(|index| Scalar::Integer(index as u64)),
        (CodeQueryResultValue::CallableMetrics { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::CallableMetrics { value }, "callable_id") => value
            .callable_id
            .as_deref()
            .map(Scalar::DeclarationIdentity),
        (CodeQueryResultValue::CallableMetrics { value }, "site_id") => {
            Some(Scalar::StableId(&value.site_id))
        }
        (CodeQueryResultValue::CallableMetrics { value }, "path") => {
            Some(Scalar::String(&value.path))
        }
        (CodeQueryResultValue::CallableMetrics { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::CallableMetrics { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::CallableMetrics { value }, "max_nesting") => value
            .max_nesting
            .map(|metric| Scalar::Integer(metric as u64)),
        (CodeQueryResultValue::CallableMetrics { value }, "cognitive_complexity") => value
            .cognitive_complexity
            .map(|metric| Scalar::Integer(metric as u64)),
        (CodeQueryResultValue::CallableMetrics { value }, "owned_body_span_lines") => value
            .owned_body_span_lines
            .map(|metric| Scalar::Integer(metric as u64)),
        (CodeQueryResultValue::CallableApplicability { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::CallableApplicability { value }, "site_ast_id") => {
            Some(Scalar::StableId(&value.site_ast_id))
        }
        (CodeQueryResultValue::CallableApplicability { value }, "ordinal") => {
            Some(Scalar::Integer(value.ordinal as u64))
        }
        (CodeQueryResultValue::CallableApplicability { value }, "verdict") => {
            Some(Scalar::ConstrainedEnum(value.verdict))
        }
        (CodeQueryResultValue::CallableApplicability { value }, "reason") => {
            value.reason.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallableApplicability { value }, "phase") => {
            value.phase.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallableApplicability { value }, "failing_argument") => value
            .failing_argument
            .map(|ordinal| Scalar::Integer(u64::from(ordinal))),
        (CodeQueryResultValue::CallableApplicability { value }, "failing_conversion") => {
            value.failing_conversion.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallableApplicability { value }, "tier") => {
            value.tier.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallableApplicability { value }, "selected") => {
            Some(Scalar::Boolean(value.selected))
        }
        (CodeQueryResultValue::CallableApplicability { value }, "candidate_id") => {
            match &value.candidate {
                CodeQueryCandidateRef::Unit { unit } => {
                    unit.id.as_deref().map(Scalar::DeclarationIdentity)
                }
                _ => None,
            }
        }
        (CodeQueryResultValue::OverloadSelection { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::OverloadSelection { value }, "site_ast_id") => {
            Some(Scalar::StableId(&value.site_ast_id))
        }
        (CodeQueryResultValue::OverloadSelection { value }, "resolution") => {
            Some(Scalar::ConstrainedEnum(value.resolution))
        }
        (CodeQueryResultValue::OverloadSelection { value }, "supported") => {
            Some(Scalar::Boolean(value.supported))
        }
        (CodeQueryResultValue::OverloadSelection { value }, "considered_count") => {
            Some(Scalar::Integer(value.considered_count as u64))
        }
        (CodeQueryResultValue::OverloadSelection { value }, "applicable_count") => {
            Some(Scalar::Integer(value.applicable_count as u64))
        }
        (CodeQueryResultValue::OverloadSelection { value }, "inapplicable_count") => {
            Some(Scalar::Integer(value.inapplicable_count as u64))
        }
        (CodeQueryResultValue::OverloadSelection { value }, "unknown_count") => {
            Some(Scalar::Integer(value.unknown_count as u64))
        }
        (CodeQueryResultValue::SignatureParameter { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::SignatureParameter { value }, "signature_id") => {
            Some(Scalar::StableId(&value.signature_id))
        }
        (CodeQueryResultValue::SignatureParameter { value }, "parameter_index") => {
            Some(Scalar::Integer(value.parameter_index as u64))
        }
        (CodeQueryResultValue::SignatureParameter { value }, "label") => {
            Some(Scalar::String(&value.label))
        }
        (CodeQueryResultValue::SignatureParameter { value }, "declared_type") => {
            value.declared_type.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::SignatureParameter { value }, "optional") => {
            value.optional.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::SignatureParameter { value }, "repeated") => {
            value.repeated.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::DecoratedParameter { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::DecoratedParameter { value }, "parameter_id") => {
            Some(Scalar::StableId(&value.parameter_id))
        }
        (CodeQueryResultValue::DecoratedParameter { value }, "decorator_id") => {
            value.decorator_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::DecoratedParameter { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::DecoratedParameter { value }, "owner_id") => {
            value.owner_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::DecoratedParameter { value }, "procedure_id") => {
            value.procedure_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::DecoratedParameter { value }, "value_id") => {
            value.value_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::DecoratedParameter { value }, "parameter_ordinal") => value
            .parameter_ordinal
            .map(|ordinal| Scalar::Integer(ordinal as u64)),
        (CodeQueryResultValue::DecoratedParameter { value }, "port_id") => {
            value.port_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::DecoratedParameter { value }, "decorator_name") => {
            Some(Scalar::String(&value.decorator_name))
        }
        (CodeQueryResultValue::DecoratedParameter { value }, "annotation_type_id") => value
            .annotation_type
            .as_ref()
            .and_then(|declaration| declaration.id.as_deref())
            .map(Scalar::StableId),
        (CodeQueryResultValue::DecoratedParameter { value }, "annotation_type_name") => {
            value.annotation_fq_name.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::DecoratedParameter { value }, "annotation_route") => value
            .annotation_route
            .map(|route| Scalar::ConstrainedEnum(route.label())),
        (CodeQueryResultValue::DecoratedParameter { value }, "local_name") => {
            value.local_name.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::DecoratedParameter { value }, "imported_name") => {
            value.imported_name.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::DecoratedParameter { value }, "module") => {
            value.module.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::DecoratedParameter { value }, "binding_status") => {
            Some(Scalar::ConstrainedEnum(value.binding_status))
        }
        (CodeQueryResultValue::DecoratedParameter { value }, "boundary") => {
            Some(Scalar::ConstrainedEnum(value.boundary))
        }
        (CodeQueryResultValue::DecoratedParameter { value }, "completion") => {
            Some(Scalar::ConstrainedEnum(value.completion))
        }
        (CodeQueryResultValue::DecoratedParameter { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::DecoratedParameter { value }, "reason") => {
            value.reason.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::DecoratedParameter { value }, "terminal") => {
            Some(Scalar::Boolean(value.terminal))
        }
        (CodeQueryResultValue::CallBinding { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::CallBinding { value }, "site_id") => {
            Some(Scalar::StableId(&value.site_id))
        }
        (CodeQueryResultValue::CallBinding { value }, "site_ast_id") => {
            Some(Scalar::StableId(&value.site_ast_id))
        }
        (CodeQueryResultValue::CallBinding { value }, "program_point_id") => {
            value.program_point_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::CallBinding { value }, "group_id") => {
            value.group_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::CallBinding { value }, "argument_id") => {
            value.argument_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::CallBinding { value }, "binding_id") => {
            value.binding_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::CallBinding { value }, "literal_value") => {
            value.literal_value.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallBinding { value }, "path_identity") => {
            value.path_identity.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallBinding { value }, "target_id") => value
            .target
            .as_ref()
            .and_then(|target| target.id.as_deref())
            .map(Scalar::DeclarationIdentity),
        (CodeQueryResultValue::CallBinding { value }, "declared_target_id") => {
            value.declared_target_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::CallBinding { value }, "semantic_target_id") => {
            value.semantic_target_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::CallBinding { value }, "model_callable_id") => {
            value.model_callable_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::CallBinding { value }, "formal_layout_id") => {
            value.formal_layout_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::CallBinding { value }, "target_origin") => {
            value.target_origin.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallBinding { value }, "dispatch_outcome") => {
            Some(Scalar::ConstrainedEnum(value.dispatch_outcome))
        }
        (CodeQueryResultValue::CallBinding { value }, "dispatch_coverage") => {
            Some(Scalar::ConstrainedEnum(value.dispatch_coverage))
        }
        (CodeQueryResultValue::CallBinding { value }, "dispatch_proof") => {
            value.dispatch_proof.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallBinding { value }, "dispatch_completeness") => {
            value.dispatch_completeness.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallBinding { value }, "dispatch_target_count") => {
            Some(Scalar::Integer(value.dispatch_target_count as u64))
        }
        (CodeQueryResultValue::CallBinding { value }, "dispatch_targets_truncated") => {
            Some(Scalar::Boolean(value.dispatch_targets_truncated))
        }
        (CodeQueryResultValue::CallBinding { value }, "selector_exact") => {
            Some(Scalar::Boolean(value.selector_exact))
        }
        (CodeQueryResultValue::CallBinding { value }, "selector_proof") => {
            value.selector_proof.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallBinding { value }, "selector_summary_id") => {
            value.selector_summary_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallBinding { value }, "selector_summary_model_id") => value
            .selector_summary_model_id
            .as_deref()
            .map(Scalar::String),
        (CodeQueryResultValue::CallBinding { value }, "selector_summary_pack_id") => value
            .selector_summary_pack_id
            .as_deref()
            .map(Scalar::String),
        (CodeQueryResultValue::CallBinding { value }, "selector_summary_active_set_hash") => value
            .selector_summary_active_set_hash
            .as_deref()
            .map(Scalar::String),
        (CodeQueryResultValue::CallBinding { value }, "selector_summary_pack_digest") => value
            .selector_summary_pack_digest
            .as_deref()
            .map(Scalar::String),
        (CodeQueryResultValue::CallBinding { value }, "selector_summary_pack_version") => value
            .selector_summary_pack_version
            .as_deref()
            .map(Scalar::String),
        (CodeQueryResultValue::CallBinding { value }, "selector_summary_record_id") => value
            .selector_summary_record_id
            .as_deref()
            .map(Scalar::String),
        (CodeQueryResultValue::CallBinding { value }, "selector_summary_origin") => {
            value.selector_summary_origin.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallBinding { value }, "selector_summary_model_proof") => value
            .selector_summary_model_proof
            .map(Scalar::ConstrainedEnum),
        (CodeQueryResultValue::CallBinding { value }, "selector_summary_completeness") => value
            .selector_summary_completeness
            .map(Scalar::ConstrainedEnum),
        (CodeQueryResultValue::CallBinding { value }, "selector_summary_producer") => value
            .selector_summary_producer
            .as_deref()
            .map(Scalar::String),
        (CodeQueryResultValue::CallBinding { value }, "selector_summary_producer_version") => value
            .selector_summary_producer_version
            .as_deref()
            .map(Scalar::String),
        (CodeQueryResultValue::CallBinding { value }, "signature_id") => {
            value.signature_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::CallBinding { value }, "model_id") => {
            value.model_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallBinding { value }, "receiver_type_id") => {
            value.receiver_type_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::CallBinding { value }, "pack_id") => {
            value.pack_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallBinding { value }, "model_active_set_hash") => {
            value.model_active_set_hash.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallBinding { value }, "model_pack_digest") => {
            value.model_pack_digest.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallBinding { value }, "model_pack_version") => {
            value.model_pack_version.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallBinding { value }, "model_record_id") => {
            value.model_record_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallBinding { value }, "model_activation_status") => {
            value.model_activation_status.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallBinding { value }, "model_activation_reason") => {
            value.model_activation_reason.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallBinding { value }, "model_activation_source_kind") => value
            .model_activation_source_kind
            .as_deref()
            .map(Scalar::String),
        (CodeQueryResultValue::CallBinding { value }, "model_activation_source_id") => value
            .model_activation_source_id
            .as_deref()
            .map(Scalar::String),
        (CodeQueryResultValue::CallBinding { value }, "model_origin") => {
            value.model_origin.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallBinding { value }, "model_proof") => {
            value.model_proof.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallBinding { value }, "model_completeness") => {
            value.model_completeness.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallBinding { value }, "model_ambiguous") => {
            value.model_ambiguous.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::CallBinding { value }, "model_producer") => {
            value.model_producer.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallBinding { value }, "model_producer_version") => {
            value.model_producer_version.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallBinding { value }, "actual_index") => value
            .actual_index
            .map(|index| Scalar::Integer(index as u64)),
        (CodeQueryResultValue::CallBinding { value }, "actual_name") => {
            value.actual_name.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallBinding { value }, "formal_index") => value
            .formal_index
            .map(|index| Scalar::Integer(index as u64)),
        (CodeQueryResultValue::CallBinding { value }, "formal_name") => {
            value.formal_name.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallBinding { value }, "binding_kind") => {
            value.binding_kind.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallBinding { value }, "conversion") => {
            value.conversion.as_deref().map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallBinding { value }, "conversion_status") => {
            Some(Scalar::ConstrainedEnum(value.conversion_status))
        }
        (CodeQueryResultValue::CallBinding { value }, "conversion_reason") => value
            .conversion_reason
            .map(|reason| Scalar::ConstrainedEnum(reason.label())),
        (CodeQueryResultValue::CallBinding { value }, "mapping") => {
            Some(Scalar::ConstrainedEnum(value.mapping))
        }
        (CodeQueryResultValue::CallBinding { value }, "reason") => {
            value.reason.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallBinding { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::CallBinding { value }, "actual_count") => {
            Some(Scalar::Integer(value.actual_count as u64))
        }
        (CodeQueryResultValue::CallBinding { value }, "bound_count") => {
            Some(Scalar::Integer(value.bound_count as u64))
        }
        (CodeQueryResultValue::CallBinding { value }, "terminal") => {
            Some(Scalar::Boolean(value.terminal))
        }
        (CodeQueryResultValue::CallEffect { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::CallEffect { value }, "site_id") => {
            Some(Scalar::StableId(&value.site_id))
        }
        (CodeQueryResultValue::CallEffect { value }, "site_ast_id") => {
            Some(Scalar::StableId(&value.site_ast_id))
        }
        (CodeQueryResultValue::CallEffect { value }, "target_id") => {
            value.target_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::CallEffect { value }, "callee_id") => value
            .callee
            .as_ref()
            .and_then(|callee| callee.id.as_deref())
            .map(Scalar::DeclarationIdentity),
        (CodeQueryResultValue::CallEffect { value }, "callee_symbol") => {
            value.callee_symbol.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallEffect { value }, "effect_id") => {
            value.effect_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallEffect { value }, "classification") => {
            Some(Scalar::ConstrainedEnum(value.classification))
        }
        (CodeQueryResultValue::CallEffect { value }, "timing") => {
            value.timing.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallEffect { value }, "execution_timing") => {
            value.execution_timing.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallEffect { value }, "certainty") => {
            value.certainty.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallEffect { value }, "proof") => {
            value.proof.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallEffect { value }, "derivation") => {
            Some(Scalar::ConstrainedEnum(value.derivation))
        }
        (CodeQueryResultValue::CallEffect { value }, "reason") => {
            value.reason.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallEffect { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::CallEffect { value }, "pack_id") => {
            value.pack_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallEffect { value }, "model_id") => {
            value.model_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallEffect { value }, "summary_id") => {
            value.summary_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallEffect { value }, "arm_count") => {
            Some(Scalar::Integer(value.arm_count as u64))
        }
        (CodeQueryResultValue::CallEffect { value }, "modeled_arm_count") => {
            Some(Scalar::Integer(value.modeled_arm_count as u64))
        }
        (CodeQueryResultValue::CallEffect { value }, "terminal") => {
            Some(Scalar::Boolean(value.terminal))
        }
        (CodeQueryResultValue::CallResultContract { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::CallResultContract { value }, "site_id") => {
            Some(Scalar::StableId(&value.site_id))
        }
        (CodeQueryResultValue::CallResultContract { value }, "site_ast_id") => {
            Some(Scalar::StableId(&value.site_ast_id))
        }
        (CodeQueryResultValue::CallResultContract { value }, "target_id") => {
            value.target_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::CallResultContract { value }, "callee_id") => value
            .callee
            .as_ref()
            .and_then(|callee| callee.id.as_deref())
            .map(Scalar::DeclarationIdentity),
        (CodeQueryResultValue::CallResultContract { value }, "callee_symbol") => {
            value.callee_symbol.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallResultContract { value }, "result_ordinal") => value
            .result_ordinal
            .map(|ordinal| Scalar::Integer(u64::from(ordinal))),
        (CodeQueryResultValue::CallResultContract { value }, "condition_result_ordinal") => value
            .condition_result_ordinal
            .map(|ordinal| Scalar::Integer(u64::from(ordinal))),
        (CodeQueryResultValue::CallResultContract { value }, "predicate") => {
            value.predicate.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallResultContract { value }, "result_success_predicate") => {
            value.result_success_predicate.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallResultContract { value }, "proof") => {
            value.proof.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallResultContract { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::CallResultContract { value }, "reason") => {
            value.reason.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallResultContract { value }, "pack_id") => {
            value.pack_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallResultContract { value }, "model_id") => {
            value.model_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallResultContract { value }, "summary_id") => {
            value.summary_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallResultContract { value }, "arm_count") => {
            Some(Scalar::Integer(value.arm_count as u64))
        }
        (CodeQueryResultValue::CallResultContract { value }, "modeled_arm_count") => {
            Some(Scalar::Integer(value.modeled_arm_count as u64))
        }
        (CodeQueryResultValue::CallResultContract { value }, "terminal") => {
            Some(Scalar::Boolean(value.terminal))
        }
        (CodeQueryResultValue::CallResultContract { value }, "result_use_count") => value
            .result_use_count
            .map(|count| Scalar::Integer(count as u64)),
        (CodeQueryResultValue::CallResultContract { value }, "unguarded_result_use_count") => value
            .unguarded_result_use_count
            .map(|count| Scalar::Integer(count as u64)),
        (CodeQueryResultValue::CallResultContract { value }, "use_validation") => {
            value.use_validation.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallResultContract { value }, "use_validation_coverage") => {
            value.use_validation_coverage.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallResultContract { value }, "success_guard_count") => {
            Some(Scalar::Integer(value.success_guard_count as u64))
        }
        (CodeQueryResultValue::CallResultContract { value }, "fresh_allocation") => {
            Some(Scalar::Boolean(value.fresh_allocation))
        }
        (CodeQueryResultValue::CallResultContract { value }, "member_contract_count") => {
            Some(Scalar::Integer(value.member_contract_count as u64))
        }
        (CodeQueryResultValue::CallResultObligation { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::CallResultObligation { value }, "site_id") => {
            Some(Scalar::StableId(&value.site_id))
        }
        (CodeQueryResultValue::CallResultObligation { value }, "site_ast_id") => {
            Some(Scalar::StableId(&value.site_ast_id))
        }
        (CodeQueryResultValue::CallResultObligation { value }, "result_ordinal") => value
            .result_ordinal
            .map(|ordinal| Scalar::Integer(ordinal as u64)),
        (CodeQueryResultValue::CallResultObligation { value }, "obligation_kind") => {
            value.obligation_kind.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallResultObligation { value }, "failure_predicate") => {
            value.failure_predicate.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallResultObligation { value }, "provenance") => {
            value.provenance.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallResultObligation { value }, "obligation_basis") => {
            value.obligation_basis.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallResultObligation { value }, "result_use") => {
            Some(Scalar::ConstrainedEnum(value.result_use))
        }
        (CodeQueryResultValue::CallResultObligation { value }, "result_use_detail") => {
            value.result_use_detail.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallResultObligation { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::CallResultObligation { value }, "reason") => {
            value.reason.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CallResultObligation { value }, "pack_id") => {
            value.pack_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallResultObligation { value }, "model_id") => {
            value.model_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallResultObligation { value }, "summary_id") => {
            value.summary_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CallResultObligation { value }, "arm_count") => {
            Some(Scalar::Integer(value.arm_count as u64))
        }
        (CodeQueryResultValue::CallResultObligation { value }, "modeled_arm_count") => {
            Some(Scalar::Integer(value.modeled_arm_count as u64))
        }
        (CodeQueryResultValue::CallResultObligation { value }, "terminal") => {
            Some(Scalar::Boolean(value.terminal))
        }
        (CodeQueryResultValue::ResultSubjectUse { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::ResultSubjectUse { value }, "origin_id") => value
            .origin
            .as_ref()
            .map(|origin| Scalar::StableId(&origin.id)),
        (CodeQueryResultValue::ResultSubjectUse { value }, "subject_id") => {
            value.subject_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ResultSubjectUse { value }, "artifact_id") => {
            value.artifact_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ResultSubjectUse { value }, "procedure_id") => {
            value.procedure_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ResultSubjectUse { value }, "receiver_call_id") => {
            value.receiver_call_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ResultSubjectUse { value }, "receiver_site_id") => {
            value.receiver_site_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ResultSubjectUse { value }, "receiver_site_ast_id") => {
            value.receiver_site_ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ResultSubjectUse { value }, "receiver_point_id") => {
            value.receiver_point_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ResultSubjectUse { value }, "path") => {
            Some(Scalar::String(&value.path))
        }
        (CodeQueryResultValue::ResultSubjectUse { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::ResultSubjectUse { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::ResultSubjectUse { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::ResultSubjectUse { value }, "outcome") => {
            Some(Scalar::ConstrainedEnum(value.outcome.label()))
        }
        (CodeQueryResultValue::ResultSubjectUse { value }, "reason") => {
            value.reason.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::ResultContractUse { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::ResultContractUse { value }, "acquisition_id") => {
            Some(Scalar::StableId(&value.acquisition_id))
        }
        (CodeQueryResultValue::ResultContractUse { value }, "acquisition_site_id") => {
            Some(Scalar::StableId(&value.acquisition_site_id))
        }
        (CodeQueryResultValue::ResultContractUse { value }, "acquisition_site_ast_id") => {
            Some(Scalar::StableId(&value.acquisition_site_ast_id))
        }
        (CodeQueryResultValue::ResultContractUse { value }, "operation_point_id") => {
            Some(Scalar::StableId(&value.operation_point_id))
        }
        (CodeQueryResultValue::ResultContractUse { value }, "operation_site_id") => {
            value.operation_site_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ResultContractUse { value }, "operation_site_ast_id") => {
            value.operation_site_ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ResultContractUse { value }, "ast_id") => {
            value.ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ResultContractUse { value }, "result_ordinal") => {
            Some(Scalar::Integer(u64::from(value.result_ordinal)))
        }
        (CodeQueryResultValue::ResultContractUse { value }, "condition_result_ordinal") => value
            .condition_result_ordinal
            .map(|ordinal| Scalar::Integer(u64::from(ordinal))),
        (CodeQueryResultValue::ResultContractUse { value }, "acquisition_predicate") => {
            value.acquisition_predicate.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::ResultContractUse { value }, "result_success_predicate") => {
            value.result_success_predicate.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::ResultContractUse { value }, "required_predicate") => {
            value.required_predicate.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::ResultContractUse { value }, "use_kind") => {
            Some(Scalar::ConstrainedEnum(value.use_kind))
        }
        (CodeQueryResultValue::ResultContractUse { value }, "timing") => {
            Some(Scalar::ConstrainedEnum(value.timing))
        }
        (CodeQueryResultValue::ResultContractUse { value }, "applicability") => {
            Some(Scalar::ConstrainedEnum(value.applicability))
        }
        (CodeQueryResultValue::ResultContractUse { value }, "guard") => {
            Some(Scalar::ConstrainedEnum(value.guard))
        }
        (CodeQueryResultValue::ResultContractUse { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::ResultContractUse { value }, "member") => {
            value.member.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::ResultContractUse { value }, "parameter_count") => value
            .parameter_count
            .map(|count| Scalar::Integer(u64::from(count))),
        (CodeQueryResultValue::ResultContractUse { value }, "parameter_ordinal") => value
            .parameter_ordinal
            .map(|ordinal| Scalar::Integer(u64::from(ordinal))),
        (CodeQueryResultValue::ResultContractUse { value }, "pack_id") => {
            value.pack_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::ResultContractUse { value }, "model_id") => {
            value.model_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::ResultContractUse { value }, "summary_id") => {
            value.summary_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "acquisition_id") => {
            Some(Scalar::StableId(&value.acquisition_id))
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "acquisition_site_id") => {
            Some(Scalar::StableId(&value.acquisition_site_id))
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "acquisition_site_ast_id") => {
            Some(Scalar::StableId(&value.acquisition_site_ast_id))
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "procedure_id") => {
            Some(Scalar::StableId(&value.procedure_id))
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "condition_result_ordinal") => {
            Some(Scalar::Integer(u64::from(value.condition_result_ordinal)))
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "condition_value_id") => {
            value.condition_value_id.map(Scalar::Integer)
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "failure_edge_id") => {
            value.failure_edge_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "consumer_point_id") => {
            Some(Scalar::StableId(&value.consumer_point_id))
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "consumer_call_id") => {
            value.consumer_call_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "consumer_site_id") => {
            value.consumer_site_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "consumer_site_ast_id") => {
            value.consumer_site_ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "ast_id") => {
            value.ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "operand_value_id") => {
            Some(Scalar::Integer(value.operand_value_id))
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "binding_value_id") => {
            value.binding_value_id.map(Scalar::Integer)
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "establishment_point_id") => {
            value
                .establishment_point_id
                .as_deref()
                .map(Scalar::StableId)
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "establishment_value_id") => {
            value.establishment_value_id.map(Scalar::Integer)
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "failure_provenance") => {
            Some(Scalar::ConstrainedEnum(value.failure_provenance))
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "consumer") => {
            Some(Scalar::ConstrainedEnum(value.consumer))
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "argument_ordinal") => value
            .argument_ordinal
            .map(|ordinal| Scalar::Integer(u64::from(ordinal))),
        (CodeQueryResultValue::ResultContractFailureUse { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "pack_id") => {
            value.pack_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "model_id") => {
            value.model_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::ResultContractFailureUse { value }, "summary_id") => {
            value.summary_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::NilnessOperation { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::NilnessOperation { value }, "procedure_id") => {
            Some(Scalar::StableId(&value.procedure_id))
        }
        (CodeQueryResultValue::NilnessOperation { value }, "operation_point_id") => {
            Some(Scalar::StableId(&value.operation_point_id))
        }
        (CodeQueryResultValue::NilnessOperation { value }, "subject_value_id") => {
            Some(Scalar::Integer(value.subject_value_id))
        }
        (CodeQueryResultValue::NilnessOperation { value }, "ast_id") => {
            value.ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::NilnessOperation { value }, "use_kind") => {
            Some(Scalar::ConstrainedEnum(value.use_kind))
        }
        (CodeQueryResultValue::NilnessOperation { value }, "fact") => {
            Some(Scalar::ConstrainedEnum(value.fact))
        }
        (CodeQueryResultValue::NilnessOperation { value }, "origin") => {
            Some(Scalar::ConstrainedEnum(value.origin))
        }
        (CodeQueryResultValue::NilnessOperation { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::NilnessOperation { value }, "certainty") => {
            Some(Scalar::ConstrainedEnum(value.certainty))
        }
        (CodeQueryResultValue::NilnessOperation { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::NilnessOperation { value }, "reason") => {
            value.reason.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::SwitchCoverage { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::SwitchCoverage { value }, "procedure_id") => {
            Some(Scalar::StableId(&value.procedure_id))
        }
        (CodeQueryResultValue::SwitchCoverage { value }, "switch_fact_id") => {
            Some(Scalar::Integer(u64::from(value.switch_fact_id)))
        }
        (CodeQueryResultValue::SwitchCoverage { value }, "ast_id") => {
            value.ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::SwitchCoverage { value }, "kind") => {
            Some(Scalar::ConstrainedEnum(value.kind))
        }
        (CodeQueryResultValue::SwitchCoverage { value }, "selector_value_id") => {
            value.selector_value_id.map(Scalar::Integer)
        }
        (CodeQueryResultValue::SwitchCoverage { value }, "selector_domain") => {
            Some(Scalar::ConstrainedEnum(value.selector_domain))
        }
        (CodeQueryResultValue::SwitchCoverage { value }, "case_count") => {
            Some(Scalar::Integer(value.case_count as u64))
        }
        (CodeQueryResultValue::SwitchCoverage { value }, "has_true_case") => {
            Some(Scalar::Boolean(value.has_true_case))
        }
        (CodeQueryResultValue::SwitchCoverage { value }, "has_false_case") => {
            Some(Scalar::Boolean(value.has_false_case))
        }
        (CodeQueryResultValue::SwitchCoverage { value }, "default_present") => {
            Some(Scalar::Boolean(value.default_present))
        }
        (CodeQueryResultValue::SwitchCoverage { value }, "verdict") => {
            Some(Scalar::ConstrainedEnum(value.verdict))
        }
        (CodeQueryResultValue::SwitchCoverage { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::SwitchCoverage { value }, "reason") => {
            value.reason.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::AssignmentRelation { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::AssignmentRelation { value }, "procedure_id") => {
            Some(Scalar::StableId(&value.procedure_id))
        }
        (CodeQueryResultValue::AssignmentRelation { value }, "assignment_point_id") => {
            value.assignment_point_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::AssignmentRelation { value }, "target_value_id") => {
            value.target_value_id.map(Scalar::Integer)
        }
        (CodeQueryResultValue::AssignmentRelation { value }, "rhs_value_id") => {
            value.rhs_value_id.map(Scalar::Integer)
        }
        (CodeQueryResultValue::AssignmentRelation { value }, "ast_id") => {
            value.ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::AssignmentRelation { value }, "name") => {
            value.name.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::AssignmentRelation { value }, "name_reason") => value
            .name_reason
            .map(|reason| Scalar::ConstrainedEnum(reason.label())),
        (CodeQueryResultValue::AssignmentRelation { value }, "relation_kind") => {
            Some(Scalar::ConstrainedEnum(value.relation_kind))
        }
        (CodeQueryResultValue::AssignmentRelation { value }, "storage_kind") => {
            Some(Scalar::ConstrainedEnum(value.storage_kind))
        }
        (CodeQueryResultValue::AssignmentRelation { value }, "verdict") => {
            Some(Scalar::ConstrainedEnum(value.verdict))
        }
        (CodeQueryResultValue::AssignmentRelation { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::AssignmentRelation { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::AssignmentRelation { value }, "reason") => {
            value.reason.map(Scalar::String)
        }
        (CodeQueryResultValue::AssignmentRelation { value }, "reason_codes") => {
            Some(Scalar::StringList(&value.reason_codes))
        }
        (CodeQueryResultValue::DetachedTaskTransfer { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::DetachedTaskTransfer { value }, "procedure_id") => {
            Some(Scalar::StableId(&value.procedure_id))
        }
        (CodeQueryResultValue::DetachedTaskTransfer { value }, "call_id") => {
            Some(Scalar::StableId(&value.call_id))
        }
        (CodeQueryResultValue::DetachedTaskTransfer { value }, "call_point_id") => {
            Some(Scalar::StableId(&value.call_point_id))
        }
        (CodeQueryResultValue::DetachedTaskTransfer { value }, "ast_id") => {
            value.ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::DetachedTaskTransfer { value }, "role") => {
            Some(Scalar::ConstrainedEnum(value.role))
        }
        (CodeQueryResultValue::DetachedTaskTransfer { value }, "ordinal") => value
            .ordinal
            .map(|ordinal| Scalar::Integer(u64::from(ordinal))),
        (CodeQueryResultValue::DetachedTaskTransfer { value }, "value_id") => {
            Some(Scalar::StableId(&value.value_id))
        }
        (CodeQueryResultValue::DetachedTaskTransfer { value }, "object_id") => {
            value.object_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::DetachedTaskTransfer { value }, "object_cardinality") => {
            value.object_cardinality.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::DetachedTaskTransfer { value }, "timing") => {
            Some(Scalar::ConstrainedEnum(value.timing))
        }
        (CodeQueryResultValue::DetachedTaskTransfer { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::DetachedTaskTransfer { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::DetachedTaskTransfer { value }, "reason") => {
            value.reason.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::ProcedureEffect { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::ProcedureEffect { value }, "procedure_id") => {
            Some(Scalar::DeclarationIdentity(&value.procedure_id))
        }
        (CodeQueryResultValue::ProcedureEffect { value }, "site_id") => {
            Some(Scalar::StableId(&value.site_id))
        }
        (CodeQueryResultValue::ProcedureEffect { value }, "procedure_name") => {
            Some(Scalar::String(&value.procedure_name))
        }
        (CodeQueryResultValue::ProcedureEffect { value }, "effect_id") => {
            value.effect_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::ProcedureEffect { value }, "classification") => {
            value.classification.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::ProcedureEffect { value }, "certainty") => {
            value.certainty.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::ProcedureEffect { value }, "timing") => {
            value.timing.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::ProcedureEffect { value }, "execution_timing") => {
            value.execution_timing.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::ProcedureEffect { value }, "depth") => {
            value.depth.map(|depth| Scalar::Integer(depth as u64))
        }
        (CodeQueryResultValue::ProcedureEffect { value }, "derivation") => {
            Some(Scalar::ConstrainedEnum(value.derivation))
        }
        (CodeQueryResultValue::ProcedureEffect { value }, "reason") => {
            value.reason.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::ProcedureEffect { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::ProcedureEffect { value }, "witness_available") => {
            Some(Scalar::Boolean(value.witness_available))
        }
        (CodeQueryResultValue::ProcedureEffect { value }, "witness_steps") => {
            Some(Scalar::Integer(value.witness_steps as u64))
        }
        (CodeQueryResultValue::ProcedureEffect { value }, "witness_site_id") => {
            value.witness_site_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ProcedureEffect { value }, "witness_effect_site_id") => value
            .witness_effect_site_id
            .as_deref()
            .map(Scalar::StableId),
        (CodeQueryResultValue::ProcedureEffect { value }, "witness_chain") => {
            value.witness_chain.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::ProcedureEffect { value }, "witness_truncated") => {
            Some(Scalar::Boolean(value.witness_truncated))
        }
        (CodeQueryResultValue::ProcedureEffect { value }, "pack_id") => {
            value.pack_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::ProcedureEffect { value }, "model_id") => {
            value.model_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::ProcedureEffect { value }, "summary_id") => {
            value.summary_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::ProcedureEffect { value }, "terminal") => {
            Some(Scalar::Boolean(value.terminal))
        }
        (CodeQueryResultValue::CallArgument { value }, "spread") => {
            Some(Scalar::Boolean(value.spread))
        }
        (CodeQueryResultValue::DispatchOutcome { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::DispatchOutcome { value }, "site_id") => {
            Some(Scalar::StableId(&value.site_id))
        }
        (CodeQueryResultValue::DispatchOutcome { value }, "site_ast_id") => {
            value.site_ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::DispatchOutcome { value }, "outcome") => {
            Some(Scalar::ConstrainedEnum(value.outcome))
        }
        (CodeQueryResultValue::DispatchOutcome { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::DispatchOutcome { value }, "call_site_count") => {
            Some(Scalar::Integer(value.call_site_count as u64))
        }
        (CodeQueryResultValue::DispatchOutcome { value }, "target_count") => {
            Some(Scalar::Integer(value.target_count as u64))
        }
        (CodeQueryResultValue::DispatchOutcome { value }, "targets_truncated") => {
            Some(Scalar::Boolean(value.targets_truncated))
        }
        (CodeQueryResultValue::DispatchOutcome { value }, "semantic_unsupported") => {
            value.semantic_unsupported.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::DispatchOutcome { value }, "exceeded_limit") => {
            value.exceeded_limit.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::DispatchTarget { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::DispatchTarget { value }, "site_id") => {
            Some(Scalar::StableId(&value.site_id))
        }
        (CodeQueryResultValue::DispatchTarget { value }, "root_id") => {
            Some(Scalar::StableId(&value.root_id))
        }
        (CodeQueryResultValue::DispatchTarget { value }, "site_ast_id") => {
            value.site_ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::DispatchTarget { value }, "ordinal") => {
            Some(Scalar::Integer(value.ordinal as u64))
        }
        (CodeQueryResultValue::DispatchTarget { value }, "target_count") => value
            .target_count
            .map(|count| Scalar::Integer(count as u64)),
        (CodeQueryResultValue::DispatchTarget { value }, "target_id") => {
            Some(Scalar::StableId(&value.target_id))
        }
        (CodeQueryResultValue::DispatchTarget { value }, "target_fq_name") => {
            value.target_fq_name.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::DispatchTarget { value }, "target_declaration_id") => value
            .target_declaration
            .as_ref()
            .and_then(|declaration| declaration.id.as_deref())
            .map(Scalar::DeclarationIdentity),
        (CodeQueryResultValue::DispatchTarget { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::DispatchTarget { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::DispatchTarget { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::DispatchTarget { value }, "dispatch") => {
            Some(Scalar::ConstrainedEnum(value.dispatch))
        }
        (CodeQueryResultValue::DispatchTarget { value }, "boundary_kind") => {
            value.boundary_kind.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::DispatchTarget { value }, "boundary_reason") => {
            value.boundary_reason.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::MemberFamily { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::MemberFamily { value }, "member_id") => {
            Some(Scalar::StableId(&value.member_id))
        }
        (CodeQueryResultValue::MemberFamily { value }, "outcome") => {
            Some(Scalar::ConstrainedEnum(value.outcome))
        }
        (CodeQueryResultValue::MemberFamily { value }, "reason") => {
            value.reason.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::MemberFamily { value }, "unread_ancestors") => {
            Some(Scalar::StringList(&value.unread_ancestors))
        }
        (CodeQueryResultValue::MemberFamily { value }, "ancestor_coverage") => {
            Some(Scalar::ConstrainedEnum(value.ancestor_coverage))
        }
        (CodeQueryResultValue::MemberFamily { value }, "ancestor_reason") => {
            value.ancestor_reason.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::MemberFamily { value }, "descendant_coverage") => {
            Some(Scalar::ConstrainedEnum(value.descendant_coverage))
        }
        (CodeQueryResultValue::MemberFamily { value }, "descendant_reason") => {
            value.descendant_reason.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::MemberFamily { value }, "capability") => {
            Some(Scalar::ConstrainedEnum(value.capability))
        }
        (CodeQueryResultValue::MemberFamily { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::MemberFamily { value }, "family_id") => {
            value.family_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::MemberFamily { value }, "overrides_count") => {
            Some(Scalar::Integer(value.overrides_count as u64))
        }
        (CodeQueryResultValue::MemberFamily { value }, "implements_count") => {
            Some(Scalar::Integer(value.implements_count as u64))
        }
        (CodeQueryResultValue::MemberFamily { value }, "overridden_by_count") => {
            Some(Scalar::Integer(value.overridden_by_count as u64))
        }
        (CodeQueryResultValue::MemberFamily { value }, "implemented_by_count") => {
            Some(Scalar::Integer(value.implemented_by_count as u64))
        }
        (CodeQueryResultValue::MemberFamily { value }, "edge_count") => {
            Some(Scalar::Integer(value.edge_count as u64))
        }
        (CodeQueryResultValue::MemberFamily { value }, "root_count") => {
            Some(Scalar::Integer(value.root_count as u64))
        }
        (CodeQueryResultValue::MemberFamily { value }, "member_declaration_id") => value
            .member
            .as_ref()
            .and_then(|declaration| declaration.id.as_deref())
            .map(Scalar::DeclarationIdentity),
        (CodeQueryResultValue::MemberFamilyEdge { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::MemberFamilyEdge { value }, "member_id") => {
            Some(Scalar::StableId(&value.member_id))
        }
        (CodeQueryResultValue::MemberFamilyEdge { value }, "ordinal") => {
            Some(Scalar::Integer(value.ordinal as u64))
        }
        (CodeQueryResultValue::MemberFamilyEdge { value }, "target_id") => {
            Some(Scalar::StableId(&value.target_id))
        }
        (CodeQueryResultValue::MemberFamilyEdge { value }, "relation") => {
            Some(Scalar::ConstrainedEnum(value.relation))
        }
        (CodeQueryResultValue::MemberFamilyEdge { value }, "family_id") => {
            value.family_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::MemberFamilyEdge { value }, "hierarchy_depth") => {
            Some(Scalar::Integer(value.hierarchy_depth as u64))
        }
        (CodeQueryResultValue::MemberFamilyEdge { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::MemberFamilyEdge { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::MemberFamilyEdge { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::MemberFamilyEdge { value }, "target_declaration_id") => value
            .target
            .as_ref()
            .and_then(|declaration| declaration.id.as_deref())
            .map(Scalar::DeclarationIdentity),
        (CodeQueryResultValue::PythonHierarchyFact { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "root_id") => {
            Some(Scalar::StableId(&value.root_id))
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "fact_kind") => {
            Some(Scalar::ConstrainedEnum(value.fact_kind))
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "outcome") => {
            Some(Scalar::ConstrainedEnum(value.outcome))
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "reason") => {
            value.reason.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "ordinal") => {
            value.ordinal.map(|ordinal| Scalar::Integer(ordinal as u64))
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "base_spelling") => {
            value.base_spelling.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "base_resolution") => {
            value.base_resolution.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "root_declaration_id") => {
            value.root_declaration_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "declaration_id") => {
            value.declaration_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "owner_id") => {
            value.owner_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "target_id") => {
            value.target_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "target_owner_id") => {
            value.target_owner_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "member_name") => {
            value.member_name.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "mro_rank") => {
            value.mro_rank.map(|rank| Scalar::Integer(rank as u64))
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "target_non_trivial") => {
            value.target_non_trivial.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "target_reads_self") => {
            value.target_reads_self.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "base_branch_definition_count") => {
            value
                .base_branch_definition_count
                .map(|count| Scalar::Integer(count as u64))
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "has_strict_ordering") => {
            value.has_strict_ordering.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "has_non_strict_ordering") => {
            value.has_non_strict_ordering.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "total_ordering_decorator") => {
            value.total_ordering_decorator.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "inherited_ne_present") => {
            value.inherited_ne_present.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonHierarchyFact { value }, "inherited_ne_delegates") => {
            value.inherited_ne_delegates.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::ReceiverEvidence { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::ReceiverEvidence { value }, "site_id") => {
            Some(Scalar::StableId(&value.site_id))
        }
        (CodeQueryResultValue::ReceiverEvidence { value }, "site_ast_id") => {
            value.site_ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ReceiverEvidence { value }, "parent_evidence_id") => {
            value.parent_evidence_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ReceiverEvidence { value }, "ordinal") => {
            Some(Scalar::Integer(value.ordinal as u64))
        }
        (CodeQueryResultValue::ReceiverEvidence { value }, "chain_hop") => {
            Some(Scalar::Integer(value.chain_hop as u64))
        }
        (CodeQueryResultValue::ReceiverEvidence { value }, "evidence_kind") => {
            Some(Scalar::ConstrainedEnum(value.evidence_kind))
        }
        (CodeQueryResultValue::ReceiverEvidence { value }, "declaration_id") => value
            .declaration_id
            .as_deref()
            .map(Scalar::DeclarationIdentity),
        (CodeQueryResultValue::ReceiverEvidence { value }, "model_id") => {
            value.model_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::ReceiverEvidence { value }, "pack_id") => {
            value.pack_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::ReceiverEvidence { value }, "factory_id") => {
            value.factory_id.as_deref().map(Scalar::DeclarationIdentity)
        }
        (CodeQueryResultValue::ReceiverEvidence { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::ReceiverEvidence { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::PointsToCandidate { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::PointsToCandidate { value }, "site_id") => {
            Some(Scalar::StableId(&value.site_id))
        }
        (CodeQueryResultValue::PointsToCandidate { value }, "program_point_id") => {
            value.program_point_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::PointsToCandidate { value }, "candidate_index") => {
            Some(Scalar::Integer(value.candidate_index as u64))
        }
        (CodeQueryResultValue::PointsToCandidate { value }, "object_id") => {
            value.object_id.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::PointsToCandidate { value }, "object_cardinality") => {
            value.object_cardinality.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::PointsToCandidate { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::PointsToCandidate { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::PointsToCandidate { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::MemberSelection { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::MemberSelection { value }, "site_ast_id") => {
            Some(Scalar::StableId(&value.site_ast_id))
        }
        (CodeQueryResultValue::MemberSelection { value }, "member") => {
            Some(Scalar::String(&value.member))
        }
        (CodeQueryResultValue::MemberSelection { value }, "role") => {
            Some(Scalar::ConstrainedEnum(value.role))
        }
        (CodeQueryResultValue::MemberSelection { value }, "outcome") => {
            Some(Scalar::ConstrainedEnum(value.outcome))
        }
        (CodeQueryResultValue::MemberSelection { value }, "selected_count") => {
            Some(Scalar::Integer(value.selected_count as u64))
        }
        (CodeQueryResultValue::MemberSelection { value }, "candidate_count") => {
            Some(Scalar::Integer(value.candidate_count as u64))
        }
        (CodeQueryResultValue::MemberSelection { value }, "trace_completeness") => {
            Some(Scalar::ConstrainedEnum(value.trace_completeness))
        }
        (CodeQueryResultValue::MemberSelection { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::Occurrence { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::Occurrence { value }, "ast_id") => {
            Some(Scalar::StableId(&value.ast_id))
        }
        (CodeQueryResultValue::Occurrence { value }, "class") => {
            Some(Scalar::ConstrainedEnum(value.class))
        }
        (CodeQueryResultValue::Occurrence { value }, "role") => {
            Some(Scalar::ConstrainedEnum(value.role))
        }
        (CodeQueryResultValue::Occurrence { value }, "namespace") => {
            Some(Scalar::ConstrainedEnum(value.namespace))
        }
        (CodeQueryResultValue::Occurrence { value }, "target_kind") => {
            let kind = match &value.target {
                CodeQueryOccurrenceTarget::None => "none",
                CodeQueryOccurrenceTarget::Resolved { .. } => "resolved",
                CodeQueryOccurrenceTarget::Lexical { .. } => "lexical",
                CodeQueryOccurrenceTarget::ModeledExternal { .. } => "modeled_external",
                CodeQueryOccurrenceTarget::Unresolved { .. } => "unresolved",
                CodeQueryOccurrenceTarget::NotDerived => "not_derived",
            };
            Some(Scalar::ConstrainedEnum(kind))
        }
        (CodeQueryResultValue::Occurrence { value }, "target_id") => match &value.target {
            CodeQueryOccurrenceTarget::Resolved { units } if units.len() == 1 => {
                units[0].id.as_deref().map(Scalar::DeclarationIdentity)
            }
            CodeQueryOccurrenceTarget::ModeledExternal { id, .. } => {
                Some(Scalar::DeclarationIdentity(id))
            }
            _ => None,
        },
        (CodeQueryResultValue::Occurrence { value }, "target_fq_name") => match &value.target {
            CodeQueryOccurrenceTarget::Resolved { units } if units.len() == 1 => {
                Some(Scalar::String(&units[0].fq_name))
            }
            CodeQueryOccurrenceTarget::ModeledExternal { fq_name, .. } => {
                Some(Scalar::String(fq_name))
            }
            _ => None,
        },
        (CodeQueryResultValue::Occurrence { value }, "target_count") => {
            let count = match &value.target {
                CodeQueryOccurrenceTarget::Resolved { units } => units.len(),
                CodeQueryOccurrenceTarget::Lexical { .. }
                | CodeQueryOccurrenceTarget::ModeledExternal { .. } => 1,
                CodeQueryOccurrenceTarget::None => 0,
                CodeQueryOccurrenceTarget::Unresolved {
                    status: "no_definition" | "not_a_reference",
                } => 0,
                CodeQueryOccurrenceTarget::Unresolved { .. } => return None,
                // No attempt was made, so there is no count to report. Zero
                // would be the answer for "resolved to nothing", which is a
                // different statement.
                CodeQueryOccurrenceTarget::NotDerived => return None,
            };
            Some(Scalar::Integer(count as u64))
        }
        (CodeQueryResultValue::LexicalScope { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::LexicalScope { value }, "ast_id") => {
            value.ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::LexicalScope { value }, "index") => {
            Some(Scalar::Integer(u64::from(value.index)))
        }
        (CodeQueryResultValue::LexicalScope { value }, "kind") => {
            value.kind.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::LexicalScope { value }, "parent_index") => value
            .parent_index
            .map(|index| Scalar::Integer(u64::from(index))),
        (CodeQueryResultValue::Binding { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::Binding { value }, "ast_id") => {
            value.ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::Binding { value }, "reached_from_ast_id") => {
            value.reached_from_ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::Binding { value }, "name") => Some(Scalar::String(&value.name)),
        (CodeQueryResultValue::Binding { value }, "immediate_parent_kind") => {
            value.immediate_parent_kind.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::Binding { value }, "whole_let_initializer") => {
            Some(Scalar::Boolean(value.whole_let_initializer))
        }
        (CodeQueryResultValue::Binding { value }, "whole_match_arm_identifier") => {
            Some(Scalar::Boolean(value.whole_match_arm_identifier))
        }
        (CodeQueryResultValue::Binding { value }, "kind") => {
            Some(Scalar::ConstrainedEnum(value.kind))
        }
        (CodeQueryResultValue::Binding { value }, "hoisting") => {
            Some(Scalar::ConstrainedEnum(value.hoisting))
        }
        (CodeQueryResultValue::Binding { value }, "namespace") => {
            Some(Scalar::ConstrainedEnum(value.namespace))
        }
        (CodeQueryResultValue::Binding { value }, "declaring_scope_index") => {
            Some(Scalar::Integer(u64::from(value.declaring_scope_index)))
        }
        (CodeQueryResultValue::Binding { value }, "visibility") => {
            Some(Scalar::ConstrainedEnum(value.visibility))
        }
        (CodeQueryResultValue::Binding { value }, "shadowed") => {
            Some(Scalar::Boolean(value.shadowed))
        }
        (CodeQueryResultValue::ResolutionCandidate { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::ResolutionCandidate { value }, "ast_id") => {
            Some(Scalar::StableId(&value.ast_id))
        }
        (CodeQueryResultValue::ResolutionCandidate { value }, "ordinal") => {
            Some(Scalar::Integer(value.ordinal as u64))
        }
        (CodeQueryResultValue::ResolutionCandidate { value }, "tier") => {
            value.tier.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::ResolutionCandidate { value }, "outcome") => {
            Some(Scalar::ConstrainedEnum(value.outcome))
        }
        (CodeQueryResultValue::ResolutionCandidate { value }, "rejection_reason") => {
            value.rejection_reason.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::ResolutionCandidate { value }, "boundary") => {
            Some(Scalar::ConstrainedEnum(value.boundary))
        }
        (CodeQueryResultValue::ResolutionCandidate { value }, "visibility") => {
            Some(Scalar::ConstrainedEnum(value.visibility))
        }
        (CodeQueryResultValue::ResolutionCandidate { value }, "trace_completeness") => {
            Some(Scalar::ConstrainedEnum(value.trace_completeness))
        }
        (CodeQueryResultValue::ResolutionCandidate { value }, "candidate_kind") => {
            Some(Scalar::ConstrainedEnum(value.candidate.label()))
        }
        (CodeQueryResultValue::ResolutionCandidate { value }, "canonical_member_id") => {
            value.canonical_member_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ResolutionCandidate { value }, "candidate_id") => {
            match &value.candidate {
                CodeQueryCandidateRef::Unit { unit } => {
                    unit.id.as_deref().map(Scalar::DeclarationIdentity)
                }
                _ => None,
            }
        }
        (CodeQueryResultValue::ResolutionCandidate { value }, "owner_id") => value
            .owner
            .as_ref()
            .and_then(|owner| owner.id.as_deref())
            .map(Scalar::DeclarationIdentity),
        (CodeQueryResultValue::ResolutionCandidate { value }, "hierarchy_depth") => value
            .hierarchy_depth
            .map(|depth| Scalar::Integer(depth as u64)),
        (CodeQueryResultValue::ResolutionCandidate { value }, "dispatch_tier") => {
            value.dispatch_tier.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::ResolutionCandidate { value }, "applicability") => {
            value.applicability.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CandidateHop { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::CandidateHop { value }, "candidate_id") => {
            Some(Scalar::StableId(&value.candidate_id))
        }
        (CodeQueryResultValue::CandidateHop { value }, "ast_id") => {
            Some(Scalar::StableId(&value.ast_id))
        }
        (CodeQueryResultValue::CandidateHop { value }, "hop") => {
            Some(Scalar::Integer(value.hop as u64))
        }
        (CodeQueryResultValue::CandidateHop { value }, "relation") => {
            Some(Scalar::ConstrainedEnum(value.relation))
        }
        (CodeQueryResultValue::CandidateHop { value }, "from_id") => value
            .from
            .as_ref()
            .and_then(|unit| unit.id.as_deref())
            .map(Scalar::DeclarationIdentity),
        (CodeQueryResultValue::CandidateHop { value }, "to_id") => value
            .to
            .as_ref()
            .and_then(|unit| unit.id.as_deref())
            .map(Scalar::DeclarationIdentity),
        (CodeQueryResultValue::GenerationSite { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::GenerationSite { value }, "ast_id") => {
            value.ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::GenerationSite { value }, "path") => {
            Some(Scalar::String(&value.path))
        }
        (CodeQueryResultValue::GenerationSite { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::GenerationSite { value }, "kind") => {
            Some(Scalar::ConstrainedEnum(value.kind))
        }
        (CodeQueryResultValue::GenerationSite { value }, "input") => {
            Some(Scalar::ConstrainedEnum(value.input))
        }
        (CodeQueryResultValue::GenerationSite { value }, "generated_count") => {
            Some(Scalar::Integer(value.generated_count as u64))
        }
        (CodeQueryResultValue::Export { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::Export { value }, "ast_id") => {
            value.ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::Export { value }, "path") => Some(Scalar::String(&value.path)),
        (CodeQueryResultValue::Export { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::Export { value }, "form") => {
            Some(Scalar::ConstrainedEnum(value.form))
        }
        (CodeQueryResultValue::Export { value }, "exported_name") => {
            Some(Scalar::String(&value.exported_name))
        }
        (CodeQueryResultValue::Export { value }, "target_fq_name") => {
            value.target_fq_name.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::Export { value }, "definition_status") => value
            .local_definition
            .as_ref()
            .map(|definition| Scalar::ConstrainedEnum(definition.status())),
        (CodeQueryResultValue::Export { value }, "definition_binding_name") => value
            .local_definition
            .as_ref()
            .and_then(|definition| definition.binding())
            .map(|binding| Scalar::String(&binding.name)),
        (CodeQueryResultValue::Export { value }, "definition_binding_kind") => value
            .local_definition
            .as_ref()
            .and_then(|definition| definition.binding())
            .map(|binding| Scalar::ConstrainedEnum(&binding.kind)),
        (CodeQueryResultValue::Export { value }, "definition_binding_start_byte") => value
            .local_definition
            .as_ref()
            .and_then(|definition| definition.binding())
            .map(|binding| Scalar::Integer(binding.start_byte as u64)),
        (CodeQueryResultValue::Export { value }, "definition_binding_end_byte") => value
            .local_definition
            .as_ref()
            .and_then(|definition| definition.binding())
            .map(|binding| Scalar::Integer(binding.end_byte as u64)),
        (CodeQueryResultValue::Export { value }, "definition_binding_start_line") => value
            .local_definition
            .as_ref()
            .and_then(|definition| definition.binding())
            .map(|binding| Scalar::Integer(binding.range.start_line as u64)),
        (CodeQueryResultValue::Export { value }, "definition_binding_start_column") => value
            .local_definition
            .as_ref()
            .and_then(|definition| definition.binding())
            .map(|binding| Scalar::Integer(binding.range.start_column as u64)),
        (CodeQueryResultValue::Export { value }, "definition_binding_end_line") => value
            .local_definition
            .as_ref()
            .and_then(|definition| definition.binding())
            .map(|binding| Scalar::Integer(binding.range.end_line as u64)),
        (CodeQueryResultValue::Export { value }, "definition_binding_end_column") => value
            .local_definition
            .as_ref()
            .and_then(|definition| definition.binding())
            .map(|binding| Scalar::Integer(binding.range.end_column as u64)),
        (CodeQueryResultValue::DeclarationState { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::DeclarationState { value }, "ast_id") => {
            value.ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::DeclarationState { value }, "path") => {
            Some(Scalar::String(&value.path))
        }
        (CodeQueryResultValue::DeclarationState { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::DeclarationState { value }, "fq_name") => {
            Some(Scalar::String(&value.fq_name))
        }
        (CodeQueryResultValue::DeclarationState { value }, "unit_kind") => {
            Some(Scalar::ConstrainedEnum(value.unit_kind))
        }
        (CodeQueryResultValue::DeclarationState { value }, "origin") => {
            Some(Scalar::ConstrainedEnum(value.origin))
        }
        (CodeQueryResultValue::DeclarationState { value }, "declaration_only") => {
            Some(Scalar::Boolean(value.declaration_only))
        }
        (CodeQueryResultValue::DeclarationState { value }, "config_gated") => {
            Some(Scalar::Boolean(value.config_gated))
        }
        (CodeQueryResultValue::QualifiedPath { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::QualifiedPath { value }, "ast_id") => {
            Some(Scalar::StableId(&value.ast_id))
        }
        (CodeQueryResultValue::QualifiedPath { value }, "segment_count") => {
            Some(Scalar::Integer(u64::from(value.segment_count)))
        }
        (CodeQueryResultValue::PathSegment { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::PathSegment { value }, "ast_id") => {
            value.ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::PathSegment { value }, "path_ast_id") => {
            Some(Scalar::StableId(&value.path_ast_id))
        }
        (CodeQueryResultValue::PathSegment { value }, "ordinal") => {
            Some(Scalar::Integer(u64::from(value.ordinal)))
        }
        (CodeQueryResultValue::PathSegment { value }, "text") => Some(Scalar::String(&value.text)),
        (CodeQueryResultValue::PathSegment { value }, "namespace") => {
            value.namespace.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::PathSegment { value }, "generic_arity") => value
            .generic_arity
            .map(|arity| Scalar::Integer(u64::from(arity))),
        (CodeQueryResultValue::PathSegment { value }, "resolution_status") => {
            value.resolution_status.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::PathSegment { value }, "target_count") => value
            .target_count
            .map(|count| Scalar::Integer(count as u64)),
        (CodeQueryResultValue::ReferenceEdge { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::ReferenceEdge { value }, "ast_id") => {
            value.ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ReferenceEdge { value }, "path") => {
            Some(Scalar::String(&value.path))
        }
        (CodeQueryResultValue::ReferenceEdge { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::ReferenceEdge { value }, "source_id") => value
            .enclosing_declaration
            .as_ref()
            .and_then(|declaration| declaration.id.as_deref())
            .map(Scalar::DeclarationIdentity),
        (CodeQueryResultValue::ReferenceEdge { value }, "target_id") => {
            value.target.id.as_deref().map(Scalar::DeclarationIdentity)
        }
        (CodeQueryResultValue::ReferenceEdge { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::ReferenceEdge { value }, "usage_kind") => {
            Some(Scalar::ConstrainedEnum(value.usage_kind))
        }
        (CodeQueryResultValue::ReferenceEdge { value }, "site_class") => {
            Some(Scalar::ConstrainedEnum(value.site_class))
        }
        (CodeQueryResultValue::ReferenceEdge { value }, "owner_relation") => {
            Some(Scalar::ConstrainedEnum(value.owner_relation))
        }
        (CodeQueryResultValue::ReferenceEdge { value }, "edge_provenance") => {
            Some(Scalar::ConstrainedEnum(value.provenance))
        }
        (CodeQueryResultValue::StateEvent { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::StateEvent { value }, "ast_id") => {
            value.ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::StateEvent { value }, "procedure_id") => {
            Some(Scalar::StableId(&value.procedure_id))
        }
        (CodeQueryResultValue::StateEvent { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::StateEvent { value }, "event_class") => {
            Some(Scalar::ConstrainedEnum(value.event_class))
        }
        (CodeQueryResultValue::StateEvent { value }, "read_cause") => {
            value.read_cause.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::StateEvent { value }, "subject") => {
            Some(Scalar::ConstrainedEnum(value.subject))
        }
        (CodeQueryResultValue::StateEvent { value }, "member") => {
            value.member.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::StateEvent { value }, "subject_value") => {
            Some(Scalar::Integer(value.subject_value as u64))
        }
        (CodeQueryResultValue::StateEvent { value }, "program_point") => {
            Some(Scalar::Integer(value.program_point as u64))
        }
        (CodeQueryResultValue::StateEvent { value }, "program_point_id") => {
            Some(Scalar::StableId(&value.program_point_id))
        }
        (CodeQueryResultValue::StateEvent { value }, "value") => {
            Some(Scalar::Integer(value.value as u64))
        }
        (CodeQueryResultValue::StateEvent { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::StateEvent { value }, "generation") => {
            Some(Scalar::Integer(value.generation))
        }
        (CodeQueryResultValue::BindingInitializerCall { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::BindingInitializerCall { value }, "establishment_event_id") => {
            Some(Scalar::StableId(&value.establishment_event_id))
        }
        (CodeQueryResultValue::BindingInitializerCall { value }, "site_ast_id") => {
            Some(Scalar::StableId(&value.site_ast_id))
        }
        (CodeQueryResultValue::BindingInitializerCall { value }, "initializer_role") => {
            Some(Scalar::ConstrainedEnum(value.initializer_role))
        }
        (CodeQueryResultValue::BindingInitializerCall { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::RewritePath { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::RewritePath { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::RewritePath { value }, "domain") => {
            Some(Scalar::ConstrainedEnum(value.domain))
        }
        (CodeQueryResultValue::RewritePath { value }, "origin_specifier") => {
            Some(Scalar::String(&value.origin_specifier))
        }
        (CodeQueryResultValue::RewritePath { value }, "declared_bound") => {
            Some(Scalar::Integer(value.declared_bound as u64))
        }
        (CodeQueryResultValue::RewritePath { value }, "step_count") => {
            Some(Scalar::Integer(value.step_count as u64))
        }
        (CodeQueryResultValue::RewritePath { value }, "outcome") => {
            Some(Scalar::ConstrainedEnum(value.outcome))
        }
        (CodeQueryResultValue::RewritePath { value }, "fixed_point") => {
            value.fixed_point.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::RewritePath { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::RewritePath { value }, "generation") => {
            Some(Scalar::Integer(value.generation))
        }
        (CodeQueryResultValue::FlowRelation { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::FlowRelation { value }, "procedure_id") => {
            Some(Scalar::StableId(&value.procedure_id))
        }
        (CodeQueryResultValue::FlowRelation { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::FlowRelation { value }, "relation") => {
            Some(Scalar::ConstrainedEnum(value.relation))
        }
        (CodeQueryResultValue::FlowRelation { value }, "certainty") => {
            Some(Scalar::ConstrainedEnum(value.certainty))
        }
        (CodeQueryResultValue::FlowRelation { value }, "source_id") => {
            Some(Scalar::StableId(&value.source.id))
        }
        (CodeQueryResultValue::FlowRelation { value }, "target_id") => {
            Some(Scalar::StableId(&value.target.id))
        }
        (CodeQueryResultValue::FlowRelation { value }, "source_ast_id") => {
            value.source.ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::FlowRelation { value }, "target_ast_id") => {
            value.target.ast_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::FlowRelation { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::FlowRelation { value }, "generation") => {
            Some(Scalar::Integer(value.generation))
        }
        (CodeQueryResultValue::ReferenceEdge { value }, "generation") => {
            Some(Scalar::Integer(value.generation))
        }
        (CodeQueryResultValue::ControlRelation { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::ControlRelation { value }, "procedure_id") => {
            Some(Scalar::StableId(&value.procedure_id))
        }
        (CodeQueryResultValue::ControlRelation { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::ControlRelation { value }, "relation") => {
            Some(Scalar::ConstrainedEnum(value.relation))
        }
        (CodeQueryResultValue::ControlRelation { value }, "certainty") => {
            Some(Scalar::ConstrainedEnum(value.certainty))
        }
        (CodeQueryResultValue::ControlRelation { value }, "exit_partition") => {
            Some(Scalar::ConstrainedEnum(value.exit_partition))
        }
        (CodeQueryResultValue::ControlRelation { value }, "source_id") => {
            Some(Scalar::StableId(&value.source.id))
        }
        (CodeQueryResultValue::ControlRelation { value }, "target_id") => {
            Some(Scalar::StableId(&value.target.id))
        }
        (CodeQueryResultValue::ControlRelation { value }, "source_boundary") => {
            Some(Scalar::ConstrainedEnum(
                CodeQueryProgramPointBoundary::row_label(value.source.boundary),
            ))
        }
        (CodeQueryResultValue::ControlRelation { value }, "target_boundary") => {
            Some(Scalar::ConstrainedEnum(
                CodeQueryProgramPointBoundary::row_label(value.target.boundary),
            ))
        }
        (CodeQueryResultValue::ControlRelation { value }, "controlling_edge_id") => {
            value.controlling_edge_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ControlRelation { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::ControlRelation { value }, "generation") => {
            Some(Scalar::Integer(value.generation))
        }
        (CodeQueryResultValue::FailureHandlerState { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::FailureHandlerState { value }, "selection") => {
            Some(Scalar::ConstrainedEnum(value.selection))
        }
        (CodeQueryResultValue::FailureHandlerState { value }, "try_has_else") => {
            Some(Scalar::ConstrainedEnum(value.try_has_else))
        }
        (CodeQueryResultValue::FailureHandlerState { value }, "catch_ast_id") => {
            Some(Scalar::StableId(&value.catch_ast_id))
        }
        (CodeQueryResultValue::FailureHandlerState { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::FailureHandlerState { value }, "verdict") => {
            Some(Scalar::ConstrainedEnum(value.verdict))
        }
        (CodeQueryResultValue::FailureHandlerState { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::FailureHandlerState { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::FailureHandlerState { value }, "reason") => {
            value.reason.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::FailureHandlerState { value }, "caught_type") => value
            .caught_type
            .as_deref()
            .map(Scalar::DeclarationIdentity),
        (CodeQueryResultValue::FailureHandlerState { value }, "caught_type_relation") => {
            value.caught_type_relation.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::FailureHandlerState { value }, "has_filter") => {
            value.has_filter.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::FailureHandlerState { value }, "throw_relation") => {
            value.throw_relation.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::FailureHandlerState { value }, "rethrow_kind") => {
            value.rethrow_kind.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::BranchRelation { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::BranchRelation { value }, "owner_id") => {
            Some(Scalar::StableId(&value.owner_id))
        }
        (CodeQueryResultValue::BranchRelation { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::BranchRelation { value }, "relation") => {
            Some(Scalar::ConstrainedEnum(value.relation))
        }
        (CodeQueryResultValue::BranchRelation { value }, "verdict") => {
            Some(Scalar::ConstrainedEnum(value.verdict))
        }
        (CodeQueryResultValue::BranchRelation { value }, "reason") => {
            value.reason.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::BranchRelation { value }, "orientation") => {
            value.orientation.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::BranchRelation { value }, "earlier_ordinal") => {
            Some(Scalar::Integer(value.earlier_ordinal as u64))
        }
        (CodeQueryResultValue::BranchRelation { value }, "later_ordinal") => {
            Some(Scalar::Integer(value.later_ordinal as u64))
        }
        (CodeQueryResultValue::ContractCase { value }, "kind") => {
            Some(Scalar::ConstrainedEnum(value.kind.label()))
        }
        (CodeQueryResultValue::ContractCase { value }, "variant") => value
            .outcome
            .as_ref()
            .map(|v| Scalar::ConstrainedEnum(v.constructor.variant.label())),
        (CodeQueryResultValue::ContractCase { value }, "origin_kind") => {
            Some(Scalar::ConstrainedEnum(value.origin.kind.label()))
        }
        (CodeQueryResultValue::ContractCase { value }, "operand_count") => {
            Some(Scalar::Integer(value.operands.len() as u64))
        }
        (CodeQueryResultValue::ContractCase { value }, "open_operand_count") => {
            Some(Scalar::Integer(
                value
                    .operands
                    .iter()
                    .filter(|v| v.flow == super::ContractOperandFlow::Open)
                    .count() as u64,
            ))
        }
        (CodeQueryResultValue::ContractCase { value }, "guard_count") => {
            Some(Scalar::Integer(value.guard_count()))
        }
        (CodeQueryResultValue::ContractCase { value }, "feasibility") => {
            Some(Scalar::ConstrainedEnum(value.feasibility.label()))
        }
        (CodeQueryResultValue::ContractCase { value }, "open_count") => {
            Some(Scalar::Integer(value.open.len() as u64))
        }
        (CodeQueryResultValue::ContractCase { value }, "complete") => {
            Some(Scalar::Boolean(value.complete))
        }
        (CodeQueryResultValue::ValueTransfer { value }, "direction") => {
            Some(Scalar::ConstrainedEnum(value.direction.label()))
        }
        (CodeQueryResultValue::ValueTransfer { value }, "port") => {
            Some(Scalar::ConstrainedEnum(value.port.label()))
        }
        (CodeQueryResultValue::ValueTransfer { value }, "source_kind") => {
            Some(Scalar::ConstrainedEnum(value.source.kind.label()))
        }
        (CodeQueryResultValue::ValueTransfer { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof.label()))
        }
        (CodeQueryResultValue::ValueTransfer { value }, "transfer_count") => {
            Some(Scalar::Integer(value.transfers.len() as u64))
        }
        (CodeQueryResultValue::ValueTransfer { value }, "guard_count") => {
            Some(Scalar::Integer(value.guard_count()))
        }
        (CodeQueryResultValue::ValueTransfer { value }, "feasibility") => {
            Some(Scalar::ConstrainedEnum(value.feasibility.label()))
        }
        (CodeQueryResultValue::ValueTransfer { value }, "open_count") => {
            Some(Scalar::Integer(value.open.len() as u64))
        }
        (CodeQueryResultValue::ValueTransfer { value }, "complete") => {
            Some(Scalar::Boolean(value.complete))
        }
        (CodeQueryResultValue::BranchRelation { value }, "intervening_arms") => value
            .intervening_arms
            .map(|arms| Scalar::Integer(arms as u64)),
        (CodeQueryResultValue::BranchRelation { value }, "run_start_ordinal") => value
            .run_start_ordinal
            .map(|ordinal| Scalar::Integer(ordinal as u64)),
        (CodeQueryResultValue::GuardedPath { value }, "direction") => {
            Some(Scalar::ConstrainedEnum(value.direction.label()))
        }
        (CodeQueryResultValue::GuardedPath { value }, "depth") => {
            Some(Scalar::Integer(u64::from(value.depth)))
        }
        (CodeQueryResultValue::GuardedPath { value }, "procedure_name") => {
            Some(Scalar::String(&value.procedure.name))
        }
        (CodeQueryResultValue::GuardedPath { value }, "entry_name") => {
            Some(Scalar::String(&value.entry.name))
        }
        (CodeQueryResultValue::GuardedPath { value }, "event_kind") => {
            Some(Scalar::ConstrainedEnum(value.event.kind.label()))
        }
        (CodeQueryResultValue::GuardedPath { value }, "event_target") => {
            value.event.target_or_place.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::GuardedPath { value }, "event_file") => {
            value.event.file.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::GuardedPath { value }, "event_async_mode") => value
            .event
            .async_mode
            .map(|mode| Scalar::ConstrainedEnum(mode.label())),
        (CodeQueryResultValue::GuardedPath { value }, "raise_certainty") => value
            .event
            .raise_certainty
            .map(|certainty| Scalar::ConstrainedEnum(certainty.label())),
        (CodeQueryResultValue::GuardedPath { value }, "continuation_kind") => {
            Some(Scalar::ConstrainedEnum(value.continuation.kind.label()))
        }
        (CodeQueryResultValue::GuardedPath { value }, "feasibility") => {
            Some(Scalar::ConstrainedEnum(value.feasibility.label()))
        }
        (CodeQueryResultValue::GuardedPath { value }, "collapsed_branch_count") => {
            Some(Scalar::Integer(value.collapsed_branches.len() as u64))
        }
        (CodeQueryResultValue::GuardedPath { value }, "guard_count") => {
            Some(Scalar::Integer(value.guard_count_range().0))
        }
        (CodeQueryResultValue::GuardedPath { value }, "guard_count_max") => {
            Some(Scalar::Integer(value.guard_count_range().1))
        }
        (CodeQueryResultValue::GuardedPath { value }, "alternatives_count") => {
            Some(Scalar::Integer(value.alternatives_total()))
        }
        (CodeQueryResultValue::GuardedPath { value }, "route_count") => {
            // A witness-less budget anchor stores 0 so composition keeps it 0,
            // but it has no route count to report: keep the scalar absent so
            // no numeric predicate can select it.
            (value.route_count != 0).then_some(Scalar::Integer(value.route_count))
        }
        (CodeQueryResultValue::GuardedPath { value }, "call_count") => {
            Some(Scalar::Integer(value.calls.len() as u64))
        }
        (CodeQueryResultValue::GuardedPath { value }, "may_prior_count") => {
            Some(Scalar::Integer(value.may_prior.len() as u64))
        }
        (CodeQueryResultValue::GuardedPath { value }, "prior_count") => {
            Some(Scalar::Integer(value.prior_count_range().0))
        }
        (CodeQueryResultValue::GuardedPath { value }, "prior_count_max") => {
            Some(Scalar::Integer(value.prior_count_range().1))
        }
        (CodeQueryResultValue::GuardedPath { value }, "held_count_min") => {
            Some(Scalar::Integer(value.held_count_range().0))
        }
        (CodeQueryResultValue::GuardedPath { value }, "held_count_max") => {
            Some(Scalar::Integer(value.held_count_range().1))
        }
        (CodeQueryResultValue::GuardedPath { value }, "loop_count") => {
            Some(Scalar::Integer(value.loops.len() as u64))
        }
        (CodeQueryResultValue::GuardedPath { value }, "open_count") => {
            Some(Scalar::Integer(value.open.len() as u64))
        }
        (CodeQueryResultValue::GuardedPath { value }, "complete") => {
            Some(Scalar::Boolean(value.complete))
        }
        (CodeQueryResultValue::LoopRelation { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::LoopRelation { value }, "procedure_id") => {
            Some(Scalar::StableId(&value.procedure_id))
        }
        (CodeQueryResultValue::LoopRelation { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::LoopRelation { value }, "loop_kind") => {
            Some(Scalar::ConstrainedEnum(value.loop_kind))
        }
        (CodeQueryResultValue::LoopRelation { value }, "verdict") => {
            Some(Scalar::ConstrainedEnum(value.verdict))
        }
        (CodeQueryResultValue::LoopRelation { value }, "repeat_edge_id") => {
            value.repeat_edge_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::Directive { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::Directive { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::Directive { value }, "directive") => {
            Some(Scalar::String(&value.directive))
        }
        (CodeQueryResultValue::Directive { value }, "scope") => {
            Some(Scalar::ConstrainedEnum(value.scope))
        }
        (CodeQueryResultValue::Directive { value }, "enclosing_callable_ast_id") => value
            .enclosing_callable_ast_id
            .as_deref()
            .map(Scalar::StableId),
        (CodeQueryResultValue::CppExpression { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::CppExpression { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::CppExpression { value }, "kind") => {
            Some(Scalar::ConstrainedEnum(value.kind))
        }
        (CodeQueryResultValue::CppExpression { value }, "name") => {
            value.name.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CppExpression { value }, "type_text") => {
            value.type_text.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CppExpression { value }, "type_form") => {
            Some(Scalar::ConstrainedEnum(value.type_form))
        }
        (CodeQueryResultValue::CppExpression { value }, "signedness") => {
            Some(Scalar::ConstrainedEnum(value.signedness))
        }
        (CodeQueryResultValue::CppExpression { value }, "width_bits") => {
            value.width_bits.map(u64::from).map(Scalar::Integer)
        }
        (CodeQueryResultValue::CppExpression { value }, "literal_text") => {
            value.literal_text.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CppExpression { value }, "integer_value") => {
            value.integer_value.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CppExpression { value }, "array_extent") => {
            value.array_extent.map(Scalar::Integer)
        }
        (CodeQueryResultValue::CppExpression { value }, "array_is_reference") => {
            value.array_is_reference.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::CppExpression { value }, "parameter_by_value") => {
            value.parameter_by_value.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::CppExpression { value }, "bit_field_width") => {
            value.bit_field_width.map(Scalar::Integer)
        }
        (CodeQueryResultValue::CppExpression { value }, "bit_field_anonymous") => {
            value.bit_field_anonymous.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::CppExpression { value }, "enum_scoped") => {
            value.enum_scoped.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::CppExpression { value }, "enum_ordinal") => {
            value.enum_ordinal.map(u64::from).map(Scalar::Integer)
        }
        (CodeQueryResultValue::CppExpression { value }, "enum_value") => {
            value.enum_value.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CppExpression { value }, "has_initializer") => {
            value.has_initializer.map(Scalar::Boolean)
        }
        (
            CodeQueryResultValue::CppExpression { value },
            "enum_has_implicit_before_nonreference",
        ) => value
            .enum_has_implicit_before_nonreference
            .map(Scalar::Boolean),
        (CodeQueryResultValue::CppExpression { value }, "return_top_level_const") => {
            value.return_top_level_const.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::CppExpression { value }, "member_function") => {
            value.member_function.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::CppExpression { value }, "member_function_const") => {
            value.member_function_const.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::CppExpression { value }, "type_size_bytes") => {
            value.type_size_bytes.map(Scalar::Integer)
        }
        (CodeQueryResultValue::CppExpression { value }, "type_size_exact") => {
            value.type_size_exact.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::CppExpression { value }, "sizeof_operand_kind") => {
            value.sizeof_operand_kind.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CppExpression { value }, "sizeof_operand_is_parameter") => {
            value.sizeof_operand_is_parameter.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::CppExpression { value }, "sizeof_has_side_effect") => {
            value.sizeof_has_side_effect.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::CppExpression { value }, "loop_has_short_ancestor") => {
            value.loop_has_short_ancestor.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::CppExpression { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::CppExpression { value }, "completeness_reason") => {
            value.completeness_reason.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::StatementReachability { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::StatementReachability { value }, "procedure_id") => {
            Some(Scalar::StableId(&value.procedure_id))
        }
        (CodeQueryResultValue::StatementReachability { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::StatementReachability { value }, "statement_kind") => {
            Some(Scalar::ConstrainedEnum(value.statement_kind))
        }
        (CodeQueryResultValue::StatementReachability { value }, "verdict") => {
            Some(Scalar::ConstrainedEnum(value.verdict))
        }
        (CodeQueryResultValue::StatementReachability { value }, "region_first") => {
            value.region_first.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::StatementReachability { value }, "reason") => {
            value.reason.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::PendingCleanupFlow { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::PendingCleanupFlow { value }, "procedure_id") => {
            Some(Scalar::StableId(&value.procedure_id))
        }
        (CodeQueryResultValue::PendingCleanupFlow { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::PendingCleanupFlow { value }, "cleanup_id") => {
            Some(Scalar::StableId(&value.cleanup_id))
        }
        (CodeQueryResultValue::PendingCleanupFlow { value }, "cleanup_kind") => {
            Some(Scalar::ConstrainedEnum(value.cleanup_kind))
        }
        (CodeQueryResultValue::PendingCleanupFlow { value }, "pending_kind") => {
            Some(Scalar::ConstrainedEnum(value.pending_kind))
        }
        (CodeQueryResultValue::PendingCleanupFlow { value }, "source_id") => {
            Some(Scalar::StableId(&value.source.id))
        }
        (CodeQueryResultValue::PendingCleanupFlow { value }, "target_id") => {
            Some(Scalar::StableId(&value.target.id))
        }
        (CodeQueryResultValue::PendingCleanupFlow { value }, "verdict") => {
            Some(Scalar::ConstrainedEnum(value.verdict))
        }
        (CodeQueryResultValue::PendingCleanupFlow { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::PendingCleanupFlow { value }, "coverage") => {
            Some(Scalar::ConstrainedEnum(value.coverage))
        }
        (CodeQueryResultValue::PendingCleanupFlow { value }, "reason") => {
            value.reason.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::PythonRuleFact { value }, "relation") => {
            Some(Scalar::ConstrainedEnum(value.relation))
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "owner_id") => {
            value.owner_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "path") => {
            Some(Scalar::String(&value.path))
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "outcome") => {
            Some(Scalar::ConstrainedEnum(value.outcome))
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "reason") => {
            value.reason.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::RustMarkerImpl { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::RustMarkerImpl { value }, "path") => {
            Some(Scalar::String(&value.path))
        }
        (CodeQueryResultValue::RustMarkerImpl { value }, "language") => {
            Some(Scalar::String(value.language))
        }
        (CodeQueryResultValue::RustMarkerImpl { value }, "trait") => {
            Some(Scalar::String(value.trait_kind))
        }
        (CodeQueryResultValue::RustMarkerImpl { value }, "trait_proof") => {
            Some(Scalar::String(value.trait_proof))
        }
        (CodeQueryResultValue::RustMarkerImpl { value }, "self_proof") => {
            Some(Scalar::String(value.self_proof))
        }
        (CodeQueryResultValue::RustMarkerImpl { value }, "impl_coverage") => {
            Some(Scalar::String(value.impl_coverage))
        }
        (CodeQueryResultValue::RustMarkerImpl { value }, "mapping_proof") => {
            Some(Scalar::String(value.mapping_proof))
        }
        (CodeQueryResultValue::RustMarkerImpl { value }, "has_send_bound") => {
            Some(Scalar::Boolean(value.has_send_bound))
        }
        (CodeQueryResultValue::RustMarkerImpl { value }, "has_sync_bound") => {
            Some(Scalar::Boolean(value.has_sync_bound))
        }
        (CodeQueryResultValue::RustMarkerImpl { value }, "bounds") => {
            Some(Scalar::StringList(&value.bounds))
        }
        (CodeQueryResultValue::RustMarkerImpl { value }, "bounds_proof") => {
            Some(Scalar::String(value.bounds_proof))
        }
        (CodeQueryResultValue::RustMarkerImpl { value }, "stored") => {
            Some(Scalar::Boolean(value.stored))
        }
        (CodeQueryResultValue::RustMarkerImpl { value }, "shared_access") => {
            Some(Scalar::String(value.shared_access))
        }
        (CodeQueryResultValue::RustMarkerImpl { value }, "shared_ref_only") => {
            Some(Scalar::Boolean(value.shared_ref_only))
        }
        (CodeQueryResultValue::RustMarkerImpl { value }, "uses_proof") => {
            Some(Scalar::String(value.uses_proof))
        }
        (CodeQueryResultValue::RustMarkerImpl { value }, "completeness") => {
            Some(Scalar::String(value.completeness))
        }
        (CodeQueryResultValue::RustMarkerImpl { value }, "parameter") => {
            value.parameter.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::RustMarkerImpl { value }, "declaration_parameter_ordinal") => {
            value.declaration_parameter_ordinal.map(Scalar::Integer)
        }
        (CodeQueryResultValue::RustPointerFinding { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::RustPointerFinding { value }, "path") => {
            Some(Scalar::String(&value.path))
        }
        (CodeQueryResultValue::RustPointerFinding { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::RustPointerFinding { value }, "relation") => {
            Some(Scalar::ConstrainedEnum(value.relation))
        }
        (CodeQueryResultValue::RustPointerFinding { value }, "origin_id") => {
            Some(Scalar::StableId(&value.origin_id))
        }
        (CodeQueryResultValue::RustPointerFinding { value }, "origin_kind") => {
            Some(Scalar::ConstrainedEnum(value.origin_kind))
        }
        (CodeQueryResultValue::RustPointerFinding { value }, "invalidation_cause") => {
            value.invalidation_cause.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::RustPointerFinding { value }, "access_kind") => {
            Some(Scalar::ConstrainedEnum(value.access_kind))
        }
        (CodeQueryResultValue::RustPointerFinding { value }, "strength") => {
            Some(Scalar::ConstrainedEnum(value.strength))
        }
        (CodeQueryResultValue::RustPointerFinding { value }, "path_proven") => {
            Some(Scalar::Boolean(value.path_proven))
        }
        (CodeQueryResultValue::RustPointerFinding { value }, "bounds") => {
            Some(Scalar::ConstrainedEnum(value.bounds))
        }
        (CodeQueryResultValue::RustPointerFinding { value }, "byte_offset") => {
            value.byte_offset.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::RustPointerFinding { value }, "byte_extent") => {
            value.byte_extent.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::RustPointerFinding { value }, "access_width") => {
            value.access_width.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::RustPointerFinding { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::RustPointerFinding { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::RustPointerFinding { value }, "reason") => {
            value.reason.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "explicit_value_returns") => value
            .explicit_value_returns
            .map(|count| Scalar::Integer(count as u64)),
        (CodeQueryResultValue::PythonRuleFact { value }, "none_returns") => value
            .none_returns
            .map(|count| Scalar::Integer(count as u64)),
        (CodeQueryResultValue::PythonRuleFact { value }, "explicit_return_statements") => value
            .explicit_return_statements
            .map(|count| Scalar::Integer(count as u64)),
        (CodeQueryResultValue::PythonRuleFact { value }, "fallthrough_none_returns") => value
            .fallthrough_none_returns
            .map(|count| Scalar::Integer(count as u64)),
        (CodeQueryResultValue::PythonRuleFact { value }, "mixed_returns") => {
            value.mixed_returns.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "normal_returns") => value
            .normal_returns
            .map(|count| Scalar::Integer(count as u64)),
        (CodeQueryResultValue::PythonRuleFact { value }, "return_constant") => {
            value.return_constant.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "is_async") => {
            value.is_async.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "is_generator") => {
            value.is_generator.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "test_scope") => {
            value.test_scope.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "terminal_elif_else") => {
            value.terminal_elif_else.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "tuple_return_count") => value
            .tuple_return_count
            .map(|count| Scalar::Integer(count as u64)),
        (CodeQueryResultValue::PythonRuleFact { value }, "distinct_tuple_arities") => value
            .distinct_tuple_arities
            .map(|count| Scalar::Integer(count as u64)),
        (CodeQueryResultValue::PythonRuleFact { value }, "tuple_return_arities") => value
            .tuple_return_arities
            .as_deref()
            .map(Scalar::IntegerList),
        (CodeQueryResultValue::PythonRuleFact { value }, "assignment_target_count") => value
            .assignment_target_count
            .map(|count| Scalar::Integer(count as u64)),
        (CodeQueryResultValue::PythonRuleFact { value }, "assignment_arity_match") => {
            value.assignment_arity_match.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "mixed_tuple_arities") => {
            value.mixed_tuple_arities.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "annotated") => {
            value.annotated.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "return_contract") => {
            value.return_contract.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "result_use") => {
            value.result_use.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "forwarded") => {
            value.forwarded.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "callable_evaluation_time") => {
            value.callable_evaluation_time.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "default_equivalent") => {
            value.default_equivalent.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "target_id") => {
            value.target_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "returns_receiver") => {
            value.returns_receiver.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "parameter_count") => value
            .parameter_count
            .map(|count| Scalar::Integer(count as u64)),
        (CodeQueryResultValue::PythonRuleFact { value }, "scope_is_public") => {
            value.scope_is_public.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "docstring_present") => {
            value.docstring_present.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "docstring_value") => {
            value.docstring_value.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "comment_block_text") => {
            value.comment_block_text.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "comment_block_lines") => {
            value.comment_block_lines.as_deref().map(Scalar::StringList)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "lines_of_code") => value
            .lines_of_code
            .map(|count| Scalar::Integer(count as u64)),
        (CodeQueryResultValue::PythonRuleFact { value }, "decorator_count") => value
            .decorator_count
            .map(|count| Scalar::Integer(count as u64)),
        (CodeQueryResultValue::PythonRuleFact { value }, "is_override") => {
            value.is_override.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "is_property_accessor") => {
            value.is_property_accessor.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "entry_point") => {
            value.entry_point.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "script_module") => {
            value.script_module.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "public_method_count") => value
            .public_method_count
            .map(|count| Scalar::Integer(count as u64)),
        (CodeQueryResultValue::PythonRuleFact { value }, "has_inheritance") => {
            value.has_inheritance.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "has_subclasses") => {
            value.has_subclasses.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "has_special_method") => {
            value.has_special_method.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "is_decorated") => {
            value.is_decorated.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "is_probable_mixin") => {
            value.is_probable_mixin.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "is_stateful") => {
            value.is_stateful.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "is_top_level") => {
            value.is_top_level.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "cyclomatic_complexity") => value
            .cyclomatic_complexity
            .map(|count| Scalar::Integer(count as u64)),
        (CodeQueryResultValue::PythonRuleFact { value }, "url_prefix") => {
            value.url_prefix.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "variable_id") => {
            value.variable_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "name") => {
            value.name.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "scope_kind") => {
            value.scope_kind.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "is_global") => {
            value.is_global.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "is_nonlocal") => {
            value.is_nonlocal.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "is_builtin") => {
            value.is_builtin.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "call_callee") => {
            value.call_callee.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "has_read") => {
            value.has_read.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "definition_kind") => {
            value.definition_kind.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "definition_order") => value
            .definition_order
            .map(|order| Scalar::Integer(order as u64)),
        (CodeQueryResultValue::PythonRuleFact { value }, "first_definition") => {
            value.first_definition.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "definition_is_unused") => {
            value.definition_is_unused.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "annotation_only") => {
            value.annotation_only.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "annotated_assignment") => {
            value.annotated_assignment.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "is_abstract") => {
            value.is_abstract.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "is_overriding_method") => {
            value.is_overriding_method.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "is_overridden_method") => {
            value.is_overridden_method.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "reachability") => {
            value.reachability.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "access_kind") => {
            value.access_kind.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "nested_scope") => {
            value.nested_scope.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "in_main_guard") => {
            value.in_main_guard.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "optimizing_parameter") => {
            value.optimizing_parameter.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "self_assignment") => {
            value.self_assignment.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "related_scope_kind") => {
            value.related_scope_kind.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "related_has_definition_outside_main") => {
            value
                .related_has_definition_outside_main
                .map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "related_has_deletion") => {
            value.related_has_deletion.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "related_has_import") => {
            value.related_has_import.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "related_is_pytest_fixture") => {
            value.related_is_pytest_fixture.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "loop_has_body_read") => {
            value.loop_has_body_read.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "loop_policy_excluded") => {
            value.loop_policy_excluded.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "nested_loop_reused") => {
            value.nested_loop_reused.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::PythonRuleFact { value }, "nested_loop_has_outer_use") => {
            value.nested_loop_has_outer_use.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::LockHeld { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::LockHeld { value }, "procedure_id") => {
            Some(Scalar::StableId(&value.procedure_id))
        }
        (CodeQueryResultValue::LockHeld { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::LockHeld { value }, "mode") => {
            Some(Scalar::ConstrainedEnum(value.mode.as_str()))
        }
        (CodeQueryResultValue::LockHeld { value }, "hold") => {
            Some(Scalar::ConstrainedEnum(value.hold.as_str()))
        }
        (CodeQueryResultValue::LockHeld { value }, "completeness") => {
            Some(Scalar::String(value.completeness))
        }
        (CodeQueryResultValue::LockHeld { value }, "cause") => value
            .cause
            .as_ref()
            .map(|cause| Scalar::ConstrainedEnum(cause.kind.as_str())),
        (CodeQueryResultValue::LockHeld { value }, "lock_class") => {
            value.lock.identity.class.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::LockHeld { value }, "lock_inline") => {
            Some(Scalar::Boolean(value.lock.identity.inline))
        }
        (CodeQueryResultValue::Guard { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::Guard { value }, "procedure_id") => {
            Some(Scalar::StableId(&value.procedure_id))
        }
        (CodeQueryResultValue::Guard { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::Guard { value }, "point_id") => {
            Some(Scalar::StableId(&value.point.id))
        }
        (CodeQueryResultValue::Guard { value }, "predicate") => {
            Some(Scalar::ConstrainedEnum(value.predicate))
        }
        (CodeQueryResultValue::Guard { value }, "constant") => value.constant.map(Scalar::Boolean),
        (CodeQueryResultValue::Guard { value }, "null_on_true") => {
            value.null_on_true.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::Guard { value }, "null_target_id") => {
            value.null_target_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::Guard { value }, "equality_negated") => {
            value.equality_negated.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::Guard { value }, "integer_relation") => {
            value.integer_relation.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::Guard { value }, "constant_value") => {
            value.constant_value.map(Scalar::Integer)
        }
        (CodeQueryResultValue::Guard { value }, "left_value") => {
            value.left_value.map(Scalar::Integer)
        }
        (CodeQueryResultValue::Guard { value }, "right_value") => {
            value.right_value.map(Scalar::Integer)
        }
        (CodeQueryResultValue::Guard { value }, "guarded_value") => {
            value.guarded_value.map(Scalar::Integer)
        }
        (CodeQueryResultValue::Guard { value }, "classes_value") => {
            value.classes_value.map(Scalar::Integer)
        }
        (CodeQueryResultValue::Guard { value }, "member_value") => {
            value.member_value.map(Scalar::Integer)
        }
        (CodeQueryResultValue::Guard { value }, "opaque_digest") => {
            value.opaque_digest.map(Scalar::Integer)
        }
        (CodeQueryResultValue::Guard { value }, "subject_value") => {
            value.subject_value.map(Scalar::Integer)
        }
        (CodeQueryResultValue::Guard { value }, "true_edge_id") => {
            value.true_edge_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::Guard { value }, "true_target_id") => {
            value.true_target_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::Guard { value }, "false_edge_id") => {
            value.false_edge_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::Guard { value }, "false_target_id") => {
            value.false_target_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::Guard { value }, "proof") => {
            Some(Scalar::ConstrainedEnum(value.proof))
        }
        (CodeQueryResultValue::Guard { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::SourceSet { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::SourceSet { value }, "name") => Some(Scalar::String(&value.name)),
        (CodeQueryResultValue::SourceSet { value }, "target_id") => {
            value.target_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::SourceSet { value }, "build_file") => {
            Some(Scalar::String(&value.build_file))
        }
        (CodeQueryResultValue::SourceSet { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::FileTargetOwnership { value }, "path") => {
            Some(Scalar::String(&value.path))
        }
        (CodeQueryResultValue::FileTargetOwnership { value }, "target_id") => {
            Some(Scalar::StableId(&value.target_id))
        }
        (CodeQueryResultValue::FileTargetOwnership { value }, "build_project_id") => {
            Some(Scalar::StableId(&value.build_project_id))
        }
        (CodeQueryResultValue::FileTargetOwnership { value }, "build_file") => {
            Some(Scalar::String(&value.build_file))
        }
        (CodeQueryResultValue::BuildTarget { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::BuildTarget { value }, "name") => Some(Scalar::String(&value.name)),
        (CodeQueryResultValue::BuildTarget { value }, "build_project_id") => {
            value.build_project_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::BuildTarget { value }, "build_file") => {
            Some(Scalar::String(&value.build_file))
        }
        (CodeQueryResultValue::BuildTarget { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::BuildConfiguration { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::BuildConfiguration { value }, "configuration_id") => {
            Some(Scalar::StableId(&value.configuration_id))
        }
        (CodeQueryResultValue::BuildConfiguration { value }, "language") => {
            Some(Scalar::ConstrainedEnum(value.language))
        }
        (CodeQueryResultValue::BuildConfiguration { value }, "path") => {
            Some(Scalar::String(&value.path))
        }
        (CodeQueryResultValue::BuildConfiguration { value }, "target") => {
            value.target.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::BuildConfiguration { value }, "os") => {
            value.os.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::BuildConfiguration { value }, "os_source") => {
            value.os_source.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::BuildConfiguration { value }, "arch") => {
            value.arch.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::BuildConfiguration { value }, "arch_source") => {
            value.arch_source.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::BuildConfiguration { value }, "file_status") => {
            Some(Scalar::ConstrainedEnum(value.file_status))
        }
        (CodeQueryResultValue::BuildConfiguration { value }, "constraint") => {
            value.constraint.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::BuildConfiguration { value }, "os_scope") => {
            Some(Scalar::ConstrainedEnum(value.os_scope))
        }
        (CodeQueryResultValue::BuildConfiguration { value }, "os_values") => {
            value.os_values.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::BuildConfiguration { value }, "arch_scope") => {
            Some(Scalar::ConstrainedEnum(value.arch_scope))
        }
        (CodeQueryResultValue::BuildConfiguration { value }, "arch_values") => {
            value.arch_values.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::TopologyEdge { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::TopologyEdge { value }, "from_id") => {
            Some(Scalar::StableId(&value.from_id))
        }
        (CodeQueryResultValue::TopologyEdge { value }, "to_id") => {
            value.to_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::TopologyEdge { value }, "from_name") => {
            Some(Scalar::String(&value.from_name))
        }
        (CodeQueryResultValue::TopologyEdge { value }, "to_name") => {
            Some(Scalar::String(&value.to_name))
        }
        (CodeQueryResultValue::TopologyEdge { value }, "scope") => {
            Some(Scalar::ConstrainedEnum(value.scope))
        }
        (CodeQueryResultValue::TopologyEdge { value }, "build_file") => {
            Some(Scalar::String(&value.build_file))
        }
        (CodeQueryResultValue::TopologyEdge { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::DependencyEvidence { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::DependencyEvidence { value }, "path") => {
            Some(Scalar::String(&value.path))
        }
        (CodeQueryResultValue::DependencyEvidence { value }, "ecosystem") => {
            Some(Scalar::String(&value.ecosystem))
        }
        (CodeQueryResultValue::DependencyEvidence { value }, "package") => {
            Some(Scalar::String(&value.package))
        }
        (CodeQueryResultValue::DependencyEvidence { value }, "evidence_kind") => {
            Some(Scalar::String(&value.evidence_kind))
        }
        (CodeQueryResultValue::DependencyEvidence { value }, "scope") => {
            Some(Scalar::String(&value.scope))
        }
        (CodeQueryResultValue::DependencyEvidence { value }, "source_digest") => {
            Some(Scalar::String(&value.source_digest))
        }
        (CodeQueryResultValue::DependencyEvidence { value }, "version_requirement") => {
            value.version_requirement.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::DependencyEvidence { value }, "exact_version") => {
            value.exact_version.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::DependencyEvidence { value }, "source") => {
            value.source.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::DependencyEvidence { value }, "locator") => {
            value.locator.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::DependencyEvidence { value }, "declared_by") => {
            value.declared_by.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::DependencyEvidence { value }, "start_byte") => {
            Some(Scalar::Integer(value.start_byte as u64))
        }
        (CodeQueryResultValue::DependencyEvidence { value }, "end_byte") => {
            Some(Scalar::Integer(value.end_byte as u64))
        }
        (CodeQueryResultValue::DependencyEvidence { value }, "complete") => {
            Some(Scalar::Boolean(value.complete))
        }
        (CodeQueryResultValue::ConfigurationFact { value }, "id") => {
            Some(Scalar::StableId(&value.id))
        }
        (CodeQueryResultValue::ConfigurationFact { value }, "fact_id") => {
            Some(Scalar::StableId(&value.fact_id))
        }
        (CodeQueryResultValue::ConfigurationFact { value }, "parent_id") => {
            value.parent_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ConfigurationFact { value }, "value_id") => {
            value.value_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::ConfigurationFact { value }, "path") => {
            Some(Scalar::String(&value.path))
        }
        (CodeQueryResultValue::ConfigurationFact { value }, "directory") => {
            Some(Scalar::String(&value.directory))
        }
        (CodeQueryResultValue::ConfigurationFact { value }, "format") => {
            Some(Scalar::ConstrainedEnum(value.format))
        }
        (CodeQueryResultValue::ConfigurationFact { value }, "node_kind") => {
            Some(Scalar::ConstrainedEnum(value.node_kind))
        }
        (CodeQueryResultValue::ConfigurationFact { value }, "role") => {
            value.role.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::ConfigurationFact { value }, "scalar_kind") => {
            value.scalar_kind.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::ConfigurationFact { value }, "value") => {
            value.value.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::ConfigurationFact { value }, "value_unknown_cause") => value
            .value_unknown_cause
            .map(|cause| Scalar::ConstrainedEnum(cause.label())),
        (CodeQueryResultValue::ConfigurationFact { value }, "provenance") => {
            Some(Scalar::ConstrainedEnum(value.provenance))
        }
        (CodeQueryResultValue::ConfigurationFact { value }, "completeness") => {
            Some(Scalar::ConstrainedEnum(value.completeness))
        }
        (CodeQueryResultValue::ConfigurationFact { value }, "key") => {
            value.key.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::ConfigurationFact { value }, "occurrence") => value
            .occurrence
            .map(|occurrence| Scalar::Integer(u64::from(occurrence))),
        (CodeQueryResultValue::ConfigurationFact { value }, "index") => {
            value.index.map(|index| Scalar::Integer(u64::from(index)))
        }
        (CodeQueryResultValue::ConfigurationFact { value }, "route") => {
            Some(Scalar::String(&value.route))
        }
        (CodeQueryResultValue::ConfigurationFact { value }, "ordinal") => {
            Some(Scalar::Integer(u64::from(value.ordinal)))
        }
        (CodeQueryResultValue::CrossDomain { value }, "id") => Some(Scalar::StableId(&value.id)),
        (CodeQueryResultValue::CrossDomain { value }, "operator") => {
            Some(Scalar::ConstrainedEnum(value.operator))
        }
        (CodeQueryResultValue::CrossDomain { value }, "domain") => {
            Some(Scalar::ConstrainedEnum(value.domain))
        }
        (CodeQueryResultValue::CrossDomain { value }, "relation") => {
            value.relation.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CrossDomain { value }, "binding") => {
            value.binding.map(Scalar::ConstrainedEnum)
        }
        (CodeQueryResultValue::CrossDomain { value }, "key") => {
            value.key.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CrossDomain { value }, "code_id") => {
            value.code_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::CrossDomain { value }, "mitigated") => {
            value.mitigated.map(Scalar::Boolean)
        }
        (CodeQueryResultValue::CrossDomain { value }, "dependency_id") => {
            value.dependency_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::CrossDomain { value }, "owner") => {
            value.owner.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::CrossDomain { value }, "mapping_id") => {
            value.mapping_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::CrossDomain { value }, "code_path") => {
            value.code_path.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CrossDomain { value }, "configuration_id") => {
            value.configuration_id.as_deref().map(Scalar::StableId)
        }
        (CodeQueryResultValue::CrossDomain { value }, "configuration_path") => {
            value.configuration_path.as_deref().map(Scalar::String)
        }
        (CodeQueryResultValue::CrossDomain { value }, "path") => Some(Scalar::String(&value.path)),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "key_domain", rename_all = "snake_case")]
pub enum DetailedCodeQueryKey {
    StructuralMatch {
        kind: String,
        analyzer_id: Option<String>,
    },
    Declaration {
        kind: String,
        fq_name: String,
        analyzer_id: Option<String>,
    },
    Procedure {
        id: String,
    },
    ProgramPoint {
        id: String,
        procedure_id: String,
    },
    ControlEdge {
        id: String,
        procedure_id: String,
    },
    TypestateFinding {
        id: String,
    },
    TypestateWitness {
        id: String,
        finding_id: String,
    },
    FlowEndpoint {
        id: String,
    },
    FlowWitness {
        id: String,
        endpoint_id: String,
    },
    ClassSetRow {
        id: String,
    },
    AbsentMemberFinding {
        id: String,
    },
    AbsentMemberWitness {
        id: String,
        finding_id: String,
    },
    TaintFinding {
        id: String,
    },
    File,
    DependencyEvidence {
        id: String,
        ecosystem: String,
        package: String,
        evidence_kind: String,
        scope: String,
        source_digest: String,
        version_requirement: Option<String>,
        exact_version: Option<String>,
        source: Option<String>,
        declared_by: Option<String>,
    },
    ConfigurationFact {
        id: String,
        fact_id: String,
    },
    CrossDomain {
        id: String,
        code_id: Option<String>,
        configuration_id: Option<String>,
    },
    ReferenceSite {
        target_id: Option<String>,
        target_fq_name: String,
    },
    CallSite {
        site_id: Option<String>,
        caller_fq_name: String,
        callee_fq_name: String,
    },
    ExpressionSite {
        input_kind: String,
        parameter_index: Option<u32>,
        parameter_name: Option<String>,
    },
    JsxAttributeValue {
        id: String,
        ast_id: String,
    },
    ReceiverAnalysis {
        analysis_kind: String,
        outcome: String,
        capture: Option<String>,
    },
    MemberTargetAnalysis {
        site_id: String,
    },
    ReceiverOutcome {
        id: String,
        site_id: String,
    },
    ReceiverEvidence {
        id: String,
        site_id: String,
    },
    PointsToCandidate {
        id: String,
        site_id: String,
    },
    FieldWriteValue {
        id: String,
        assignment_ast_id: String,
        rhs_ast_id: String,
        receiver_identity_id: String,
        member_target_id: String,
    },
    FieldWrite {
        id: String,
        procedure_id: String,
        program_point_id: String,
    },
    FieldRead {
        id: String,
        procedure_id: String,
        program_point_id: String,
    },
    RuntimeKeyedReadValue {
        id: String,
    },
    DispatchOutcome {
        id: String,
        site_id: String,
    },
    DispatchTarget {
        id: String,
        site_id: String,
        root_id: String,
        ordinal: usize,
        /// The target's semantic locator, without the positional site or the
        /// lever-scoped artifact fingerprint that `id` folds (#12029).
        selection_key: String,
    },
    MemberFamily {
        id: String,
        member_id: String,
    },
    MemberFamilyEdge {
        id: String,
        member_id: String,
        ordinal: usize,
    },
    PythonHierarchyFact {
        id: String,
        root_id: String,
        declaration_id: Option<String>,
        owner_id: Option<String>,
        target_id: Option<String>,
        target_owner_id: Option<String>,
        fact_kind: String,
        outcome: String,
        coverage: String,
        reason: Option<String>,
        ancestry_basis:
            brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonAncestryBasis,
    },
    CallShape {
        id: String,
        site_id: String,
    },
    CallResult {
        id: String,
        site_id: String,
    },
    CallArgumentGroup {
        id: String,
        site_id: String,
    },
    CallArgument {
        id: String,
        group_id: String,
    },
    CallBinding {
        id: String,
        site_id: String,
    },
    CallEffect {
        id: String,
        site_id: String,
    },
    CallResultContract {
        id: String,
        site_id: String,
    },
    CallResultObligation {
        id: String,
        site_id: String,
    },
    ResultSubjectUse {
        id: String,
    },
    ResultContractUse {
        id: String,
        acquisition_id: String,
    },
    ResultContractFailureUse {
        id: String,
        acquisition_id: String,
    },
    NilnessOperation {
        id: String,
        procedure_id: String,
    },
    SwitchCoverage {
        id: String,
        procedure_id: String,
    },
    AssignmentRelation {
        id: String,
        procedure_id: String,
    },
    DetachedTaskTransfer {
        id: String,
        procedure_id: String,
    },
    ProcedureEffect {
        id: String,
        procedure_id: String,
        site_id: String,
    },
    CallableSignature {
        id: String,
        declaration_id: String,
        site_id: String,
    },
    LiteralOccurrence {
        id: String,
    },
    CallableMetrics {
        id: String,
        callable_id: Option<String>,
        site_id: String,
    },
    CallableApplicability {
        id: String,
        site_ast_id: String,
    },
    OverloadSelection {
        id: String,
        site_ast_id: String,
    },
    SignatureParameter {
        id: String,
        signature_id: String,
    },
    DecoratedParameter {
        id: String,
        parameter_id: String,
    },
    MemberSelection {
        id: String,
        site_ast_id: String,
    },
    Occurrence {
        id: String,
        ast_id: String,
        role: String,
    },
    LexicalScope {
        id: String,
        ast_id: Option<String>,
        index: u32,
    },
    Binding {
        id: String,
        ast_id: Option<String>,
        name: String,
    },
    ResolutionCandidate {
        id: String,
        ast_id: String,
        ordinal: usize,
    },
    CandidateHop {
        id: String,
        candidate_id: String,
        hop: usize,
    },
    GenerationSite {
        id: String,
        ast_id: Option<String>,
        kind: String,
    },
    Export {
        id: String,
        form: String,
        exported_name: String,
        local_definition: Option<DetailedCodeQueryExportLocalDefinition>,
    },
    DeclarationState {
        id: String,
        fq_name: String,
        origin: String,
    },
    ReferenceEdge {
        id: String,
        ast_id: Option<String>,
        target_fq_name: String,
        provenance: String,
    },
    StateEvent {
        id: String,
        ast_id: Option<String>,
        procedure_id: String,
        event_class: String,
    },
    BindingInitializerCall {
        id: String,
        establishment_event_id: String,
        site_ast_id: String,
    },
    FlowRelation {
        id: String,
        procedure_id: String,
        relation: String,
        certainty: String,
    },
    ControlRelation {
        id: String,
        procedure_id: String,
        relation: String,
        certainty: String,
    },
    BranchRelation {
        id: String,
        owner_id: String,
        relation: String,
        verdict: String,
    },
    GuardedPath {
        path_id: String,
    },
    ContractCase {
        case_id: String,
    },
    ValueTransfer {
        transfer_id: String,
    },
    LoopRelation {
        id: String,
        procedure_id: String,
    },
    Directive {
        id: String,
    },
    CppExpression {
        id: String,
    },
    FailureHandlerState {
        id: String,
        catch_ast_id: String,
        verdict: String,
    },
    StatementReachability {
        id: String,
        procedure_id: String,
    },
    PendingCleanupFlow {
        id: String,
        procedure_id: String,
    },
    PythonRuleFact {
        id: String,
        relation: String,
    },
    RustMarkerImpl {
        id: String,
    },
    RustPointerFinding {
        id: String,
    },
    LockHeld {
        id: String,
        procedure_id: String,
        hold: String,
    },
    Guard {
        id: String,
        procedure_id: String,
        point_id: String,
        predicate: String,
    },
    RewritePath {
        id: String,
        domain: String,
        origin_specifier: String,
        outcome: String,
    },
    QualifiedPath {
        id: String,
        ast_id: String,
    },
    PathSegment {
        id: String,
        ast_id: Option<String>,
        ordinal: u32,
    },
    SourceSet {
        id: String,
        name: String,
    },
    BuildTarget {
        id: String,
        name: String,
    },
    TopologyEdge {
        id: String,
        from_name: String,
        to_name: String,
        scope: String,
    },
    BuildConfiguration {
        id: String,
        configuration_id: String,
    },
    FileTargetOwnership {
        path: String,
        target_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DetailedCodeQueryExportLocalDefinition {
    Defined {
        binding_name: String,
        binding_kind: String,
        start_byte: usize,
        end_byte: usize,
        range: CodeQueryRange,
    },
    Undefined,
    Unknown,
}

/// The per-row evidence invariants of a detailed result: every evidence row
/// aligns with its public row, its typed key, and its provenance.
pub fn assert_detailed_evidence_invariants(
    results: &[CodeQueryResultItem],
    evidence_rows: &[DetailedCodeQueryEvidence],
) {
    assert_eq!(
        results.len(),
        evidence_rows.len(),
        "detailed CodeQuery evidence must stay aligned with public results"
    );
    for (result_index, evidence) in evidence_rows.iter().enumerate() {
        let result = &results[result_index];
        assert_eq!(
            evidence.result_index, result_index,
            "detailed CodeQuery evidence index must equal its vector index"
        );
        #[cfg(debug_assertions)]
        assert_row_projects_its_registered_surface(&result.value);
        if let Some((expected_domain, expected_key)) = detailed_semantic_identity(&result.value) {
            assert_eq!(evidence.domain, expected_domain);
            assert_eq!(evidence.key, expected_key);
        }
        assert_eq!(
            evidence.domain,
            evidence.key.domain(),
            "detailed CodeQuery domain and typed key must agree"
        );
        if evidence.source_slice_sha256.is_some() {
            assert!(
                evidence.byte_span.is_some(),
                "a source-slice digest requires a byte span"
            );
        }
        if evidence.domain == DetailedCodeQueryDomain::File {
            assert!(evidence.byte_span.is_none());
            assert!(evidence.source_slice_sha256.is_none());
            assert!(evidence.stable_owner_candidate.is_none());
        }
        if let Some(candidate) = &evidence.stable_owner_candidate {
            match candidate {
                CodeQueryStableOwnerCandidate::Declaration { namespace, id } => {
                    assert!(!namespace.is_empty());
                    assert!(id.starts_with("decl:v1:"));
                }
                CodeQueryStableOwnerCandidate::Derived {
                    namespace,
                    derivation,
                    semantic_key,
                } => {
                    assert!(!namespace.is_empty());
                    assert!(!semantic_key.is_empty());
                    match derivation {
                        CodeQueryStableOwnerDerivation::CanonicalAstIdentity
                        | CodeQueryStableOwnerDerivation::SemanticWireId => {}
                    }
                }
            }
        }
        if let Some(wire_id) = semantic_wire_id(&evidence.key) {
            let candidate = evidence
                .stable_owner_candidate
                .as_ref()
                .expect("semantic CodeQuery evidence requires its wire identity");
            assert!(matches!(
                candidate,
                CodeQueryStableOwnerCandidate::Derived {
                    derivation: CodeQueryStableOwnerDerivation::SemanticWireId,
                    semantic_key,
                    ..
                } if semantic_key == wire_id
            ));
        }
        if let Some(sidecar) = &evidence.decorated_parameter {
            let CodeQueryResultValue::DecoratedParameter { value } = &result.value else {
                panic!("decorated-parameter sidecar must accompany a decorated row");
            };
            assert_eq!(evidence.domain, DetailedCodeQueryDomain::DecoratedParameter);
            assert_eq!(
                sidecar.procedure_id,
                value.procedure_id.as_deref().unwrap_or_default()
            );
            assert_eq!(
                sidecar.value_id,
                value.value_id.as_deref().unwrap_or_default()
            );
            assert_eq!(
                sidecar.port_id,
                value.port_id.as_deref().unwrap_or_default()
            );
            assert_eq!(value.completion, "complete");
            assert_eq!(value.coverage, "complete");
            assert!(matches!(
                sidecar.port,
                brokk_bifrost_analysis::analyzer::semantic::DurablePortIdentity::Parameter { ordinal }
                    if value.parameter_ordinal == Some(ordinal as usize)
            ));
        } else if evidence.domain != DetailedCodeQueryDomain::DecoratedParameter {
            // The sidecar is deliberately scoped to the exact decorated
            // parameter result family and never leaks through another
            // detailed evidence constructor.
            assert!(evidence.decorated_parameter.is_none());
        }
        assert_detailed_terminal_identities(evidence.domain, &evidence.identities);
        let _ = &evidence.file;
        assert_eq!(
            result.provenance.len(),
            evidence.provenance.len(),
            "detailed provenance must align with public provenance"
        );
        for (public, detailed) in result.provenance.iter().zip(&evidence.provenance) {
            assert_eq!(public.branch, detailed.branch);
            assert_eq!(public.steps.len(), detailed.steps.len());
            assert_detailed_provenance_ref(&detailed.seed);
            for (public_step, detailed_step) in public.steps.iter().zip(&detailed.steps) {
                assert_eq!(public_step.op, detailed_step.op);
                assert_eq!(public_step.via.is_some(), detailed_step.via.is_some());
                assert_detailed_provenance_ref(&detailed_step.result);
                if let Some(via) = &detailed_step.via {
                    assert_detailed_provenance_ref(via);
                }
            }
        }
    }
}

/// Every field the registry declares for this row's domain projects, with the
/// declared scalar type, the declared nullability, and a value inside the
/// declared enum domain.
///
/// This is the schema/projector reconciliation of issue #2498, run on every row
/// of every detailed query rather than only on the fields a caller happens to
/// ask for. It is compiled out of release builds, so every test in the tree --
/// whichever domains it produces -- proves the registry against real rows at no
/// production cost.
#[cfg(debug_assertions)]
fn assert_row_projects_its_registered_surface(value: &CodeQueryResultValue) {
    let row = value.row();
    let Some(domain) = row.domain() else {
        if let CodeQueryResultValue::Pair { value } = value {
            assert_row_projects_its_registered_surface(&value.left.value);
            assert_row_projects_its_registered_surface(&value.right.value);
        }
        return;
    };
    for field in domain
        .row_fields()
        .iter()
        .filter(|field| !field.explicit_only)
    {
        // `field` itself asserts the scalar type, the nullability and the
        // value domain; reaching every registered name is what this adds.
        if let Err(error) = row.field(field.name) {
            assert!(
                error.unknown_reason().is_some(),
                "registered field must project a value or typed unknown: {error}"
            );
        }
    }
}

fn detailed_semantic_identity(
    value: &CodeQueryResultValue,
) -> Option<(DetailedCodeQueryDomain, DetailedCodeQueryKey)> {
    match value {
        CodeQueryResultValue::Procedure { value } => Some((
            DetailedCodeQueryDomain::Procedure,
            DetailedCodeQueryKey::Procedure {
                id: value.id.clone(),
            },
        )),
        CodeQueryResultValue::ProgramPoint { value } => Some((
            DetailedCodeQueryDomain::ProgramPoint,
            DetailedCodeQueryKey::ProgramPoint {
                id: value.id.clone(),
                procedure_id: value.procedure_id.clone(),
            },
        )),
        CodeQueryResultValue::ControlEdge { value } => Some((
            DetailedCodeQueryDomain::ControlEdge,
            DetailedCodeQueryKey::ControlEdge {
                id: value.id.clone(),
                procedure_id: value.procedure_id.clone(),
            },
        )),
        CodeQueryResultValue::CallResult { value } => Some((
            DetailedCodeQueryDomain::CallResult,
            DetailedCodeQueryKey::CallResult {
                id: value.id.clone(),
                site_id: value.site_id.clone(),
            },
        )),
        CodeQueryResultValue::CallResultContract { value } => Some((
            DetailedCodeQueryDomain::CallResultContract,
            DetailedCodeQueryKey::CallResultContract {
                id: value.id.clone(),
                site_id: value.site_id.clone(),
            },
        )),
        CodeQueryResultValue::CallResultObligation { value } => Some((
            DetailedCodeQueryDomain::CallResultObligation,
            DetailedCodeQueryKey::CallResultObligation {
                id: value.id.clone(),
                site_id: value.site_id.clone(),
            },
        )),
        CodeQueryResultValue::ResultSubjectUse { value } => Some((
            DetailedCodeQueryDomain::ResultSubjectUse,
            DetailedCodeQueryKey::ResultSubjectUse {
                id: value.id.clone(),
            },
        )),
        CodeQueryResultValue::ResultContractUse { value } => Some((
            DetailedCodeQueryDomain::ResultContractUse,
            DetailedCodeQueryKey::ResultContractUse {
                id: value.id.clone(),
                acquisition_id: value.acquisition_id.clone(),
            },
        )),
        CodeQueryResultValue::ResultContractFailureUse { value } => Some((
            DetailedCodeQueryDomain::ResultContractFailureUse,
            DetailedCodeQueryKey::ResultContractFailureUse {
                id: value.id.clone(),
                acquisition_id: value.acquisition_id.clone(),
            },
        )),
        CodeQueryResultValue::NilnessOperation { value } => Some((
            DetailedCodeQueryDomain::NilnessOperation,
            DetailedCodeQueryKey::NilnessOperation {
                id: value.id.clone(),
                procedure_id: value.procedure_id.clone(),
            },
        )),
        CodeQueryResultValue::SwitchCoverage { value } => Some((
            DetailedCodeQueryDomain::SwitchCoverage,
            DetailedCodeQueryKey::SwitchCoverage {
                id: value.id.clone(),
                procedure_id: value.procedure_id.clone(),
            },
        )),
        CodeQueryResultValue::AssignmentRelation { value } => Some((
            DetailedCodeQueryDomain::AssignmentRelation,
            DetailedCodeQueryKey::AssignmentRelation {
                id: value.id.clone(),
                procedure_id: value.procedure_id.clone(),
            },
        )),
        CodeQueryResultValue::ContractCase { value } => Some((
            DetailedCodeQueryDomain::ContractCase,
            DetailedCodeQueryKey::ContractCase {
                case_id: value.case_id.clone(),
            },
        )),
        CodeQueryResultValue::ValueTransfer { value } => Some((
            DetailedCodeQueryDomain::ValueTransfer,
            DetailedCodeQueryKey::ValueTransfer {
                transfer_id: value.transfer_id.clone(),
            },
        )),
        CodeQueryResultValue::GuardedPath { value } => Some((
            DetailedCodeQueryDomain::GuardedPath,
            DetailedCodeQueryKey::GuardedPath {
                path_id: value.path_id.clone(),
            },
        )),
        CodeQueryResultValue::LoopRelation { value } => Some((
            DetailedCodeQueryDomain::LoopRelation,
            DetailedCodeQueryKey::LoopRelation {
                id: value.id.clone(),
                procedure_id: value.procedure_id.clone(),
            },
        )),
        CodeQueryResultValue::Directive { value } => Some((
            DetailedCodeQueryDomain::Directive,
            DetailedCodeQueryKey::Directive {
                id: value.id.clone(),
            },
        )),
        CodeQueryResultValue::CppExpression { value } => Some((
            DetailedCodeQueryDomain::CppExpression,
            DetailedCodeQueryKey::CppExpression {
                id: value.id.clone(),
            },
        )),
        CodeQueryResultValue::StatementReachability { value } => Some((
            DetailedCodeQueryDomain::StatementReachability,
            DetailedCodeQueryKey::StatementReachability {
                id: value.id.clone(),
                procedure_id: value.procedure_id.clone(),
            },
        )),
        CodeQueryResultValue::PendingCleanupFlow { value } => Some((
            DetailedCodeQueryDomain::PendingCleanupFlow,
            DetailedCodeQueryKey::PendingCleanupFlow {
                id: value.id.clone(),
                procedure_id: value.procedure_id.clone(),
            },
        )),
        CodeQueryResultValue::PythonRuleFact { value } => Some((
            DetailedCodeQueryDomain::PythonRuleFact,
            DetailedCodeQueryKey::PythonRuleFact {
                id: value.id.clone(),
                relation: value.relation.to_string(),
            },
        )),
        CodeQueryResultValue::RustMarkerImpl { value } => Some((
            DetailedCodeQueryDomain::RustMarkerImpl,
            DetailedCodeQueryKey::RustMarkerImpl {
                id: value.id.clone(),
            },
        )),
        CodeQueryResultValue::RustPointerFinding { value } => Some((
            DetailedCodeQueryDomain::RustPointerFinding,
            DetailedCodeQueryKey::RustPointerFinding {
                id: value.id.clone(),
            },
        )),
        CodeQueryResultValue::DetachedTaskTransfer { value } => Some((
            DetailedCodeQueryDomain::DetachedTaskTransfer,
            DetailedCodeQueryKey::DetachedTaskTransfer {
                id: value.id.clone(),
                procedure_id: value.procedure_id.clone(),
            },
        )),
        CodeQueryResultValue::TypestateFinding { value } => Some((
            DetailedCodeQueryDomain::TypestateFinding,
            DetailedCodeQueryKey::TypestateFinding {
                id: value.id.clone(),
            },
        )),
        CodeQueryResultValue::TypestateWitness { value } => Some((
            DetailedCodeQueryDomain::TypestateWitness,
            DetailedCodeQueryKey::TypestateWitness {
                id: value.id.clone(),
                finding_id: value.finding_id.clone(),
            },
        )),
        CodeQueryResultValue::FlowEndpoint { value } => Some((
            DetailedCodeQueryDomain::FlowEndpoint,
            DetailedCodeQueryKey::FlowEndpoint {
                id: value.id.clone(),
            },
        )),
        CodeQueryResultValue::FlowWitness { value } => Some((
            DetailedCodeQueryDomain::FlowWitness,
            DetailedCodeQueryKey::FlowWitness {
                id: value.id.clone(),
                endpoint_id: value.endpoint_id.clone(),
            },
        )),
        CodeQueryResultValue::ClassSetRow { value } => Some((
            DetailedCodeQueryDomain::ClassSetRow,
            DetailedCodeQueryKey::ClassSetRow {
                id: value.id.clone(),
            },
        )),
        CodeQueryResultValue::AbsentMemberFinding { value } => Some((
            DetailedCodeQueryDomain::AbsentMemberFinding,
            DetailedCodeQueryKey::AbsentMemberFinding {
                id: value.id.clone(),
            },
        )),
        CodeQueryResultValue::AbsentMemberWitness { value } => Some((
            DetailedCodeQueryDomain::AbsentMemberWitness,
            DetailedCodeQueryKey::AbsentMemberWitness {
                id: value.id.clone(),
                finding_id: value.finding_id.clone(),
            },
        )),
        CodeQueryResultValue::TaintFinding { value } => Some((
            DetailedCodeQueryDomain::TaintFinding,
            DetailedCodeQueryKey::TaintFinding {
                id: value.id.clone(),
            },
        )),
        CodeQueryResultValue::DependencyEvidence { value } => Some((
            DetailedCodeQueryDomain::DependencyEvidence,
            DetailedCodeQueryKey::DependencyEvidence {
                id: value.id.clone(),
                ecosystem: value.ecosystem.clone(),
                package: value.package.clone(),
                evidence_kind: value.evidence_kind.clone(),
                scope: value.scope.clone(),
                source_digest: value.source_digest.clone(),
                version_requirement: value.version_requirement.clone(),
                exact_version: value.exact_version.clone(),
                source: value.source.clone(),
                declared_by: value.declared_by.clone(),
            },
        )),
        CodeQueryResultValue::ConfigurationFact { value } => Some((
            DetailedCodeQueryDomain::ConfigurationFact,
            DetailedCodeQueryKey::ConfigurationFact {
                id: value.id.clone(),
                fact_id: value.fact_id.clone(),
            },
        )),
        CodeQueryResultValue::PointsToCandidate { value } => Some((
            DetailedCodeQueryDomain::PointsToCandidate,
            DetailedCodeQueryKey::PointsToCandidate {
                id: value.id.clone(),
                site_id: value.site_id.clone(),
            },
        )),
        CodeQueryResultValue::CrossDomain { value } => Some((
            DetailedCodeQueryDomain::CrossDomain,
            DetailedCodeQueryKey::CrossDomain {
                id: value.id.clone(),
                code_id: value.code_id.clone(),
                configuration_id: value.configuration_id.clone(),
            },
        )),
        CodeQueryResultValue::Pair { .. }
        | CodeQueryResultValue::StructuralMatch { .. }
        | CodeQueryResultValue::Declaration { .. }
        | CodeQueryResultValue::File { .. }
        | CodeQueryResultValue::ReferenceSite { .. }
        | CodeQueryResultValue::CallSite { .. }
        | CodeQueryResultValue::ExpressionSite { .. }
        | CodeQueryResultValue::JsxAttributeValue { .. }
        | CodeQueryResultValue::ReceiverAnalysis { .. }
        | CodeQueryResultValue::MemberTargetAnalysis { .. }
        | CodeQueryResultValue::ReceiverOutcome { .. }
        | CodeQueryResultValue::ReceiverEvidence { .. }
        | CodeQueryResultValue::FieldWriteValue { .. }
        | CodeQueryResultValue::RuntimeKeyedReadValue { .. }
        | CodeQueryResultValue::DispatchOutcome { .. }
        | CodeQueryResultValue::DispatchTarget { .. }
        | CodeQueryResultValue::MemberFamily { .. }
        | CodeQueryResultValue::MemberFamilyEdge { .. }
        | CodeQueryResultValue::PythonHierarchyFact { .. }
        | CodeQueryResultValue::CallShape { .. }
        | CodeQueryResultValue::CallArgumentGroup { .. }
        | CodeQueryResultValue::CallArgument { .. }
        | CodeQueryResultValue::CallBinding { .. }
        | CodeQueryResultValue::CallEffect { .. }
        | CodeQueryResultValue::ProcedureEffect { .. }
        | CodeQueryResultValue::CallableSignature { .. }
        | CodeQueryResultValue::LiteralOccurrence { .. }
        | CodeQueryResultValue::CallableMetrics { .. }
        | CodeQueryResultValue::SignatureParameter { .. }
        | CodeQueryResultValue::DecoratedParameter { .. }
        | CodeQueryResultValue::CallableApplicability { .. }
        | CodeQueryResultValue::OverloadSelection { .. }
        | CodeQueryResultValue::MemberSelection { .. }
        | CodeQueryResultValue::Occurrence { .. }
        | CodeQueryResultValue::LexicalScope { .. }
        | CodeQueryResultValue::Binding { .. }
        | CodeQueryResultValue::ResolutionCandidate { .. }
        | CodeQueryResultValue::CandidateHop { .. }
        | CodeQueryResultValue::GenerationSite { .. }
        | CodeQueryResultValue::Export { .. }
        | CodeQueryResultValue::DeclarationState { .. }
        | CodeQueryResultValue::ReferenceEdge { .. }
        | CodeQueryResultValue::StateEvent { .. }
        | CodeQueryResultValue::BindingInitializerCall { .. }
        | CodeQueryResultValue::FieldWrite { .. }
        | CodeQueryResultValue::FieldRead { .. }
        | CodeQueryResultValue::FlowRelation { .. }
        | CodeQueryResultValue::ControlRelation { .. }
        | CodeQueryResultValue::BranchRelation { .. }
        | CodeQueryResultValue::FailureHandlerState { .. }
        | CodeQueryResultValue::Guard { .. }
        | CodeQueryResultValue::LockHeld { .. }
        | CodeQueryResultValue::SourceSet { .. }
        | CodeQueryResultValue::BuildTarget { .. }
        | CodeQueryResultValue::FileTargetOwnership { .. }
        | CodeQueryResultValue::TopologyEdge { .. }
        | CodeQueryResultValue::BuildConfiguration { .. }
        | CodeQueryResultValue::RewritePath { .. } => None,
        CodeQueryResultValue::QualifiedPath { .. } | CodeQueryResultValue::PathSegment { .. } => {
            None
        }
    }
}

fn assert_detailed_provenance_ref(evidence: &DetailedCodeQueryProvenanceRefEvidence) {
    if evidence.source_slice_sha256.is_some() {
        assert!(evidence.byte_span.is_some());
        assert!(evidence.display_range.is_some());
    }
    if evidence.domain == DetailedCodeQueryDomain::File {
        assert!(evidence.byte_span.is_none());
        assert!(evidence.display_range.is_none());
        assert!(evidence.source_slice_sha256.is_none());
        assert!(matches!(
            evidence.identities,
            DetailedCodeQueryProvenanceIdentities::None
        ));
    }
}

/// Every terminal row of one domain carries exactly the identity shape that
/// domain declares. The table lives beside the domain's own declaration, so a
/// new domain cannot reach this assertion without one.
fn assert_detailed_terminal_identities(
    domain: DetailedCodeQueryDomain,
    identities: &DetailedCodeQueryProvenanceIdentities,
) {
    assert_eq!(
        DetailedTerminalIdentities::of(identities),
        terminal_identities(domain),
        "domain `{}` carries the wrong provenance identities: {identities:?}",
        domain.label()
    );
}

fn semantic_wire_id(key: &DetailedCodeQueryKey) -> Option<&str> {
    match key {
        DetailedCodeQueryKey::Procedure { id }
        | DetailedCodeQueryKey::ProgramPoint { id, .. }
        | DetailedCodeQueryKey::ControlEdge { id, .. }
        | DetailedCodeQueryKey::CallResult { id, .. }
        | DetailedCodeQueryKey::ResultSubjectUse { id }
        | DetailedCodeQueryKey::TypestateFinding { id }
        | DetailedCodeQueryKey::TypestateWitness { id, .. }
        | DetailedCodeQueryKey::FlowEndpoint { id }
        | DetailedCodeQueryKey::FlowWitness { id, .. }
        | DetailedCodeQueryKey::AbsentMemberWitness { id, .. }
        | DetailedCodeQueryKey::TaintFinding { id }
        | DetailedCodeQueryKey::RustMarkerImpl { id }
        | DetailedCodeQueryKey::RustPointerFinding { id } => Some(id),
        DetailedCodeQueryKey::StructuralMatch { .. }
        | DetailedCodeQueryKey::Declaration { .. }
        | DetailedCodeQueryKey::File
        | DetailedCodeQueryKey::DependencyEvidence { .. }
        | DetailedCodeQueryKey::ConfigurationFact { .. }
        | DetailedCodeQueryKey::CrossDomain { .. }
        | DetailedCodeQueryKey::ReferenceSite { .. }
        // A call-site ID identifies the row, while its stable owner candidate
        // is the enclosing caller declaration.
        | DetailedCodeQueryKey::CallSite { .. }
        | DetailedCodeQueryKey::ExpressionSite { .. }
        | DetailedCodeQueryKey::JsxAttributeValue { .. }
        | DetailedCodeQueryKey::ReceiverAnalysis { .. }
        | DetailedCodeQueryKey::MemberTargetAnalysis { .. }
        | DetailedCodeQueryKey::ReceiverOutcome { .. }
        | DetailedCodeQueryKey::ReceiverEvidence { .. }
        | DetailedCodeQueryKey::PointsToCandidate { .. }
        | DetailedCodeQueryKey::FieldWriteValue { .. }
        | DetailedCodeQueryKey::RuntimeKeyedReadValue { .. }
        | DetailedCodeQueryKey::DispatchOutcome { .. }
        | DetailedCodeQueryKey::DispatchTarget { .. }
        | DetailedCodeQueryKey::MemberFamily { .. }
        | DetailedCodeQueryKey::MemberFamilyEdge { .. }
        | DetailedCodeQueryKey::PythonHierarchyFact { .. }
        | DetailedCodeQueryKey::CallShape { .. }
        | DetailedCodeQueryKey::CallArgumentGroup { .. }
        | DetailedCodeQueryKey::CallArgument { .. }
        | DetailedCodeQueryKey::CallBinding { .. }
        | DetailedCodeQueryKey::CallEffect { .. }
        | DetailedCodeQueryKey::CallResultContract { .. }
        | DetailedCodeQueryKey::CallResultObligation { .. }
        | DetailedCodeQueryKey::ResultContractUse { .. }
        | DetailedCodeQueryKey::ResultContractFailureUse { .. }
        | DetailedCodeQueryKey::NilnessOperation { .. }
        | DetailedCodeQueryKey::SwitchCoverage { .. }
        | DetailedCodeQueryKey::AssignmentRelation { .. }
        | DetailedCodeQueryKey::GuardedPath { .. }
        | DetailedCodeQueryKey::ContractCase { .. }
        | DetailedCodeQueryKey::ValueTransfer { .. }
        | DetailedCodeQueryKey::LoopRelation { .. }
        | DetailedCodeQueryKey::Directive { .. }
        | DetailedCodeQueryKey::CppExpression { .. }
        | DetailedCodeQueryKey::StatementReachability { .. }
        | DetailedCodeQueryKey::PendingCleanupFlow { .. }
        // This query-derived id is not a semantic IR wire identity.
        | DetailedCodeQueryKey::PythonRuleFact { .. }
        | DetailedCodeQueryKey::ClassSetRow { .. }
        | DetailedCodeQueryKey::AbsentMemberFinding { .. }
        | DetailedCodeQueryKey::DetachedTaskTransfer { .. }
        | DetailedCodeQueryKey::ProcedureEffect { .. }
        | DetailedCodeQueryKey::CallableSignature { .. }
        | DetailedCodeQueryKey::LiteralOccurrence { .. }
        | DetailedCodeQueryKey::CallableMetrics { .. }
        | DetailedCodeQueryKey::SignatureParameter { .. }
        | DetailedCodeQueryKey::DecoratedParameter { .. }
        | DetailedCodeQueryKey::CallableApplicability { .. }
        | DetailedCodeQueryKey::OverloadSelection { .. }
        | DetailedCodeQueryKey::MemberSelection { .. }
        | DetailedCodeQueryKey::Occurrence { .. }
        | DetailedCodeQueryKey::LexicalScope { .. }
        | DetailedCodeQueryKey::Binding { .. }
        | DetailedCodeQueryKey::ResolutionCandidate { .. }
        | DetailedCodeQueryKey::CandidateHop { .. }
        | DetailedCodeQueryKey::GenerationSite { .. }
        | DetailedCodeQueryKey::Export { .. }
        | DetailedCodeQueryKey::DeclarationState { .. }
        | DetailedCodeQueryKey::ReferenceEdge { .. }
        | DetailedCodeQueryKey::StateEvent { .. }
        | DetailedCodeQueryKey::BindingInitializerCall { .. }
        | DetailedCodeQueryKey::FieldWrite { .. }
        | DetailedCodeQueryKey::FieldRead { .. }
        | DetailedCodeQueryKey::FlowRelation { .. }
        | DetailedCodeQueryKey::ControlRelation { .. }
        | DetailedCodeQueryKey::BranchRelation { .. }
        | DetailedCodeQueryKey::FailureHandlerState { .. }
        | DetailedCodeQueryKey::Guard { .. }
        | DetailedCodeQueryKey::LockHeld { .. }
        | DetailedCodeQueryKey::SourceSet { .. }
        | DetailedCodeQueryKey::BuildTarget { .. }
        | DetailedCodeQueryKey::FileTargetOwnership { .. }
        | DetailedCodeQueryKey::TopologyEdge { .. }
        | DetailedCodeQueryKey::BuildConfiguration { .. }
        | DetailedCodeQueryKey::RewritePath { .. } => None,
        DetailedCodeQueryKey::QualifiedPath { .. } | DetailedCodeQueryKey::PathSegment { .. } => {
            None
        }
    }
}

#[cfg(test)]
mod evidence_alignment_tests {
    use super::super::{CodeQueryFile, CodeQueryPair};
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn site_constants_normalize_and_replay_without_cross_type_equality() {
        use crate::structural::search::unit_rows::UnitRowScalar;
        let zero = SiteConstantRef::integer("-000", false).unwrap();
        assert_eq!(zero, SiteConstantRef::integer("+0", true).unwrap());
        assert_eq!(
            SiteConstantRef::integer("-0012", false),
            SiteConstantRef::integer("12", true)
        );
        assert_ne!(
            SiteConstantRef::Str("12"),
            SiteConstantRef::integer("12", false).unwrap()
        );
        for value in [
            SiteConstantRef::Str("é雪"),
            zero,
            SiteConstantRef::integer("12", true).unwrap(),
        ] {
            let unit = UnitRowScalar::project(CodeQueryRowScalarRef::SiteValue(value));
            let encoded = serde_json::to_string(&unit).unwrap();
            let decoded: UnitRowScalar = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, unit);
        }
    }

    #[test]
    fn site_unknown_public_cause_payload_survives_unit_serialization() {
        use brokk_bifrost_analysis::site_context::{
            NotAnalyzedCauseView as N, ProviderErrorKind, UnknownValueCauseView as U,
        };
        use brokk_bifrost_core::admitted_text::AdmittedText;
        let causes = [
            U::NotConstant,
            U::ConstantPayloadUnavailable,
            U::NoSourceNode,
            U::NotAnalyzed {
                cause: N::Unsupported {
                    capability: AdmittedText::from_static("values"),
                },
            },
            U::NotAnalyzed { cause: N::Unknown },
            U::NotAnalyzed {
                cause: N::ExceededBudget {
                    lane: AdmittedText::from_static("rows"),
                    limit: 3,
                    attempted: 4,
                },
            },
            U::NotAnalyzed {
                cause: N::Cancelled,
            },
            U::NotAnalyzed {
                cause: N::ProviderFailed {
                    error: ProviderErrorKind::InvalidArtifact,
                    message: AdmittedText::from_static("bad artifact"),
                },
            },
        ];
        for cause in causes {
            let reason = CodeQueryRowFieldUnknownReason::SiteValue(Box::new((&cause).into()));
            let json = serde_json::to_string(&reason).unwrap();
            let decoded: CodeQueryRowFieldUnknownReason = serde_json::from_str(&json).unwrap();
            assert_eq!(reason, decoded);
        }
    }

    #[test]
    fn site_value_alias_and_unknown_replay_through_unit_items() {
        use crate::structural::search::unit_rows::UnitRowItem;
        use brokk_bifrost_analysis::site_context::{
            KnownValueView, SiteContextView, SiteLocationView, SiteRoleView, SiteValueView,
            UnknownValueCauseView,
        };
        use brokk_bifrost_core::admitted_text::AdmittedText;
        let text = AdmittedText::from_static;
        for value in [
            SiteValueView::Known {
                value: KnownValueView::Str { value: text("雪") },
            },
            SiteValueView::Known {
                value: KnownValueView::Int { value: text("-12") },
            },
            SiteValueView::Unknown {
                cause: UnknownValueCauseView::ConstantPayloadUnavailable,
            },
        ] {
            let mut item = CodeQueryResultItem {
                value: CodeQueryResultValue::CallArgument {
                    value: Box::new(super::super::CodeQueryCallShapeArgument {
                        id: "arg".into(),
                        group_id: "group".into(),
                        site_id: "site".into(),
                        path: "a.py".into(),
                        range: CodeQueryRange {
                            start_line: 1,
                            start_column: 1,
                            end_line: 1,
                            end_column: 2,
                        },
                        argument_index: 0,
                        name: None,
                        literal_value: None,
                        spread: false,
                        site: SiteContextView {
                            site: SiteLocationView::Source {
                                path: text("a.py"),
                                start_byte: 0,
                                end_byte: 1,
                                start_line: 1,
                                start_column: 1,
                                end_line: 1,
                                end_column: 2,
                                text: text("x"),
                            },
                            role: SiteRoleView::Value,
                            value,
                        },
                    }),
                },
                provenance: Vec::new(),
                provenance_truncated: false,
                row_projection: vec![crate::query::QueryRowProjectionColumn {
                    source: "site.value".into(),
                    name: "key".into(),
                }],
            };
            let expected = item
                .value
                .row()
                .field("site.value")
                .map(|value| {
                    value.map(|value| match value {
                        CodeQueryRowScalarRef::SiteValue(value) => value.to_owned(),
                        _ => panic!("site constant"),
                    })
                })
                .map_err(|error| error.unknown_reason());
            let unit = UnitRowItem::project(&item);
            let encoded = serde_json::to_string(&unit).unwrap();
            let decoded: UnitRowItem = serde_json::from_str(&encoded).unwrap();
            let actual = decoded
                .field("key")
                .map(|value| {
                    value.map(|value| match value {
                        CodeQueryRowScalarRef::SiteValue(value) => value.to_owned(),
                        _ => panic!("site constant"),
                    })
                })
                .map_err(|error| error.unknown_reason());
            assert_eq!(expected, actual);
            item.row_projection.clear();
            let encoded = serde_json::to_string(&UnitRowItem::project(&item)).unwrap();
            let decoded: UnitRowItem = serde_json::from_str(&encoded).unwrap();
            let replayed = decoded
                .field("site.value")
                .map(|value| {
                    value.map(|value| match value {
                        CodeQueryRowScalarRef::SiteValue(value) => value.to_owned(),
                        _ => panic!("site constant"),
                    })
                })
                .map_err(|error| error.unknown_reason());
            assert_eq!(expected, replayed);
        }
    }

    #[test]
    fn nested_pair_fields_follow_side_projections() {
        fn file(path: &str) -> CodeQueryResultItem {
            CodeQueryResultItem {
                value: CodeQueryResultValue::File {
                    value: CodeQueryFile {
                        path: path.into(),
                        language: "rust",
                        package_fq: None,
                        package_syntactic: None,
                    },
                },
                provenance: Vec::new(),
                provenance_truncated: false,
                row_projection: vec![crate::query::QueryRowProjectionColumn {
                    source: "path".into(),
                    name: "source_path".into(),
                }],
            }
        }
        fn pair(left: CodeQueryResultItem, right: CodeQueryResultItem) -> CodeQueryResultItem {
            CodeQueryResultItem {
                value: CodeQueryResultValue::Pair {
                    value: Box::new(CodeQueryPair {
                        left: Box::new(left),
                        right: Box::new(right),
                    }),
                },
                provenance: Vec::new(),
                provenance_truncated: false,
                row_projection: Vec::new(),
            }
        }
        let item = pair(pair(file("a.rs"), file("b.rs")), file("c.rs"));
        assert_eq!(item.value.detailed_domain(), None);
        assert!(matches!(
            item.value.row().field("left.right.source_path"),
            Ok(Some(CodeQueryRowScalarRef::String("b.rs")))
        ));
        assert!(item.value.row().field("left.right.path").is_err());
        let json = serde_json::to_value(&item).unwrap();
        assert_eq!(json["result_type"], "pair");
        assert_eq!(json["left"]["right"]["path"], "b.rs");
    }

    #[test]
    #[should_panic(expected = "detailed CodeQuery evidence must stay aligned with public results")]
    #[hardwon("#15556: the shared evidence assertion accepted public rows with no evidence")]
    fn missing_per_row_evidence_is_rejected() {
        let result = CodeQueryResultItem {
            value: CodeQueryResultValue::File {
                value: CodeQueryFile {
                    path: "a.rs".to_owned(),
                    language: "rust",
                    package_fq: None,
                    package_syntactic: None,
                },
            },
            provenance: Vec::new(),
            provenance_truncated: false,
            row_projection: Vec::new(),
        };
        assert_detailed_evidence_invariants(&[result], &[]);
    }
}
