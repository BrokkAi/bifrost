//! Shared policy incompleteness and discarded-source inventory contracts.

use brokk_bifrost_rql_api::structural::results::CodeQueryCompletion;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyIncompleteReason {
    Cancelled,
    DeadlineExceeded,
    QueryResultLimit,
    BatchFindingLimit,
    ScannedFileBudget,
    SourceByteBudget,
    FactNodeBudget,
    PipelineRowBudget,
    ExecutionMemoryBudget,
    ImportGraphBudget,
    ReferenceCandidateBudget,
    UsesCandidateUnavailable,
    UsesCandidateIncomplete,
    UsesCandidateUnresolved,
    UsesInverseUnconfirmed,
    UsesSourceUnavailable,
    UsesProjectionMissing,

    NoAnalyzableFiles,
    PartialDiscovery,
    CapabilityIncomplete,
    DepthBoundReached,
    EndpointDominanceUndecidable,
    StableAnchorUnavailable,
    WithoutFlowUnknown,
    ReportRetentionBudget,
    CvssVariantBudget,
    ProjectionScenarioMembershipBudget,
    OrganizationalRiskOverlayBudget,
    /// The policy's own deadline from the caller stopped it while the rest of
    /// the batch went on. Spelled as SlopCop's runner spells the rule deadline
    /// it enforced itself before Bifrost could, so a stored run reads the same
    /// whichever side stopped it (#7557).
    RuleDeadlineExceeded,
    /// A summary the policy consumed could not be read because the resident
    /// workspace's listing is stale: it names a build manifest that is gone or
    /// unreadable. Parallels the RPC error code `stale_workspace_generation`.
    /// The remedy is to call `update_paths` and retry; the run stays
    /// inconclusive until then.
    StaleWorkspaceMembership,
    DeclaredInconclusive,
    MayProofIncomplete,
}

impl PolicyIncompleteReason {
    /// Explanation for a reason whose producer did not record an origin.
    pub const fn fallback_gap_cause(self) -> &'static str {
        match self {
            Self::DeclaredInconclusive => "The policy declares this violation inconclusive.",
            Self::MayProofIncomplete => {
                "A may-dependent verdict could not be established or represented."
            }
            Self::Cancelled => "Analysis was cancelled; no source location was recorded.",
            Self::DeadlineExceeded => {
                "The analysis deadline expired; no source location was recorded."
            }
            Self::RuleDeadlineExceeded => {
                "The policy deadline expired; no source location was recorded."
            }
            Self::QueryResultLimit => {
                "The query result limit was reached; no source location was recorded."
            }
            Self::BatchFindingLimit => {
                "The batch finding limit was reached; no source location was recorded."
            }
            Self::ScannedFileBudget => {
                "The scanned-file budget was exhausted; no source location was recorded."
            }
            Self::SourceByteBudget => {
                "The source-byte budget was exhausted; no source location was recorded."
            }
            Self::FactNodeBudget => {
                "The fact-node budget was exhausted; no source location was recorded."
            }
            Self::ExecutionMemoryBudget => {
                "The execution-memory budget was exhausted; no source location was recorded."
            }
            Self::PipelineRowBudget => {
                "The pipeline-row budget was exhausted; no source location was recorded."
            }
            Self::ImportGraphBudget => {
                "The import-graph budget was exhausted; no source location was recorded."
            }
            Self::ReferenceCandidateBudget => {
                "The reference-candidate budget was exhausted; no source location was recorded."
            }
            Self::UsesCandidateUnavailable => {
                "A use candidate was unavailable; no source location was recorded."
            }
            Self::UsesCandidateIncomplete => {
                "Use candidates were incomplete; no source location was recorded."
            }
            Self::UsesCandidateUnresolved => {
                "A use candidate could not be resolved; no source location was recorded."
            }
            Self::UsesInverseUnconfirmed => {
                "An inverse use could not be confirmed; no source location was recorded."
            }
            Self::UsesSourceUnavailable => {
                "A use source was unavailable; no source location was recorded."
            }
            Self::UsesProjectionMissing => {
                "A use projection was unavailable; no source location was recorded."
            }
            Self::NoAnalyzableFiles => {
                "No analyzable files were available; no source location was recorded."
            }
            Self::PartialDiscovery => {
                "Discovery did not examine all candidates; no source location was recorded."
            }
            Self::CapabilityIncomplete => {
                "A required analysis capability was incomplete; no source location was recorded."
            }
            Self::DepthBoundReached => {
                "The declared depth bound was reached; no source location was recorded."
            }
            Self::EndpointDominanceUndecidable => {
                "Endpoint dominance could not be decided; no source location was recorded."
            }
            Self::StableAnchorUnavailable => {
                "A stable finding anchor was unavailable; no source location was recorded."
            }
            Self::WithoutFlowUnknown => {
                "Flow absence could not be established; no source location was recorded."
            }
            Self::ReportRetentionBudget => {
                "The report retention budget was exhausted; no source location was recorded."
            }
            Self::CvssVariantBudget => {
                "The CVSS variant budget was exhausted; no source location was recorded."
            }
            Self::ProjectionScenarioMembershipBudget => {
                "The scenario membership budget was exhausted; no source location was recorded."
            }
            Self::OrganizationalRiskOverlayBudget => {
                "The risk overlay budget was exhausted; no source location was recorded."
            }
            Self::StaleWorkspaceMembership => {
                "The workspace membership was stale; no source location was recorded."
            }
        }
    }

    /// The stable snake_case tag, byte-identical to the serde serialization.
    pub const fn label(self) -> &'static str {
        match self {
            Self::DeclaredInconclusive => "declared_inconclusive",
            Self::MayProofIncomplete => "may_proof_incomplete",
            Self::Cancelled => "cancelled",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::QueryResultLimit => "query_result_limit",
            Self::BatchFindingLimit => "batch_finding_limit",
            Self::ScannedFileBudget => "scanned_file_budget",
            Self::SourceByteBudget => "source_byte_budget",
            Self::FactNodeBudget => "fact_node_budget",
            Self::PipelineRowBudget => "pipeline_row_budget",
            Self::ExecutionMemoryBudget => "execution_memory_budget",
            Self::ImportGraphBudget => "import_graph_budget",
            Self::UsesCandidateUnavailable => "uses_candidate_unavailable",
            Self::UsesCandidateIncomplete => "uses_candidate_incomplete",
            Self::UsesCandidateUnresolved => "uses_candidate_unresolved",
            Self::UsesInverseUnconfirmed => "uses_inverse_unconfirmed",
            Self::UsesSourceUnavailable => "uses_source_unavailable",
            Self::UsesProjectionMissing => "uses_projection_missing",
            Self::ReferenceCandidateBudget => "reference_candidate_budget",
            Self::NoAnalyzableFiles => "no_analyzable_files",
            Self::PartialDiscovery => "partial_discovery",
            Self::CapabilityIncomplete => "capability_incomplete",
            Self::DepthBoundReached => "depth_bound_reached",
            Self::EndpointDominanceUndecidable => "endpoint_dominance_undecidable",
            Self::StableAnchorUnavailable => "stable_anchor_unavailable",
            Self::WithoutFlowUnknown => "without_flow_unknown",
            Self::ReportRetentionBudget => "report_retention_budget",
            Self::CvssVariantBudget => "cvss_variant_budget",
            Self::ProjectionScenarioMembershipBudget => "projection_scenario_membership_budget",
            Self::OrganizationalRiskOverlayBudget => "organizational_risk_overlay_budget",
            Self::RuleDeadlineExceeded => "rule_deadline_exceeded",
            Self::StaleWorkspaceMembership => "stale_workspace_membership",
        }
    }
}

/// Observations from the preliminary source inventory that composition discarded.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DiscardedSourceInventory {
    pub locator_restored_count: usize,
    pub lost_attributed_count: usize,
    pub lost_unattributed_count: usize,
    pub locator_restored: Vec<DiscardedSelectorGap>,
    pub lost_attributed: Vec<DiscardedSelectorGap>,
    pub lost_unattributed: Vec<DiscardedSelectorGap>,
    pub row_refusals_by_kind: std::collections::BTreeMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiscardedSelectorGap {
    pub selector: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_completion: Option<CodeQueryCompletion>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_locator_refusal_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributed_file: Option<String>,
    pub frontier_entered_file: bool,
    pub file_slice_reported_again: bool,
}

/// How many related locations a diagnostic omitted while being retained.
///
/// Known values are lower bounds; `Unknown` means the omitted locations could
/// not be counted without making an unsupported assumption about overlap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RelatedLocationOmissions {
    Known(u64),
    Unknown,
}

impl Serialize for RelatedLocationOmissions {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Known(count) => serializer.serialize_u64(*count),
            Self::Unknown => {
                let mut state = serializer.serialize_struct("RelatedLocationOmissions", 1)?;
                state.serialize_field("kind", "unknown")?;
                state.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for RelatedLocationOmissions {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct UnknownWire {
            kind: UnknownKind,
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "lowercase")]
        enum UnknownKind {
            Unknown,
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Wire {
            Known(u64),
            Unknown(UnknownWire),
        }

        match Wire::deserialize(deserializer)? {
            Wire::Known(count) => Ok(Self::Known(count)),
            Wire::Unknown(UnknownWire {
                kind: UnknownKind::Unknown,
            }) => Ok(Self::Unknown),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDiagnosticSeverity {
    Note,
    Warning,
    Error,
}

impl crate::RetainedSize for PolicyDiagnosticSeverity {}

/// Whether a head finding's identity also existed at the diff base revision.
///
/// This is not [`crate::FindingClassification`], the CWE-style
/// taxonomy; it is the per-revision disposition of one finding identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingDiffDisposition {
    /// The identity is absent from the base revision.
    New,
    /// The identity also exists at the base revision.
    Persisting,
}

/// Diff decision attached to a retained finding when a diff base was evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PolicyFindingDiff {
    disposition: FindingDiffDisposition,
    /// Weak identities are snapshot-local by construction, so they never join
    /// across revisions and always classify as new.
    weak_identity: bool,
}

impl PolicyFindingDiff {
    #[doc(hidden)]
    pub const fn new(disposition: FindingDiffDisposition, weak_identity: bool) -> Self {
        Self {
            disposition,
            weak_identity,
        }
    }

    pub const fn disposition(&self) -> FindingDiffDisposition {
        self.disposition
    }

    pub const fn weak_identity(&self) -> bool {
        self.weak_identity
    }
}

impl crate::RetainedSize for PolicyFindingDiff {}
