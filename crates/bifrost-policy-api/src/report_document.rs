//! Report document data shared with policy hosts.

use std::collections::BTreeMap;
use std::fmt;
use std::mem::size_of;
use std::ops::Range;
use std::str::FromStr;

use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use brokk_bifrost_analysis::schema_version::{SchemaVersionOrigin, SchemaVersionResolution};
use serde::ser::{SerializeSeq, SerializeStruct};
use serde::{Serialize, Serializer};

use crate::{
    AcceptedPolicyHash, BuiltInPolicySelectionRecord, EndpointAnalysisProjectionHash,
    EndpointSemanticHash, FindingCombinationId, FindingIdentityStability, FindingSeverity,
    InlineSuppressionPrefix, PolicyAnalysisType, PolicyCategoryId, PolicyDiagnosticSeverity,
    PolicyEvaluationDate, PolicyExecutionMetadata, PolicyExecutionTermination, PolicyFindingId,
    PolicyFindingScope, PolicyId, PolicyIncrementalReview, PolicyReportDiagnosticCode,
    PolicyReportValueError, PolicyRun, PolicyRunError, PolicyScopeDocumentState, PolicyScopeEntry,
    PolicyScopeOptions, PolicySemanticHash, PolicySourceIdentity, PolicySourceRange,
    PolicySuppressionPolicyHashState, PolicySuppressionRecord, PolicySuppressionSourceState,
    PolicySuppressionStatus, RelatedLocationOmissions, ResolvedCatalogIdentity,
    ResolvedEndpointIdentity, TaintImpact, TaintLabel, TaintSourceEvidence, TaintSystemEntry,
    TaintTag, TaintThreatModel, TaintTrustBoundary, TypestateEventId, TypestateExpectationId,
};

/// Upper bound on retained fixed-finding entries in one diff review.
///
/// The counts always stay exact; only the entry list truncates, mirroring the
/// report's other bounded collections.
#[doc(hidden)]
pub const MAX_DIFF_FIXED_FINDINGS: usize = 256;

/// One base-revision finding identity that no head finding matched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyDiffFixedFinding {
    policy_id: PolicyId,
    finding_id: PolicyFindingId,
}

impl PolicyDiffFixedFinding {
    #[doc(hidden)]
    pub const fn new(policy_id: PolicyId, finding_id: PolicyFindingId) -> Self {
        Self {
            policy_id,
            finding_id,
        }
    }

    pub const fn policy_id(&self) -> &PolicyId {
        &self.policy_id
    }

    pub const fn finding_id(&self) -> PolicyFindingId {
        self.finding_id
    }
}

/// Top-level audit of one diff-aware evaluation against a base revision.
///
/// `unqualified_policies` records why each policy's base evidence was absent,
/// incomplete, or stale. Their findings carry no diff decision and use the
/// ordinary full gate. Other policies may still carry classifications from
/// independently verified complete base evidence. `degraded` records an
/// unreliable aggregate base verdict and keeps the overall scan fail-closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyDiffUnqualifiedPolicy {
    policy_id: PolicyId,
    completion: String,
    completion_detail: String,
    diagnostics: Vec<String>,
}

impl PolicyDiffUnqualifiedPolicy {
    #[doc(hidden)]
    pub fn new(
        policy_id: PolicyId,
        completion: impl Into<String>,
        completion_detail: impl Into<String>,
        mut diagnostics: Vec<String>,
    ) -> Self {
        diagnostics.sort_unstable();
        diagnostics.dedup();
        crate::tighten_vec(&mut diagnostics);
        let mut completion = completion.into();
        let mut completion_detail = completion_detail.into();
        completion = tight_string(completion);
        completion_detail = tight_string(completion_detail);
        Self {
            policy_id,
            completion,
            completion_detail,
            diagnostics,
        }
    }

    pub fn policy_id(&self) -> &PolicyId {
        &self.policy_id
    }

    pub fn completion(&self) -> &str {
        &self.completion
    }

    pub fn completion_detail(&self) -> &str {
        &self.completion_detail
    }

    pub fn diagnostics(&self) -> &[String] {
        &self.diagnostics
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyDiffReview {
    base_revision: String,
    base_commit: String,
    degraded: bool,
    unqualified_policies: Vec<PolicyDiffUnqualifiedPolicy>,
    new_count: u64,
    persisting_count: u64,
    fixed_count: u64,
    fixed: Vec<PolicyDiffFixedFinding>,
    fixed_truncated: bool,
}

#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub struct PolicyDiffCounts {
    pub new: u64,
    pub persisting: u64,
    pub fixed: u64,
}

impl PolicyDiffReview {
    #[doc(hidden)]
    pub fn new(
        base_revision: String,
        base_commit: String,
        degraded: bool,
        mut unqualified_policies: Vec<PolicyDiffUnqualifiedPolicy>,
        counts: PolicyDiffCounts,
        mut fixed: Vec<PolicyDiffFixedFinding>,
    ) -> Self {
        assert!(
            fixed.len() <= MAX_DIFF_FIXED_FINDINGS,
            "diff review retains at most {MAX_DIFF_FIXED_FINDINGS} fixed findings, got {}",
            fixed.len()
        );
        assert!(
            counts.fixed >= u64::try_from(fixed.len()).expect("bounded list length fits u64"),
            "diff review fixed_count {} is below the retained list length {}",
            counts.fixed,
            fixed.len()
        );
        unqualified_policies.sort_by(|left, right| left.policy_id.cmp(&right.policy_id));
        assert!(
            unqualified_policies
                .windows(2)
                .all(|pair| pair[0].policy_id != pair[1].policy_id),
            "diff review contains at most one unqualified entry per policy"
        );
        // Sorted by the caller, not here: the caller truncates to
        // `MAX_DIFF_FIXED_FINDINGS`, so ordering the list after truncation
        // would leave the retained subset itself dependent on the order the
        // caller enumerated its identities in.
        debug_assert!(
            fixed.is_sorted_by(|left, right| (left.policy_id.as_str(), left.finding_id)
                <= (right.policy_id.as_str(), right.finding_id)),
            "diff review fixed findings arrive sorted by (policy_id, finding_id), got {fixed:?}"
        );
        crate::tighten_vec(&mut fixed);
        let fixed_truncated =
            counts.fixed > u64::try_from(fixed.len()).expect("bounded list length fits u64");
        Self {
            base_revision,
            base_commit,
            degraded,
            unqualified_policies,
            new_count: counts.new,
            persisting_count: counts.persisting,
            fixed_count: counts.fixed,
            fixed,
            fixed_truncated,
        }
    }

    pub fn base_revision(&self) -> &str {
        &self.base_revision
    }

    pub fn base_commit(&self) -> &str {
        &self.base_commit
    }

    pub const fn degraded(&self) -> bool {
        self.degraded
    }

    pub fn unqualified_policies(&self) -> &[PolicyDiffUnqualifiedPolicy] {
        &self.unqualified_policies
    }

    pub fn policy_is_qualified(&self, policy_id: &PolicyId) -> bool {
        self.unqualified_policies
            .binary_search_by(|unqualified| unqualified.policy_id.cmp(policy_id))
            .is_err()
    }

    pub const fn new_count(&self) -> u64 {
        self.new_count
    }

    pub const fn persisting_count(&self) -> u64 {
        self.persisting_count
    }

    pub const fn fixed_count(&self) -> u64 {
        self.fixed_count
    }

    pub fn fixed(&self) -> &[PolicyDiffFixedFinding] {
        &self.fixed
    }

    pub const fn fixed_truncated(&self) -> bool {
        self.fixed_truncated
    }
}

fn tight_string(value: String) -> String {
    value.into_boxed_str().into_string()
}

impl PolicyDiffFixedFinding {
    #[doc(hidden)]
    pub fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(self.policy_id.as_str().len())
    }
}

impl PolicyDiffUnqualifiedPolicy {
    #[doc(hidden)]
    pub fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.policy_id.as_str().len())
            .saturating_add(self.completion.capacity())
            .saturating_add(self.completion_detail.capacity())
            .saturating_add(
                self.diagnostics
                    .capacity()
                    .saturating_mul(size_of::<String>()),
            )
            .saturating_add(
                self.diagnostics
                    .iter()
                    .map(String::capacity)
                    .fold(0, usize::saturating_add),
            )
    }
}

impl PolicyDiffReview {
    #[doc(hidden)]
    pub fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.base_revision.capacity())
            .saturating_add(self.base_commit.capacity())
            .saturating_add(size_of::<Vec<PolicyDiffUnqualifiedPolicy>>())
            .saturating_add(
                self.unqualified_policies
                    .iter()
                    .map(PolicyDiffUnqualifiedPolicy::retained_size)
                    .fold(0, usize::saturating_add),
            )
            .saturating_add(
                self.fixed
                    .capacity()
                    .saturating_mul(size_of::<PolicyDiffFixedFinding>()),
            )
            .saturating_add(
                self.fixed
                    .iter()
                    .map(|entry| entry.policy_id.as_str().len())
                    .fold(0, usize::saturating_add),
            )
    }
}

#[doc(hidden)]
pub trait PolicyReportCatalogIdentity {
    fn into_report_catalog_identity(self) -> (String, u32, String);
}

/// Upper bound on retained pack-activation decisions in one review.
///
/// The truncation flag stays exact; only the entry list truncates, mirroring
/// the report's other bounded collections.
#[doc(hidden)]
pub const MAX_PACK_ACTIVATION_DECISIONS: usize = 128;
/// Upper bound on per-pack procedure-summary evidence retained in one
/// activation decision. The count remains exact when this list truncates.
#[doc(hidden)]
pub const MAX_PACK_PROCEDURE_SUMMARY_EVIDENCE: usize = 128;

/// How one pack or discovered dependency fared at activation (#1868, #1884).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyPackDecisionStatus {
    /// The pack activated for this run.
    Selected,
    /// A pack names the dependency but pins another exact version; the
    /// reason names the installed and required versions.
    VersionMismatch,
    /// No pack exists for the dependency.
    Missing,
    /// A pack was found but its compatibility or selector rejected the
    /// workspace evidence.
    Incompatible,
    /// A pack was rejected for another stated reason, for example a disable
    /// control or a required review.
    Rejected,
}

impl PolicyPackDecisionStatus {
    /// The wire spelling, for text that names a decision.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Selected => "selected",
            Self::VersionMismatch => "version_mismatch",
            Self::Missing => "missing",
            Self::Incompatible => "incompatible",
            Self::Rejected => "rejected",
        }
    }
}

/// How dependency semantic-pack activation was selected for one policy run.
///
/// This is separate from individual pack decisions: a host can own
/// activation without a workspace document, and a configured document can be
/// deliberately empty while still needing an auditable report state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDependencyPackActivationMode {
    /// The host used compatible discovered-pack defaults.
    Default,
    /// The workspace supplied explicit dependency-pack configuration.
    Configured,
    /// Dependency-pack activation was configured but no ecosystems were
    /// selected for this workspace.
    Disabled,
}

/// One activated procedure summary's reachability evidence.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct PolicyPackProcedureSummaryEvidence {
    summary_id: String,
    symbol: String,
    match_count: u64,
}

impl PolicyPackProcedureSummaryEvidence {
    #[doc(hidden)]
    pub fn new(summary_id: String, symbol: String, match_count: u64) -> Self {
        Self {
            summary_id,
            symbol,
            match_count,
        }
    }

    pub fn summary_id(&self) -> &str {
        &self.summary_id
    }

    pub fn symbol(&self) -> &str {
        &self.symbol
    }

    pub const fn match_count(&self) -> u64 {
        self.match_count
    }
}

/// One pack-activation decision retained for attribution.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct PolicyPackDecision {
    pack: String,
    status: PolicyPackDecisionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    summary_matches: Vec<PolicyPackProcedureSummaryEvidence>,
    #[serde(skip_serializing_if = "is_false")]
    summary_matches_truncated: bool,
    /// Always serialized. `false` when the scan behind `summary_matches` had a
    /// read refused or failed: `summary_matches` is then empty, not a list of
    /// zero counts (#12929).
    summary_matches_complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    summary_matches_incomplete_reason: Option<&'static str>,
}

impl PolicyPackDecision {
    #[doc(hidden)]
    pub const fn new(
        pack: String,
        status: PolicyPackDecisionStatus,
        reason: Option<String>,
    ) -> Self {
        Self {
            pack,
            status,
            reason,
            summary_matches: Vec::new(),
            summary_matches_truncated: false,
            // Fail closed: a decision that never decided what its summary
            // scan found is not a complete one. Each construction site either
            // records the scan or says it has none (`without_summary_scan`).
            summary_matches_complete: false,
            summary_matches_incomplete_reason: Some("summary_scan_not_recorded"),
        }
    }

    /// This decision has no procedure-summary scan to report (a pack that is
    /// not active, or a review that requested no evidence).
    #[doc(hidden)]
    pub fn without_summary_scan(mut self) -> Self {
        self.summary_matches_complete = true;
        self.summary_matches_incomplete_reason = None;
        self
    }

    /// The evidence scan for this pack was refused: report no counts and say why.
    #[doc(hidden)]
    pub fn with_incomplete_summary_matches(mut self, reason: &'static str) -> Self {
        self.summary_matches = Vec::new();
        self.summary_matches_complete = false;
        self.summary_matches_incomplete_reason = Some(reason);
        self
    }

    #[doc(hidden)]
    pub fn with_summary_matches(
        mut self,
        mut summary_matches: Vec<PolicyPackProcedureSummaryEvidence>,
    ) -> Self {
        summary_matches.sort();
        summary_matches.dedup();
        self.summary_matches_complete = true;
        self.summary_matches_incomplete_reason = None;
        self.summary_matches_truncated =
            summary_matches.len() > MAX_PACK_PROCEDURE_SUMMARY_EVIDENCE;
        summary_matches.truncate(MAX_PACK_PROCEDURE_SUMMARY_EVIDENCE);
        crate::tighten_vec(&mut summary_matches);
        self.summary_matches = summary_matches;
        self
    }

    pub fn pack(&self) -> &str {
        &self.pack
    }

    pub const fn status(&self) -> PolicyPackDecisionStatus {
        self.status
    }

    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    pub fn summary_matches(&self) -> &[PolicyPackProcedureSummaryEvidence] {
        &self.summary_matches
    }

    pub const fn summary_matches_truncated(&self) -> bool {
        self.summary_matches_truncated
    }

    pub const fn summary_matches_complete(&self) -> bool {
        self.summary_matches_complete
    }

    pub const fn summary_matches_incomplete_reason(&self) -> Option<&'static str> {
        self.summary_matches_incomplete_reason
    }
}

/// Top-level audit of semantic-pack activation for one evaluation (#1868).
/// Records whether dependency packs used the absent-document default, an
/// explicit ecosystem configuration, or explicit disablement, and includes
/// reviewed models under `.bifrost/semantic-models/` when that route ran.
/// Intrinsic shipped models alone do not add this optional review (#2493).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyPackActivationReview {
    #[serde(skip_serializing_if = "Option::is_none")]
    host_activation:
        Option<brokk_bifrost_analysis::analyzer::semantic_model::HostActivationMetadata>,
    document_path: String,
    dependency_mode: PolicyDependencyPackActivationMode,
    ecosystems: Vec<String>,
    complete: bool,
    decisions: Vec<PolicyPackDecision>,
    decisions_truncated: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    catalogs: Vec<PolicyCatalogIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct PolicyCatalogIdentity {
    name: String,
    version: u32,
    sha256: String,
}

impl PolicyPackActivationReview {
    #[doc(hidden)]
    pub fn set_host_activation(
        &mut self,
        metadata: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationMetadata,
    ) {
        self.host_activation = Some(metadata);
    }
    #[doc(hidden)]
    pub fn set_catalogs<T: PolicyReportCatalogIdentity>(&mut self, catalogs: Vec<T>) {
        self.catalogs = catalogs
            .into_iter()
            .map(|catalog| {
                let (name, version, sha256) = catalog.into_report_catalog_identity();
                PolicyCatalogIdentity {
                    name,
                    version,
                    sha256,
                }
            })
            .collect();
        crate::tighten_vec(&mut self.catalogs);
    }

    #[doc(hidden)]
    pub fn new_with_mode(
        document_path: String,
        dependency_mode: PolicyDependencyPackActivationMode,
        ecosystems: Vec<String>,
        complete: bool,
        mut decisions: Vec<PolicyPackDecision>,
    ) -> Self {
        // Evidence a decision could not scan completely makes the review
        // incomplete, including a decision the truncation below drops.
        let complete = complete
            && decisions
                .iter()
                .all(PolicyPackDecision::summary_matches_complete);
        decisions.sort();
        decisions.dedup();
        let decisions_truncated = decisions.len() > MAX_PACK_ACTIVATION_DECISIONS;
        decisions.truncate(MAX_PACK_ACTIVATION_DECISIONS);
        crate::tighten_vec(&mut decisions);
        Self {
            host_activation: None,
            document_path,
            dependency_mode,
            ecosystems,
            complete,
            decisions,
            decisions_truncated,
            catalogs: Vec::new(),
        }
    }

    pub fn document_path(&self) -> &str {
        &self.document_path
    }

    pub const fn dependency_mode(&self) -> PolicyDependencyPackActivationMode {
        self.dependency_mode
    }

    /// The activated ecosystem labels, in stable order.
    pub fn ecosystems(&self) -> &[String] {
        &self.ecosystems
    }

    /// Whether discovery, preparation, and publication all completed.
    pub const fn complete(&self) -> bool {
        self.complete
    }

    pub fn decisions(&self) -> &[PolicyPackDecision] {
        &self.decisions
    }

    pub const fn decisions_truncated(&self) -> bool {
        self.decisions_truncated
    }
}

impl PolicyPackProcedureSummaryEvidence {
    #[doc(hidden)]
    pub fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.summary_id.capacity())
            .saturating_add(self.symbol.capacity())
    }
}

impl PolicyPackDecision {
    #[doc(hidden)]
    pub fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.pack.capacity())
            .saturating_add(self.reason.as_ref().map_or(0, String::capacity))
            .saturating_add(
                self.summary_matches
                    .capacity()
                    .saturating_mul(size_of::<PolicyPackProcedureSummaryEvidence>()),
            )
            .saturating_add(
                self.summary_matches
                    .iter()
                    .map(|item| {
                        item.retained_size()
                            .saturating_sub(size_of::<PolicyPackProcedureSummaryEvidence>())
                    })
                    .fold(0, usize::saturating_add),
            )
    }
}

impl PolicyPackActivationReview {
    #[doc(hidden)]
    pub fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.host_activation.as_ref().map_or(0, |host| {
                host.inventory_sha256.capacity() + host.approval_identity.capacity()
            }))
            .saturating_add(self.document_path.capacity())
            .saturating_add(
                self.ecosystems
                    .iter()
                    .map(|ecosystem| size_of::<String>().saturating_add(ecosystem.capacity()))
                    .fold(0_usize, usize::saturating_add),
            )
            .saturating_add(
                self.decisions
                    .capacity()
                    .saturating_mul(size_of::<PolicyPackDecision>()),
            )
            .saturating_add(
                self.decisions
                    .iter()
                    .map(|decision| {
                        decision
                            .retained_size()
                            .saturating_sub(size_of::<PolicyPackDecision>())
                    })
                    .fold(0, usize::saturating_add),
            )
            .saturating_add(self.catalogs.capacity() * size_of::<PolicyCatalogIdentity>())
            .saturating_add(
                self.catalogs
                    .iter()
                    .map(|catalog| catalog.name.capacity() + catalog.sha256.capacity())
                    .sum::<usize>(),
            )
    }
}

const fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySourceRelatedDiagnostic {
    pub source: PolicySourceIdentity,
    pub range: Range<usize>,
    pub message: String,
}

impl Serialize for PolicySourceRelatedDiagnostic {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("PolicySourceRelatedDiagnostic", 3)?;
        state.serialize_field("source", &self.source)?;
        state.serialize_field("byte_range", &SerializableRange(&self.range))?;
        state.serialize_field("message", &self.message)?;
        state.end()
    }
}

struct SerializableRange<'a>(&'a Range<usize>);

impl Serialize for SerializableRange<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("PolicySourceRange", 2)?;
        state.serialize_field("start", &self.0.start)?;
        state.serialize_field("end", &self.0.end)?;
        state.end()
    }
}

// These report values cross the API/backend boundary. Keep their exact
// retained allocation accounting with the types that own the fields.
macro_rules! report_retained_size {
    ($($ty:ty),+ $(,)?) => {
        $(impl crate::RetainedSize for $ty {
            fn retained_size(&self) -> usize { <$ty>::retained_size(self) }
        })+
    };
}
report_retained_size!(
    PolicyDiffFixedFinding,
    PolicyDiffUnqualifiedPolicy,
    PolicyDiffReview,
    PolicyPackProcedureSummaryEvidence,
    PolicyPackDecision,
    PolicyPackActivationReview,
    crate::PolicyExecutionMetadata,
);

impl crate::RetainedSize for PolicySourceRelatedDiagnostic {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.source.as_str().len())
            .saturating_add(self.message.capacity())
    }
}

impl crate::RetainedSize for brokk_bifrost_analysis::schema_version::SchemaVersionResolution {}
impl crate::RetainedSize for crate::TaintCatalogHash {}
impl crate::RetainedSize for crate::PolicyReportDiagnosticCode {}
impl crate::RetainedSize for crate::PolicySourceRange {}
impl crate::RetainedSize for crate::PolicyStageTiming {}
impl crate::RetainedSize for PolicyDependencyPackActivationMode {}

impl crate::RetainedSize for crate::PolicyIncrementalRun {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.policy_id.as_str().len())
            .saturating_add(
                self.output_refusals.len()
                    * std::mem::size_of::<(crate::OutputRefusalCause, u64)>(),
            )
            .saturating_add(
                self.discarded_source_inventory
                    .as_deref()
                    .map_or(0, discarded_source_inventory_bytes),
            )
    }
}

fn discarded_source_inventory_bytes(inventory: &crate::DiscardedSourceInventory) -> usize {
    let gap = |gap: &crate::DiscardedSelectorGap| {
        size_of::<crate::DiscardedSelectorGap>()
            + gap.selector.capacity()
            + gap.message.capacity()
            + gap
                .original_locator_refusal_code
                .as_ref()
                .map_or(0, String::capacity)
            + gap.attributed_file.as_ref().map_or(0, String::capacity)
    };
    size_of::<crate::DiscardedSourceInventory>()
        + [
            &inventory.locator_restored,
            &inventory.lost_attributed,
            &inventory.lost_unattributed,
        ]
        .into_iter()
        .flatten()
        .map(gap)
        .sum::<usize>()
        + inventory
            .row_refusals_by_kind
            .keys()
            .map(|kind| size_of::<(String, u64)>() + kind.capacity())
            .sum::<usize>()
}

impl crate::RetainedSize for crate::PolicyIncrementalReview {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(crate::retained_vec_size_from_parts(
            self.policies(),
            self.policies().len(),
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyRetentionOutcome {
    Retained,
    DiagnosticOmitted,
}

impl PolicyReportCatalogIdentity for crate::ResolvedCatalogIdentity {
    fn into_report_catalog_identity(self) -> (String, u32, String) {
        (
            self.name.to_string(),
            self.version,
            self.semantic_hash.to_string(),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PolicySelectorPath(Box<str>);

impl PolicySelectorPath {
    pub fn new(path: impl AsRef<str>) -> Result<Self, PolicySelectorPathError> {
        let path = path.as_ref();
        validate_selector_path(path)?;
        Ok(Self(path.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for PolicySelectorPath {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for PolicySelectorPath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for PolicySelectorPath {
    type Err = PolicySelectorPathError;

    fn from_str(path: &str) -> Result<Self, Self::Err> {
        Self::new(path)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicySelectorPathError {
    Empty,
    MissingLeadingSlash,
    EmptySegment,
    InvalidEscape,
    ControlCharacter,
}

impl fmt::Display for PolicySelectorPathError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Empty => "policy selector path must not be empty",
            Self::MissingLeadingSlash => "policy selector path must begin with `/`",
            Self::EmptySegment => "policy selector path must not contain an empty segment",
            Self::InvalidEscape => {
                "policy selector path must use only JSON Pointer escapes `~0` and `~1`"
            }
            Self::ControlCharacter => "policy selector path must not contain control characters",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for PolicySelectorPathError {}

fn validate_selector_path(path: &str) -> Result<(), PolicySelectorPathError> {
    if path.is_empty() {
        return Err(PolicySelectorPathError::Empty);
    }
    if !path.starts_with('/') {
        return Err(PolicySelectorPathError::MissingLeadingSlash);
    }
    for segment in path[1..].split('/') {
        if segment.is_empty() {
            return Err(PolicySelectorPathError::EmptySegment);
        }
        if segment.chars().any(char::is_control) {
            return Err(PolicySelectorPathError::ControlCharacter);
        }
        let mut bytes = segment.bytes();
        while let Some(byte) = bytes.next() {
            if byte == b'~' && !matches!(bytes.next(), Some(b'0' | b'1')) {
                return Err(PolicySelectorPathError::InvalidEscape);
            }
        }
    }
    Ok(())
}

impl crate::RetainedSize for PolicySelectorPath {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(self.as_str().len())
    }
}

/// Resolved RQL schema provenance for one selector retained by a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectorSchemaVersionResolution {
    path: PolicySelectorPath,
    resolution: SchemaVersionResolution,
}

impl SelectorSchemaVersionResolution {
    pub fn new(path: PolicySelectorPath, resolution: SchemaVersionResolution) -> Self {
        Self { path, resolution }
    }

    pub const fn path(&self) -> &PolicySelectorPath {
        &self.path
    }

    pub const fn resolution(&self) -> SchemaVersionResolution {
        self.resolution
    }
}

impl crate::RetainedSize for SelectorSchemaVersionResolution {
    fn retained_size(&self) -> usize {
        crate::retained_size_with_field_extra(self, &self.path)
    }
}

impl Serialize for SelectorSchemaVersionResolution {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("SelectorSchemaVersionResolution", 2)?;
        state.serialize_field("path", self.path.as_str())?;
        state.serialize_field("resolution", &SchemaResolutionWire(self.resolution))?;
        state.end()
    }
}

#[doc(hidden)]
pub struct SchemaResolutionWire(pub SchemaVersionResolution);

impl Serialize for SchemaResolutionWire {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("SchemaVersionResolution", 2)?;
        state.serialize_field("version", &self.0.version)?;
        state.serialize_field(
            "origin",
            match self.0.origin {
                SchemaVersionOrigin::Explicit => "explicit",
                SchemaVersionOrigin::ImplicitCompatible => "implicit_compatible",
                SchemaVersionOrigin::ReferencedDocumentExplicit => "referenced_document_explicit",
            },
        )?;
        state.end()
    }
}

#[doc(hidden)]
pub const MAX_REPORT_TEXT_BYTES: usize = 4_096;
const MAX_REPORT_RELATED_DIAGNOSTICS: usize = 64;

/// One load/coordinator diagnostic in the canonical report document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyReportDiagnostic {
    code: PolicyReportDiagnosticCode,
    severity: PolicyDiagnosticSeverity,
    message: String,
    source: Option<PolicySourceIdentity>,
    byte_range: Option<PolicySourceRange>,
    related: Vec<PolicySourceRelatedDiagnostic>,
    omitted_related_locations_lower_bound: RelatedLocationOmissions,
}

impl PolicyReportDiagnostic {
    pub fn try_new(
        code: PolicyReportDiagnosticCode,
        severity: PolicyDiagnosticSeverity,
        message: impl Into<String>,
        source: Option<PolicySourceIdentity>,
        byte_range: Option<PolicySourceRange>,
        mut related: Vec<PolicySourceRelatedDiagnostic>,
        omitted_related_locations_lower_bound: RelatedLocationOmissions,
    ) -> Result<Self, PolicyReportValueError> {
        let message = validate_and_tighten_text(message.into(), "report diagnostic message")?;
        if source.is_none() && byte_range.is_some() {
            return Err(PolicyReportValueError::RangeWithoutSource);
        }
        if related.len() > MAX_REPORT_RELATED_DIAGNOSTICS {
            return Err(PolicyReportValueError::TooManyRelatedDiagnostics {
                max: MAX_REPORT_RELATED_DIAGNOSTICS,
            });
        }
        for item in &mut related {
            item.message = validate_and_tighten_text(
                std::mem::take(&mut item.message),
                "related diagnostic message",
            )?;
            if item.range.start > item.range.end {
                return Err(PolicyReportValueError::ReversedSourceRange {
                    start: u64::try_from(item.range.start).unwrap_or(u64::MAX),
                    end: u64::try_from(item.range.end).unwrap_or(u64::MAX),
                });
            }
        }
        related.sort_by(|left, right| {
            (
                left.source.as_str(),
                left.range.start,
                left.range.end,
                left.message.as_str(),
            )
                .cmp(&(
                    right.source.as_str(),
                    right.range.start,
                    right.range.end,
                    right.message.as_str(),
                ))
        });
        related.dedup();
        crate::tighten_vec(&mut related);
        Ok(Self {
            code,
            severity,
            message,
            source,
            byte_range,
            related,
            omitted_related_locations_lower_bound,
        })
    }

    pub const fn code(&self) -> PolicyReportDiagnosticCode {
        self.code
    }

    pub const fn severity(&self) -> PolicyDiagnosticSeverity {
        self.severity
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub const fn source(&self) -> Option<&PolicySourceIdentity> {
        self.source.as_ref()
    }

    pub const fn byte_range(&self) -> Option<PolicySourceRange> {
        self.byte_range
    }

    pub fn related(&self) -> &[PolicySourceRelatedDiagnostic] {
        &self.related
    }

    pub const fn omitted_related_locations_lower_bound(&self) -> RelatedLocationOmissions {
        self.omitted_related_locations_lower_bound
    }
}

impl crate::RetainedSize for PolicyReportDiagnostic {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.message.capacity())
            .saturating_add(crate::retained_extra(&self.source))
            .saturating_add(crate::retained_extra(&self.related))
    }
}

fn validate_and_tighten_text(
    value: String,
    field: &'static str,
) -> Result<String, PolicyReportValueError> {
    if value.is_empty() {
        return Err(PolicyReportValueError::EmptyText { field });
    }
    if value.len() > MAX_REPORT_TEXT_BYTES {
        return Err(PolicyReportValueError::TextTooLong {
            field,
            max_bytes: MAX_REPORT_TEXT_BYTES,
        });
    }
    if value.chars().any(crate::should_escape_text_character) {
        return Err(PolicyReportValueError::UnsafeText { field });
    }
    Ok(tight_string(value))
}

/// Directives retained in one report audit; later directives still apply.
pub const MAX_INLINE_SUPPRESSION_REVIEWS: usize = 4_096;

/// The directive that accepted a finding, attached to the finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyFindingInlineSuppression {
    /// One-based line of the directive's comment.
    line: u64,
    /// The policies the directive names; empty for a blanket directive.
    policies: Vec<PolicyId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<Box<str>>,
}

impl PolicyFindingInlineSuppression {
    #[doc(hidden)]
    pub fn new(line: u64, policies: Vec<PolicyId>, reason: Option<Box<str>>) -> Self {
        Self {
            line,
            policies,
            reason,
        }
    }

    pub const fn line(&self) -> u64 {
        self.line
    }

    pub fn policies(&self) -> &[PolicyId] {
        &self.policies
    }

    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }
}

impl crate::RetainedSize for PolicyFindingInlineSuppression {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(crate::retained_extra(&self.policies))
            .saturating_add(crate::retained_extra(&self.reason))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyInlineSuppressionState {
    /// The directive accepted at least one finding.
    Applied,
    /// The directive is valid but no finding of this run starts on the line
    /// it covers.
    Unused,
    /// A blanket directive without a reason accepts nothing.
    MissingReason,
    /// The directive starts as `<prefix>: ignore` but does not parse.
    Malformed,
}

/// Audit entry for one directive found in a file with findings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyInlineSuppressionEntry {
    path: Box<str>,
    line: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    covered_line: Option<u64>,
    policies: Vec<PolicyId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<Box<str>>,
    state: PolicyInlineSuppressionState,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<Box<str>>,
    matched_findings: u64,
}

impl PolicyInlineSuppressionEntry {
    #[doc(hidden)]
    pub fn malformed(
        path: Box<str>,
        line: u64,
        covered_line: Option<u64>,
        detail: Box<str>,
    ) -> Self {
        Self {
            path,
            line,
            covered_line,
            policies: Vec::new(),
            reason: None,
            state: PolicyInlineSuppressionState::Malformed,
            detail: Some(detail),
            matched_findings: 0,
        }
    }

    #[doc(hidden)]
    pub fn new(
        path: Box<str>,
        line: u64,
        covered_line: Option<u64>,
        policies: Vec<PolicyId>,
        reason: Option<Box<str>>,
    ) -> Self {
        let state = if policies.is_empty() && reason.is_none() {
            PolicyInlineSuppressionState::MissingReason
        } else {
            PolicyInlineSuppressionState::Unused
        };
        Self {
            path,
            line,
            covered_line,
            policies,
            reason,
            state,
            detail: None,
            matched_findings: 0,
        }
    }

    #[doc(hidden)]
    pub fn record_match(&mut self) {
        self.matched_findings += 1;
        self.state = PolicyInlineSuppressionState::Applied;
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub const fn line(&self) -> u64 {
        self.line
    }

    pub const fn covered_line(&self) -> Option<u64> {
        self.covered_line
    }

    pub fn policies(&self) -> &[PolicyId] {
        &self.policies
    }

    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    pub const fn state(&self) -> PolicyInlineSuppressionState {
        self.state
    }

    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }

    pub const fn matched_findings(&self) -> u64 {
        self.matched_findings
    }
}

impl crate::RetainedSize for PolicyInlineSuppressionEntry {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(crate::retained_extra(&self.path))
            .saturating_add(crate::retained_extra(&self.policies))
            .saturating_add(crate::retained_extra(&self.reason))
            .saturating_add(crate::retained_extra(&self.detail))
    }
}

/// The report's audit of every directive read in this run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyInlineSuppressionReview {
    prefix: InlineSuppressionPrefix,
    entries: Vec<PolicyInlineSuppressionEntry>,
    #[serde(skip_serializing_if = "is_zero")]
    omitted_entries: u64,
}

impl PolicyInlineSuppressionReview {
    #[doc(hidden)]
    pub fn from_entries(
        prefix: InlineSuppressionPrefix,
        mut entries: Vec<PolicyInlineSuppressionEntry>,
    ) -> Option<Self> {
        let omitted_entries = entries.len().saturating_sub(MAX_INLINE_SUPPRESSION_REVIEWS);
        entries.truncate(MAX_INLINE_SUPPRESSION_REVIEWS);
        entries.shrink_to_fit();
        if entries.is_empty() {
            return None;
        }
        Some(Self {
            prefix,
            entries,
            omitted_entries: u64::try_from(omitted_entries).unwrap_or(u64::MAX),
        })
    }

    pub const fn prefix(&self) -> &InlineSuppressionPrefix {
        &self.prefix
    }

    pub fn entries(&self) -> &[PolicyInlineSuppressionEntry] {
        &self.entries
    }

    pub const fn omitted_entries(&self) -> u64 {
        self.omitted_entries
    }
}

impl crate::RetainedSize for PolicyInlineSuppressionReview {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.prefix.retained_bytes())
            .saturating_add(crate::retained_extra(&self.entries))
    }
}

const fn is_zero(value: &u64) -> bool {
    *value == 0
}

#[doc(hidden)]
pub const MAX_BASELINE_REVIEW_ENTRIES: usize = 256;

#[doc(hidden)]
pub trait PolicyBaselineDocumentView {
    fn reason(&self) -> &str;
    fn accepted_by(&self) -> Option<&str>;
    fn accepted_at(&self) -> PolicyEvaluationDate;
    fn entry_count(&self) -> usize;
}

/// How one baseline entry joined the current run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyBaselineMatchState {
    /// The entry matched a retained strong finding and claimed it.
    StrongFinding,
    /// The finding exists but a suppression or scope decision already claimed
    /// it; the baseline defers to the governed mechanism.
    FindingClaimed,
    /// The matching finding's identity is not strong, so the baseline cannot
    /// claim it.
    CurrentFindingNotStrong,
    /// An exhaustive completed run proved the finding absent; the entry is
    /// stale.
    FindingAbsent,
    /// The entry's policy was not part of this evaluation.
    PolicyNotEvaluated,
    /// The entry's policy ran but not exhaustively, so absence is unproven.
    PolicyIncomplete,
}

/// Active accepted-decision metadata attached to a retained baselined finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyFindingBaseline {
    reason: Box<str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    accepted_by: Option<Box<str>>,
    accepted_at: PolicyEvaluationDate,
    policy_hash_state: PolicySuppressionPolicyHashState,
}

impl PolicyFindingBaseline {
    #[doc(hidden)]
    pub fn new(
        document: &impl PolicyBaselineDocumentView,
        policy_hash_state: PolicySuppressionPolicyHashState,
    ) -> Self {
        Self {
            reason: document.reason().into(),
            accepted_by: document.accepted_by().map(Into::into),
            accepted_at: document.accepted_at(),
            policy_hash_state,
        }
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }

    pub fn accepted_by(&self) -> Option<&str> {
        self.accepted_by.as_deref()
    }

    pub const fn accepted_at(&self) -> PolicyEvaluationDate {
        self.accepted_at
    }

    pub const fn policy_hash_state(&self) -> PolicySuppressionPolicyHashState {
        self.policy_hash_state
    }
}

/// Canonical audit disposition for one loaded baseline entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyBaselineEntryReview {
    policy_id: PolicyId,
    finding_id: PolicyFindingId,
    match_state: PolicyBaselineMatchState,
    policy_hash_state: PolicySuppressionPolicyHashState,
    applied: bool,
    stale: bool,
    result_omitted: bool,
}

impl PolicyBaselineEntryReview {
    #[doc(hidden)]
    pub fn new(
        policy_id: PolicyId,
        finding_id: PolicyFindingId,
        match_state: PolicyBaselineMatchState,
        policy_hash_state: PolicySuppressionPolicyHashState,
    ) -> Self {
        Self {
            policy_id,
            finding_id,
            match_state,
            policy_hash_state,
            applied: match_state == PolicyBaselineMatchState::StrongFinding,
            stale: match_state == PolicyBaselineMatchState::FindingAbsent,
            result_omitted: false,
        }
    }

    pub const fn policy_id(&self) -> &PolicyId {
        &self.policy_id
    }

    pub const fn finding_id(&self) -> PolicyFindingId {
        self.finding_id
    }

    pub const fn match_state(&self) -> PolicyBaselineMatchState {
        self.match_state
    }

    pub const fn policy_hash_state(&self) -> PolicySuppressionPolicyHashState {
        self.policy_hash_state
    }

    pub const fn applied(&self) -> bool {
        self.applied
    }

    pub const fn stale(&self) -> bool {
        self.stale
    }

    pub const fn result_omitted(&self) -> bool {
        self.result_omitted
    }
}

/// Top-level audit of one baseline-aware evaluation.
///
/// Present only when a baseline document loaded, so a run without one keeps
/// its exact schema-version-4 shape. Every count is exact over the complete
/// document; the `entries` list is bounded and retains only entries that need
/// attention (anything other than applied-with-matching-hash), so a 100k-entry
/// onboarding audit stays within the retained-report budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyBaselineReview {
    document_path: Box<str>,
    reason: Box<str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    accepted_by: Option<Box<str>>,
    accepted_at: PolicyEvaluationDate,
    entry_count: u64,
    applied_count: u64,
    claimed_count: u64,
    not_strong_count: u64,
    stale_count: u64,
    policy_not_evaluated_count: u64,
    policy_incomplete_count: u64,
    drifted_count: u64,
    result_omitted_count: u64,
    entries: Vec<PolicyBaselineEntryReview>,
    entries_truncated: bool,
}

impl PolicyBaselineReview {
    /// Fold the complete entry-review vector into exact counts plus the
    /// bounded needs-attention list. `entries` must arrive in the document's
    /// canonical order (policies sorted by id, finding ids sorted).
    #[doc(hidden)]
    pub fn new(
        document_path: &str,
        document: &impl PolicyBaselineDocumentView,
        entries: Vec<PolicyBaselineEntryReview>,
    ) -> Self {
        assert_eq!(
            entries.len(),
            document.entry_count(),
            "every baseline entry is reviewed exactly once"
        );
        let count = |state: PolicyBaselineMatchState| {
            u64::try_from(
                entries
                    .iter()
                    .filter(|entry| entry.match_state == state)
                    .count(),
            )
            .expect("bounded entry count fits u64")
        };
        let applied_count = count(PolicyBaselineMatchState::StrongFinding);
        let claimed_count = count(PolicyBaselineMatchState::FindingClaimed);
        let not_strong_count = count(PolicyBaselineMatchState::CurrentFindingNotStrong);
        let stale_count = count(PolicyBaselineMatchState::FindingAbsent);
        let policy_not_evaluated_count = count(PolicyBaselineMatchState::PolicyNotEvaluated);
        let policy_incomplete_count = count(PolicyBaselineMatchState::PolicyIncomplete);
        let drifted_count = u64::try_from(
            entries
                .iter()
                .filter(|entry| {
                    entry.policy_hash_state == PolicySuppressionPolicyHashState::Drifted
                })
                .count(),
        )
        .expect("bounded entry count fits u64");
        let entry_count = u64::try_from(entries.len()).expect("bounded entry count fits u64");
        assert_eq!(
            entry_count,
            applied_count
                + claimed_count
                + not_strong_count
                + stale_count
                + policy_not_evaluated_count
                + policy_incomplete_count,
            "baseline match states partition the entries"
        );
        let mut notable = entries
            .into_iter()
            .filter(|entry| {
                !(entry.applied
                    && entry.policy_hash_state == PolicySuppressionPolicyHashState::Matching)
            })
            .collect::<Vec<_>>();
        let entries_truncated = notable.len() > MAX_BASELINE_REVIEW_ENTRIES;
        notable.truncate(MAX_BASELINE_REVIEW_ENTRIES);
        notable.shrink_to_fit();
        Self {
            document_path: document_path.into(),
            reason: document.reason().into(),
            accepted_by: document.accepted_by().map(Into::into),
            accepted_at: document.accepted_at(),
            entry_count,
            applied_count,
            claimed_count,
            not_strong_count,
            stale_count,
            policy_not_evaluated_count,
            policy_incomplete_count,
            drifted_count,
            result_omitted_count: 0,
            entries: notable,
            entries_truncated,
        }
    }

    pub fn document_path(&self) -> &str {
        &self.document_path
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }

    pub fn accepted_by(&self) -> Option<&str> {
        self.accepted_by.as_deref()
    }

    pub const fn accepted_at(&self) -> PolicyEvaluationDate {
        self.accepted_at
    }

    pub const fn entry_count(&self) -> u64 {
        self.entry_count
    }

    pub const fn applied_count(&self) -> u64 {
        self.applied_count
    }

    pub const fn claimed_count(&self) -> u64 {
        self.claimed_count
    }

    pub const fn not_strong_count(&self) -> u64 {
        self.not_strong_count
    }

    pub const fn stale_count(&self) -> u64 {
        self.stale_count
    }

    pub const fn policy_not_evaluated_count(&self) -> u64 {
        self.policy_not_evaluated_count
    }

    pub const fn policy_incomplete_count(&self) -> u64 {
        self.policy_incomplete_count
    }

    pub const fn drifted_count(&self) -> u64 {
        self.drifted_count
    }

    pub const fn result_omitted_count(&self) -> u64 {
        self.result_omitted_count
    }

    pub fn entries(&self) -> &[PolicyBaselineEntryReview] {
        &self.entries
    }

    pub const fn entries_truncated(&self) -> bool {
        self.entries_truncated
    }

    /// Record that a baselined finding's result was dropped by the retention
    /// budget. The count stays exact even when the entry is outside the
    /// bounded needs-attention list; the per-entry flag flips only for
    /// retained entries.
    #[doc(hidden)]
    pub fn mark_result_omitted(&mut self, policy_id: &PolicyId, finding_id: PolicyFindingId) {
        self.result_omitted_count = self.result_omitted_count.saturating_add(1);
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.policy_id == *policy_id && entry.finding_id == finding_id)
        {
            entry.result_omitted = true;
        }
    }
}

impl crate::RetainedSize for PolicyFindingBaseline {
    fn retained_size(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.reason.len())
            .saturating_add(self.accepted_by.as_deref().map_or(0, str::len))
    }
}

impl crate::RetainedSize for PolicyBaselineEntryReview {
    fn retained_size(&self) -> usize {
        crate::retained_size_with_extra(self, crate::retained_extra(&self.policy_id))
    }
}

impl crate::RetainedSize for PolicyBaselineReview {
    fn retained_size(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.document_path.len())
            .saturating_add(self.reason.len())
            .saturating_add(self.accepted_by.as_deref().map_or(0, str::len))
            .saturating_add(crate::retained_extra(&self.entries))
    }
}

/// Maximum candidate identities retained for one orphaned suppression.
pub const MAX_SUPPRESSION_REKEY_CANDIDATES: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicySuppressionDecision {
    identity_stability: FindingIdentityStability,
    status: PolicySuppressionStatus,
    reason: Box<str>,
    policy_hash_at_acceptance: Option<AcceptedPolicyHash>,
    accepted_by: Option<Box<str>>,
    accepted_at: PolicyEvaluationDate,
    expires_at: Option<PolicyEvaluationDate>,
}

impl PolicySuppressionDecision {
    fn from_record(record: &PolicySuppressionRecord) -> Self {
        Self {
            identity_stability: record.identity_stability(),
            status: record.status(),
            reason: record.reason().into(),
            policy_hash_at_acceptance: record.policy_hash_at_acceptance(),
            accepted_by: record.accepted_by().map(Into::into),
            accepted_at: record.accepted_at(),
            expires_at: record.expires_at(),
        }
    }

    pub const fn identity_stability(&self) -> FindingIdentityStability {
        self.identity_stability
    }

    pub const fn status(&self) -> PolicySuppressionStatus {
        self.status
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }

    pub const fn policy_hash_at_acceptance(&self) -> Option<AcceptedPolicyHash> {
        self.policy_hash_at_acceptance
    }

    pub fn accepted_by(&self) -> Option<&str> {
        self.accepted_by.as_deref()
    }

    pub const fn accepted_at(&self) -> PolicyEvaluationDate {
        self.accepted_at
    }

    pub const fn expires_at(&self) -> Option<PolicyEvaluationDate> {
        self.expires_at
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySuppressionMatchState {
    StrongFinding,
    CurrentFindingNotStrong,
    FindingAbsent,
    PolicyNotEvaluated,
    PolicyIncomplete,
}

/// Why an accepted decision did not resolve to a finding in this run.
///
/// [`PolicySuppressionMatchState::FindingAbsent`] alone cannot say. A record
/// whose file this run never analyzed reports `FindingAbsent` forever -- the
/// projected public tree does exactly that for every record on a private-only
/// path -- and is indistinguishable from a record whose accepted finding is
/// still there under a rotated identity. Splitting the two is what lets a run
/// gate on the second without ever gating on the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySuppressionOrphanState {
    /// The record resolved to a finding, or this run could not decide because
    /// the policy did not run exhaustively.
    Resolved,
    /// This run analyzed the record's file exhaustively and no finding carries
    /// its identity: the accepted decision is dead. Either the identity
    /// rotated under an edit or the finding is genuinely gone, and both mean
    /// the record needs a decision.
    Orphaned,
    /// This run did not analyze the record's file, so it cannot see the
    /// finding at all and says nothing about the record.
    PathNotAnalyzed,
    /// The record names no path, so this run cannot tell an orphan from a file
    /// it never analyzed. Recording a path on the record resolves this.
    PathUnrecorded,
}

impl PolicySuppressionOrphanState {
    /// Whether this run proved the record no longer resolves to any finding.
    pub const fn is_orphaned(self) -> bool {
        matches!(self, Self::Orphaned)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySuppressionTemporalState {
    Current,
    Expired,
}

impl PolicySuppressionTemporalState {
    #[doc(hidden)]
    pub fn for_record(
        record: &PolicySuppressionRecord,
        evaluation_date: PolicyEvaluationDate,
    ) -> Self {
        if record
            .expires_at()
            .is_some_and(|expires_at| expires_at < evaluation_date)
        {
            Self::Expired
        } else {
            Self::Current
        }
    }
}

/// Active accepted-decision metadata attached to a retained finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyFindingSuppression {
    #[serde(flatten)]
    decision: PolicySuppressionDecision,
    policy_hash_state: PolicySuppressionPolicyHashState,
}

impl PolicyFindingSuppression {
    pub const fn decision(&self) -> &PolicySuppressionDecision {
        &self.decision
    }

    pub const fn policy_hash_state(&self) -> PolicySuppressionPolicyHashState {
        self.policy_hash_state
    }
}

/// Canonical audit disposition for one loaded suppression record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicySuppressionReview {
    policy_id: PolicyId,
    finding_id: PolicyFindingId,
    #[serde(flatten)]
    decision: PolicySuppressionDecision,
    match_state: PolicySuppressionMatchState,
    temporal_state: PolicySuppressionTemporalState,
    policy_hash_state: PolicySuppressionPolicyHashState,
    orphan_state: PolicySuppressionOrphanState,
    applied: bool,
    /// As of schema 20, at least one member of the (policy_id, finding_id)
    /// group was omitted. Under 19 every group was a singleton, so both
    /// meanings agree.
    result_omitted: bool,
    /// Unclaimed identities this run found for the same policy in the record's
    /// own file. On an orphan caused by rotation these are the identities the
    /// record can be re-keyed to; reporting them makes the repair mechanical
    /// without accepting anything on the reviewer's behalf. Empty otherwise.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    rekey_candidates: Vec<PolicyFindingId>,
}

impl PolicySuppressionReview {
    #[doc(hidden)]
    pub fn new(
        record: &PolicySuppressionRecord,
        match_state: PolicySuppressionMatchState,
        temporal_state: PolicySuppressionTemporalState,
        policy_hash_state: PolicySuppressionPolicyHashState,
        orphan_state: PolicySuppressionOrphanState,
        mut rekey_candidates: Vec<PolicyFindingId>,
    ) -> Self {
        debug_assert!(
            orphan_state.is_orphaned() || rekey_candidates.is_empty(),
            "only an orphaned record can offer re-key candidates"
        );
        rekey_candidates.sort_unstable();
        rekey_candidates.truncate(MAX_SUPPRESSION_REKEY_CANDIDATES);
        rekey_candidates.shrink_to_fit();
        Self {
            policy_id: record.policy_id().clone(),
            finding_id: record.finding_id(),
            decision: PolicySuppressionDecision::from_record(record),
            match_state,
            temporal_state,
            policy_hash_state,
            orphan_state,
            applied: match_state == PolicySuppressionMatchState::StrongFinding
                && temporal_state == PolicySuppressionTemporalState::Current,
            result_omitted: false,
            rekey_candidates,
        }
    }

    pub const fn policy_id(&self) -> &PolicyId {
        &self.policy_id
    }

    pub const fn finding_id(&self) -> PolicyFindingId {
        self.finding_id
    }

    pub const fn decision(&self) -> &PolicySuppressionDecision {
        &self.decision
    }

    pub const fn match_state(&self) -> PolicySuppressionMatchState {
        self.match_state
    }

    pub const fn temporal_state(&self) -> PolicySuppressionTemporalState {
        self.temporal_state
    }

    pub const fn policy_hash_state(&self) -> PolicySuppressionPolicyHashState {
        self.policy_hash_state
    }

    pub const fn applied(&self) -> bool {
        self.applied
    }

    pub const fn orphan_state(&self) -> PolicySuppressionOrphanState {
        self.orphan_state
    }

    /// Whether this run proved the accepted decision no longer resolves.
    pub const fn is_orphaned(&self) -> bool {
        self.orphan_state.is_orphaned()
    }

    pub fn rekey_candidates(&self) -> &[PolicyFindingId] {
        &self.rekey_candidates
    }

    pub const fn result_omitted(&self) -> bool {
        self.result_omitted
    }

    #[doc(hidden)]
    pub fn finding_suppression(&self) -> Option<PolicyFindingSuppression> {
        self.applied.then(|| PolicyFindingSuppression {
            decision: self.decision.clone(),
            policy_hash_state: self.policy_hash_state,
        })
    }

    #[doc(hidden)]
    pub fn mark_result_omitted(&mut self) {
        self.result_omitted = true;
    }
}

impl crate::RetainedSize for PolicySuppressionDecision {
    fn retained_size(&self) -> usize {
        crate::retained_size_with_extras(
            self,
            [
                crate::retained_extra(&self.reason),
                crate::retained_extra(&self.accepted_by),
            ],
        )
    }
}

impl crate::RetainedSize for PolicyFindingSuppression {
    fn retained_size(&self) -> usize {
        std::mem::size_of::<Self>().saturating_add(crate::retained_extra(&self.decision))
    }
}

impl crate::RetainedSize for PolicySuppressionReview {
    fn retained_size(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(crate::retained_extra(&self.policy_id))
            .saturating_add(crate::retained_extra(&self.decision))
            .saturating_add(
                self.rekey_candidates
                    .len()
                    .saturating_mul(std::mem::size_of::<PolicyFindingId>()),
            )
    }
}

/// Stable semantic path identifying a loaded dependency declaration.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PolicyDependencyPath(PolicySelectorPath);

impl PolicyDependencyPath {
    pub fn new(path: impl AsRef<str>) -> Result<Self, PolicySelectorPathError> {
        PolicySelectorPath::new(path).map(Self)
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl AsRef<str> for PolicyDependencyPath {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for PolicyDependencyPath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for PolicyDependencyPath {
    type Err = PolicySelectorPathError;

    fn from_str(path: &str) -> Result<Self, Self::Err> {
        Self::new(path)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointDefinitionSchemaResolution {
    PolicyDocument { resolution: SchemaVersionResolution },
    CatalogDocument { schema_version: u32 },
}

impl EndpointDefinitionSchemaResolution {
    pub const fn version(&self) -> u32 {
        match self {
            Self::PolicyDocument { resolution } => resolution.version,
            Self::CatalogDocument { schema_version } => *schema_version,
        }
    }
}

/// Bounded provenance for a resolved endpoint dependency.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EndpointOrigin {
    PolicyLocal {
        path: PolicyDependencyPath,
    },
    Catalog {
        catalog: ResolvedCatalogIdentity,
    },
    ExactMatch {
        path: PolicyDependencyPath,
        source: PolicySourceIdentity,
    },
    MatchDirectory {
        path: PolicyDependencyPath,
        source: PolicySourceIdentity,
    },
    /// The endpoint was expanded from a workspace endpoint-set document.
    /// `path` is the exact policy-local entry path in the imported document;
    /// it is checked against the loaded endpoint-set manifest before a policy
    /// can be constructed.
    EndpointSetFile {
        path: PolicyDependencyPath,
        source: PolicySourceIdentity,
    },
}

impl crate::RetainedSize for PolicyDependencyPath {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(self.as_str().len())
    }
}
impl crate::RetainedSize for EndpointDefinitionSchemaResolution {}
impl crate::RetainedSize for EndpointOrigin {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::PolicyLocal { path } => crate::retained_extra(path),
            Self::Catalog { catalog } => crate::retained_extra(catalog),
            Self::ExactMatch { path, source }
            | Self::MatchDirectory { path, source }
            | Self::EndpointSetFile { path, source } => {
                crate::retained_extra(path).saturating_add(crate::retained_extra(source))
            }
        })
    }
}

/// The RQL schema identity of an endpoint selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedEndpointSelectorSchemas {
    Query(SchemaVersionResolution),
}

impl ResolvedEndpointSelectorSchemas {
    pub const fn as_query(&self) -> Option<SchemaVersionResolution> {
        match self {
            Self::Query(resolution) => Some(*resolution),
        }
    }

    pub fn same_effective_versions(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Query(left), Self::Query(right)) => left.version == right.version,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolvedPrecedenceEdge {
    Endpoint {
        dominant: ResolvedEndpointIdentity,
        dominated: ResolvedEndpointIdentity,
    },
    FindingCombination {
        dominant: FindingCombinationId,
        dominated: FindingCombinationId,
    },
    TypestateEvent {
        dominant: TypestateEventId,
        dominated: TypestateEventId,
    },
    TypestateExpectation {
        dominant: TypestateExpectationId,
        dominated: TypestateExpectationId,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyPrecedenceManifest {
    pub edges: Vec<ResolvedPrecedenceEdge>,
}

impl PolicyPrecedenceManifest {
    pub fn new(mut edges: Vec<ResolvedPrecedenceEdge>) -> Self {
        edges.sort();
        edges.dedup();
        Self { edges }
    }
}

impl crate::RetainedSize for ResolvedPrecedenceEdge {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::Endpoint {
                dominant,
                dominated,
            } => crate::retained_extra(dominant).saturating_add(crate::retained_extra(dominated)),
            Self::FindingCombination {
                dominant,
                dominated,
            } => crate::retained_extra(dominant).saturating_add(crate::retained_extra(dominated)),
            Self::TypestateEvent {
                dominant,
                dominated,
            } => crate::retained_extra(dominant).saturating_add(crate::retained_extra(dominated)),
            Self::TypestateExpectation {
                dominant,
                dominated,
            } => crate::retained_extra(dominant).saturating_add(crate::retained_extra(dominated)),
        })
    }
}

impl crate::RetainedSize for PolicyPrecedenceManifest {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(crate::retained_extra(&self.edges))
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedEndpointManifestEntry {
    pub identity: ResolvedEndpointIdentity,
    pub definition_schema: EndpointDefinitionSchemaResolution,
    pub selector_schemas: ResolvedEndpointSelectorSchemas,
    pub semantic_hash: EndpointSemanticHash,
    pub analysis_projection_hash: EndpointAnalysisProjectionHash,
}

impl crate::RetainedSize for ResolvedEndpointManifestEntry {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(crate::retained_extra(&self.identity))
    }
}

/// Semantic identity of a resolved endpoint-set document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EndpointSetSemanticHash([u8; 32]);

impl EndpointSetSemanticHash {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    pub fn from_lower_hex(value: &str) -> Result<Self, crate::Sha256ValueError> {
        crate::parse_lower_sha256(value).map(Self)
    }
}
impl fmt::Display for EndpointSetSemanticHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        brokk_bifrost_analysis::analyzer::canonical_hash::write_lower_hex(&self.0, formatter)
    }
}
impl FromStr for EndpointSetSemanticHash {
    type Err = crate::Sha256ValueError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::from_lower_hex(value)
    }
}
impl<'de> serde::Deserialize<'de> for EndpointSetSemanticHash {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::from_lower_hex(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}
impl crate::RetainedSize for EndpointSetSemanticHash {}

/// Provenance and semantic identity for one loaded endpoint-set document.
///
/// The source and expanded entry paths are retained for diagnostics and
/// integrity checks. They are intentionally excluded from policy semantic
/// identity; the content hash is the stable meaning of this dependency.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolvedEndpointSetDependency {
    pub source: PolicySourceIdentity,
    pub semantic_hash: EndpointSetSemanticHash,
    pub entries: Vec<PolicyDependencyPath>,
}

impl ResolvedEndpointSetDependency {
    pub fn source(&self) -> &PolicySourceIdentity {
        &self.source
    }

    pub const fn semantic_hash(&self) -> EndpointSetSemanticHash {
        self.semantic_hash
    }

    pub fn entries(&self) -> &[PolicyDependencyPath] {
        &self.entries
    }

    #[doc(hidden)]
    pub const fn entries_capacity(&self) -> usize {
        self.entries.capacity()
    }
}

impl crate::RetainedSize for ResolvedEndpointSetDependency {
    fn retained_size(&self) -> usize {
        let entries_extra =
            crate::retained_vec_size_from_parts(self.entries(), self.entries_capacity())
                .saturating_sub(size_of::<Vec<PolicyDependencyPath>>());
        size_of::<Self>()
            .saturating_add(crate::retained_extra(self.source()))
            .saturating_add(entries_extra)
    }
}

/// Source volume of exactly the analyzer snapshot being evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct PolicySourceCensus {
    pub bytes: u64,
    pub files: usize,
}

/// Batch refusals use fixed storage so recording one needs no extra retention.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PolicyBatchBudgetRefusals {
    deadline: bool,
    report_bytes: bool,
}

impl serde::Serialize for PolicyBatchBudgetRefusals {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut sequence = serializer.serialize_seq(Some(
            usize::from(self.deadline) + usize::from(self.report_bytes),
        ))?;
        if self.report_bytes {
            sequence.serialize_element("batch/retained_report_bytes")?;
        }
        if self.deadline {
            sequence.serialize_element("time/batch_deadline_ms")?;
        }
        sequence.end()
    }
}

/// Limits actually used by a policy batch, before any work was admitted.
/// A missing census means no analyzer snapshot was available for scaling.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PolicyBudgetTelemetry {
    pub effective_grant: BTreeMap<String, u64>,
    pub census: Option<PolicySourceCensus>,
    pub policy_deadlines_ms: BTreeMap<String, u64>,
    /// The pipeline row lane of each policy whose own languages hold fewer
    /// source bytes than the census, which `effective_grant` states for the
    /// whole batch (#16267). Policies at the batch lane are omitted.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub policy_pipeline_rows: BTreeMap<String, u64>,
    pub batch_remaining_ms: Option<u64>,
    pub batch_refusals: PolicyBatchBudgetRefusals,
}

impl PolicyBudgetTelemetry {
    #[doc(hidden)]
    pub fn for_policy(&self, policy_id: &str) -> Self {
        let Self {
            effective_grant,
            census,
            policy_deadlines_ms,
            policy_pipeline_rows,
            batch_remaining_ms,
            batch_refusals,
        } = self;
        let own = |map: &BTreeMap<String, u64>| {
            map.get_key_value(policy_id)
                .map(|(id, value)| (id.clone(), *value))
                .into_iter()
                .collect()
        };
        Self {
            effective_grant: effective_grant.clone(),
            census: *census,
            policy_deadlines_ms: own(policy_deadlines_ms),
            policy_pipeline_rows: own(policy_pipeline_rows),
            batch_remaining_ms: *batch_remaining_ms,
            batch_refusals: *batch_refusals,
        }
    }
}

impl crate::RetainedSize for PolicyBudgetTelemetry {
    fn retained_size(&self) -> usize {
        std::mem::size_of::<Self>()
            + self
                .effective_grant
                .iter()
                .chain(self.policy_deadlines_ms.iter())
                .chain(self.policy_pipeline_rows.iter())
                .map(|(key, _)| key.capacity() + std::mem::size_of::<(String, u64)>())
                .sum::<usize>()
    }
}
/// Deterministic report context for one suppression-aware policy batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyReportEvaluationContext {
    evaluation_date: PolicyEvaluationDate,
    #[serde(skip_serializing_if = "Option::is_none")]
    budget: Option<PolicyBudgetTelemetry>,
    suppression_sources: Box<[PolicySuppressionSourceState]>,
    scope_path: Box<str>,
    scope_document_state: PolicyScopeDocumentState,
    // Absent when the batch ran no built-in policies, so a workspace-file-only
    // report keeps its exact shape.
    #[serde(skip_serializing_if = "Option::is_none")]
    builtin_selection: Option<BuiltInPolicySelectionRecord>,
}

impl PolicyReportEvaluationContext {
    pub fn new(
        evaluation_date: PolicyEvaluationDate,
        suppression_sources: Vec<PolicySuppressionSourceState>,
        scope: &PolicyScopeOptions,
        scope_document_state: PolicyScopeDocumentState,
    ) -> Self {
        Self {
            evaluation_date,
            budget: None,
            suppression_sources: suppression_sources.into_boxed_slice(),
            scope_path: scope.source().relative_path().into(),
            scope_document_state,
            builtin_selection: None,
        }
    }

    #[doc(hidden)]
    pub fn with_budget(mut self, budget: PolicyBudgetTelemetry) -> Self {
        self.budget = Some(budget);
        self
    }

    #[doc(hidden)]
    pub fn record_batch_deadline_refusal(&mut self) {
        if let Some(budget) = &mut self.budget {
            budget.batch_refusals.deadline = true;
        }
    }

    #[doc(hidden)]
    pub fn record_batch_report_byte_refusal(&mut self) {
        if let Some(budget) = &mut self.budget {
            budget.batch_refusals.report_bytes = true;
        }
    }

    pub fn budget(&self) -> Option<&PolicyBudgetTelemetry> {
        self.budget.as_ref()
    }

    #[doc(hidden)]
    pub fn with_builtin_selection(
        mut self,
        builtin_selection: Option<BuiltInPolicySelectionRecord>,
    ) -> Self {
        self.builtin_selection = builtin_selection;
        self
    }

    /// Every configured suppression source and what it contributed. A source
    /// whose file is absent is reported, not omitted: "the local file was not
    /// there" and "the local file was never consulted" are different facts.
    pub fn suppression_sources(&self) -> &[PolicySuppressionSourceState] {
        &self.suppression_sources
    }

    pub const fn evaluation_date(&self) -> PolicyEvaluationDate {
        self.evaluation_date
    }

    pub const fn scope_document_state(&self) -> PolicyScopeDocumentState {
        self.scope_document_state
    }
}

impl crate::RetainedSize for PolicyReportEvaluationContext {
    fn retained_size(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(std::mem::size_of_val(self.suppression_sources.as_ref()))
            .saturating_add(self.suppression_sources.iter().fold(0, |bytes, source| {
                bytes.saturating_add(crate::retained_extra(source))
            }))
            .saturating_add(self.scope_path.len())
            .saturating_add(crate::retained_extra(&self.builtin_selection))
            .saturating_add(crate::retained_extra(&self.budget))
    }
}

impl PolicyBatchBudgetRefusals {
    #[doc(hidden)]
    pub const fn deadline_exceeded() -> Self {
        Self {
            deadline: true,
            report_bytes: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyReportDocumentError {
    InvalidSubjectVerdicts(PolicyRunError),
    InconsistentDiagnosticTruncation,
    AmbiguousRuleJoin {
        policy_id: PolicyId,
        policy_hash: PolicySemanticHash,
    },
    AmbiguousRunJoin {
        policy_id: PolicyId,
        policy_hash: PolicySemanticHash,
    },
    MissingRun {
        policy_id: PolicyId,
        policy_hash: PolicySemanticHash,
    },
    MissingRule {
        policy_id: PolicyId,
        policy_hash: PolicySemanticHash,
    },
    DuplicatePolicyId {
        policy_id: PolicyId,
    },
    AnalysisTypeMismatch {
        policy_id: PolicyId,
        policy_hash: PolicySemanticHash,
        rule_analysis_type: PolicyAnalysisType,
        run_analysis_type: PolicyAnalysisType,
    },
    DuplicateSuppressionReview {
        policy_id: PolicyId,
        finding_id: PolicyFindingId,
    },
    MissingSuppressedFinding {
        policy_id: PolicyId,
        finding_id: PolicyFindingId,
    },
    SuppressedFindingWithoutReview {
        policy_id: PolicyId,
        finding_id: PolicyFindingId,
    },
    ScopedFindingWithoutReview {
        policy_id: PolicyId,
        finding_id: PolicyFindingId,
    },
    DiffFindingWithoutReview {
        policy_id: PolicyId,
        finding_id: PolicyFindingId,
    },
    MissingDiffFindingDecision {
        policy_id: PolicyId,
        finding_id: PolicyFindingId,
    },
    BaselineFindingWithoutReview {
        policy_id: PolicyId,
        finding_id: PolicyFindingId,
    },
    BaselineAppliedJoinMismatch {
        attached: u64,
        applied_count: u64,
        result_omitted_count: u64,
    },
}

impl fmt::Display for PolicyReportDocumentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSubjectVerdicts(error) => error.fmt(formatter),
            Self::InconsistentDiagnosticTruncation => formatter.write_str(
                "report diagnostic truncation, omitted count, and worst severity are inconsistent",
            ),
            Self::AmbiguousRuleJoin {
                policy_id,
                policy_hash,
            } => write!(
                formatter,
                "report has multiple rule descriptors for {policy_id}@{policy_hash}"
            ),
            Self::AmbiguousRunJoin {
                policy_id,
                policy_hash,
            } => write!(
                formatter,
                "report has multiple policy runs for {policy_id}@{policy_hash}"
            ),
            Self::MissingRun {
                policy_id,
                policy_hash,
            } => write!(
                formatter,
                "report rule {policy_id}@{policy_hash} has no matching run"
            ),
            Self::MissingRule {
                policy_id,
                policy_hash,
            } => write!(
                formatter,
                "report run {policy_id}@{policy_hash} has no matching rule"
            ),
            Self::DuplicatePolicyId { policy_id } => {
                write!(formatter, "report contains duplicate policy ID {policy_id}")
            }
            Self::AnalysisTypeMismatch {
                policy_id,
                policy_hash,
                rule_analysis_type,
                run_analysis_type,
            } => write!(
                formatter,
                "report rule and run {policy_id}@{policy_hash} disagree on analysis type: rule {rule_analysis_type:?}, run {run_analysis_type:?}"
            ),
            Self::DuplicateSuppressionReview {
                policy_id,
                finding_id,
            } => write!(
                formatter,
                "report has duplicate suppression reviews for {policy_id} finding {finding_id}"
            ),
            Self::MissingSuppressedFinding {
                policy_id,
                finding_id,
            } => write!(
                formatter,
                "applied suppression for {policy_id} finding {finding_id} has no retained result"
            ),
            Self::SuppressedFindingWithoutReview {
                policy_id,
                finding_id,
            } => write!(
                formatter,
                "suppressed finding {policy_id} finding {finding_id} has no applied review"
            ),
            Self::ScopedFindingWithoutReview {
                policy_id,
                finding_id,
            } => write!(
                formatter,
                "scoped finding {policy_id} finding {finding_id} has no applied scope review"
            ),
            Self::DiffFindingWithoutReview {
                policy_id,
                finding_id,
            } => write!(
                formatter,
                "finding {policy_id} finding {finding_id} carries a diff decision without a classifying top-level diff review"
            ),
            Self::MissingDiffFindingDecision {
                policy_id,
                finding_id,
            } => write!(
                formatter,
                "diff review classified the report but finding {policy_id} finding {finding_id} has no diff decision"
            ),
            Self::BaselineFindingWithoutReview {
                policy_id,
                finding_id,
            } => write!(
                formatter,
                "finding {policy_id} finding {finding_id} carries a baseline decision without a top-level baseline review"
            ),
            Self::BaselineAppliedJoinMismatch {
                attached,
                applied_count,
                result_omitted_count,
            } => write!(
                formatter,
                "report retains {attached} baselined findings but the baseline review applied {applied_count} entries with {result_omitted_count} results omitted"
            ),
        }
    }
}

impl std::error::Error for PolicyReportDocumentError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyMessageSpec {
    Static { text: String },
    Generated { relation: GeneratedRelation },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GeneratedRelation {
    CanReach,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicySeveritySpec {
    Fixed { level: PolicyLevel },
    Unrated,
    Cvss { when_unscored: FindingSeverity },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PolicyLevel {
    Note,
    Warning,
    Error,
}

impl PolicyLevel {
    #[doc(hidden)]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Note => "note",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

impl crate::RetainedSize for PolicyMessageSpec {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::Static { text } => text.capacity(),
            Self::Generated { .. } => 0,
        })
    }
}

impl crate::RetainedSize for PolicySeveritySpec {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndpointRole {
    Source,
    Sink,
}

impl EndpointRole {
    #[doc(hidden)]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Sink => "sink",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyEndpointBinding {
    MatchedValue,
    Receiver,
    ReturnValue {
        path: Option<brokk_bifrost_analysis::analyzer::semantic_model::SummaryEndpointPath>,
    },
    ResultIndex {
        index: u32,
    },
    ArgumentIndex {
        index: u32,
    },
    ArgumentName {
        name: String,
    },
    FieldOf {
        base: Box<PolicyEndpointBinding>,
        name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointTaintSemantics {
    Source {
        labels: Vec<TaintLabel>,
        threat_model: Option<TaintThreatModel>,
        evidence: Option<TaintSourceEvidence>,
    },
    Sink {
        accepts: Vec<TaintLabel>,
        tags: Vec<TaintTag>,
        impacts: Vec<TaintImpact>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DirectoryScope {
    Direct,
    Recursive,
}

impl DirectoryScope {
    #[doc(hidden)]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Recursive => "recursive",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CategoryPredicate {
    Any { categories: Vec<PolicyCategoryId> },
    All { categories: Vec<PolicyCategoryId> },
}

impl CategoryPredicate {
    #[doc(hidden)]
    pub fn matches_categories(&self, categories: &[PolicyCategoryId]) -> bool {
        match self {
            Self::Any {
                categories: expected,
            } => expected
                .iter()
                .any(|category| categories.contains(category)),
            Self::All {
                categories: expected,
            } => expected
                .iter()
                .all(|category| categories.contains(category)),
        }
    }
}

impl crate::RetainedSize for EndpointRole {}

impl crate::RetainedSize for PolicyEndpointBinding {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::ArgumentName { name } => name.capacity(),
            Self::FieldOf { base, name } => name
                .capacity()
                .saturating_add(crate::RetainedSize::retained_size(base.as_ref())),
            Self::ReturnValue { path: Some(path) } => {
                use brokk_bifrost_analysis::analyzer::semantic::PatternProjectionStep;
                std::mem::size_of_val(path.as_ref()).saturating_add(
                    path.iter()
                        .map(|step| match step {
                            PatternProjectionStep::Tuple(_) | PatternProjectionStep::Element => 0,
                            PatternProjectionStep::Named(name) => name.len(),
                            PatternProjectionStep::Variant { declaration } => declaration.len(),
                        })
                        .sum::<usize>(),
                )
            }
            _ => 0,
        })
    }
}

impl crate::RetainedSize for EndpointTaintSemantics {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::Source { labels, .. } => crate::retained_extra(labels),
            Self::Sink {
                accepts,
                tags,
                impacts,
            } => crate::retained_extra(accepts)
                .saturating_add(crate::retained_extra(tags))
                .saturating_add(crate::retained_extra(impacts)),
        })
    }
}

impl crate::RetainedSize for CategoryPredicate {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::Any { categories } | Self::All { categories } => {
                crate::retained_extra(categories)
            }
        })
    }
}

/// Diagnostic/presentation and analyzer-bearing endpoint data after composition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEndpointModel {
    pub role: EndpointRole,
    pub display_name: String,
    pub categories: Vec<PolicyCategoryId>,
    pub binding: PolicyEndpointBinding,
    pub taint: Option<EndpointTaintSemantics>,
    pub supersedes: Vec<ResolvedEndpointIdentity>,
}

impl ResolvedEndpointModel {
    pub fn new(
        role: EndpointRole,
        display_name: String,
        mut categories: Vec<PolicyCategoryId>,
        binding: PolicyEndpointBinding,
        taint: Option<EndpointTaintSemantics>,
        mut supersedes: Vec<ResolvedEndpointIdentity>,
    ) -> Self {
        categories.sort();
        categories.dedup();
        supersedes.sort();
        supersedes.dedup();
        Self {
            role,
            display_name,
            categories,
            binding,
            taint,
            supersedes,
        }
    }
}

impl crate::RetainedSize for ResolvedEndpointModel {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.display_name.capacity())
            .saturating_add(crate::retained_extra(&self.categories))
            .saturating_add(crate::retained_extra(&self.binding))
            .saturating_add(crate::retained_extra(&self.taint))
            .saturating_add(crate::retained_extra(&self.supersedes))
    }
}

/// Semantic identity of a resolved match-directory selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MatchSetManifestHash([u8; 32]);
impl MatchSetManifestHash {
    #[doc(hidden)]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    pub fn from_lower_hex(value: &str) -> Result<Self, crate::Sha256ValueError> {
        crate::parse_lower_sha256(value).map(Self)
    }
}
impl fmt::Display for MatchSetManifestHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        brokk_bifrost_analysis::analyzer::canonical_hash::write_lower_hex(&self.0, formatter)
    }
}
impl FromStr for MatchSetManifestHash {
    type Err = crate::Sha256ValueError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::from_lower_hex(value)
    }
}
impl<'de> serde::Deserialize<'de> for MatchSetManifestHash {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::from_lower_hex(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}
impl crate::RetainedSize for MatchSetManifestHash {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedMatchDirectoryManifestError {
    DuplicateEndpoint,
}
impl fmt::Display for ResolvedMatchDirectoryManifestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("match-directory manifest contains duplicate endpoint identities")
    }
}
impl std::error::Error for ResolvedMatchDirectoryManifestError {}

/// Transactional result of one explicit match-directory dependency.
#[derive(Debug, Clone)]
pub struct ResolvedMatchDirectoryManifest {
    path: PolicyDependencyPath,
    directory: WorkspaceRelativePath,
    scope: DirectoryScope,
    role: Option<EndpointRole>,
    categories: CategoryPredicate,
    selected: Vec<ResolvedEndpointManifestEntry>,
    semantic_hash: MatchSetManifestHash,
}

impl ResolvedMatchDirectoryManifest {
    pub fn try_new(
        path: PolicyDependencyPath,
        directory: WorkspaceRelativePath,
        scope: DirectoryScope,
        role: Option<EndpointRole>,
        categories: CategoryPredicate,
        mut selected: Vec<ResolvedEndpointManifestEntry>,
    ) -> Result<Self, ResolvedMatchDirectoryManifestError> {
        selected.sort_by(|left, right| left.identity.cmp(&right.identity));
        if selected
            .windows(2)
            .any(|entries| entries[0].identity == entries[1].identity)
        {
            return Err(ResolvedMatchDirectoryManifestError::DuplicateEndpoint);
        }
        let semantic_hash =
            MatchSetManifestHash::from_resolved_selection(scope, role, &categories, &selected);
        Ok(Self {
            path,
            directory,
            scope,
            role,
            categories,
            selected,
            semantic_hash,
        })
    }

    pub fn path(&self) -> &PolicyDependencyPath {
        &self.path
    }

    pub fn directory(&self) -> &WorkspaceRelativePath {
        &self.directory
    }

    pub const fn scope(&self) -> DirectoryScope {
        self.scope
    }

    pub const fn role(&self) -> Option<EndpointRole> {
        self.role
    }

    pub const fn categories(&self) -> &CategoryPredicate {
        &self.categories
    }

    pub fn selected(&self) -> &[ResolvedEndpointManifestEntry] {
        &self.selected
    }

    #[doc(hidden)]
    pub const fn selected_capacity(&self) -> usize {
        self.selected.capacity()
    }

    pub const fn semantic_hash(&self) -> MatchSetManifestHash {
        self.semantic_hash
    }
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn set_semantic_hash_for_test(&mut self, hash: MatchSetManifestHash) {
        self.semantic_hash = hash;
    }
}

impl crate::RetainedSize for ResolvedMatchDirectoryManifest {
    fn retained_size(&self) -> usize {
        let selected_extra =
            crate::retained_vec_size_from_parts(self.selected(), self.selected_capacity())
                .saturating_sub(size_of::<Vec<ResolvedEndpointManifestEntry>>());
        size_of::<Self>()
            .saturating_add(crate::retained_extra(self.path()))
            .saturating_add(crate::retained_extra(self.directory()))
            .saturating_add(crate::retained_extra(self.categories()))
            .saturating_add(selected_extra)
    }
}
impl MatchSetManifestHash {
    #[doc(hidden)]
    pub fn from_resolved_selection(
        scope: DirectoryScope,
        role: Option<EndpointRole>,
        categories: &CategoryPredicate,
        selected: &[ResolvedEndpointManifestEntry],
    ) -> Self {
        use sha2::{Digest, Sha256};
        let (kind, category_ids) = match categories {
            CategoryPredicate::Any { categories } => ("any", categories),
            CategoryPredicate::All { categories } => ("all", categories),
        };
        let mut category_ids = category_ids
            .iter()
            .map(PolicyCategoryId::as_str)
            .collect::<Vec<_>>();
        category_ids.sort_unstable();
        category_ids.dedup();
        let mut selected = selected.iter().collect::<Vec<_>>();
        selected.sort_by(|left, right| left.identity.cmp(&right.identity));
        let value = serde_json::json!({
            "scope": scope.label(),
            "role": role.map(EndpointRole::label),
            "categories": { "type": kind, "categories": category_ids },
            "selected": selected.into_iter().map(|entry| serde_json::json!({
                "identity": &entry.identity,
                "semantic_hash": entry.semantic_hash.to_string(),
            })).collect::<Vec<_>>(),
        });
        let bytes = serde_json_canonicalizer::to_vec(&value)
            .expect("validated policy values have a canonical JSON encoding");
        let mut hasher = Sha256::new();
        brokk_bifrost_analysis::analyzer::canonical_hash::write_length_prefixed(
            &mut hasher,
            b"bifrost-policy-match-set/v1",
        );
        brokk_bifrost_analysis::analyzer::canonical_hash::write_length_prefixed(
            &mut hasher,
            &bytes,
        );
        Self(hasher.finalize().into())
    }
}

/// One endpoint leaf after all authoring-source forms have been normalized.
#[derive(Debug, Clone)]
pub struct ResolvedEndpointDependency {
    identity: ResolvedEndpointIdentity,
    definition_schema: EndpointDefinitionSchemaResolution,
    selector_path: PolicySelectorPath,
    selector_schemas: ResolvedEndpointSelectorSchemas,
    model: ResolvedEndpointModel,
    semantic_hash: EndpointSemanticHash,
    analysis_projection_hash: EndpointAnalysisProjectionHash,
    origins: Vec<EndpointOrigin>,
}

impl ResolvedEndpointDependency {
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn new(
        identity: ResolvedEndpointIdentity,
        definition_schema: EndpointDefinitionSchemaResolution,
        selector_path: PolicySelectorPath,
        selector_schemas: ResolvedEndpointSelectorSchemas,
        model: ResolvedEndpointModel,
        semantic_hash: EndpointSemanticHash,
        analysis_projection_hash: EndpointAnalysisProjectionHash,
        mut origins: Vec<EndpointOrigin>,
    ) -> Self {
        origins.sort();
        origins.dedup();
        Self {
            identity,
            definition_schema,
            selector_path,
            selector_schemas,
            model,
            semantic_hash,
            analysis_projection_hash,
            origins,
        }
    }

    pub fn identity(&self) -> &ResolvedEndpointIdentity {
        &self.identity
    }

    pub fn definition_schema(&self) -> &EndpointDefinitionSchemaResolution {
        &self.definition_schema
    }

    pub fn selector_path(&self) -> &PolicySelectorPath {
        &self.selector_path
    }

    pub const fn selector_schemas(&self) -> &ResolvedEndpointSelectorSchemas {
        &self.selector_schemas
    }

    pub fn model(&self) -> &ResolvedEndpointModel {
        &self.model
    }

    pub const fn semantic_hash(&self) -> EndpointSemanticHash {
        self.semantic_hash
    }

    pub const fn analysis_projection_hash(&self) -> EndpointAnalysisProjectionHash {
        self.analysis_projection_hash
    }

    pub fn origins(&self) -> &[EndpointOrigin] {
        &self.origins
    }

    #[doc(hidden)]
    pub const fn origins_capacity(&self) -> usize {
        self.origins.capacity()
    }

    #[doc(hidden)]
    pub fn merge_origins(&mut self, origins: Vec<EndpointOrigin>) {
        self.origins.extend(origins);
        self.origins.sort();
        self.origins.dedup();
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn origins_mut_for_test(&mut self) -> &mut Vec<EndpointOrigin> {
        &mut self.origins
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn set_semantic_hash_for_test(&mut self, hash: EndpointSemanticHash) {
        self.semantic_hash = hash;
    }
}

impl crate::RetainedSize for ResolvedEndpointDependency {
    fn retained_size(&self) -> usize {
        let origins_extra =
            crate::retained_vec_size_from_parts(self.origins(), self.origins_capacity())
                .saturating_sub(size_of::<Vec<EndpointOrigin>>());
        size_of::<Self>()
            .saturating_add(crate::retained_extra(self.identity()))
            .saturating_add(crate::retained_extra(self.selector_path()))
            .saturating_add(crate::retained_extra(self.model()))
            .saturating_add(origins_extra)
    }
}

impl From<&ResolvedEndpointDependency> for ResolvedEndpointManifestEntry {
    fn from(dependency: &ResolvedEndpointDependency) -> Self {
        Self {
            identity: dependency.identity().clone(),
            definition_schema: dependency.definition_schema().clone(),
            selector_schemas: dependency.selector_schemas().clone(),
            semantic_hash: dependency.semantic_hash(),
            analysis_projection_hash: dependency.analysis_projection_hash(),
        }
    }
}

/// Canonical report projection of one fully loaded executable policy.
#[derive(Debug, Clone)]
pub struct PolicyRuleDescriptor {
    policy_id: PolicyId,
    policy_hash: PolicySemanticHash,
    analysis_type: PolicyAnalysisType,
    policy_schema: SchemaVersionResolution,
    selector_schemas: Vec<SelectorSchemaVersionResolution>,
    endpoint_dependencies: Vec<ResolvedEndpointDependency>,
    match_directory_manifests: Vec<ResolvedMatchDirectoryManifest>,
    endpoint_set_dependencies: Vec<ResolvedEndpointSetDependency>,
    precedence_manifest: PolicyPrecedenceManifest,
    name: String,
    message: PolicyMessageSpec,
    severity: PolicySeveritySpec,
    description: Option<String>,
    help_uri: Option<String>,
    tags: Vec<String>,
}

#[doc(hidden)]
pub struct PolicyRuleDescriptorParts {
    pub policy_id: PolicyId,
    pub policy_hash: PolicySemanticHash,
    pub analysis_type: PolicyAnalysisType,
    pub policy_schema: SchemaVersionResolution,
    pub selector_schemas: Vec<SelectorSchemaVersionResolution>,
    pub endpoint_dependencies: Vec<ResolvedEndpointDependency>,
    pub match_directory_manifests: Vec<ResolvedMatchDirectoryManifest>,
    pub endpoint_set_dependencies: Vec<ResolvedEndpointSetDependency>,
    pub precedence_manifest: PolicyPrecedenceManifest,
    pub name: String,
    pub message: PolicyMessageSpec,
    pub severity: PolicySeveritySpec,
    pub description: Option<String>,
    pub help_uri: Option<String>,
    pub tags: Vec<String>,
}

#[doc(hidden)]
pub trait PolicyRuleDescriptorSource {
    fn policy_rule_descriptor(&self) -> PolicyRuleDescriptor;
}

impl PolicyRuleDescriptor {
    pub fn from_loaded(source: &(impl PolicyRuleDescriptorSource + ?Sized)) -> Self {
        source.policy_rule_descriptor()
    }

    #[doc(hidden)]
    pub fn from_parts(parts: PolicyRuleDescriptorParts) -> Self {
        Self {
            policy_id: parts.policy_id,
            policy_hash: parts.policy_hash,
            analysis_type: parts.analysis_type,
            policy_schema: parts.policy_schema,
            selector_schemas: parts.selector_schemas,
            endpoint_dependencies: parts.endpoint_dependencies,
            match_directory_manifests: parts.match_directory_manifests,
            endpoint_set_dependencies: parts.endpoint_set_dependencies,
            precedence_manifest: parts.precedence_manifest,
            name: parts.name,
            message: parts.message,
            severity: parts.severity,
            description: parts.description,
            help_uri: parts.help_uri,
            tags: parts.tags,
        }
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn endpoint_dependencies_mut_for_test(&mut self) -> &mut Vec<ResolvedEndpointDependency> {
        &mut self.endpoint_dependencies
    }
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn match_directory_manifests_mut_for_test(
        &mut self,
    ) -> &mut Vec<ResolvedMatchDirectoryManifest> {
        &mut self.match_directory_manifests
    }
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn set_message_for_test(&mut self, message: PolicyMessageSpec) {
        self.message = message;
    }
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn set_severity_for_test(&mut self, severity: PolicySeveritySpec) {
        self.severity = severity;
    }
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn tags_mut_for_test(&mut self) -> &mut Vec<String> {
        &mut self.tags
    }

    pub const fn policy_id(&self) -> &PolicyId {
        &self.policy_id
    }

    pub const fn policy_hash(&self) -> PolicySemanticHash {
        self.policy_hash
    }

    pub const fn analysis_type(&self) -> PolicyAnalysisType {
        self.analysis_type
    }

    pub const fn policy_schema(&self) -> SchemaVersionResolution {
        self.policy_schema
    }

    pub fn selector_schemas(&self) -> &[SelectorSchemaVersionResolution] {
        &self.selector_schemas
    }

    pub fn endpoint_dependencies(&self) -> &[ResolvedEndpointDependency] {
        &self.endpoint_dependencies
    }

    pub fn match_directory_manifests(&self) -> &[ResolvedMatchDirectoryManifest] {
        &self.match_directory_manifests
    }

    pub fn endpoint_set_dependencies(&self) -> &[ResolvedEndpointSetDependency] {
        &self.endpoint_set_dependencies
    }

    pub const fn precedence_manifest(&self) -> &PolicyPrecedenceManifest {
        &self.precedence_manifest
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub const fn message(&self) -> &PolicyMessageSpec {
        &self.message
    }

    pub const fn severity(&self) -> &PolicySeveritySpec {
        &self.severity
    }

    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    pub fn help_uri(&self) -> Option<&str> {
        self.help_uri.as_deref()
    }

    pub fn tags(&self) -> &[String] {
        &self.tags
    }
}

impl crate::RetainedSize for PolicyRuleDescriptor {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(crate::retained_extra(&self.policy_id))
            .saturating_add(crate::retained_extra(&self.selector_schemas))
            .saturating_add(crate::retained_extra(&self.endpoint_dependencies))
            .saturating_add(crate::retained_extra(&self.match_directory_manifests))
            .saturating_add(crate::retained_extra(&self.endpoint_set_dependencies))
            .saturating_add(crate::retained_extra(&self.precedence_manifest))
            .saturating_add(self.name.capacity())
            .saturating_add(crate::retained_extra(&self.message))
            .saturating_add(crate::retained_extra(&self.severity))
            .saturating_add(crate::retained_extra(&self.description))
            .saturating_add(crate::retained_extra(&self.help_uri))
            .saturating_add(crate::retained_extra(&self.tags))
    }
}

impl Serialize for PolicyRuleDescriptor {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("PolicyRuleDescriptor", 15)?;
        state.serialize_field("policy_id", &self.policy_id)?;
        state.serialize_field("policy_hash", &self.policy_hash)?;
        state.serialize_field("analysis_type", &self.analysis_type)?;
        state.serialize_field("policy_schema", &SchemaResolutionWire(self.policy_schema))?;
        state.serialize_field("selector_schemas", &self.selector_schemas)?;
        state.serialize_field(
            "endpoint_dependencies",
            &EndpointDependenciesWire(&self.endpoint_dependencies),
        )?;
        state.serialize_field(
            "match_directory_manifests",
            &MatchDirectoryManifestsWire(&self.match_directory_manifests),
        )?;
        state.serialize_field(
            "endpoint_set_dependencies",
            &EndpointSetDependenciesWire(&self.endpoint_set_dependencies),
        )?;
        state.serialize_field(
            "precedence_manifest",
            &PrecedenceManifestWire(&self.precedence_manifest),
        )?;
        state.serialize_field("name", &self.name)?;
        state.serialize_field("message", &PolicyMessageWire(&self.message))?;
        state.serialize_field("severity", &PolicySeverityWire(&self.severity))?;
        state.serialize_field("description", &self.description)?;
        state.serialize_field("help_uri", &self.help_uri)?;
        state.serialize_field("tags", &self.tags)?;
        state.end()
    }
}

struct PolicyMessageWire<'a>(&'a PolicyMessageSpec);

impl Serialize for PolicyMessageWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.0 {
            PolicyMessageSpec::Static { text } => {
                let mut state = serializer.serialize_struct("PolicyMessageSpec", 2)?;
                state.serialize_field("type", "static")?;
                state.serialize_field("text", text)?;
                state.end()
            }
            PolicyMessageSpec::Generated { .. } => {
                let mut state = serializer.serialize_struct("PolicyMessageSpec", 2)?;
                state.serialize_field("type", "generated")?;
                state.serialize_field("relation", "can_reach")?;
                state.end()
            }
        }
    }
}

struct PolicySeverityWire<'a>(&'a PolicySeveritySpec);

impl Serialize for PolicySeverityWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.0 {
            PolicySeveritySpec::Fixed { level } => {
                let mut state = serializer.serialize_struct("PolicySeveritySpec", 2)?;
                state.serialize_field("type", "fixed")?;
                state.serialize_field("level", (*level).label())?;
                state.end()
            }
            PolicySeveritySpec::Unrated => {
                let mut state = serializer.serialize_struct("PolicySeveritySpec", 1)?;
                state.serialize_field("type", "unrated")?;
                state.end()
            }
            PolicySeveritySpec::Cvss { when_unscored } => {
                let mut state = serializer.serialize_struct("PolicySeveritySpec", 2)?;
                state.serialize_field("type", "cvss")?;
                state.serialize_field("when_unscored", when_unscored)?;
                state.end()
            }
        }
    }
}

struct EndpointDependenciesWire<'a>(&'a [ResolvedEndpointDependency]);

impl Serialize for EndpointDependenciesWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_sequence(
            serializer,
            self.0.len(),
            self.0.iter().map(EndpointDependencyWire),
        )
    }
}

struct EndpointDependencyWire<'a>(&'a ResolvedEndpointDependency);

impl Serialize for EndpointDependencyWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let value = self.0;
        let mut state = serializer.serialize_struct("ResolvedEndpointDependency", 8)?;
        state.serialize_field("identity", &EndpointIdentityWire(value.identity()))?;
        state.serialize_field(
            "definition_schema",
            &EndpointDefinitionSchemaWire(value.definition_schema()),
        )?;
        state.serialize_field("selector_path", value.selector_path().as_str())?;
        match value.selector_schemas() {
            ResolvedEndpointSelectorSchemas::Query(resolution) => {
                state.serialize_field("selector_schema", &SchemaResolutionWire(*resolution))?;
            }
        }
        state.serialize_field("model", &EndpointModelWire(value.model()))?;
        state.serialize_field("semantic_hash", &DisplayWire(value.semantic_hash()))?;
        state.serialize_field(
            "analysis_projection_hash",
            &DisplayWire(value.analysis_projection_hash()),
        )?;
        state.serialize_field("origins", &EndpointOriginsWire(value.origins()))?;
        state.end()
    }
}

struct EndpointDefinitionSchemaWire<'a>(&'a EndpointDefinitionSchemaResolution);

impl Serialize for EndpointDefinitionSchemaWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.0 {
            EndpointDefinitionSchemaResolution::PolicyDocument { resolution } => {
                let mut state =
                    serializer.serialize_struct("EndpointDefinitionSchemaResolution", 2)?;
                state.serialize_field("type", "policy_document")?;
                state.serialize_field("resolution", &SchemaResolutionWire(*resolution))?;
                state.end()
            }
            EndpointDefinitionSchemaResolution::CatalogDocument { schema_version } => {
                let mut state =
                    serializer.serialize_struct("EndpointDefinitionSchemaResolution", 2)?;
                state.serialize_field("type", "catalog_document")?;
                state.serialize_field("schema_version", schema_version)?;
                state.end()
            }
        }
    }
}

struct EndpointIdentityWire<'a>(&'a ResolvedEndpointIdentity);

impl Serialize for EndpointIdentityWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.0 {
            ResolvedEndpointIdentity::Local {
                policy_id,
                entry_id,
            } => {
                let mut state = serializer.serialize_struct("ResolvedEndpointIdentity", 3)?;
                state.serialize_field("type", "local")?;
                state.serialize_field("policy_id", policy_id.as_str())?;
                state.serialize_field("entry_id", entry_id.as_str())?;
                state.end()
            }
            ResolvedEndpointIdentity::Catalog { catalog, entry_id } => {
                let mut state = serializer.serialize_struct("ResolvedEndpointIdentity", 3)?;
                state.serialize_field("type", "catalog")?;
                state.serialize_field("catalog", &CatalogIdentityWire(catalog))?;
                state.serialize_field("entry_id", entry_id.as_str())?;
                state.end()
            }
            ResolvedEndpointIdentity::MatchEndpoint { endpoint_id } => {
                let mut state = serializer.serialize_struct("ResolvedEndpointIdentity", 2)?;
                state.serialize_field("type", "match_endpoint")?;
                state.serialize_field("endpoint_id", endpoint_id.as_str())?;
                state.end()
            }
        }
    }
}

struct CatalogIdentityWire<'a>(&'a ResolvedCatalogIdentity);

impl Serialize for CatalogIdentityWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("ResolvedCatalogIdentity", 3)?;
        state.serialize_field("name", self.0.name.as_str())?;
        state.serialize_field("version", &self.0.version)?;
        state.serialize_field("semantic_hash", &DisplayWire(self.0.semantic_hash))?;
        state.end()
    }
}

struct EndpointModelWire<'a>(&'a ResolvedEndpointModel);

impl Serialize for EndpointModelWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("ResolvedEndpointModel", 6)?;
        state.serialize_field("role", (self.0.role).label())?;
        state.serialize_field("display_name", &self.0.display_name)?;
        state.serialize_field("categories", &IdentifierSlice(&self.0.categories))?;
        state.serialize_field("binding", &EndpointBindingWire(&self.0.binding))?;
        state.serialize_field("taint", &self.0.taint.as_ref().map(EndpointTaintWire))?;
        state.serialize_field("supersedes", &EndpointIdentitiesWire(&self.0.supersedes))?;
        state.end()
    }
}

struct EndpointBindingWire<'a>(&'a PolicyEndpointBinding);

impl Serialize for EndpointBindingWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.0 {
            PolicyEndpointBinding::MatchedValue => tagged_unit(serializer, "matched_value"),
            PolicyEndpointBinding::Receiver => tagged_unit(serializer, "receiver"),
            PolicyEndpointBinding::ReturnValue { path: None } => {
                tagged_unit(serializer, "return_value")
            }
            PolicyEndpointBinding::ReturnValue { path: Some(path) } => {
                let mut state = serializer.serialize_struct("PolicyEndpointBinding", 2)?;
                state.serialize_field("type", "return_value")?;
                state.serialize_field("path", path)?;
                state.end()
            }
            PolicyEndpointBinding::ResultIndex { index } => {
                let mut state = serializer.serialize_struct("PolicyEndpointBinding", 2)?;
                state.serialize_field("type", "result_index")?;
                state.serialize_field("index", index)?;
                state.end()
            }
            PolicyEndpointBinding::ArgumentIndex { index } => {
                let mut state = serializer.serialize_struct("PolicyEndpointBinding", 2)?;
                state.serialize_field("type", "argument_index")?;
                state.serialize_field("index", index)?;
                state.end()
            }
            PolicyEndpointBinding::ArgumentName { name } => {
                let mut state = serializer.serialize_struct("PolicyEndpointBinding", 2)?;
                state.serialize_field("type", "argument_name")?;
                state.serialize_field("name", name)?;
                state.end()
            }
            PolicyEndpointBinding::FieldOf { base, name } => {
                let mut state = serializer.serialize_struct("PolicyEndpointBinding", 3)?;
                state.serialize_field("type", "field")?;
                state.serialize_field("name", name)?;
                state.serialize_field("of", &EndpointBindingWire(base))?;
                state.end()
            }
        }
    }
}

fn tagged_unit<S>(serializer: S, kind: &'static str) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let mut state = serializer.serialize_struct("TaggedValue", 1)?;
    state.serialize_field("type", kind)?;
    state.end()
}

struct EndpointTaintWire<'a>(&'a EndpointTaintSemantics);

impl Serialize for EndpointTaintWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.0 {
            EndpointTaintSemantics::Source {
                labels,
                threat_model,
                evidence,
            } => {
                let mut state = serializer.serialize_struct("EndpointTaintSemantics", 4)?;
                state.serialize_field("type", "source")?;
                state.serialize_field("labels", &IdentifierSlice(labels))?;
                state.serialize_field("threat_model", &threat_model.map(|model| model.label()))?;
                state
                    .serialize_field("evidence", &evidence.as_ref().map(TaintSourceEvidenceWire))?;
                state.end()
            }
            EndpointTaintSemantics::Sink {
                accepts,
                tags,
                impacts,
            } => {
                let mut state = serializer.serialize_struct("EndpointTaintSemantics", 4)?;
                state.serialize_field("type", "sink")?;
                state.serialize_field("accepts", &IdentifierSlice(accepts))?;
                state.serialize_field("tags", &IdentifierSlice(tags))?;
                state.serialize_field("impacts", &IdentifierSlice(impacts))?;
                state.end()
            }
        }
    }
}

struct TaintSourceEvidenceWire<'a>(&'a TaintSourceEvidence);

impl Serialize for TaintSourceEvidenceWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("TaintSourceEvidence", 2)?;
        state.serialize_field(
            "trust_boundary",
            &self.0.trust_boundary.map(TaintTrustBoundary::label),
        )?;
        state.serialize_field(
            "system_entry",
            &self.0.system_entry.map(TaintSystemEntry::label),
        )?;
        state.end()
    }
}

struct EndpointOriginsWire<'a>(&'a [EndpointOrigin]);

impl Serialize for EndpointOriginsWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_sequence(
            serializer,
            self.0.len(),
            self.0.iter().map(EndpointOriginWire),
        )
    }
}

struct EndpointOriginWire<'a>(&'a EndpointOrigin);

impl Serialize for EndpointOriginWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.0 {
            EndpointOrigin::PolicyLocal { path } => {
                let mut state = serializer.serialize_struct("EndpointOrigin", 2)?;
                state.serialize_field("type", "policy_local")?;
                state.serialize_field("path", path.as_str())?;
                state.end()
            }
            EndpointOrigin::Catalog { catalog } => {
                let mut state = serializer.serialize_struct("EndpointOrigin", 2)?;
                state.serialize_field("type", "catalog")?;
                state.serialize_field("catalog", &CatalogIdentityWire(catalog))?;
                state.end()
            }
            EndpointOrigin::ExactMatch { path, source } => {
                let mut state = serializer.serialize_struct("EndpointOrigin", 3)?;
                state.serialize_field("type", "exact_match")?;
                state.serialize_field("path", path.as_str())?;
                state.serialize_field("source", source)?;
                state.end()
            }
            EndpointOrigin::MatchDirectory { path, source } => {
                let mut state = serializer.serialize_struct("EndpointOrigin", 3)?;
                state.serialize_field("type", "match_directory")?;
                state.serialize_field("path", path.as_str())?;
                state.serialize_field("source", source)?;
                state.end()
            }
            EndpointOrigin::EndpointSetFile { path, source } => {
                let mut state = serializer.serialize_struct("EndpointOrigin", 3)?;
                state.serialize_field("type", "endpoint_set_file")?;
                state.serialize_field("path", path.as_str())?;
                state.serialize_field("source", source)?;
                state.end()
            }
        }
    }
}

struct MatchDirectoryManifestsWire<'a>(&'a [ResolvedMatchDirectoryManifest]);

struct EndpointSetDependenciesWire<'a>(&'a [ResolvedEndpointSetDependency]);

impl Serialize for EndpointSetDependenciesWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_sequence(
            serializer,
            self.0.len(),
            self.0.iter().map(EndpointSetDependencyWire),
        )
    }
}

struct EndpointSetDependencyWire<'a>(&'a ResolvedEndpointSetDependency);

impl Serialize for EndpointSetDependencyWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("ResolvedEndpointSetDependency", 3)?;
        state.serialize_field("source", self.0.source())?;
        state.serialize_field("semantic_hash", &DisplayWire(self.0.semantic_hash()))?;
        state.serialize_field("entries", &DependencyPathsWire(self.0.entries()))?;
        state.end()
    }
}

struct DependencyPathsWire<'a>(&'a [PolicyDependencyPath]);

impl Serialize for DependencyPathsWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_sequence(
            serializer,
            self.0.len(),
            self.0.iter().map(|path| path.as_str()),
        )
    }
}

impl Serialize for MatchDirectoryManifestsWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_sequence(
            serializer,
            self.0.len(),
            self.0.iter().map(MatchDirectoryManifestWire),
        )
    }
}

struct MatchDirectoryManifestWire<'a>(&'a ResolvedMatchDirectoryManifest);

impl Serialize for MatchDirectoryManifestWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("ResolvedMatchDirectoryManifest", 7)?;
        state.serialize_field("path", self.0.path().as_str())?;
        state.serialize_field("directory", self.0.directory().as_str())?;
        state.serialize_field("scope", self.0.scope().label())?;
        state.serialize_field("role", &self.0.role().map(EndpointRole::label))?;
        state.serialize_field("categories", &CategoryPredicateWire(self.0.categories()))?;
        state.serialize_field("selected", &ManifestEntriesWire(self.0.selected()))?;
        state.serialize_field("semantic_hash", &DisplayWire(self.0.semantic_hash()))?;
        state.end()
    }
}

struct CategoryPredicateWire<'a>(&'a CategoryPredicate);

impl Serialize for CategoryPredicateWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.0 {
            CategoryPredicate::Any { categories } => {
                let mut state = serializer.serialize_struct("CategoryPredicate", 2)?;
                state.serialize_field("type", "any")?;
                state.serialize_field("categories", &IdentifierSlice(categories))?;
                state.end()
            }
            CategoryPredicate::All { categories } => {
                let mut state = serializer.serialize_struct("CategoryPredicate", 2)?;
                state.serialize_field("type", "all")?;
                state.serialize_field("categories", &IdentifierSlice(categories))?;
                state.end()
            }
        }
    }
}

struct ManifestEntriesWire<'a>(&'a [ResolvedEndpointManifestEntry]);

impl Serialize for ManifestEntriesWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_sequence(
            serializer,
            self.0.len(),
            self.0.iter().map(ManifestEntryWire),
        )
    }
}

struct ManifestEntryWire<'a>(&'a ResolvedEndpointManifestEntry);

impl Serialize for ManifestEntryWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("ResolvedEndpointManifestEntry", 5)?;
        state.serialize_field("identity", &EndpointIdentityWire(&self.0.identity))?;
        state.serialize_field(
            "definition_schema",
            &EndpointDefinitionSchemaWire(&self.0.definition_schema),
        )?;
        match &self.0.selector_schemas {
            ResolvedEndpointSelectorSchemas::Query(resolution) => {
                state.serialize_field("selector_schema", &SchemaResolutionWire(*resolution))?;
            }
        }
        state.serialize_field("semantic_hash", &DisplayWire(self.0.semantic_hash))?;
        state.serialize_field(
            "analysis_projection_hash",
            &DisplayWire(self.0.analysis_projection_hash),
        )?;
        state.end()
    }
}

struct PrecedenceManifestWire<'a>(&'a PolicyPrecedenceManifest);

impl Serialize for PrecedenceManifestWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("PolicyPrecedenceManifest", 1)?;
        state.serialize_field("edges", &PrecedenceEdgesWire(&self.0.edges))?;
        state.end()
    }
}

struct PrecedenceEdgesWire<'a>(&'a [ResolvedPrecedenceEdge]);

impl Serialize for PrecedenceEdgesWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_sequence(
            serializer,
            self.0.len(),
            self.0.iter().map(PrecedenceEdgeWire),
        )
    }
}

struct PrecedenceEdgeWire<'a>(&'a ResolvedPrecedenceEdge);

impl Serialize for PrecedenceEdgeWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.0 {
            ResolvedPrecedenceEdge::Endpoint {
                dominant,
                dominated,
            } => precedence_endpoint(serializer, "endpoint", dominant, dominated),
            ResolvedPrecedenceEdge::FindingCombination {
                dominant,
                dominated,
            } => precedence_ids(
                serializer,
                "finding_combination",
                dominant.as_str(),
                dominated.as_str(),
            ),
            ResolvedPrecedenceEdge::TypestateEvent {
                dominant,
                dominated,
            } => precedence_ids(
                serializer,
                "typestate_event",
                dominant.as_str(),
                dominated.as_str(),
            ),
            ResolvedPrecedenceEdge::TypestateExpectation {
                dominant,
                dominated,
            } => precedence_ids(
                serializer,
                "typestate_expectation",
                dominant.as_str(),
                dominated.as_str(),
            ),
        }
    }
}

fn precedence_endpoint<S>(
    serializer: S,
    kind: &'static str,
    dominant: &ResolvedEndpointIdentity,
    dominated: &ResolvedEndpointIdentity,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serialize_precedence_edge(
        serializer,
        kind,
        &EndpointIdentityWire(dominant),
        &EndpointIdentityWire(dominated),
    )
}

fn precedence_ids<S>(
    serializer: S,
    kind: &'static str,
    dominant: &str,
    dominated: &str,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serialize_precedence_edge(serializer, kind, dominant, dominated)
}

fn serialize_precedence_edge<S, D, O>(
    serializer: S,
    kind: &'static str,
    dominant: &D,
    dominated: &O,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
    D: Serialize + ?Sized,
    O: Serialize + ?Sized,
{
    let mut state = serializer.serialize_struct("ResolvedPrecedenceEdge", 3)?;
    state.serialize_field("type", kind)?;
    state.serialize_field("dominant", dominant)?;
    state.serialize_field("dominated", dominated)?;
    state.end()
}

struct EndpointIdentitiesWire<'a>(&'a [ResolvedEndpointIdentity]);

impl Serialize for EndpointIdentitiesWire<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_sequence(
            serializer,
            self.0.len(),
            self.0.iter().map(EndpointIdentityWire),
        )
    }
}

struct IdentifierSlice<'a, T>(&'a [T]);

impl<T: AsRef<str>> Serialize for IdentifierSlice<'_, T> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_sequence(
            serializer,
            self.0.len(),
            self.0.iter().map(|value| value.as_ref()),
        )
    }
}

fn serialize_sequence<S, I>(serializer: S, len: usize, values: I) -> Result<S::Ok, S::Error>
where
    S: Serializer,
    I: IntoIterator,
    I::Item: Serialize,
{
    let mut sequence = serializer.serialize_seq(Some(len))?;
    for value in values {
        sequence.serialize_element(&value)?;
    }
    sequence.end()
}

struct DisplayWire<T>(T);

impl<T: fmt::Display> Serialize for DisplayWire<T> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(&self.0)
    }
}

/// Canonical audit disposition for one loaded scope entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyScopeReview {
    #[serde(flatten)]
    entry: PolicyScopeEntry,
    matched_findings: u64,
    #[serde(skip_serializing_if = "is_zero")]
    excluded_root_files: u64,
    applied: bool,
    result_omitted: bool,
}

impl PolicyScopeReview {
    #[doc(hidden)]
    pub fn new(entry: &PolicyScopeEntry, matched_findings: u64) -> Self {
        Self {
            entry: entry.clone(),
            matched_findings,
            excluded_root_files: 0,
            applied: matched_findings > 0,
            result_omitted: false,
        }
    }

    pub const fn entry(&self) -> &PolicyScopeEntry {
        &self.entry
    }

    pub const fn matched_findings(&self) -> u64 {
        self.matched_findings
    }

    /// The number of root-file exclusions for this entry, counted as
    /// policy/file pairs across a run. Overlapping policies count separately.
    pub const fn excluded_root_files(&self) -> u64 {
        self.excluded_root_files
    }

    pub const fn applied(&self) -> bool {
        self.applied
    }

    #[doc(hidden)]
    pub fn set_excluded_root_files(&mut self, excluded_root_files: u64) {
        self.excluded_root_files = excluded_root_files;
        self.applied = self.matched_findings > 0 || self.excluded_root_files > 0;
    }

    pub const fn result_omitted(&self) -> bool {
        self.result_omitted
    }

    #[doc(hidden)]
    pub fn mark_result_omitted(&mut self) {
        self.result_omitted = true;
    }

    /// Whether a finding-attached scope decision was produced by this entry.
    #[doc(hidden)]
    pub fn covers(&self, finding_scope: &PolicyFindingScope) -> bool {
        self.entry.path() == finding_scope.path() && self.entry.reason() == finding_scope.reason()
    }
}

#[doc(hidden)]
pub fn compare_scope_reviews(
    left: &PolicyScopeReview,
    right: &PolicyScopeReview,
) -> std::cmp::Ordering {
    crate::compare_scope_key(&left.entry, &right.entry)
}

impl crate::RetainedSize for PolicyScopeReview {
    fn retained_size(&self) -> usize {
        crate::retained_size_with_field_extra(self, &self.entry)
    }
}

/// The size of the index the run read: the source files the analyzed
/// workspace's selection holds, the declaration units the index stores for
/// them, and their reference-identifier entries (the distinct names each
/// file's reference lookup records, which each language chooses), summed
/// over files. Totals first, then one entry per storage language.
///
/// Counts only, attached under `--policy-timings` for hosts that size their
/// workers (#16268). The figures are content facts of the selected files, so a
/// warm, reused index and a cold build of the same tree report the same counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyIndexReview {
    files: u64,
    declarations: u64,
    references: u64,
    languages: Vec<PolicyIndexLanguage>,
}

/// One storage language's share of a [`PolicyIndexReview`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyIndexLanguage {
    language: String,
    files: u64,
    declarations: u64,
    references: u64,
}

impl PolicyIndexReview {
    pub fn new(languages: Vec<PolicyIndexLanguage>) -> Self {
        let sum = |count: fn(&PolicyIndexLanguage) -> u64| languages.iter().map(count).sum();
        Self {
            files: sum(|language| language.files),
            declarations: sum(|language| language.declarations),
            references: sum(|language| language.references),
            languages,
        }
    }
}

impl PolicyIndexLanguage {
    pub const fn new(language: String, files: u64, declarations: u64, references: u64) -> Self {
        Self {
            language,
            files,
            declarations,
            references,
        }
    }
}

impl crate::RetainedSize for PolicyIndexReview {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.languages.capacity() * size_of::<PolicyIndexLanguage>())
            .saturating_add(
                self.languages
                    .iter()
                    .map(|language| language.language.capacity())
                    .sum::<usize>(),
            )
    }
}

/// The optional top-level reviews a report attaches when the matching input
/// (a diff base, workspace pack configuration, or a baseline document) is
/// present. Each review is emitted only when its corresponding input is
/// present; otherwise the report omits these optional fields (#1880, #1868,
/// #1881, #2493).
///
/// Folding the three into one collection gives them a single retained-size
/// accounting site (the `RetainedSize` impl below) instead of a bespoke
/// helper and bespoke arithmetic per field spread across every builder fit
/// path (#1890). A fourth optional review joins by adding a field here, one
/// line to `retained_size`, one accessor, and one typed `set_*` method on
/// `PolicyReportBuilder` -- no other fit path changes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct PolicyOptionalReviews {
    diff: Option<PolicyDiffReview>,
    incremental: Option<PolicyIncrementalReview>,
    packs: Option<PolicyPackActivationReview>,
    baseline: Option<PolicyBaselineReview>,
    inline_suppressions: Option<PolicyInlineSuppressionReview>,
    index: Option<PolicyIndexReview>,
}

impl PolicyOptionalReviews {
    const fn diff(&self) -> Option<&PolicyDiffReview> {
        self.diff.as_ref()
    }

    const fn incremental(&self) -> Option<&PolicyIncrementalReview> {
        self.incremental.as_ref()
    }

    const fn packs(&self) -> Option<&PolicyPackActivationReview> {
        self.packs.as_ref()
    }

    const fn baseline(&self) -> Option<&PolicyBaselineReview> {
        self.baseline.as_ref()
    }

    const fn inline_suppressions(&self) -> Option<&PolicyInlineSuppressionReview> {
        self.inline_suppressions.as_ref()
    }

    const fn index(&self) -> Option<&PolicyIndexReview> {
        self.index.as_ref()
    }

    #[doc(hidden)]
    pub fn diff_slot(&mut self) -> &mut Option<PolicyDiffReview> {
        &mut self.diff
    }
    #[doc(hidden)]
    pub fn incremental_slot(&mut self) -> &mut Option<PolicyIncrementalReview> {
        &mut self.incremental
    }
    #[doc(hidden)]
    pub fn packs_slot(&mut self) -> &mut Option<PolicyPackActivationReview> {
        &mut self.packs
    }
    #[doc(hidden)]
    pub fn baseline_slot(&mut self) -> &mut Option<PolicyBaselineReview> {
        &mut self.baseline
    }
    #[doc(hidden)]
    pub fn inline_suppressions_slot(&mut self) -> &mut Option<PolicyInlineSuppressionReview> {
        &mut self.inline_suppressions
    }
    #[doc(hidden)]
    pub fn index_slot(&mut self) -> &mut Option<PolicyIndexReview> {
        &mut self.index
    }

    /// Count of the reviews that are present, for the additive field count
    /// in [`PolicyReportDocument`]'s manual `Serialize` impl.
    fn present_count(&self) -> usize {
        usize::from(self.diff.is_some())
            + usize::from(self.incremental.is_some())
            + usize::from(self.packs.is_some())
            + usize::from(self.baseline.is_some())
            + usize::from(self.inline_suppressions.is_some())
            + usize::from(self.index.is_some())
    }
}

impl crate::RetainedSize for PolicyOptionalReviews {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(crate::retained_extra(&self.diff))
            .saturating_add(crate::retained_extra(&self.incremental))
            .saturating_add(crate::retained_extra(&self.packs))
            .saturating_add(crate::retained_extra(&self.baseline))
            .saturating_add(crate::retained_extra(&self.inline_suppressions))
            .saturating_add(crate::retained_extra(&self.index))
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn default_test_evaluation_context() -> PolicyReportEvaluationContext {
    let options = crate::PolicyEvaluationOptions::new(
        crate::PolicyEvaluationDate::from_ymd(2026, 7, 27).expect("fixed test date is valid"),
    );
    PolicyReportEvaluationContext::new(
        options.evaluation_date(),
        options
            .suppressions()
            .source_states(crate::PolicySuppressionDocumentState::NotFound),
        options.scope(),
        crate::PolicyScopeDocumentState::NotFound,
    )
}

/// The sole canonical input to every policy-report renderer.
#[derive(Debug, Clone)]
pub struct PolicyReportDocument {
    schema_version: u32,
    evaluation: PolicyReportEvaluationContext,
    execution: PolicyExecutionMetadata,
    rules: Vec<PolicyRuleDescriptor>,
    runs: Vec<PolicyRun>,
    suppressions: Vec<PolicySuppressionReview>,
    scope: Vec<PolicyScopeReview>,
    reviews: PolicyOptionalReviews,
    diagnostics: Vec<PolicyReportDiagnostic>,
    diagnostics_truncated: bool,
    omitted_diagnostics_lower_bound: u64,
    worst_omitted_diagnostic_severity: Option<PolicyDiagnosticSeverity>,
}

impl PolicyReportDocument {
    // #11266: optional evaluation_location separates evidence from suppression coverage.
    // #11466: allocated version 17 adds optional typed return-value paths above master 13.
    // #10985: subject bounds and explicit root/evaluation diagnostic scope.
    // #11266 introduced optional evaluation_location in version 8.
    // #10984 adds required related-location omission knowledge in version 12.
    // #11267: carry source omission count exactness through findings and report projections.
    // #11420 introduced version 9; typed pointer evidence uses master + 1.
    // #10941: version 13 adds the report diagnostic codes
    // builtin-policy-pack-rejected, builtin-policy-rejected,
    // identifier-typos-incomplete and pack-catalogs-incomplete.
    // #11534: typed internal_error diagnostics for a policy whose store read failed; 15 as the
    // coordinator assigned (master 13 after #10941; 14 and 16 are held by #11615 and #11658).
    // #11466: allocated version 17 adds optional projected return-value source paths.
    // #11949: allocated version 18 adds the environment_bounded_work_limit diagnostic code.
    // #11321: effective grants, census, budget refusals and typed diagnostic_causes.
    // #12105: master schema 20.
    // #11532: FINAL 21, assigned above master b56a4fbf3a schema 20.
    // #12111: schema 22 adds typed retention omission dimensions and removes the batch finding cap.
    // #12936: refusal omissions exclude native non-UTF-8 sites, declared by a flag.
    // #11997 assigned schema 24 above #13037's 23. The endpoint-role
    // inconclusive/unresolved reporting in this batch is the next change, so
    // it keeps schema 25, strictly above every landed version.
    // #13095 Slice 2: additive runs[].scope.kind = "selected-roots" (seed_files)
    // and typed resident-fallback attribution on workspace scope. Coordinator
    // assigns the final number on the final base before integration.
    // #16330: schema 27 adds the stale_workspace_membership incomplete reason (provisional; finalized above master at Ready).
    // #17160: schema 28 adds runs[].completion.gap_sites on inconclusive runs.
    // #17698: schema 29 adds the policy_declared certainty reason.
    // #17675: schema 30 adds the stdlib-models-unavailable report diagnostic code.
    // #17992: directive result domains and typed directive provenance.
    // scripts/policy_oracle_report.py EXPECTED_REPORT_SCHEMA_VERSION must match.
    // #18519: schema 33 adds optional diagnostic_causes[].origins / origins_truncated.
    // #16266: schema 34 adds the execution-memory budget reason and diagnostic.
    pub const SCHEMA_VERSION: u32 = 35;

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn try_new(
        rules: Vec<PolicyRuleDescriptor>,
        runs: Vec<PolicyRun>,
        diagnostics: Vec<PolicyReportDiagnostic>,
        diagnostics_truncated: bool,
        omitted_diagnostics_lower_bound: u64,
        worst_omitted_diagnostic_severity: Option<PolicyDiagnosticSeverity>,
    ) -> Result<Self, PolicyReportDocumentError> {
        Self::try_new_with_suppression_audit(
            default_test_evaluation_context(),
            rules,
            runs,
            Vec::new(),
            diagnostics,
            diagnostics_truncated,
            omitted_diagnostics_lower_bound,
            worst_omitted_diagnostic_severity,
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn try_new_with_suppression_audit(
        evaluation: PolicyReportEvaluationContext,
        rules: Vec<PolicyRuleDescriptor>,
        runs: Vec<PolicyRun>,
        suppressions: Vec<PolicySuppressionReview>,
        diagnostics: Vec<PolicyReportDiagnostic>,
        diagnostics_truncated: bool,
        omitted_diagnostics_lower_bound: u64,
        worst_omitted_diagnostic_severity: Option<PolicyDiagnosticSeverity>,
    ) -> Result<Self, PolicyReportDocumentError> {
        Self::try_new_with_execution(
            evaluation,
            PolicyExecutionMetadata::default(),
            rules,
            runs,
            suppressions,
            Vec::new(),
            PolicyOptionalReviews::default(),
            diagnostics,
            diagnostics_truncated,
            omitted_diagnostics_lower_bound,
            worst_omitted_diagnostic_severity,
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn try_new_with_execution(
        mut evaluation: PolicyReportEvaluationContext,
        execution: PolicyExecutionMetadata,
        mut rules: Vec<PolicyRuleDescriptor>,
        mut runs: Vec<PolicyRun>,
        mut suppressions: Vec<PolicySuppressionReview>,
        mut scope: Vec<PolicyScopeReview>,
        reviews: PolicyOptionalReviews,
        mut diagnostics: Vec<PolicyReportDiagnostic>,
        diagnostics_truncated: bool,
        omitted_diagnostics_lower_bound: u64,
        worst_omitted_diagnostic_severity: Option<PolicyDiagnosticSeverity>,
    ) -> Result<Self, PolicyReportDocumentError> {
        if diagnostics_truncated != (omitted_diagnostics_lower_bound > 0)
            || diagnostics_truncated != worst_omitted_diagnostic_severity.is_some()
        {
            return Err(PolicyReportDocumentError::InconsistentDiagnosticTruncation);
        }

        if execution.termination() == Some(PolicyExecutionTermination::DeadlineExceeded) {
            evaluation.record_batch_deadline_refusal();
        }
        for dimension in runs.iter().flat_map(PolicyRun::budget_refusals) {
            match dimension.as_str() {
                "batch/retained_report_bytes" => evaluation.record_batch_report_byte_refusal(),
                "time/batch_deadline_ms" => evaluation.record_batch_deadline_refusal(),
                _ => {}
            }
        }
        rules.sort_by(compare_rule_descriptors);
        runs.sort_by(compare_policy_runs);
        suppressions.sort_by(compare_suppression_reviews);
        scope.sort_by(compare_scope_reviews);
        diagnostics.sort_by(compare_report_diagnostics);
        crate::tighten_vec(&mut rules);
        crate::tighten_vec(&mut runs);
        crate::tighten_vec(&mut suppressions);
        crate::tighten_vec(&mut scope);
        crate::tighten_vec(&mut diagnostics);
        validate_rule_run_joins(&rules, &runs)?;
        validate_suppression_joins(&runs, &suppressions)?;
        validate_scope_joins(&runs, &scope)?;
        validate_diff_joins(&runs, reviews.diff())?;
        validate_baseline_joins(&runs, reviews.baseline())?;

        Ok(Self {
            schema_version: Self::SCHEMA_VERSION,
            evaluation,
            execution,
            rules,
            runs,
            suppressions,
            scope,
            reviews,
            diagnostics,
            diagnostics_truncated,
            omitted_diagnostics_lower_bound,
            worst_omitted_diagnostic_severity,
        })
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn set_schema_version_for_test(&mut self, schema_version: u32) {
        self.schema_version = schema_version;
    }

    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    pub const fn evaluation(&self) -> &PolicyReportEvaluationContext {
        &self.evaluation
    }

    pub const fn execution(&self) -> &PolicyExecutionMetadata {
        &self.execution
    }

    #[doc(hidden)]
    pub fn replace_execution(&mut self, execution: PolicyExecutionMetadata) {
        if execution.termination() == Some(PolicyExecutionTermination::DeadlineExceeded) {
            self.evaluation.record_batch_deadline_refusal();
        }
        self.execution = execution;
    }

    pub fn rules(&self) -> &[PolicyRuleDescriptor] {
        &self.rules
    }

    pub fn runs(&self) -> &[PolicyRun] {
        &self.runs
    }

    pub fn suppressions(&self) -> &[PolicySuppressionReview] {
        &self.suppressions
    }

    pub fn scope(&self) -> &[PolicyScopeReview] {
        &self.scope
    }

    pub const fn diff(&self) -> Option<&PolicyDiffReview> {
        self.reviews.diff()
    }

    /// What this run reused instead of recomputing, when it could reuse
    /// anything at all.
    ///
    /// Additive, like the other reviews: a run without a diff base or with
    /// `--no-incremental` omits this optional field. Nothing here is a
    /// statement about the workspace -- it is a measurement of the run,
    /// which is why it is not a diagnostic, not a work metric, and not part of
    /// what two runs of the same workspace must agree on.
    pub const fn incremental(&self) -> Option<&PolicyIncrementalReview> {
        self.reviews.incremental()
    }

    pub const fn packs(&self) -> Option<&PolicyPackActivationReview> {
        self.reviews.packs()
    }

    /// The audit of inline comment directives, present when a file with a
    /// finding held at least one directive.
    pub const fn inline_suppressions(&self) -> Option<&PolicyInlineSuppressionReview> {
        self.reviews.inline_suppressions()
    }

    pub const fn baseline(&self) -> Option<&PolicyBaselineReview> {
        self.reviews.baseline()
    }

    /// The size of the index the run read, present under `--policy-timings`.
    pub const fn index(&self) -> Option<&PolicyIndexReview> {
        self.reviews.index()
    }

    pub fn diagnostics(&self) -> &[PolicyReportDiagnostic] {
        &self.diagnostics
    }

    pub const fn diagnostics_truncated(&self) -> bool {
        self.diagnostics_truncated
    }

    pub const fn omitted_diagnostics_lower_bound(&self) -> u64 {
        self.omitted_diagnostics_lower_bound
    }

    pub const fn worst_omitted_diagnostic_severity(&self) -> Option<PolicyDiagnosticSeverity> {
        self.worst_omitted_diagnostic_severity
    }
}

impl Serialize for PolicyReportDocument {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        // Optional review fields are serialized only when present.
        let field_count = 11 + self.reviews.present_count();
        let mut state = serializer.serialize_struct("PolicyReportDocument", field_count)?;
        state.serialize_field("schema_version", &self.schema_version)?;
        state.serialize_field("evaluation", &self.evaluation)?;
        state.serialize_field("execution", &self.execution)?;
        state.serialize_field("rules", &self.rules)?;
        state.serialize_field("runs", &self.runs)?;
        state.serialize_field("suppressions", &self.suppressions)?;
        state.serialize_field("scope", &self.scope)?;
        if let Some(diff) = self.reviews.diff() {
            state.serialize_field("diff", diff)?;
        }
        if let Some(incremental) = self.reviews.incremental() {
            state.serialize_field("incremental", incremental)?;
        }
        if let Some(packs) = self.reviews.packs() {
            state.serialize_field("packs", packs)?;
        }
        if let Some(baseline) = self.reviews.baseline() {
            state.serialize_field("baseline", baseline)?;
        }
        if let Some(inline_suppressions) = self.reviews.inline_suppressions() {
            state.serialize_field("inline_suppressions", inline_suppressions)?;
        }
        if let Some(index) = self.reviews.index() {
            state.serialize_field("index", index)?;
        }
        state.serialize_field("diagnostics", &self.diagnostics)?;
        state.serialize_field("diagnostics_truncated", &self.diagnostics_truncated)?;
        state.serialize_field(
            "omitted_diagnostics_lower_bound",
            &self.omitted_diagnostics_lower_bound,
        )?;
        state.serialize_field(
            "worst_omitted_diagnostic_severity",
            &self.worst_omitted_diagnostic_severity,
        )?;
        state.end()
    }
}

impl crate::RetainedSize for PolicyReportDocument {
    fn retained_size(&self) -> usize {
        crate::retained_size_with_extras(
            self,
            [
                crate::retained_extra(&self.evaluation),
                crate::retained_extra(&self.execution),
                crate::retained_extra(&self.rules),
                crate::retained_extra(&self.runs),
                crate::retained_extra(&self.suppressions),
                crate::retained_extra(&self.scope),
                crate::retained_extra(&self.reviews),
                crate::retained_extra(&self.diagnostics),
            ],
        )
    }
}

#[doc(hidden)]
pub fn compare_rule_descriptors(
    left: &PolicyRuleDescriptor,
    right: &PolicyRuleDescriptor,
) -> std::cmp::Ordering {
    compare_policy_identity(
        left.policy_id(),
        left.policy_hash(),
        right.policy_id(),
        right.policy_hash(),
    )
}

#[doc(hidden)]
pub fn compare_policy_runs(left: &PolicyRun, right: &PolicyRun) -> std::cmp::Ordering {
    compare_policy_identity(
        left.policy_id(),
        left.policy_hash(),
        right.policy_id(),
        right.policy_hash(),
    )
}

fn compare_policy_identity(
    left_policy_id: &PolicyId,
    left_policy_hash: PolicySemanticHash,
    right_policy_id: &PolicyId,
    right_policy_hash: PolicySemanticHash,
) -> std::cmp::Ordering {
    (left_policy_id.as_str(), left_policy_hash).cmp(&(right_policy_id.as_str(), right_policy_hash))
}

#[doc(hidden)]
pub fn compare_suppression_reviews(
    left: &PolicySuppressionReview,
    right: &PolicySuppressionReview,
) -> std::cmp::Ordering {
    crate::compare_suppression_identity(
        left.policy_id(),
        left.finding_id(),
        right.policy_id(),
        right.finding_id(),
    )
}

#[doc(hidden)]
pub fn compare_report_diagnostics(
    left: &PolicyReportDiagnostic,
    right: &PolicyReportDiagnostic,
) -> std::cmp::Ordering {
    (
        left.code(),
        left.severity(),
        left.source(),
        left.byte_range(),
        left.message(),
    )
        .cmp(&(
            right.code(),
            right.severity(),
            right.source(),
            right.byte_range(),
            right.message(),
        ))
        .then_with(|| compare_related_diagnostics(left.related(), right.related()))
}

fn compare_related_diagnostics(
    left: &[PolicySourceRelatedDiagnostic],
    right: &[PolicySourceRelatedDiagnostic],
) -> std::cmp::Ordering {
    for (left, right) in left.iter().zip(right) {
        let ordering = (
            left.source.as_str(),
            left.range.start,
            left.range.end,
            left.message.as_str(),
        )
            .cmp(&(
                right.source.as_str(),
                right.range.start,
                right.range.end,
                right.message.as_str(),
            ));
        if !ordering.is_eq() {
            return ordering;
        }
    }
    left.len().cmp(&right.len())
}

fn validate_rule_run_joins(
    rules: &[PolicyRuleDescriptor],
    runs: &[PolicyRun],
) -> Result<(), PolicyReportDocumentError> {
    for run in runs {
        run.validate_subjects()
            .map_err(PolicyReportDocumentError::InvalidSubjectVerdicts)?;
    }
    for pair in rules.windows(2) {
        if pair[0].policy_id() == pair[1].policy_id()
            && pair[0].policy_hash() != pair[1].policy_hash()
        {
            return Err(PolicyReportDocumentError::DuplicatePolicyId {
                policy_id: pair[0].policy_id().clone(),
            });
        }
        if compare_rule_descriptors(&pair[0], &pair[1]).is_eq() {
            return Err(PolicyReportDocumentError::AmbiguousRuleJoin {
                policy_id: pair[0].policy_id().clone(),
                policy_hash: pair[0].policy_hash(),
            });
        }
    }
    for pair in runs.windows(2) {
        if pair[0].policy_id() == pair[1].policy_id()
            && pair[0].policy_hash() != pair[1].policy_hash()
        {
            return Err(PolicyReportDocumentError::DuplicatePolicyId {
                policy_id: pair[0].policy_id().clone(),
            });
        }
        if compare_policy_runs(&pair[0], &pair[1]).is_eq() {
            return Err(PolicyReportDocumentError::AmbiguousRunJoin {
                policy_id: pair[0].policy_id().clone(),
                policy_hash: pair[0].policy_hash(),
            });
        }
    }
    let mut rule_index = 0;
    let mut run_index = 0;
    while rule_index < rules.len() || run_index < runs.len() {
        match (rules.get(rule_index), runs.get(run_index)) {
            (Some(rule), Some(run)) => match (rule.policy_id().as_str(), rule.policy_hash())
                .cmp(&(run.policy_id().as_str(), run.policy_hash()))
            {
                std::cmp::Ordering::Less => {
                    return Err(PolicyReportDocumentError::MissingRun {
                        policy_id: rule.policy_id().clone(),
                        policy_hash: rule.policy_hash(),
                    });
                }
                std::cmp::Ordering::Greater => {
                    return Err(PolicyReportDocumentError::MissingRule {
                        policy_id: run.policy_id().clone(),
                        policy_hash: run.policy_hash(),
                    });
                }
                std::cmp::Ordering::Equal => {
                    if rule.analysis_type() != run.analysis_type() {
                        return Err(PolicyReportDocumentError::AnalysisTypeMismatch {
                            policy_id: rule.policy_id().clone(),
                            policy_hash: rule.policy_hash(),
                            rule_analysis_type: rule.analysis_type(),
                            run_analysis_type: run.analysis_type(),
                        });
                    }
                    rule_index += 1;
                    run_index += 1;
                }
            },
            (Some(rule), None) => {
                return Err(PolicyReportDocumentError::MissingRun {
                    policy_id: rule.policy_id().clone(),
                    policy_hash: rule.policy_hash(),
                });
            }
            (None, Some(run)) => {
                return Err(PolicyReportDocumentError::MissingRule {
                    policy_id: run.policy_id().clone(),
                    policy_hash: run.policy_hash(),
                });
            }
            (None, None) => break,
        }
    }
    Ok(())
}

fn validate_suppression_joins(
    runs: &[PolicyRun],
    suppressions: &[PolicySuppressionReview],
) -> Result<(), PolicyReportDocumentError> {
    for pair in suppressions.windows(2) {
        if compare_suppression_reviews(&pair[0], &pair[1]).is_eq() {
            return Err(PolicyReportDocumentError::DuplicateSuppressionReview {
                policy_id: pair[0].policy_id().clone(),
                finding_id: pair[0].finding_id(),
            });
        }
    }

    for review in suppressions {
        if review.applied() && !review.result_omitted() {
            let retained = runs
                .iter()
                .filter(|run| run.policy_id() == review.policy_id())
                .flat_map(PolicyRun::findings)
                .any(|finding| {
                    finding.id() == review.finding_id() && finding.suppression().is_some()
                });
            if !retained {
                return Err(PolicyReportDocumentError::MissingSuppressedFinding {
                    policy_id: review.policy_id().clone(),
                    finding_id: review.finding_id(),
                });
            }
        }
    }

    for run in runs {
        let has_omission = run.work().omitted_findings_lower_bound() > 0;
        for finding in run.findings() {
            if finding.suppression().is_some()
                && !suppressions.iter().any(|review| {
                    review.policy_id() == finding.policy_id()
                        && review.finding_id() == finding.id()
                        && review.applied()
                        && (!review.result_omitted() || has_omission)
                })
            {
                return Err(PolicyReportDocumentError::SuppressedFindingWithoutReview {
                    policy_id: finding.policy_id().clone(),
                    finding_id: finding.id(),
                });
            }
        }
    }
    Ok(())
}

/// A finding carries a diff decision exactly when its policy has qualified
/// base evidence. Partial reviews can therefore classify trustworthy policy
/// rows without inventing decisions for unqualified policies.
fn validate_diff_joins(
    runs: &[PolicyRun],
    diff: Option<&PolicyDiffReview>,
) -> Result<(), PolicyReportDocumentError> {
    for finding in runs.iter().flat_map(PolicyRun::findings) {
        let qualified = diff.is_some_and(|review| review.policy_is_qualified(finding.policy_id()));
        match (qualified, finding.diff()) {
            (true, None) => {
                return Err(PolicyReportDocumentError::MissingDiffFindingDecision {
                    policy_id: finding.policy_id().clone(),
                    finding_id: finding.id(),
                });
            }
            (false, Some(_)) => {
                return Err(PolicyReportDocumentError::DiffFindingWithoutReview {
                    policy_id: finding.policy_id().clone(),
                    finding_id: finding.id(),
                });
            }
            (true, Some(_)) | (false, None) => {}
        }
    }
    Ok(())
}

/// A baseline review and per-finding baseline decisions exist exactly
/// together: without the review no finding carries a decision, and with it the
/// retained decision count equals the applied entries minus omitted results.
fn validate_baseline_joins(
    runs: &[PolicyRun],
    baseline: Option<&PolicyBaselineReview>,
) -> Result<(), PolicyReportDocumentError> {
    let mut attached = 0_u64;
    for finding in runs.iter().flat_map(PolicyRun::findings) {
        if finding.baseline().is_none() {
            continue;
        }
        if baseline.is_none() {
            return Err(PolicyReportDocumentError::BaselineFindingWithoutReview {
                policy_id: finding.policy_id().clone(),
                finding_id: finding.id(),
            });
        }
        attached = attached.saturating_add(1);
    }
    if let Some(review) = baseline
        && attached
            != review
                .applied_count()
                .saturating_sub(review.result_omitted_count())
    {
        return Err(PolicyReportDocumentError::BaselineAppliedJoinMismatch {
            attached,
            applied_count: review.applied_count(),
            result_omitted_count: review.result_omitted_count(),
        });
    }
    Ok(())
}

fn validate_scope_joins(
    runs: &[PolicyRun],
    scope: &[PolicyScopeReview],
) -> Result<(), PolicyReportDocumentError> {
    for finding in runs.iter().flat_map(PolicyRun::findings) {
        if let Some(finding_scope) = finding.scope() {
            let covered = scope
                .iter()
                .any(|review| review.applied() && review.covers(finding_scope));
            if !covered {
                return Err(PolicyReportDocumentError::ScopedFindingWithoutReview {
                    policy_id: finding.policy_id().clone(),
                    finding_id: finding.id(),
                });
            }
        }
    }
    Ok(())
}
