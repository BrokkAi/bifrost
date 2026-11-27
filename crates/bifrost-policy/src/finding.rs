//! Stable policy evaluation and canonical match-evidence report types.
//!
//! This module deliberately contains no query-to-finding conversion.  The
//! evaluator must combine a loaded policy, detailed analyzer evidence, and a
//! budget before constructing these diagnostic/report values.

use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonAncestryBasis;
use brokk_bifrost_flow::model_attribution::BoundedContributors;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::mem::size_of;

use serde::de;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use brokk_bifrost_rql::query::{CapabilityEvaluation, QueryInputDomain, UnsupportedReason};
use brokk_bifrost_rql::structural::search::UnitRowReferenceFacets;
use brokk_bifrost_rql::structural::{CodeQueryCompletion, CodeQueryDiagnosticCode};

use super::baseline::PolicyFindingBaseline;
use super::budget::PolicyBudget;
use super::classification::{
    ClassificationProvenance, FindingClassification, OrganizationalRiskAssessment,
};
use super::cvss::{CvssAssessmentSet, VulnerabilityIdentity};
use super::definition::{
    FindingSeverity, PolicyAnalysisType, PolicyId, UnknownVerdict, is_valid_namespaced_identifier,
};
use super::finding_identity::{
    AnalysisSubjectRef, EvidenceRef, FindingIdentityStability, MatchFindingAnchor,
    MatchResultDomain, PolicyFindingId, StableSemanticIdentity, WitnessId,
};
use super::future_evidence::{FlowFindingEvidence, TaintFindingEvidence, TypestateFindingEvidence};
use super::identity::PolicySemanticHash;
use super::resolved::ResolvedEndpointIdentity;
use super::retained::{
    RetainedSize, ensure_truncation_consistency, retained_extra, retained_size_with_extra,
    retained_size_with_extras,
};
use super::scope::PolicyFindingScope;
use super::suppression::PolicyFindingSuppression;
use crate::is_false;

pub(crate) const MAX_REPORT_PROSE_BYTES: usize =
    brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES;
const MAX_REPORT_IDENTIFIER_BYTES: usize = 128;
const MAX_TYPED_REASONS: usize = 256;

fn normalized_report_identifier(value: impl Into<String>) -> Result<String, ReportValueError> {
    let mut value = value.into();
    validate_report_identifier(&value)?;
    tighten_string(&mut value);
    Ok(value)
}

#[cfg(test)]
#[path = "finding/identifier_contract_tests.rs"]
mod identifier_contract_tests;

fn has_canonical_typed_reasons<T: Ord>(reasons: &[T]) -> bool {
    !reasons.is_empty()
        && reasons.len() <= MAX_TYPED_REASONS
        && reasons.windows(2).all(|pair| pair[0] < pair[1])
}
const MAX_QUERY_PROVENANCE: usize = 16;
const MAX_QUERY_BRANCH_DEPTH: usize = 128;
const MAX_QUERY_PROVENANCE_STEPS: usize = 1_024;
const MAX_RELATED_LOCATIONS: usize = 64;
const MAX_EVIDENCE_REFS: usize = 256;
const MAX_EVIDENCE_BYTES: u64 = 64 * 1024;
const MAX_WITNESS_STEPS: usize = 1_024;
const MAX_WITNESS_BYTES: u64 = 1024 * 1024;
const MAX_WORK_METRICS: usize = 256;
const MAX_CAPABILITIES: usize = 64;
/// The most files an inconclusive verdict names. A run that could not
/// conclude more files than this still says so through `truncated`, and a
/// reader then treats the verdict as concerning the whole run.
const MAX_INCONCLUSIVE_FILES: usize = 256;
/// The byte cap on one obligation's rendered group key. Group keys are row
/// scalars an author chose, so their combined text is unbounded in principle
/// while every other obligation field is a validated identifier.
const MAX_OBLIGATION_GROUP_KEY_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PolicyRunCompletion {
    Complete,
    ProvenSubset {
        codes: Vec<CodeQueryDiagnosticCode>,
    },
    /// The run is precise and terminating, but its precision rests on
    /// authored-complete external procedure summaries rather than on code
    /// Bifrost analyzed (#1916). It ranks below `Complete`, which stays reserved
    /// for a result proven exhaustively from analyzed code, and above
    /// `Inconclusive`. A summary-backed conclusion never launders authored trust
    /// into `Complete`.
    ProvenBySummary,
    Inconclusive {
        reasons: Vec<PolicyIncompleteReason>,
        /// Which files the blocked verdict concerns (#5433).
        scope: InconclusiveScope,
    },
    /// The selected policy could not run because its required workspace
    /// capability was unavailable. An implicit catalog selection does not
    /// affect the batch exit status; an explicit policy ID request does.
    NotRun {
        unavailable_capabilities: Vec<UnavailablePolicyCapability>,
        selected_by: PolicySelectionProvenance,
    },
    Unsupported {
        capability: PolicyCapability,
    },
    Failed {
        reasons: Vec<PolicyFailureReason>,
    },
}

impl PolicyRunCompletion {
    pub(crate) const fn label(&self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::ProvenSubset { .. } => "proven_subset",
            Self::ProvenBySummary => "proven_by_summary",
            Self::Inconclusive { .. } => "inconclusive",
            Self::NotRun { .. } => "not_run",
            Self::Unsupported { .. } => "unsupported",
            Self::Failed { .. } => "failed",
        }
    }

    /// Map the canonical query-domain support decision without re-evaluating
    /// it or laundering unavailable coverage into a clean policy run.
    pub fn from_query_capability_evaluation(evaluation: &CapabilityEvaluation) -> Self {
        match evaluation {
            CapabilityEvaluation::Supported { .. } => Self::Complete,
            CapabilityEvaluation::Unsupported { evidence, reason } => Self::Unsupported {
                capability: PolicyCapability::QueryDomain {
                    domain: match evidence.selected_input() {
                        QueryInputDomain::Single(domain) => domain.kind().label().to_owned(),
                        QueryInputDomain::CrossDomain { .. } => "cross_domain".to_owned(),
                    },
                    capability: evidence.capability().map(|value| value.as_str().to_owned()),
                    reason: match reason {
                        UnsupportedReason::CapabilityUnavailable => "capability_unavailable",
                        UnsupportedReason::ProviderUnavailable => "provider_unavailable",
                        UnsupportedReason::PackUnavailable => "pack_unavailable",
                        UnsupportedReason::CrossDomainOperatorUnavailable => {
                            "cross_domain_operator_unavailable"
                        }
                    }
                    .to_owned(),
                },
            },
            CapabilityEvaluation::Incomplete { .. } => {
                Self::inconclusive(vec![PolicyIncompleteReason::CapabilityIncomplete])
                    .expect("one typed incomplete reason is canonical")
            }
            CapabilityEvaluation::Invalid { .. } => {
                Self::failed(vec![PolicyFailureReason::InvalidExecutionPlan])
                    .expect("one typed failure reason is canonical")
            }
        }
    }

    /// An inconclusive completion whose causes are not tied to files, so its
    /// verdict concerns the whole run.
    pub fn inconclusive(
        reasons: Vec<PolicyIncompleteReason>,
    ) -> Result<Self, CompletionReasonError> {
        Self::inconclusive_in(reasons, InconclusiveScope::Run)
    }

    /// An inconclusive completion whose every cause lies in `scope`.
    pub(crate) fn inconclusive_in(
        mut reasons: Vec<PolicyIncompleteReason>,
        scope: InconclusiveScope,
    ) -> Result<Self, CompletionReasonError> {
        normalize_nonempty(&mut reasons)?;
        Ok(Self::Inconclusive { reasons, scope })
    }

    /// Which files an inconclusive verdict concerns. `None` for every other
    /// completion.
    pub const fn inconclusive_scope(&self) -> Option<&InconclusiveScope> {
        match self {
            Self::Inconclusive { scope, .. } => Some(scope),
            _ => None,
        }
    }

    /// Whether the caller's deadline for this one policy stopped it, so the
    /// run is a timeout rather than Bifrost's own inconclusive verdict.
    pub fn stopped_by_rule_deadline(&self) -> bool {
        matches!(
            self,
            Self::Inconclusive { reasons, .. }
                if reasons.contains(&PolicyIncompleteReason::RuleDeadlineExceeded)
        )
    }

    /// Add one incomplete reason that is not tied to files.
    ///
    /// A reliable completion becomes inconclusive for the whole run, and an
    /// inconclusive one keeps its reasons and widens its scope to the whole
    /// run. A run that failed, was unsupported or did not run published no
    /// verdict to block and is left as it is; the return value says whether
    /// the reason was recorded.
    pub(crate) fn mark_inconclusive(&mut self, reason: PolicyIncompleteReason) -> bool {
        match self {
            Self::Complete | Self::ProvenSubset { .. } | Self::ProvenBySummary => {
                *self = Self::inconclusive(vec![reason])
                    .expect("one typed incomplete reason is canonical");
                true
            }
            Self::Inconclusive { reasons, scope } => {
                reasons.push(reason);
                normalize_nonempty(reasons).expect("one more typed reason stays canonical");
                *scope = InconclusiveScope::Run;
                true
            }
            Self::NotRun { .. } | Self::Unsupported { .. } | Self::Failed { .. } => false,
        }
    }

    pub fn failed(mut reasons: Vec<PolicyFailureReason>) -> Result<Self, CompletionReasonError> {
        normalize_nonempty(&mut reasons)?;
        Ok(Self::Failed { reasons })
    }

    pub fn proven_subset(
        mut codes: Vec<CodeQueryDiagnosticCode>,
    ) -> Result<Self, CompletionReasonError> {
        normalize_nonempty(&mut codes)?;
        Ok(Self::ProvenSubset { codes })
    }

    pub const fn is_complete(&self) -> bool {
        matches!(self, Self::Complete)
    }

    /// Whether this run is reliable enough for the policy batch exit status.
    pub const fn is_reliable(&self) -> bool {
        matches!(
            self,
            Self::Complete | Self::ProvenSubset { .. } | Self::ProvenBySummary
        ) || matches!(
            self,
            Self::NotRun {
                selected_by: PolicySelectionProvenance::PackCategoryOrDefault,
                ..
            }
        )
    }

    /// Whether a negative result proves that all applicable matches were found
    /// from analyzed code. Only `Complete` qualifies: a summary-backed run
    /// proves absence only under authored trust, which this predicate never
    /// grants.
    pub const fn is_exhaustive(&self) -> bool {
        matches!(self, Self::Complete)
    }

    /// Whether a run with no findings may still exit clean rather than
    /// unreliable. Exhaustive analysis qualifies; so does a run closed entirely
    /// by authored-complete external summaries, because the `require-model`
    /// contract trusts those models. A proven subset does not: it never searched
    /// the whole program.
    pub const fn permits_clean_negative(&self) -> bool {
        matches!(self, Self::Complete | Self::ProvenBySummary)
            || matches!(
                self,
                Self::NotRun {
                    selected_by: PolicySelectionProvenance::PackCategoryOrDefault,
                    ..
                }
            )
    }

    fn validate(&self) -> Result<(), CompletionReasonError> {
        match self {
            Self::Complete | Self::ProvenBySummary => Ok(()),
            Self::ProvenSubset { codes } => {
                let mut normalized = codes.clone();
                normalize_nonempty(&mut normalized)?;
                if &normalized != codes {
                    return Err(CompletionReasonError::NonCanonical);
                }
                Ok(())
            }
            Self::Inconclusive { reasons, scope } => {
                let mut normalized = reasons.clone();
                normalize_nonempty(&mut normalized)?;
                if &normalized != reasons {
                    return Err(CompletionReasonError::NonCanonical);
                }
                scope.validate()
            }
            Self::NotRun {
                unavailable_capabilities,
                ..
            } => {
                if unavailable_capabilities.is_empty() {
                    return Err(CompletionReasonError::Empty);
                }
                if unavailable_capabilities.len() > MAX_CAPABILITIES {
                    return Err(CompletionReasonError::TooMany {
                        max_items: MAX_CAPABILITIES,
                    });
                }
                let mut normalized = unavailable_capabilities.clone();
                normalized.sort();
                normalized.dedup();
                if &normalized != unavailable_capabilities {
                    return Err(CompletionReasonError::NonCanonical);
                }
                Ok(())
            }
            Self::Unsupported { capability } => capability.validate().map_err(Into::into),
            Self::Failed { reasons } => {
                let mut normalized = reasons.clone();
                normalize_nonempty(&mut normalized)?;
                if &normalized != reasons {
                    return Err(CompletionReasonError::NonCanonical);
                }
                Ok(())
            }
        }
    }
}

/// Which files an inconclusive verdict concerns (#5433).
///
/// `Files` is a promise: every finding the run could have missed lies in one
/// of the listed files, so its verdict on any other file is as reliable as a
/// complete run's. A cause that cannot keep that promise makes the scope
/// `Run`. So does every constructor that is not told otherwise, which keeps a
/// new inconclusive cause fail-closed until someone attributes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InconclusiveScope {
    /// The verdict concerns the run as a whole and names no file.
    Run,
    /// The verdict concerns only these files.
    Files {
        /// Workspace-relative paths, sorted and distinct, as a finding's
        /// `primary.path` spells them.
        files: Vec<String>,
        /// Whether the bound left files out. A truncated list does not keep
        /// the promise, so a reader treats it as `Run`.
        truncated: bool,
    },
}

impl InconclusiveScope {
    /// The scope of causes that lie in `files`. No file at all is not a
    /// promise about any file, so it is the whole run.
    pub(crate) fn of_files<'a>(files: impl IntoIterator<Item = &'a WorkspaceRelativePath>) -> Self {
        let mut files = files
            .into_iter()
            .map(|path| path.as_str().to_owned())
            .collect::<Vec<_>>();
        if files.is_empty() {
            return Self::Run;
        }
        files.sort();
        files.dedup();
        let truncated = files.len() > MAX_INCONCLUSIVE_FILES;
        files.truncate(MAX_INCONCLUSIVE_FILES);
        tighten_vec(&mut files);
        Self::Files { files, truncated }
    }

    /// The scope of a verdict blocked by the causes of both scopes.
    pub(crate) fn union(self, other: Self) -> Self {
        match (self, other) {
            (
                Self::Files {
                    mut files,
                    truncated,
                },
                Self::Files {
                    files: other_files,
                    truncated: other_truncated,
                },
            ) => {
                files.extend(other_files);
                files.sort();
                files.dedup();
                let truncated =
                    truncated || other_truncated || files.len() > MAX_INCONCLUSIVE_FILES;
                files.truncate(MAX_INCONCLUSIVE_FILES);
                tighten_vec(&mut files);
                Self::Files { files, truncated }
            }
            _ => Self::Run,
        }
    }

    fn validate(&self) -> Result<(), CompletionReasonError> {
        let Self::Files { files, .. } = self else {
            return Ok(());
        };
        if files.is_empty() {
            return Err(CompletionReasonError::Empty);
        }
        if files.len() > MAX_INCONCLUSIVE_FILES {
            return Err(CompletionReasonError::TooMany {
                max_items: MAX_INCONCLUSIVE_FILES,
            });
        }
        if files.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(CompletionReasonError::NonCanonical);
        }
        Ok(())
    }
}

impl RetainedSize for InconclusiveScope {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::Run => 0,
            Self::Files { files, .. } => retained_extra(files),
        })
    }
}

/// How one selected policy entered the batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySelectionProvenance {
    ExplicitPolicyId,
    PackCategoryOrDefault,
}

/// A required capability that prevented a policy from running.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UnavailablePolicyCapability {
    pub label: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PolicyCapability {
    TaintEvaluation,
    TypestateEvaluation,
    QueryFeature {
        language: String,
        feature: String,
    },
    QueryDomain {
        domain: String,
        capability: Option<String>,
        reason: String,
    },
}

impl PolicyCapability {
    pub fn query_feature(
        language: impl Into<String>,
        feature: impl Into<String>,
    ) -> Result<Self, ReportValueError> {
        let mut language = language.into();
        let mut feature = feature.into();
        validate_report_identifier(&language)?;
        validate_report_identifier(&feature)?;
        tighten_string(&mut language);
        tighten_string(&mut feature);
        Ok(Self::QueryFeature { language, feature })
    }

    pub(crate) fn validate(&self) -> Result<(), ReportValueError> {
        match self {
            Self::QueryFeature { language, feature } => {
                validate_report_identifier(language)?;
                validate_report_identifier(feature)?;
            }
            Self::QueryDomain {
                domain,
                capability,
                reason,
            } => {
                validate_report_identifier(domain)?;
                if let Some(capability) = capability {
                    validate_report_identifier(capability)?;
                }
                validate_report_identifier(reason)?;
            }
            Self::TaintEvaluation | Self::TypestateEvaluation => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod query_domain_completion_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::Language;
    use brokk_bifrost_rql::query::{
        CapabilityId, EvaluationEvidence, IncompleteReason, InvalidReason, ProviderId, QueryDomain,
        Version,
    };

    fn evidence() -> EvaluationEvidence {
        EvaluationEvidence::new(
            "policy.analysis.selector",
            QueryDomain::code([Language::Rust]).expect("code domain"),
            ProviderId::new("rust-analyzer").expect("provider"),
            Version::new("1").expect("provider version"),
            CapabilityId::new("structural-query").expect("capability"),
            Version::new("2").expect("capability version"),
            [],
        )
        .expect("evidence")
    }

    #[test]
    fn query_capability_outcomes_remain_fail_closed_in_policy_completion() {
        let supported = CapabilityEvaluation::supported(evidence()).expect("supported evidence");
        assert_eq!(
            PolicyRunCompletion::from_query_capability_evaluation(&supported),
            PolicyRunCompletion::Complete
        );

        let unsupported =
            CapabilityEvaluation::unsupported(evidence(), UnsupportedReason::CapabilityUnavailable);
        assert!(matches!(
            PolicyRunCompletion::from_query_capability_evaluation(&unsupported),
            PolicyRunCompletion::Unsupported {
                capability: PolicyCapability::QueryDomain { .. }
            }
        ));

        let incomplete =
            CapabilityEvaluation::incomplete(evidence(), IncompleteReason::DiscoveryIncomplete);
        assert_eq!(
            PolicyRunCompletion::from_query_capability_evaluation(&incomplete),
            PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::CapabilityIncomplete])
                .expect("canonical reasons")
        );

        let invalid = CapabilityEvaluation::invalid(
            evidence(),
            InvalidReason::ContradictoryDomainRequirements,
        );
        assert_eq!(
            PolicyRunCompletion::from_query_capability_evaluation(&invalid),
            PolicyRunCompletion::Failed {
                reasons: vec![PolicyFailureReason::InvalidExecutionPlan]
            }
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FindingCertainty {
    Definite,
    Possible { reasons: Vec<CertaintyReason> },
}

impl FindingCertainty {
    /// The stable snake_case tag, byte-identical to the serde tag.
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Definite => "definite",
            Self::Possible { .. } => "possible",
        }
    }

    pub fn possible(mut reasons: Vec<CertaintyReason>) -> Result<Self, CompletionReasonError> {
        normalize_nonempty(&mut reasons)?;
        for reason in &reasons {
            reason.validate()?;
        }
        Ok(Self::Possible { reasons })
    }

    pub fn reasons(&self) -> &[CertaintyReason] {
        match self {
            Self::Definite => &[],
            Self::Possible { reasons } => reasons,
        }
    }

    fn validate(&self) -> Result<(), ReportValueError> {
        if let Self::Possible { reasons } = self {
            if !has_canonical_typed_reasons(reasons) {
                return Err(ReportValueError::NonCanonicalSet {
                    field: "certainty_reasons",
                });
            }
            for reason in reasons {
                reason.validate()?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FindingCompleteness {
    Complete,
    Partial {
        reasons: Vec<FindingIncompleteReason>,
    },
}

impl FindingCompleteness {
    /// The stable snake_case tag, byte-identical to the serde tag.
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial { .. } => "partial",
        }
    }

    pub fn partial(
        mut reasons: Vec<FindingIncompleteReason>,
    ) -> Result<Self, CompletionReasonError> {
        normalize_nonempty(&mut reasons)?;
        Ok(Self::Partial { reasons })
    }

    pub const fn is_complete(&self) -> bool {
        matches!(self, Self::Complete)
    }

    pub fn reasons(&self) -> &[FindingIncompleteReason] {
        match self {
            Self::Complete => &[],
            Self::Partial { reasons } => reasons,
        }
    }

    fn validate(&self) -> Result<(), ReportValueError> {
        if let Self::Partial { reasons } = self
            && !has_canonical_typed_reasons(reasons)
        {
            return Err(ReportValueError::NonCanonicalSet {
                field: "finding_incomplete_reasons",
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompletionReasonError {
    Empty,
    TooMany { max_items: usize },
    NonCanonical,
    InvalidReason { source: ReportValueError },
}

impl fmt::Display for CompletionReasonError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => {
                formatter.write_str("a non-complete state requires at least one typed reason")
            }
            Self::TooMany { max_items } => {
                write!(
                    formatter,
                    "a typed reason set may contain at most {max_items} items"
                )
            }
            Self::NonCanonical => formatter.write_str(
                "typed completion reasons must be sorted, unique, and tightly normalized",
            ),
            Self::InvalidReason { source } => write!(formatter, "invalid typed reason: {source}"),
        }
    }
}

impl std::error::Error for CompletionReasonError {}

impl From<ReportValueError> for CompletionReasonError {
    fn from(source: ReportValueError) -> Self {
        Self::InvalidReason { source }
    }
}

fn normalize_nonempty<T: Ord>(values: &mut Vec<T>) -> Result<(), CompletionReasonError> {
    if values.len() > MAX_TYPED_REASONS {
        return Err(CompletionReasonError::TooMany {
            max_items: MAX_TYPED_REASONS,
        });
    }
    values.sort();
    values.dedup();
    if values.is_empty() {
        return Err(CompletionReasonError::Empty);
    }
    tighten_vec(values);
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CertaintyReason {
    AmbiguousReceiver,
    AmbiguousDispatch,
    NameBasedResolution,
    MultipleCandidateDeclarations,
    AnalyzerAmbiguity {
        code: String,
    },
    /// The row explicitly models a may relation, with its producer's reason.
    MayEvidence {
        reason: String,
    },
}

impl CertaintyReason {
    /// The stable snake_case tag. An analyzer ambiguity carries its own code,
    /// which is the more specific answer, so the code is the label.
    pub fn label(&self) -> &str {
        match self {
            Self::AmbiguousReceiver => "ambiguous_receiver",
            Self::AmbiguousDispatch => "ambiguous_dispatch",
            Self::NameBasedResolution => "name_based_resolution",
            Self::MultipleCandidateDeclarations => "multiple_candidate_declarations",
            Self::AnalyzerAmbiguity { code } => code.as_str(),
            Self::MayEvidence { reason } => reason.as_str(),
        }
    }

    pub fn analyzer_ambiguity(code: impl Into<String>) -> Result<Self, ReportValueError> {
        let code = normalized_report_identifier(code)?;
        Ok(Self::AnalyzerAmbiguity { code })
    }

    fn validate(&self) -> Result<(), ReportValueError> {
        match self {
            Self::AnalyzerAmbiguity { code } => validate_report_identifier(code)?,
            Self::MayEvidence { reason } => validate_report_prose(reason)?,
            _ => {}
        }
        Ok(())
    }
}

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
}

impl PolicyIncompleteReason {
    /// The stable snake_case tag, byte-identical to the serde serialization.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::QueryResultLimit => "query_result_limit",
            Self::BatchFindingLimit => "batch_finding_limit",
            Self::ScannedFileBudget => "scanned_file_budget",
            Self::SourceByteBudget => "source_byte_budget",
            Self::FactNodeBudget => "fact_node_budget",
            Self::PipelineRowBudget => "pipeline_row_budget",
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
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingIncompleteReason {
    QueryProvenanceTruncated,
    RelatedLocationsTruncated,
    OriginsTruncated,
    SourceScenariosTruncated,
    TypestateScenariosTruncated,
    WitnessTruncated,
    EvidenceTruncated,
    DeclaredNonExhaustive,
    ProofPartial,
    StableAnchorWeak,
}

impl FindingIncompleteReason {
    /// The stable snake_case tag, byte-identical to the serde serialization.
    pub const fn label(self) -> &'static str {
        match self {
            Self::QueryProvenanceTruncated => "query_provenance_truncated",
            Self::RelatedLocationsTruncated => "related_locations_truncated",
            Self::OriginsTruncated => "origins_truncated",
            Self::SourceScenariosTruncated => "source_scenarios_truncated",
            Self::TypestateScenariosTruncated => "typestate_scenarios_truncated",
            Self::WitnessTruncated => "witness_truncated",
            Self::EvidenceTruncated => "evidence_truncated",
            Self::DeclaredNonExhaustive => "declared_non_exhaustive",
            Self::ProofPartial => "proof_partial",
            Self::StableAnchorWeak => "stable_anchor_weak",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyFailureReason {
    /// A selector role bound nothing while its own discovery was partial, so the run checked nothing.
    EndpointRoleUnresolved,
    InvalidExecutionPlan,
    WorkspaceSnapshotUnavailable,
    SourceReadFailed,
    WorkspaceIo,
    AmbiguousEndpointDominance,
    AmbiguousTypestateBinding,
    ConflictingOrganizationalRiskOverlay,
    InternalInvariant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct PolicyByteSpan {
    start: u64,
    end: u64,
}

impl PolicyByteSpan {
    pub fn new(start: u64, end: u64) -> Result<Self, PolicyLocationError> {
        if start > end {
            return Err(PolicyLocationError::ReversedByteSpan { start, end });
        }
        Ok(Self { start, end })
    }

    pub const fn start(&self) -> u64 {
        self.start
    }

    pub const fn end(&self) -> u64 {
        self.end
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct PolicyDisplayRegion {
    start_line: u64,
    start_column: u64,
    end_line: u64,
    end_column: u64,
}

impl PolicyDisplayRegion {
    pub fn new(
        start_line: u64,
        start_column: u64,
        end_line: u64,
        end_column: u64,
    ) -> Result<Self, PolicyLocationError> {
        if [start_line, start_column, end_line, end_column]
            .into_iter()
            .any(|value| value == 0)
        {
            return Err(PolicyLocationError::ZeroDisplayCoordinate);
        }
        if (start_line, start_column) > (end_line, end_column) {
            return Err(PolicyLocationError::ReversedDisplayRegion);
        }
        Ok(Self {
            start_line,
            start_column,
            end_line,
            end_column,
        })
    }

    pub const fn start_line(&self) -> u64 {
        self.start_line
    }

    pub const fn start_column(&self) -> u64 {
        self.start_column
    }

    pub const fn end_line(&self) -> u64 {
        self.end_line
    }

    pub const fn end_column(&self) -> u64 {
        self.end_column
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct PolicySourceLocation {
    path: String,
    byte_span: Option<PolicyByteSpan>,
    region: Option<PolicyDisplayRegion>,
}

impl PolicySourceLocation {
    pub fn artifact(path: WorkspaceRelativePath) -> Self {
        Self {
            path: path.as_str().to_string(),
            byte_span: None,
            region: None,
        }
    }

    pub fn span(
        path: WorkspaceRelativePath,
        byte_span: PolicyByteSpan,
        region: PolicyDisplayRegion,
    ) -> Self {
        Self {
            path: path.as_str().to_string(),
            byte_span: Some(byte_span),
            region: Some(region),
        }
    }

    pub(crate) fn span_from_coordinates(
        path: WorkspaceRelativePath,
        start_byte: u64,
        end_byte: u64,
        start_line: u64,
        start_column: u64,
        end_line: u64,
        end_column: u64,
    ) -> Result<Self, String> {
        let byte_span =
            PolicyByteSpan::new(start_byte, end_byte).map_err(|error| error.to_string())?;
        let region = PolicyDisplayRegion::new(start_line, start_column, end_line, end_column)
            .map_err(|error| error.to_string())?;
        Ok(Self::span(path, byte_span, region))
    }

    pub fn try_new(
        path: WorkspaceRelativePath,
        byte_span: Option<PolicyByteSpan>,
        region: Option<PolicyDisplayRegion>,
    ) -> Result<Self, PolicyLocationError> {
        if byte_span.is_some() != region.is_some() {
            return Err(PolicyLocationError::SpanRegionMismatch);
        }
        Ok(Self {
            path: path.as_str().to_string(),
            byte_span,
            region,
        })
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub const fn byte_span(&self) -> Option<PolicyByteSpan> {
        self.byte_span
    }

    pub const fn region(&self) -> Option<PolicyDisplayRegion> {
        self.region
    }

    pub const fn is_artifact_only(&self) -> bool {
        self.byte_span.is_none()
    }
}

impl RetainedSize for PolicySourceLocation {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(self, [self.path.len()])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyLocationError {
    ReversedByteSpan { start: u64, end: u64 },
    ZeroDisplayCoordinate,
    ReversedDisplayRegion,
    SpanRegionMismatch,
}

impl fmt::Display for PolicyLocationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReversedByteSpan { start, end } => {
                write!(formatter, "byte span start {start} exceeds end {end}")
            }
            Self::ZeroDisplayCoordinate => {
                formatter.write_str("display lines and columns are one-based")
            }
            Self::ReversedDisplayRegion => {
                formatter.write_str("display region start must not follow its exclusive end")
            }
            Self::SpanRegionMismatch => formatter.write_str(
                "a policy location must carry both byte span and display region, or neither",
            ),
        }
    }
}

impl std::error::Error for PolicyLocationError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MatchFindingEvidence {
    result_domain: MatchResultDomain,
    anchor: MatchFindingAnchor,
    terminal: PolicyQueryResultRef,
    provenance: Vec<PolicyQueryProvenance>,
    provenance_truncated: bool,
}

impl MatchFindingEvidence {
    pub fn try_new(
        result_domain: MatchResultDomain,
        anchor: MatchFindingAnchor,
        mut terminal: PolicyQueryResultRef,
        mut provenance: Vec<PolicyQueryProvenance>,
        provenance_truncated: bool,
    ) -> Result<Self, ReportValueError> {
        if result_domain != anchor.result_domain() {
            return Err(ReportValueError::AnchorDomainMismatch);
        }
        terminal.validate()?;
        let Some((terminal_domain, terminal_path, _)) = terminal.terminal_shape() else {
            return Err(ReportValueError::UnsupportedTerminalResult);
        };
        if result_domain != terminal_domain {
            return Err(ReportValueError::TerminalDomainMismatch);
        }
        if terminal_path != anchor.path().as_str() {
            return Err(ReportValueError::TerminalAnchorPathMismatch);
        }
        terminal.tighten_owned_storage();
        if provenance.len() > MAX_QUERY_PROVENANCE {
            return Err(ReportValueError::TooManyItems {
                field: "query_provenance",
                max_items: MAX_QUERY_PROVENANCE,
            });
        }
        tighten_vec(&mut provenance);
        let evidence = Self {
            result_domain,
            anchor,
            terminal,
            provenance,
            provenance_truncated,
        };
        if u64::try_from(evidence.retained_size()).unwrap_or(u64::MAX) > MAX_EVIDENCE_BYTES {
            return Err(ReportValueError::TooManyBytes {
                field: "match_evidence",
                max_bytes: MAX_EVIDENCE_BYTES,
            });
        }
        Ok(evidence)
    }

    pub const fn result_domain(&self) -> MatchResultDomain {
        self.result_domain
    }

    pub const fn anchor(&self) -> &MatchFindingAnchor {
        &self.anchor
    }

    pub const fn terminal(&self) -> &PolicyQueryResultRef {
        &self.terminal
    }

    pub fn provenance(&self) -> &[PolicyQueryProvenance] {
        &self.provenance
    }

    pub const fn provenance_truncated(&self) -> bool {
        self.provenance_truncated
    }
}

impl RetainedSize for MatchFindingEvidence {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(
            self,
            [
                retained_extra(&self.anchor),
                retained_extra(&self.terminal),
                retained_extra(&self.provenance),
            ],
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PolicyFindingEvidence {
    Match { evidence: MatchFindingEvidence },
    Taint { evidence: TaintFindingEvidence },
    Typestate { evidence: TypestateFindingEvidence },
    Assertion { evidence: AssertionFindingEvidence },
    Flow { evidence: FlowFindingEvidence },
}

impl PolicyFindingEvidence {
    pub const fn identity_stability(&self) -> super::finding_identity::FindingIdentityStability {
        match self {
            Self::Match { evidence } => evidence.anchor().stability(),
            Self::Taint { evidence } => evidence.anchor().stability(),
            Self::Typestate { evidence } => evidence.anchor().stability(),
            Self::Assertion { evidence } => evidence.anchor().stability(),
            Self::Flow { evidence } => evidence.anchor().stability(),
        }
    }
}

crate::impl_policy_analysis_type!(PolicyFindingEvidence);

impl RetainedSize for PolicyFindingEvidence {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::Match { evidence } => retained_extra(evidence),
            Self::Taint { evidence } => retained_extra(evidence),
            Self::Typestate { evidence } => retained_extra(evidence),
            Self::Assertion { evidence } => retained_extra(evidence),
            Self::Flow { evidence } => retained_extra(evidence),
        })
    }
}

/// Why one assertion did not hold at one captured node.
///
/// The expectation is stated as authored beside what was actually observed, so
/// a violation reads as a comparison rather than a bare "unexpected".
/// `assert_kind` names the family, because the four families answer different
/// questions and a reader must not have to infer which one from the prose.
/// `capability` carries the adapter gaps the run had to record; a non-empty
/// capability list means the verdict was produced over rows the analyzer
/// already declared incomplete, which never reaches a finding because the run
/// is inconclusive first.
/// One declared-effect row that contributed to a violated assertion aggregate.
///
/// An effect policy asserts over the `procedure_effect` relation, so the rows
/// behind its verdict are not source positions -- they are derivations: an
/// effect declared by a reviewed semantic model on some procedure, reached from
/// the asserted one through a bounded call chain, under a composed execution
/// timing. Retaining only the row's location (issue 2439's first assertion
/// slice) left a `why` answer able to point at the procedure but unable to name
/// the chain, which is the whole content of the finding.
///
/// Every field is read from the row's own declared field surface. Nothing here
/// is derived, re-executed, or parsed out of prose: `witness_chain` is the
/// bounded rendering the effect relation itself publishes, and the explanation
/// republishes it verbatim rather than splitting it into hops the relation does
/// not retain (issue 3207).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EffectDerivationEvidence {
    /// The namespaced effect this row carries, for example `acme.network_io`.
    effect_id: String,
    /// `direct` when the declaring procedure is the asserted one or a callee
    /// written in its own body, `transitive` otherwise.
    classification: String,
    /// How the effect was obtained: `declared`, `none`, `incomplete` or
    /// `unsupported`.
    derivation: String,
    /// `definite` or `possible`.
    #[serde(skip_serializing_if = "Option::is_none")]
    certainty: Option<String>,
    /// The semantic pack's authored schedule, propagated across call edges.
    /// This is the deferred/callback classification an effect policy reads.
    #[serde(skip_serializing_if = "Option::is_none")]
    timing: Option<String>,
    /// The canonical execution timing composed across every retained call edge.
    #[serde(skip_serializing_if = "Option::is_none")]
    execution_timing: Option<String>,
    /// Call hops to the declaring procedure. `0` is a declaration on the
    /// asserted procedure itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    depth: Option<u64>,
    /// Coverage of the whole reachable call graph behind this row.
    coverage: String,
    /// The bounded rendered chain, `caller -> ... -> declaring procedure`.
    #[serde(skip_serializing_if = "Option::is_none")]
    witness_chain: Option<String>,
    /// Retained hops in that chain.
    witness_steps: u64,
    /// Whether the chain hit the relation's retained-step bound.
    witness_truncated: bool,
}

impl EffectDerivationEvidence {
    #[allow(clippy::too_many_arguments)]
    pub fn try_new(
        effect_id: impl Into<String>,
        classification: impl Into<String>,
        derivation: impl Into<String>,
        certainty: Option<String>,
        timing: Option<String>,
        execution_timing: Option<String>,
        depth: Option<u64>,
        coverage: impl Into<String>,
        witness_chain: Option<String>,
        witness_steps: u64,
        witness_truncated: bool,
    ) -> Result<Self, ReportValueError> {
        let mut effect_id = effect_id.into();
        let mut classification = classification.into();
        let mut derivation = derivation.into();
        let mut coverage = coverage.into();
        let mut certainty = certainty;
        let mut timing = timing;
        let mut execution_timing = execution_timing;
        let mut witness_chain = witness_chain;
        validate_report_identifier(&effect_id)?;
        validate_report_identifier(&classification)?;
        validate_report_identifier(&derivation)?;
        validate_report_identifier(&coverage)?;
        for value in [&certainty, &timing, &execution_timing]
            .into_iter()
            .flatten()
        {
            validate_report_identifier(value)?;
        }
        if let Some(chain) = witness_chain.as_ref() {
            validate_report_prose(chain)?;
        }
        tighten_string(&mut effect_id);
        tighten_string(&mut classification);
        tighten_string(&mut derivation);
        tighten_string(&mut coverage);
        for value in [&mut certainty, &mut timing, &mut execution_timing]
            .into_iter()
            .flatten()
        {
            tighten_string(value);
        }
        if let Some(chain) = witness_chain.as_mut() {
            tighten_string(chain);
        }
        Ok(Self {
            effect_id,
            classification,
            derivation,
            certainty,
            timing,
            execution_timing,
            depth,
            coverage,
            witness_chain,
            witness_steps,
            witness_truncated,
        })
    }

    pub fn effect_id(&self) -> &str {
        &self.effect_id
    }
    pub fn classification(&self) -> &str {
        &self.classification
    }
    pub fn derivation(&self) -> &str {
        &self.derivation
    }
    pub fn certainty(&self) -> Option<&str> {
        self.certainty.as_deref()
    }
    pub fn timing(&self) -> Option<&str> {
        self.timing.as_deref()
    }
    pub fn execution_timing(&self) -> Option<&str> {
        self.execution_timing.as_deref()
    }
    pub const fn depth(&self) -> Option<u64> {
        self.depth
    }
    pub fn coverage(&self) -> &str {
        &self.coverage
    }
    pub fn witness_chain(&self) -> Option<&str> {
        self.witness_chain.as_deref()
    }
    pub const fn witness_steps(&self) -> u64 {
        self.witness_steps
    }
    pub const fn witness_truncated(&self) -> bool {
        self.witness_truncated
    }
}

impl RetainedSize for EffectDerivationEvidence {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.effect_id.capacity())
            .saturating_add(self.classification.capacity())
            .saturating_add(self.derivation.capacity())
            .saturating_add(self.coverage.capacity())
            .saturating_add(self.certainty.as_ref().map_or(0, String::capacity))
            .saturating_add(self.timing.as_ref().map_or(0, String::capacity))
            .saturating_add(self.execution_timing.as_ref().map_or(0, String::capacity))
            .saturating_add(self.witness_chain.as_ref().map_or(0, String::capacity))
    }
}

/// The most effect derivations one assertion finding retains.
///
/// A violated group states its complete aggregate already; these exist so a
/// reader can walk the chains behind it, exactly as the representative rows
/// exist so a reader can walk to exact source ranges.
const MAX_EFFECT_DERIVATIONS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AssertionFindingEvidence {
    anchor: super::finding_identity::AssertionFindingAnchor,
    assert_kind: String,
    asserted_role: String,
    expected_class: String,
    /// The authored expectation. For the occurrence family this is the
    /// cardinality; for the others it is the tier, containment or boundary
    /// requirement.
    expectation: String,
    /// What the rows actually said, where a count alone does not say it.
    #[serde(skip_serializing_if = "Option::is_none")]
    observed: Option<String>,
    actual_count: u64,
    capability: Vec<PolicyCapability>,
    /// The declared-effect chains behind the contributing rows, in the order
    /// the evaluator retained the rows. Empty for every assertion whose rows
    /// are not effect rows, which is every family but the effect relation.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    effect_derivations: Vec<EffectDerivationEvidence>,
    effect_derivations_truncated: bool,
    omitted_effect_derivations_lower_bound: u64,
}

impl AssertionFindingEvidence {
    #[allow(clippy::too_many_arguments)]
    pub fn try_new(
        anchor: super::finding_identity::AssertionFindingAnchor,
        assert_kind: impl Into<String>,
        asserted_role: impl Into<String>,
        expected_class: impl Into<String>,
        expectation: impl Into<String>,
        observed: Option<String>,
        actual_count: u64,
        mut capability: Vec<PolicyCapability>,
        mut effect_derivations: Vec<EffectDerivationEvidence>,
        omitted_effect_derivations_lower_bound: u64,
    ) -> Result<Self, ReportValueError> {
        if capability.len() > MAX_CAPABILITIES {
            return Err(ReportValueError::TooManyItems {
                field: "assertion_capability",
                max_items: MAX_CAPABILITIES,
            });
        }
        if effect_derivations.len() > MAX_EFFECT_DERIVATIONS {
            return Err(ReportValueError::TooManyItems {
                field: "assertion_effect_derivations",
                max_items: MAX_EFFECT_DERIVATIONS,
            });
        }
        for entry in &capability {
            entry.validate()?;
        }
        tighten_vec(&mut capability);
        tighten_vec(&mut effect_derivations);
        let mut assert_kind = assert_kind.into();
        let mut asserted_role = asserted_role.into();
        let mut expected_class = expected_class.into();
        let mut expectation = expectation.into();
        let mut observed = observed;
        validate_report_identifier(&assert_kind)?;
        validate_report_identifier(&asserted_role)?;
        validate_report_identifier(&expected_class)?;
        tighten_string(&mut assert_kind);
        tighten_string(&mut asserted_role);
        tighten_string(&mut expected_class);
        tighten_string(&mut expectation);
        if let Some(observed) = observed.as_mut() {
            tighten_string(observed);
        }
        let evidence = Self {
            anchor,
            assert_kind,
            asserted_role,
            expected_class,
            expectation,
            observed,
            actual_count,
            capability,
            effect_derivations,
            effect_derivations_truncated: omitted_effect_derivations_lower_bound > 0,
            omitted_effect_derivations_lower_bound,
        };
        if u64::try_from(evidence.retained_size()).unwrap_or(u64::MAX) > MAX_EVIDENCE_BYTES {
            return Err(ReportValueError::TooManyBytes {
                field: "assertion_evidence",
                max_bytes: MAX_EVIDENCE_BYTES,
            });
        }
        Ok(evidence)
    }

    pub const fn anchor(&self) -> &super::finding_identity::AssertionFindingAnchor {
        &self.anchor
    }

    pub fn assert_kind(&self) -> &str {
        &self.assert_kind
    }

    pub fn asserted_role(&self) -> &str {
        &self.asserted_role
    }

    pub fn expected_class(&self) -> &str {
        &self.expected_class
    }

    pub fn expectation(&self) -> &str {
        &self.expectation
    }

    pub fn observed(&self) -> Option<&str> {
        self.observed.as_deref()
    }

    pub const fn actual_count(&self) -> u64 {
        self.actual_count
    }

    pub fn capability(&self) -> &[PolicyCapability] {
        &self.capability
    }

    pub fn effect_derivations(&self) -> &[EffectDerivationEvidence] {
        &self.effect_derivations
    }

    pub const fn effect_derivations_truncated(&self) -> bool {
        self.effect_derivations_truncated
    }

    pub const fn omitted_effect_derivations_lower_bound(&self) -> u64 {
        self.omitted_effect_derivations_lower_bound
    }
}

impl RetainedSize for AssertionFindingEvidence {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(retained_extra(&self.anchor))
            .saturating_add(self.assert_kind.capacity())
            .saturating_add(self.asserted_role.capacity())
            .saturating_add(self.expected_class.capacity())
            .saturating_add(self.expectation.capacity())
            .saturating_add(
                self.observed
                    .as_ref()
                    .map_or(0, |observed| observed.capacity()),
            )
            .saturating_add(retained_extra(&self.capability))
            .saturating_add(retained_extra(&self.effect_derivations))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyQueryProvenance {
    branch: Vec<u32>,
    seed: PolicyQueryResultRef,
    steps: Vec<PolicyQueryProvenanceStep>,
}

impl PolicyQueryProvenance {
    pub fn try_new(
        mut branch: Vec<u32>,
        mut seed: PolicyQueryResultRef,
        mut steps: Vec<PolicyQueryProvenanceStep>,
    ) -> Result<Self, ReportValueError> {
        if branch.len() > MAX_QUERY_BRANCH_DEPTH {
            return Err(ReportValueError::TooManyItems {
                field: "query_provenance_branch",
                max_items: MAX_QUERY_BRANCH_DEPTH,
            });
        }
        if steps.len() > MAX_QUERY_PROVENANCE_STEPS {
            return Err(ReportValueError::TooManyItems {
                field: "query_provenance_steps",
                max_items: MAX_QUERY_PROVENANCE_STEPS,
            });
        }
        seed.validate()?;
        seed.tighten_owned_storage();
        for step in &mut steps {
            step.validate()?;
            step.tighten_owned_storage();
        }
        tighten_vec(&mut branch);
        tighten_vec(&mut steps);
        let provenance = Self {
            branch,
            seed,
            steps,
        };
        if u64::try_from(provenance.retained_size()).unwrap_or(u64::MAX) > MAX_EVIDENCE_BYTES {
            return Err(ReportValueError::TooManyBytes {
                field: "query_provenance",
                max_bytes: MAX_EVIDENCE_BYTES,
            });
        }
        Ok(provenance)
    }

    pub fn branch(&self) -> &[u32] {
        &self.branch
    }

    pub const fn seed(&self) -> &PolicyQueryResultRef {
        &self.seed
    }

    pub fn steps(&self) -> &[PolicyQueryProvenanceStep] {
        &self.steps
    }
}

impl RetainedSize for PolicyQueryProvenance {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(
            self,
            [
                retained_extra(&self.branch),
                retained_extra(&self.seed),
                retained_extra(&self.steps),
            ],
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyQueryProvenanceStep {
    operation: String,
    result: PolicyQueryResultRef,
    via: Option<PolicyQueryResultRef>,
}

impl PolicyQueryProvenanceStep {
    pub fn try_new(
        operation: impl Into<String>,
        result: PolicyQueryResultRef,
        via: Option<PolicyQueryResultRef>,
    ) -> Result<Self, ReportValueError> {
        let mut operation = operation.into();
        tighten_string(&mut operation);
        let mut value = Self {
            operation,
            result,
            via,
        };
        value.validate()?;
        value.tighten_owned_storage();
        Ok(value)
    }

    fn validate(&self) -> Result<(), ReportValueError> {
        validate_report_identifier(&self.operation)?;
        self.result.validate()?;
        if let Some(via) = &self.via {
            via.validate()?;
        }
        Ok(())
    }

    fn tighten_owned_storage(&mut self) {
        tighten_string(&mut self.operation);
        self.result.tighten_owned_storage();
        if let Some(via) = &mut self.via {
            via.tighten_owned_storage();
        }
    }

    pub fn operation(&self) -> &str {
        &self.operation
    }

    pub const fn result(&self) -> &PolicyQueryResultRef {
        &self.result
    }

    pub const fn via(&self) -> Option<&PolicyQueryResultRef> {
        self.via.as_ref()
    }
}

impl RetainedSize for PolicyQueryProvenanceStep {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.operation.capacity())
            .saturating_add(retained_extra(&self.result))
            .saturating_add(retained_extra(&self.via))
    }
}

/// Bounded reviewed dependency/configuration evidence carried by a policy witness.
/// The flag describes supplied static evidence, never runtime safety.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDependencyMitigation {
    pub dependency_id: String,
    pub owner: String,
    pub mapping_id: String,
    pub mitigated: bool,
    pub effective_configuration: Option<serde_json::Value>,
    pub configuration_contributors: Vec<PolicySourceLocation>,
}

impl PolicyDependencyMitigation {
    fn validate(&self) -> Result<(), ReportValueError> {
        validate_report_identifier(&self.dependency_id)?;
        validate_report_identifier(&self.mapping_id)?;
        validate_report_prose(&self.owner)?;
        if self.configuration_contributors.len() > 4096 {
            return Err(ReportValueError::TooManyItems {
                field: "configuration_contributors",
                max_items: 4096,
            });
        }
        for location in &self.configuration_contributors {
            require_span_bearing(location)?;
        }
        Ok(())
    }

    fn tighten_storage(&mut self) {
        tighten_string(&mut self.dependency_id);
        tighten_string(&mut self.owner);
        tighten_string(&mut self.mapping_id);
        tighten_vec(&mut self.configuration_contributors);
    }
}

impl RetainedSize for PolicyDependencyMitigation {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.dependency_id.capacity())
            .saturating_add(self.owner.capacity())
            .saturating_add(self.mapping_id.capacity())
            .saturating_add(retained_extra(&self.effective_configuration))
            .saturating_add(retained_extra(&self.configuration_contributors))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PolicyQueryResultRef {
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
        location: PolicySourceLocation,
        ancestry_basis: PythonAncestryBasis,
    },
    DependencyEvidence {
        location: PolicySourceLocation,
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
        location: PolicySourceLocation,
        id: String,
        fact_id: String,
    },
    GenerationSite {
        location: PolicySourceLocation,
        id: String,
        ast_id: Option<String>,
        kind: String,
    },
    Export {
        location: PolicySourceLocation,
        id: String,
        form: String,
        exported_name: String,
        target_fq_name: Option<String>,
        local_definition: Option<PolicyExportLocalDefinition>,
    },
    /// A cross-domain row (#3284). `location` anchors the row: the code row
    /// when one is carried, otherwise the configuration fact. A correlated
    /// row also carries the configuration fact's own exact
    /// `configuration_location`, so the finding keeps both sides' evidence.
    CrossDomain {
        location: PolicySourceLocation,
        id: String,
        operator: String,
        domain: String,
        code_id: Option<String>,
        configuration_id: Option<String>,
        configuration_location: Option<PolicySourceLocation>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dependency_mitigation: Option<PolicyDependencyMitigation>,
    },
    StructuralMatch {
        kind: String,
        location: PolicySourceLocation,
        identity: Option<StableSemanticIdentity>,
    },
    Binding {
        id: String,
        ast_id: Option<String>,
        name: String,
        location: PolicySourceLocation,
    },
    LexicalScope {
        id: String,
        ast_id: Option<String>,
        index: u32,
        location: PolicySourceLocation,
    },
    Occurrence {
        id: String,
        ast_id: String,
        class: String,
        role: String,
        namespace: String,
        location: PolicySourceLocation,
    },
    Declaration {
        kind: String,
        fq_name: String,
        location: PolicySourceLocation,
        identity: Option<StableSemanticIdentity>,
    },
    File {
        #[serde(
            serialize_with = "crate::display_path::serialize_workspace_relative_path",
            deserialize_with = "deserialize_workspace_path"
        )]
        path: WorkspaceRelativePath,
    },
    ReferenceSite {
        location: PolicySourceLocation,
        target_fq_name: String,
        target_identity: Option<StableSemanticIdentity>,
        usage_kind: Option<String>,
        reference_facets: UnitRowReferenceFacets,
        proof: PolicyQueryProof,
    },
    ReferenceEdge {
        location: PolicySourceLocation,
        id: String,
        ast_id: Option<String>,
        target_fq_name: String,
        reference_facets: UnitRowReferenceFacets,
        proof: PolicyQueryProof,
    },
    CallSite {
        location: PolicySourceLocation,
        caller_fq_name: String,
        caller_identity: Option<StableSemanticIdentity>,
        callee_fq_name: String,
        callee_identity: Option<StableSemanticIdentity>,
        proof: PolicyQueryProof,
    },
    ExpressionSite {
        location: PolicySourceLocation,
        input_kind: String,
        parameter_index: Option<u32>,
        parameter_name: Option<String>,
    },
    JsxAttributeValue {
        location: PolicySourceLocation,
        ast_id: String,
        element_identity: String,
        coverage: String,
    },
    MemberTargetAnalysis {
        location: PolicySourceLocation,
        outcome: String,
        coverage: String,
        capture: Option<String>,
    },
    FieldWriteValue {
        location: PolicySourceLocation,
        assignment_ast_id: String,
        rhs_ast_id: String,
        receiver_identity_id: String,
        member_target_id: String,
        proof: String,
        completeness: String,
        coverage: String,
    },
    ReceiverAnalysis {
        location: PolicySourceLocation,
        analysis_kind: String,
        outcome: String,
        capture: Option<String>,
    },
    Unsupported {
        query_result_kind: String,
        location: Option<PolicySourceLocation>,
    },
    /// A canonical AST source owner, not a selected procedure interpretation.
    Procedure {
        source_owner: StableSemanticIdentity,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PolicyExportLocalDefinition {
    Defined {
        binding_name: String,
        binding_kind: String,
        binding_location: PolicySourceLocation,
    },
    Undefined,
    Unknown,
}

impl PolicyExportLocalDefinition {
    fn validate(&self) -> Result<(), ReportValueError> {
        match self {
            Self::Defined {
                binding_name,
                binding_kind,
                binding_location,
            } => {
                validate_report_prose(binding_name)?;
                validate_report_identifier(binding_kind)?;
                require_span_bearing(binding_location)?;
            }
            Self::Undefined | Self::Unknown => {}
        }
        Ok(())
    }

    fn tighten(&mut self) {
        if let Self::Defined {
            binding_name,
            binding_kind,
            ..
        } = self
        {
            tighten_string(binding_name);
            tighten_string(binding_kind);
        }
    }

    fn retained_extra(&self) -> usize {
        match self {
            Self::Defined {
                binding_name,
                binding_kind,
                binding_location,
            } => retained_extra(binding_name)
                .saturating_add(retained_extra(binding_kind))
                .saturating_add(retained_extra(binding_location)),
            Self::Undefined | Self::Unknown => 0,
        }
    }
}

// Both retained-size accounting and validation walk authored TypeRefs without
// recursively serializing them or allocating a second JSON representation.
fn python_ancestry_type_refs(
    basis: &PythonAncestryBasis,
) -> impl Iterator<Item = &brokk_bifrost_analysis::analyzer::semantic_model::TypeRef> {
    use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
    let mut pending = basis
        .claims
        .iter()
        .flat_map(|claim| &claim.declared_bases)
        .collect::<Vec<_>>();
    std::iter::from_fn(move || {
        let reference = pending.pop()?;
        match reference {
            TypeRef::Projection {
                owner,
                trait_type,
                arguments,
                ..
            } => {
                pending.push(owner);
                pending.extend(trait_type.as_deref());
                pending.extend(arguments);
            }
            TypeRef::Unknown | TypeRef::TypeParameter { .. } => {}
            TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                pending.extend(arguments)
            }
            TypeRef::Array { element }
            | TypeRef::ByRef { element, .. }
            | TypeRef::Pointer { element }
            | TypeRef::Slice { element }
            | TypeRef::Channel { element, .. }
            | TypeRef::FixedArray { element, .. } => pending.push(element),
            TypeRef::Map { key, value } => pending.extend([key.as_ref(), value.as_ref()]),
            TypeRef::Wildcard { bound, .. } => pending.extend(bound.as_deref()),
            TypeRef::Tuple { elements } => pending.extend(elements),
            TypeRef::Function { parameters, result } => {
                pending.extend(parameters.iter().map(|parameter| &parameter.r#type));
                pending.extend(result.as_deref());
            }
        }
        Some(reference)
    })
}

fn python_ancestry_retained_bytes(basis: &PythonAncestryBasis) -> usize {
    use brokk_bifrost_analysis::analyzer::semantic_model::{Parameter, TypeRef};
    use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::{
        PythonModeledClassIdentity, PythonRuntimeBaseClaim,
    };
    let mut bytes = basis
        .claims
        .capacity()
        .saturating_mul(size_of::<PythonRuntimeBaseClaim>());
    for claim in &basis.claims {
        for identity in std::iter::once(&claim.declared_class)
            .chain(claim.class.iter())
            .chain(claim.bases.iter().flatten())
        {
            bytes = bytes
                .saturating_add(identity.qualified_name.capacity())
                .saturating_add(identity.symbol_id.capacity());
        }
        bytes = bytes
            .saturating_add(
                claim
                    .bases
                    .capacity()
                    .saturating_mul(size_of::<Option<PythonModeledClassIdentity>>()),
            )
            .saturating_add(
                claim
                    .declared_bases
                    .capacity()
                    .saturating_mul(size_of::<TypeRef>()),
            );
        let p = &claim.provenance;
        for text in [
            &p.active_model_set_hash,
            &p.pack_digest,
            &p.pack_id,
            &p.pack_version,
            &p.producer,
            &p.producer_version,
            &p.record_id,
            &p.activation.status,
            &p.activation.reason,
            &p.activation.source_kind,
            &p.activation.source_id,
        ] {
            bytes = bytes.saturating_add(text.capacity());
        }
        bytes = bytes.saturating_add(p.rule_id.as_ref().map_or(0, String::capacity));
        let evidence = &p.activation.matched_evidence;
        bytes = bytes
            .saturating_add(evidence.language.capacity())
            .saturating_add(evidence.ecosystem.capacity());
        for coordinate in [&evidence.package, &evidence.module, &evidence.toolchain]
            .into_iter()
            .flatten()
        {
            bytes = bytes
                .saturating_add(coordinate.name.capacity())
                .saturating_add(coordinate.version.as_ref().map_or(0, String::capacity));
        }
        for text in [
            &evidence.target,
            &evidence.configuration,
            &evidence.artifact_sha256,
        ]
        .into_iter()
        .flatten()
        {
            bytes = bytes.saturating_add(text.capacity());
        }
    }
    // Iterative traversal counts the actual retained capacities, including
    // unsupported authored shapes retained by an incomplete provider answer.
    for reference in python_ancestry_type_refs(basis) {
        match reference {
            TypeRef::Projection {
                trait_type,
                name,
                arguments,
                ..
            } => {
                bytes = bytes
                    .saturating_add(name.capacity())
                    .saturating_add(arguments.capacity().saturating_mul(size_of::<TypeRef>()))
                    .saturating_add(size_of::<TypeRef>());
                if trait_type.is_some() {
                    bytes = bytes.saturating_add(size_of::<TypeRef>());
                }
            }
            TypeRef::Unknown => {}
            TypeRef::Named {
                name, arguments, ..
            }
            | TypeRef::Declared {
                id: name,
                arguments,
                ..
            } => {
                bytes = bytes
                    .saturating_add(name.capacity())
                    .saturating_add(arguments.capacity().saturating_mul(size_of::<TypeRef>()));
            }
            TypeRef::TypeParameter { name } => bytes = bytes.saturating_add(name.capacity()),
            TypeRef::Array { .. }
            | TypeRef::ByRef { .. }
            | TypeRef::Pointer { .. }
            | TypeRef::Slice { .. }
            | TypeRef::Channel { .. } => {
                bytes = bytes.saturating_add(size_of::<TypeRef>());
            }
            TypeRef::FixedArray { length, .. } => {
                bytes = bytes
                    .saturating_add(size_of::<TypeRef>())
                    .saturating_add(length.capacity());
            }
            TypeRef::Map { .. } => {
                bytes = bytes.saturating_add(size_of::<TypeRef>().saturating_mul(2));
            }
            TypeRef::Wildcard { bound, .. } => {
                if bound.is_some() {
                    bytes = bytes.saturating_add(size_of::<TypeRef>());
                }
            }
            TypeRef::Tuple { elements } => {
                bytes =
                    bytes.saturating_add(elements.capacity().saturating_mul(size_of::<TypeRef>()));
            }
            TypeRef::Function { parameters, result } => {
                bytes = bytes
                    .saturating_add(parameters.capacity().saturating_mul(size_of::<Parameter>()));
                for parameter in parameters {
                    bytes =
                        bytes.saturating_add(parameter.name.as_ref().map_or(0, String::capacity));
                }
                if result.is_some() {
                    bytes = bytes.saturating_add(size_of::<TypeRef>());
                }
            }
        }
    }
    bytes
}

fn validate_python_ancestry_basis(basis: &PythonAncestryBasis) -> Result<(), ReportValueError> {
    use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
    let required_text = |text: &str| {
        if text.is_empty() {
            return Err(ReportValueError::EmptyIdentifier);
        }
        // Semantic-model artifact text already excludes NUL; keep that
        // identity boundary without imposing policy-ID spelling on model IDs.
        if text.contains('\0') {
            return Err(ReportValueError::InvalidIdentifier);
        }
        validate_report_prose(text)
    };
    let digest = |text: &str| {
        required_text(text)?;
        super::definition::parse_lower_sha256(text)
            .map(|_| ())
            .map_err(|_| ReportValueError::InvalidIdentifier)
    };
    if u64::try_from(python_ancestry_retained_bytes(basis)).unwrap_or(u64::MAX) > MAX_EVIDENCE_BYTES
    {
        return Err(ReportValueError::TooManyBytes {
            field: "python_ancestry_basis",
            max_bytes: MAX_EVIDENCE_BYTES,
        });
    }
    for claim in &basis.claims {
        if claim.declared_bases.len() != claim.bases.len() {
            return Err(ReportValueError::InvalidIdentifier);
        }
        for identity in std::iter::once(&claim.declared_class)
            .chain(claim.class.iter())
            .chain(claim.bases.iter().flatten())
        {
            required_text(&identity.symbol_id)?;
            required_text(&identity.qualified_name)?;
        }
        let provenance = &claim.provenance;
        digest(&provenance.active_model_set_hash)?;
        digest(&provenance.pack_digest)?;
        for text in [
            &provenance.pack_id,
            &provenance.pack_version,
            &provenance.producer,
            &provenance.producer_version,
            &provenance.record_id,
            &provenance.activation.source_kind,
            &provenance.activation.source_id,
        ] {
            required_text(text)?;
        }
        if let Some(rule_id) = &provenance.rule_id {
            required_text(rule_id)?;
        }
        if provenance.activation.status != "active" {
            return Err(ReportValueError::InvalidIdentifier);
        }
        validate_report_prose(&provenance.activation.reason)?;
        let evidence = &provenance.activation.matched_evidence;
        required_text(&evidence.language)?;
        required_text(&evidence.ecosystem)?;
        for coordinate in [&evidence.package, &evidence.module, &evidence.toolchain]
            .into_iter()
            .flatten()
        {
            required_text(&coordinate.name)?;
            if let Some(version) = &coordinate.version {
                required_text(version)?;
            }
            // Matched versions originate in the existing typed catalog
            // coordinate. Reuse that field's parser without imposing a new
            // spelling grammar on package/module names or producer versions.
            let _checked = brokk_bifrost_analysis::analyzer::semantic_model::CatalogCoordinate {
                name: coordinate.name.clone(),
                version: coordinate
                    .version
                    .as_deref()
                    .map(str::parse)
                    .transpose()
                    .map_err(|_| ReportValueError::InvalidIdentifier)?,
            };
        }
        for text in [&evidence.target, &evidence.configuration]
            .into_iter()
            .flatten()
        {
            required_text(text)?;
        }
        if let Some(artifact) = &evidence.artifact_sha256 {
            digest(artifact)?;
        }
        // Authored proof/completeness and ambiguity are evidence, not reasons
        // to discard an otherwise well-formed active contributor.
    }
    for reference in python_ancestry_type_refs(basis) {
        match reference {
            TypeRef::Projection { name, .. }
            | TypeRef::Named { name, .. }
            | TypeRef::TypeParameter { name } => required_text(name)?,
            TypeRef::Declared { id, .. } => required_text(id)?,
            TypeRef::FixedArray { length, .. } => required_text(length)?,
            TypeRef::Function { parameters, .. } => {
                for parameter in parameters {
                    if let Some(name) = &parameter.name {
                        required_text(name)?;
                    }
                }
            }
            TypeRef::Unknown
            | TypeRef::Array { .. }
            | TypeRef::ByRef { .. }
            | TypeRef::Pointer { .. }
            | TypeRef::Slice { .. }
            | TypeRef::Channel { .. }
            | TypeRef::Map { .. }
            | TypeRef::Wildcard { .. }
            | TypeRef::Tuple { .. } => {}
        }
    }
    Ok(())
}

impl PolicyQueryResultRef {
    pub fn file(path: WorkspaceRelativePath) -> Self {
        Self::File { path }
    }

    pub const fn result_domain(&self) -> Option<MatchResultDomain> {
        match self {
            Self::DependencyEvidence { .. } => Some(MatchResultDomain::DependencyEvidence),
            Self::ConfigurationFact { .. } => Some(MatchResultDomain::ConfigurationFact),
            Self::GenerationSite { .. } => Some(MatchResultDomain::GenerationSite),
            Self::Export { .. } => Some(MatchResultDomain::Export),
            Self::CrossDomain { .. } => Some(MatchResultDomain::CrossDomain),
            Self::StructuralMatch { .. } | Self::PythonHierarchyFact { .. } => {
                Some(MatchResultDomain::StructuralMatch)
            }
            Self::Binding { .. } => Some(MatchResultDomain::Binding),
            Self::LexicalScope { .. } => Some(MatchResultDomain::LexicalScope),
            Self::Occurrence { .. } => Some(MatchResultDomain::Occurrence),
            Self::Declaration { .. } => Some(MatchResultDomain::Declaration),
            Self::File { .. } => Some(MatchResultDomain::File),
            Self::ReferenceSite { .. } => Some(MatchResultDomain::ReferenceSite),
            Self::ReferenceEdge { .. } => Some(MatchResultDomain::ReferenceEdge),
            Self::CallSite { .. } => Some(MatchResultDomain::CallSite),
            Self::ExpressionSite { .. } => Some(MatchResultDomain::ExpressionSite),
            Self::JsxAttributeValue { .. } => Some(MatchResultDomain::JsxAttributeValue),
            Self::FieldWriteValue { .. } => Some(MatchResultDomain::FieldWriteValue),
            Self::MemberTargetAnalysis { .. }
            | Self::ReceiverAnalysis { .. }
            | Self::Unsupported { .. }
            | Self::Procedure { .. } => None,
        }
    }

    pub const fn location(&self) -> Option<&PolicySourceLocation> {
        match self {
            Self::DependencyEvidence { location, .. }
            | Self::ConfigurationFact { location, .. }
            | Self::GenerationSite { location, .. }
            | Self::Export { location, .. }
            | Self::CrossDomain { location, .. }
            | Self::StructuralMatch { location, .. }
            | Self::PythonHierarchyFact { location, .. }
            | Self::Binding { location, .. }
            | Self::LexicalScope { location, .. }
            | Self::Occurrence { location, .. }
            | Self::Declaration { location, .. }
            | Self::ReferenceSite { location, .. }
            | Self::ReferenceEdge { location, .. }
            | Self::CallSite { location, .. }
            | Self::ExpressionSite { location, .. }
            | Self::JsxAttributeValue { location, .. }
            | Self::MemberTargetAnalysis { location, .. }
            | Self::FieldWriteValue { location, .. }
            | Self::ReceiverAnalysis { location, .. } => Some(location),
            Self::File { .. } | Self::Procedure { .. } => None,
            Self::Unsupported { location, .. } => location.as_ref(),
        }
    }

    pub fn path(&self) -> Option<&str> {
        match self {
            Self::File { path } => Some(path.as_str()),
            Self::Procedure { source_owner } => Some(source_owner.path().as_str()),
            _ => self.location().map(PolicySourceLocation::path),
        }
    }

    pub fn validate(&self) -> Result<(), ReportValueError> {
        match self {
            Self::Procedure { source_owner } => {
                if source_owner.derivation()
                    != Some(crate::finding_identity::StableIdentityDerivation::CanonicalAstIdentity)
                {
                    return Err(ReportValueError::InvalidIdentifier);
                }
            }
            Self::DependencyEvidence {
                location,
                id,
                ecosystem,
                package,
                evidence_kind,
                scope,
                source_digest,
                version_requirement,
                exact_version,
                source,
                declared_by,
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(id)?;
                for text in [ecosystem, package, evidence_kind, scope, source_digest] {
                    validate_report_prose(text)?;
                }
                for text in [version_requirement, exact_version, source, declared_by]
                    .into_iter()
                    .flatten()
                {
                    validate_report_prose(text)?;
                }
            }
            Self::ConfigurationFact {
                location,
                id,
                fact_id,
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(id)?;
                validate_report_identifier(fact_id)?;
            }
            Self::GenerationSite {
                location,
                id,
                ast_id,
                kind,
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(id)?;
                if let Some(ast_id) = ast_id {
                    validate_report_identifier(ast_id)?;
                }
                validate_report_identifier(kind)?;
            }
            Self::Export {
                location,
                id,
                form,
                exported_name,
                target_fq_name,
                local_definition,
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(id)?;
                validate_report_identifier(form)?;
                validate_report_prose(exported_name)?;
                if let Some(target_fq_name) = target_fq_name {
                    validate_report_prose(target_fq_name)?;
                }
                if let Some(local_definition) = local_definition {
                    local_definition.validate()?;
                }
            }
            Self::CrossDomain {
                location: _,
                id,
                operator,
                domain,
                code_id,
                configuration_id,
                configuration_location,
                dependency_mitigation,
            } => {
                if let Some(mitigation) = dependency_mitigation {
                    mitigation.validate()?;
                }
                validate_report_identifier(id)?;
                validate_report_identifier(operator)?;
                validate_report_identifier(domain)?;
                for identifier in [code_id, configuration_id].into_iter().flatten() {
                    validate_report_identifier(identifier)?;
                }
                if let Some(location) = configuration_location {
                    require_span_bearing(location)?;
                }
            }
            Self::PythonHierarchyFact {
                id,
                root_id,
                declaration_id,
                owner_id,
                target_id,
                target_owner_id,
                fact_kind,
                outcome,
                coverage,
                reason,
                location,
                ancestry_basis,
            } => {
                require_span_bearing(location)?;
                validate_report_prose(id)?;
                validate_report_prose(root_id)?;
                for id in [declaration_id, owner_id, target_id, target_owner_id]
                    .into_iter()
                    .flatten()
                {
                    validate_report_prose(id)?;
                }
                validate_report_identifier(fact_kind)?;
                validate_report_identifier(outcome)?;
                if !matches!(coverage.as_str(), "complete" | "open") {
                    return Err(ReportValueError::InvalidIdentifier);
                }
                if let Some(reason) = reason {
                    validate_report_identifier(reason)?;
                }
                validate_python_ancestry_basis(ancestry_basis)?;
            }
            Self::StructuralMatch {
                kind,
                location,
                identity,
            }
            | Self::Declaration {
                kind,
                location,
                identity,
                ..
            } => {
                validate_report_identifier(kind)?;
                require_span_bearing(location)?;
                validate_identity_path(identity.as_ref(), location)?;
            }
            Self::Binding {
                id,
                ast_id,
                name,
                location,
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(id)?;
                if let Some(ast_id) = ast_id {
                    validate_report_identifier(ast_id)?;
                }
                validate_report_prose(name)?;
            }
            Self::LexicalScope {
                id,
                ast_id,
                location,
                ..
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(id)?;
                if let Some(ast_id) = ast_id {
                    validate_report_identifier(ast_id)?;
                }
            }
            Self::Occurrence {
                id,
                ast_id,
                class,
                role,
                namespace,
                location,
            } => {
                require_span_bearing(location)?;
                for identifier in [id, ast_id, class, role, namespace] {
                    validate_report_identifier(identifier)?;
                }
            }
            Self::File { .. } => {}
            Self::ReferenceEdge {
                location,
                id,
                ast_id,
                target_fq_name,
                reference_facets,
                ..
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(id)?;
                if let Some(ast_id) = ast_id {
                    validate_report_identifier(ast_id)?;
                }
                validate_report_prose(target_fq_name)?;
                for label in reference_facets
                    .known
                    .iter()
                    .chain(&reference_facets.undecided)
                {
                    validate_report_identifier(label)?;
                }
            }
            Self::ReferenceSite {
                location,
                target_fq_name,
                usage_kind,
                reference_facets,
                ..
            } => {
                require_span_bearing(location)?;
                validate_report_prose(target_fq_name)?;
                if let Some(usage_kind) = usage_kind {
                    validate_report_identifier(usage_kind)?;
                }
                for label in reference_facets
                    .known
                    .iter()
                    .chain(&reference_facets.undecided)
                {
                    validate_report_identifier(label)?;
                }
            }
            Self::CallSite {
                location,
                caller_fq_name,
                caller_identity,
                callee_fq_name,
                ..
            } => {
                require_span_bearing(location)?;
                validate_identity_path(caller_identity.as_ref(), location)?;
                validate_report_prose(caller_fq_name)?;
                validate_report_prose(callee_fq_name)?;
            }
            Self::ExpressionSite {
                location,
                input_kind,
                parameter_name,
                ..
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(input_kind)?;
                if let Some(parameter_name) = parameter_name {
                    validate_report_prose(parameter_name)?;
                }
            }
            Self::JsxAttributeValue {
                location,
                ast_id,
                element_identity,
                coverage,
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(ast_id)?;
                validate_report_identifier(element_identity)?;
                validate_report_identifier(coverage)?;
            }
            Self::MemberTargetAnalysis {
                location,
                outcome,
                coverage,
                capture,
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(outcome)?;
                validate_report_identifier(coverage)?;
                if let Some(capture) = capture {
                    validate_report_prose(capture)?;
                }
            }
            Self::FieldWriteValue {
                location,
                assignment_ast_id,
                rhs_ast_id,
                receiver_identity_id,
                member_target_id,
                proof,
                completeness,
                coverage,
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(assignment_ast_id)?;
                validate_report_identifier(rhs_ast_id)?;
                // Receiver and member identities are opaque analyzer ids, not
                // report identifiers: a source declaration id is
                // `decl:v1:<hex>`, a modeled member is its dotted name.
                validate_report_prose(receiver_identity_id)?;
                validate_report_prose(member_target_id)?;
                validate_report_identifier(proof)?;
                validate_report_identifier(completeness)?;
                validate_report_identifier(coverage)?;
            }
            Self::ReceiverAnalysis {
                location,
                analysis_kind,
                outcome,
                capture,
                ..
            } => {
                require_span_bearing(location)?;
                validate_report_identifier(analysis_kind)?;
                validate_report_identifier(outcome)?;
                if let Some(capture) = capture {
                    validate_report_prose(capture)?;
                }
            }
            Self::Unsupported {
                query_result_kind, ..
            } => validate_report_identifier(query_result_kind)?,
        }
        if let Self::Declaration { fq_name, .. } = self {
            validate_report_prose(fq_name)?;
        }
        Ok(())
    }

    fn terminal_shape(&self) -> Option<(MatchResultDomain, &str, Option<&PolicySourceLocation>)> {
        Some((self.result_domain()?, self.path()?, self.location()))
    }

    fn tighten_owned_storage(&mut self) {
        match self {
            Self::Procedure { .. } => {}
            Self::DependencyEvidence {
                id,
                ecosystem,
                package,
                evidence_kind,
                scope,
                source_digest,
                version_requirement,
                exact_version,
                source,
                declared_by,
                ..
            } => {
                for text in [id, ecosystem, package, evidence_kind, scope, source_digest] {
                    tighten_string(text);
                }
                for text in [version_requirement, exact_version, source, declared_by]
                    .into_iter()
                    .flatten()
                {
                    tighten_string(text);
                }
            }
            Self::ConfigurationFact { id, fact_id, .. } => {
                tighten_string(id);
                tighten_string(fact_id);
            }
            Self::GenerationSite {
                id, ast_id, kind, ..
            } => {
                tighten_string(id);
                if let Some(ast_id) = ast_id {
                    tighten_string(ast_id);
                }
                tighten_string(kind);
            }
            Self::Export {
                id,
                form,
                exported_name,
                target_fq_name,
                local_definition,
                ..
            } => {
                tighten_string(id);
                tighten_string(form);
                tighten_string(exported_name);
                if let Some(target_fq_name) = target_fq_name {
                    tighten_string(target_fq_name);
                }
                if let Some(local_definition) = local_definition {
                    local_definition.tighten();
                }
            }
            Self::CrossDomain {
                id,
                operator,
                domain,
                code_id,
                configuration_id,
                dependency_mitigation,
                ..
            } => {
                if let Some(mitigation) = dependency_mitigation {
                    mitigation.tighten_storage();
                }
                tighten_string(id);
                tighten_string(operator);
                tighten_string(domain);
                for identifier in [code_id, configuration_id].into_iter().flatten() {
                    tighten_string(identifier);
                }
            }
            Self::PythonHierarchyFact {
                id,
                root_id,
                declaration_id,
                owner_id,
                target_id,
                target_owner_id,
                fact_kind,
                outcome,
                coverage,
                reason,
                ..
            } => {
                tighten_string(id);
                tighten_string(root_id);
                for id in [declaration_id, owner_id, target_id, target_owner_id]
                    .into_iter()
                    .flatten()
                {
                    tighten_string(id);
                }
                tighten_string(fact_kind);
                tighten_string(outcome);
                tighten_string(coverage);
                if let Some(reason) = reason {
                    tighten_string(reason);
                }
            }
            Self::StructuralMatch { kind, .. } => tighten_string(kind),
            Self::Binding {
                id, ast_id, name, ..
            } => {
                tighten_string(id);
                if let Some(ast_id) = ast_id {
                    tighten_string(ast_id);
                }
                tighten_string(name);
            }
            Self::LexicalScope { id, ast_id, .. } => {
                tighten_string(id);
                if let Some(ast_id) = ast_id {
                    tighten_string(ast_id);
                }
            }
            Self::Occurrence {
                id,
                ast_id,
                class,
                role,
                namespace,
                ..
            } => {
                for identifier in [id, ast_id, class, role, namespace] {
                    tighten_string(identifier);
                }
            }
            Self::Declaration { kind, fq_name, .. } => {
                tighten_string(kind);
                tighten_string(fq_name);
            }
            Self::File { .. } => {}
            Self::ReferenceEdge {
                id,
                ast_id,
                target_fq_name,
                ..
            } => {
                tighten_string(id);
                if let Some(ast_id) = ast_id {
                    tighten_string(ast_id);
                }
                tighten_string(target_fq_name);
            }
            Self::ReferenceSite {
                target_fq_name,
                usage_kind,
                ..
            } => {
                tighten_string(target_fq_name);
                if let Some(usage_kind) = usage_kind {
                    tighten_string(usage_kind);
                }
            }
            Self::CallSite {
                caller_fq_name,
                callee_fq_name,
                ..
            } => {
                tighten_string(caller_fq_name);
                tighten_string(callee_fq_name);
            }
            Self::ExpressionSite {
                input_kind,
                parameter_name,
                ..
            } => {
                tighten_string(input_kind);
                if let Some(parameter_name) = parameter_name {
                    tighten_string(parameter_name);
                }
            }
            Self::JsxAttributeValue {
                ast_id,
                element_identity,
                coverage,
                ..
            } => {
                tighten_string(ast_id);
                tighten_string(element_identity);
                tighten_string(coverage);
            }
            Self::MemberTargetAnalysis {
                outcome,
                coverage,
                capture,
                ..
            } => {
                tighten_string(outcome);
                tighten_string(coverage);
                if let Some(capture) = capture {
                    tighten_string(capture);
                }
            }
            Self::FieldWriteValue {
                assignment_ast_id,
                rhs_ast_id,
                receiver_identity_id,
                member_target_id,
                proof,
                completeness,
                coverage,
                ..
            } => {
                tighten_string(assignment_ast_id);
                tighten_string(rhs_ast_id);
                tighten_string(receiver_identity_id);
                tighten_string(member_target_id);
                tighten_string(proof);
                tighten_string(completeness);
                tighten_string(coverage);
            }
            Self::ReceiverAnalysis {
                analysis_kind,
                outcome,
                capture,
                ..
            } => {
                tighten_string(analysis_kind);
                tighten_string(outcome);
                if let Some(capture) = capture {
                    tighten_string(capture);
                }
            }
            Self::Unsupported {
                query_result_kind, ..
            } => tighten_string(query_result_kind),
        }
    }
}

impl RetainedSize for PolicyQueryResultRef {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::Procedure { source_owner } => retained_extra(source_owner),
            Self::DependencyEvidence {
                location,
                id,
                ecosystem,
                package,
                evidence_kind,
                scope,
                source_digest,
                version_requirement,
                exact_version,
                source,
                declared_by,
            } => retained_extra(location)
                .saturating_add(
                    [id, ecosystem, package, evidence_kind, scope, source_digest]
                        .iter()
                        .map(|s| s.capacity())
                        .sum::<usize>(),
                )
                .saturating_add(
                    [version_requirement, exact_version, source, declared_by]
                        .iter()
                        .filter_map(|s| s.as_ref())
                        .map(|s| s.capacity())
                        .sum::<usize>(),
                ),
            Self::ConfigurationFact {
                location,
                id,
                fact_id,
            } => retained_extra(location)
                .saturating_add(id.capacity())
                .saturating_add(fact_id.capacity()),
            Self::GenerationSite {
                location,
                id,
                ast_id,
                kind,
            } => retained_extra(location)
                .saturating_add(id.capacity())
                .saturating_add(retained_extra(ast_id))
                .saturating_add(kind.capacity()),
            Self::Export {
                location,
                id,
                form,
                exported_name,
                target_fq_name,
                local_definition,
            } => retained_extra(location)
                .saturating_add(id.capacity())
                .saturating_add(form.capacity())
                .saturating_add(exported_name.capacity())
                .saturating_add(retained_extra(target_fq_name))
                .saturating_add(
                    local_definition
                        .as_ref()
                        .map_or(0, PolicyExportLocalDefinition::retained_extra),
                ),
            Self::CrossDomain {
                location,
                id,
                operator,
                domain,
                code_id,
                configuration_id,
                configuration_location,
                dependency_mitigation,
            } => retained_extra(location)
                .saturating_add(id.capacity())
                .saturating_add(operator.capacity())
                .saturating_add(domain.capacity())
                .saturating_add(retained_extra(code_id))
                .saturating_add(retained_extra(configuration_id))
                .saturating_add(retained_extra(configuration_location))
                .saturating_add(retained_extra(dependency_mitigation)),
            Self::PythonHierarchyFact {
                id,
                root_id,
                declaration_id,
                owner_id,
                target_id,
                target_owner_id,
                fact_kind,
                outcome,
                coverage,
                reason,
                location,
                ancestry_basis,
            } => id
                .capacity()
                .saturating_add(root_id.capacity())
                .saturating_add(retained_extra(declaration_id))
                .saturating_add(retained_extra(owner_id))
                .saturating_add(retained_extra(target_id))
                .saturating_add(retained_extra(target_owner_id))
                .saturating_add(fact_kind.capacity())
                .saturating_add(outcome.capacity())
                .saturating_add(coverage.capacity())
                .saturating_add(retained_extra(reason))
                .saturating_add(retained_extra(location))
                .saturating_add(python_ancestry_retained_bytes(ancestry_basis)),
            Self::StructuralMatch {
                kind,
                location,
                identity,
            } => kind
                .capacity()
                .saturating_add(retained_extra(location))
                .saturating_add(retained_extra(identity)),
            Self::Binding {
                id,
                ast_id,
                name,
                location,
            } => id
                .capacity()
                .saturating_add(retained_extra(ast_id))
                .saturating_add(name.capacity())
                .saturating_add(retained_extra(location)),
            Self::LexicalScope {
                id,
                ast_id,
                location,
                ..
            } => id
                .capacity()
                .saturating_add(retained_extra(ast_id))
                .saturating_add(retained_extra(location)),
            Self::Occurrence {
                id,
                ast_id,
                class,
                role,
                namespace,
                location,
            } => [id, ast_id, class, role, namespace]
                .iter()
                .map(|value| value.capacity())
                .sum::<usize>()
                .saturating_add(retained_extra(location)),
            Self::Declaration {
                kind,
                fq_name,
                location,
                identity,
            } => kind
                .capacity()
                .saturating_add(fq_name.capacity())
                .saturating_add(retained_extra(location))
                .saturating_add(retained_extra(identity)),
            Self::File { path } => retained_extra(path),
            Self::ReferenceEdge {
                location,
                id,
                ast_id,
                target_fq_name,
                reference_facets,
                ..
            } => retained_extra(location)
                .saturating_add(id.capacity())
                .saturating_add(retained_extra(ast_id))
                .saturating_add(target_fq_name.capacity())
                .saturating_add(retained_extra(&reference_facets.known))
                .saturating_add(retained_extra(&reference_facets.undecided)),
            Self::ReferenceSite {
                location,
                target_fq_name,
                target_identity,
                usage_kind,
                reference_facets,
                ..
            } => retained_extra(location)
                .saturating_add(target_fq_name.capacity())
                .saturating_add(retained_extra(target_identity))
                .saturating_add(retained_extra(usage_kind))
                .saturating_add(retained_extra(&reference_facets.known))
                .saturating_add(retained_extra(&reference_facets.undecided)),
            Self::CallSite {
                location,
                caller_fq_name,
                caller_identity,
                callee_fq_name,
                callee_identity,
                ..
            } => retained_extra(location)
                .saturating_add(caller_fq_name.capacity())
                .saturating_add(retained_extra(caller_identity))
                .saturating_add(callee_fq_name.capacity())
                .saturating_add(retained_extra(callee_identity)),
            Self::ExpressionSite {
                location,
                input_kind,
                parameter_name,
                ..
            } => retained_extra(location)
                .saturating_add(input_kind.capacity())
                .saturating_add(retained_extra(parameter_name)),
            Self::JsxAttributeValue {
                location,
                ast_id,
                element_identity,
                coverage,
            } => retained_extra(location)
                .saturating_add(ast_id.capacity())
                .saturating_add(element_identity.capacity())
                .saturating_add(coverage.capacity()),
            Self::MemberTargetAnalysis {
                location,
                outcome,
                coverage,
                capture,
            } => retained_extra(location)
                .saturating_add(outcome.capacity())
                .saturating_add(coverage.capacity())
                .saturating_add(retained_extra(capture)),
            Self::FieldWriteValue {
                location,
                assignment_ast_id,
                rhs_ast_id,
                receiver_identity_id,
                member_target_id,
                proof,
                completeness,
                coverage,
            } => retained_extra(location)
                .saturating_add(assignment_ast_id.capacity())
                .saturating_add(rhs_ast_id.capacity())
                .saturating_add(receiver_identity_id.capacity())
                .saturating_add(member_target_id.capacity())
                .saturating_add(proof.capacity())
                .saturating_add(completeness.capacity())
                .saturating_add(coverage.capacity()),
            Self::ReceiverAnalysis {
                location,
                analysis_kind,
                outcome,
                capture,
            } => retained_extra(location)
                .saturating_add(analysis_kind.capacity())
                .saturating_add(outcome.capacity())
                .saturating_add(retained_extra(capture)),
            Self::Unsupported {
                query_result_kind,
                location,
            } => query_result_kind
                .capacity()
                .saturating_add(retained_extra(location)),
        })
    }
}

/// Read one workspace-relative path back through its own validating parser.
///
/// A stored path that is absolute, carries a platform prefix, or names a
/// component no workspace path may name is a load error: the finding it belongs
/// to would locate itself somewhere the workspace does not reach.
fn deserialize_workspace_path<'de, D>(deserializer: D) -> Result<WorkspaceRelativePath, D::Error>
where
    D: Deserializer<'de>,
{
    let wire = String::deserialize(deserializer)?;
    WorkspaceRelativePath::new(&wire).map_err(de::Error::custom)
}

fn require_span_bearing(location: &PolicySourceLocation) -> Result<(), ReportValueError> {
    if location.is_artifact_only() {
        return Err(ReportValueError::ResultLocationMustHaveSpan);
    }
    Ok(())
}

fn validate_identity_path(
    identity: Option<&StableSemanticIdentity>,
    location: &PolicySourceLocation,
) -> Result<(), ReportValueError> {
    if identity.is_some_and(|identity| identity.path().as_str() != location.path()) {
        return Err(ReportValueError::StableIdentityPathMismatch);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyQueryProof {
    Exact,
    Resolved,
    NameBased,
    Ambiguous,
    Unknown,
}

/// The authored identity that closed a residual dispatch arm (#2342).
///
/// A `ProvenBySummary` run trusts this claim to describe a call's target set,
/// not only that target's transfers. The model id, content hash, and contract
/// version are the same fields `AuthoredArmClosure` retains on the analysis
/// result.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct AuthoredArmClosureEvidence {
    model: String,
    content: String,
    contract_version: u32,
}

impl AuthoredArmClosureEvidence {
    pub fn try_new(
        model: impl Into<String>,
        content: impl Into<String>,
        contract_version: u32,
    ) -> Result<Self, ReportValueError> {
        let mut model = model.into();
        let mut content = content.into();
        validate_report_prose(&model)?;
        validate_report_identifier(&content)?;
        if model.is_empty() {
            return Err(ReportValueError::EmptyIdentifier);
        }
        if contract_version == 0 {
            return Err(ReportValueError::EmptyIdentifier);
        }
        tighten_string(&mut model);
        tighten_string(&mut content);
        Ok(Self {
            model,
            content,
            contract_version,
        })
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    pub fn content(&self) -> &str {
        &self.content
    }

    pub const fn contract_version(&self) -> u32 {
        self.contract_version
    }

    pub fn to_proof_reason(&self) -> ProofReason {
        ProofReason::AuthoredArmClosure {
            model: self.model.clone(),
            content: self.content.clone(),
            contract_version: self.contract_version,
        }
    }
}

impl RetainedSize for AuthoredArmClosureEvidence {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(self, [self.model.capacity(), self.content.capacity()])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProofMetadata {
    state: ProofState,
    reasons: Vec<ProofReason>,
    evidence_refs: Vec<EvidenceRef>,
}

impl ProofMetadata {
    pub fn try_new(
        state: ProofState,
        mut reasons: Vec<ProofReason>,
        mut evidence_refs: Vec<EvidenceRef>,
    ) -> Result<Self, ReportValueError> {
        if reasons.len() > MAX_TYPED_REASONS {
            return Err(ReportValueError::TooManyItems {
                field: "proof_reasons",
                max_items: MAX_TYPED_REASONS,
            });
        }
        if evidence_refs.len() > MAX_EVIDENCE_REFS {
            return Err(ReportValueError::TooManyItems {
                field: "proof_evidence_refs",
                max_items: MAX_EVIDENCE_REFS,
            });
        }
        for reason in &reasons {
            reason.validate()?;
        }
        reasons.sort();
        reasons.dedup();
        evidence_refs.sort();
        evidence_refs.dedup();
        tighten_vec(&mut reasons);
        tighten_vec(&mut evidence_refs);
        let proof = Self {
            state,
            reasons,
            evidence_refs,
        };
        if u64::try_from(proof.retained_size()).unwrap_or(u64::MAX) > MAX_EVIDENCE_BYTES {
            return Err(ReportValueError::TooManyBytes {
                field: "proof_metadata",
                max_bytes: MAX_EVIDENCE_BYTES,
            });
        }
        Ok(proof)
    }

    pub const fn state(&self) -> ProofState {
        self.state
    }

    pub fn reasons(&self) -> &[ProofReason] {
        &self.reasons
    }

    pub fn evidence_refs(&self) -> &[EvidenceRef] {
        &self.evidence_refs
    }
}

impl RetainedSize for ProofMetadata {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(
            self,
            [
                retained_extra(&self.reasons),
                retained_extra(&self.evidence_refs),
            ],
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofState {
    Proven,
    Unproven,
    Ambiguous,
}

impl ProofState {
    /// The stable snake_case tag, byte-identical to the serde serialization.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Proven => "proven",
            Self::Unproven => "unproven",
            Self::Ambiguous => "ambiguous",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProofReason {
    DirectStructuralMatch,
    ResolvedDeclaration,
    ResolvedReference,
    ExactCallTarget,
    DataflowWitness,
    TypestateWitness,
    AmbiguousTarget,
    PartialWitness,
    AnalyzerEvidence {
        code: String,
    },
    /// An authored-complete external summary closed this run's residual
    /// dispatch arm. The fields name that claim (#2342).
    AuthoredArmClosure {
        model: String,
        content: String,
        contract_version: u32,
    },
}

impl ProofReason {
    /// The stable snake_case tag. Analyzer evidence carries its own code, which
    /// is the more specific answer, so the code is the label.
    pub fn label(&self) -> &str {
        match self {
            Self::DirectStructuralMatch => "direct_structural_match",
            Self::ResolvedDeclaration => "resolved_declaration",
            Self::ResolvedReference => "resolved_reference",
            Self::ExactCallTarget => "exact_call_target",
            Self::DataflowWitness => "dataflow_witness",
            Self::TypestateWitness => "typestate_witness",
            Self::AmbiguousTarget => "ambiguous_target",
            Self::PartialWitness => "partial_witness",
            Self::AnalyzerEvidence { code } => code.as_str(),
            Self::AuthoredArmClosure { .. } => "authored_arm_closure",
        }
    }

    pub fn analyzer_evidence(code: impl Into<String>) -> Result<Self, ReportValueError> {
        let code = normalized_report_identifier(code)?;
        Ok(Self::AnalyzerEvidence { code })
    }

    fn validate(&self) -> Result<(), ReportValueError> {
        match self {
            Self::AnalyzerEvidence { code } => validate_report_identifier(code)?,
            Self::AuthoredArmClosure { model, content, .. } => {
                validate_report_prose(model)?;
                validate_report_identifier(content)?;
            }
            _ => {}
        }
        Ok(())
    }
}

impl RetainedSize for ProofReason {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::AnalyzerEvidence { code } => code.capacity(),
            Self::AuthoredArmClosure { model, content, .. } => {
                model.capacity().saturating_add(content.capacity())
            }
            _ => 0,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct RelatedPolicyLocation {
    relationship: PolicyLocationRelationship,
    location: PolicySourceLocation,
    evidence_refs: Vec<EvidenceRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
}

impl RelatedPolicyLocation {
    pub fn try_new(
        relationship: PolicyLocationRelationship,
        location: PolicySourceLocation,
        mut evidence_refs: Vec<EvidenceRef>,
    ) -> Result<Self, ReportValueError> {
        if evidence_refs.len() > MAX_EVIDENCE_REFS {
            return Err(ReportValueError::TooManyItems {
                field: "related_location_evidence_refs",
                max_items: MAX_EVIDENCE_REFS,
            });
        }
        evidence_refs.sort();
        evidence_refs.dedup();
        tighten_vec(&mut evidence_refs);
        let related = Self {
            label: None,
            relationship,
            location,
            evidence_refs,
        };
        if u64::try_from(related.retained_size()).unwrap_or(u64::MAX) > MAX_EVIDENCE_BYTES {
            return Err(ReportValueError::TooManyBytes {
                field: "related_location",
                max_bytes: MAX_EVIDENCE_BYTES,
            });
        }
        Ok(related)
    }

    /// Attribute analyzer evidence without introducing another location type.
    pub fn with_label(mut self, label: String) -> Result<Self, ReportValueError> {
        validate_report_prose(&label)?;
        self.label = Some(label);
        Ok(self)
    }

    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    pub const fn relationship(&self) -> PolicyLocationRelationship {
        self.relationship
    }

    pub const fn location(&self) -> &PolicySourceLocation {
        &self.location
    }

    pub fn evidence_refs(&self) -> &[EvidenceRef] {
        &self.evidence_refs
    }
}

impl RetainedSize for RelatedPolicyLocation {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(retained_extra(&self.location))
            .saturating_add(retained_extra(&self.evidence_refs))
            .saturating_add(self.label.as_ref().map_or(0, String::capacity))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyLocationRelationship {
    Source,
    Sink,
    Origin,
    Evidence,
    WitnessStep,
    Declaration,
    CallTarget,
    /// The captured AST node an assertion was evaluated at.
    Subject,
    /// The occurrence an assertion required but did not find.
    ExpectedOccurrence,
    /// A later member access masked by the first access raising.
    AlsoFailsAt,
    /// One occurrence row that actually joined to the subject node.
    ActualOccurrence,
    /// The candidate the resolver selected for the asserted reference.
    SelectedCandidate,
    /// One further candidate the resolver considered for that reference.
    ConsideredCandidate,
    /// The binding in effect at the asserted reference.
    BindingOf,
    /// The lexical scope that binding is declared in.
    DeclaringScope,
    /// The generation site a generation assert fired on (#1476).
    GenerationSite,
    /// One declaration that site materialized, located at its naming argument.
    GeneratedDeclaration,
    /// The declared persistence-store write a store-fed finding crossed.
    StoreWrite,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BoundedWitness {
    id: WitnessId,
    steps: Vec<WitnessStep>,
    truncated: bool,
    omitted_steps_lower_bound: u64,
    retained_bytes: u64,
}

impl BoundedWitness {
    pub fn try_new(
        id: WitnessId,
        mut steps: Vec<WitnessStep>,
        truncated: bool,
        omitted_steps_lower_bound: u64,
    ) -> Result<Self, ReportValueError> {
        if steps.is_empty() {
            return Err(ReportValueError::EmptyCollection {
                field: "witness_steps",
            });
        }
        if steps.len() > MAX_WITNESS_STEPS {
            return Err(ReportValueError::TooManyItems {
                field: "witness_steps",
                max_items: MAX_WITNESS_STEPS,
            });
        }
        if truncated != (omitted_steps_lower_bound > 0) {
            return Err(ReportValueError::InconsistentTruncation {
                field: "witness_steps",
            });
        }
        for step in &steps {
            step.validate()?;
        }
        tighten_vec(&mut steps);
        let mut witness = Self {
            id,
            steps,
            truncated,
            omitted_steps_lower_bound,
            retained_bytes: 0,
        };
        witness.retained_bytes = u64::try_from(witness.retained_size()).unwrap_or(u64::MAX);
        if witness.retained_bytes > MAX_WITNESS_BYTES {
            return Err(ReportValueError::TooManyBytes {
                field: "witness",
                max_bytes: MAX_WITNESS_BYTES,
            });
        }
        Ok(witness)
    }

    pub const fn id(&self) -> &WitnessId {
        &self.id
    }

    pub fn steps(&self) -> &[WitnessStep] {
        &self.steps
    }

    pub const fn truncated(&self) -> bool {
        self.truncated
    }

    pub const fn omitted_steps_lower_bound(&self) -> u64 {
        self.omitted_steps_lower_bound
    }

    pub const fn retained_bytes(&self) -> u64 {
        self.retained_bytes
    }
}

impl RetainedSize for BoundedWitness {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(
            self,
            [retained_extra(&self.id), retained_extra(&self.steps)],
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WitnessStep {
    kind: WitnessStepKind,
    location: Option<PolicySourceLocation>,
    label: String,
    evidence_refs: Vec<EvidenceRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provenance: Option<Box<WitnessStepProvenance>>,
}

impl WitnessStep {
    pub fn try_new(
        kind: WitnessStepKind,
        location: Option<PolicySourceLocation>,
        label: impl Into<String>,
        evidence_refs: Vec<EvidenceRef>,
    ) -> Result<Self, ReportValueError> {
        Self::try_new_with_provenance(kind, location, label, evidence_refs, None)
    }

    pub fn try_new_with_provenance(
        kind: WitnessStepKind,
        location: Option<PolicySourceLocation>,
        label: impl Into<String>,
        mut evidence_refs: Vec<EvidenceRef>,
        provenance: Option<WitnessStepProvenance>,
    ) -> Result<Self, ReportValueError> {
        if evidence_refs.len() > MAX_EVIDENCE_REFS {
            return Err(ReportValueError::TooManyItems {
                field: "witness_step_evidence_refs",
                max_items: MAX_EVIDENCE_REFS,
            });
        }
        evidence_refs.sort();
        evidence_refs.dedup();
        tighten_vec(&mut evidence_refs);
        let mut label = label.into();
        tighten_string(&mut label);
        let step = Self {
            kind,
            location,
            label,
            evidence_refs,
            provenance: provenance.map(Box::new),
        };
        step.validate()?;
        Ok(step)
    }

    fn validate(&self) -> Result<(), ReportValueError> {
        validate_report_prose(&self.label)?;
        if self.evidence_refs.len() > MAX_EVIDENCE_REFS {
            return Err(ReportValueError::TooManyItems {
                field: "witness_step_evidence_refs",
                max_items: MAX_EVIDENCE_REFS,
            });
        }
        if let Some(WitnessStepProvenance::DeclaredStore {
            store,
            write_instance,
            write_key,
            read_instance,
            read_key,
            ..
        }) = self.provenance.as_deref()
        {
            validate_report_identifier(store)?;
            write_instance.validate()?;
            write_key.validate()?;
            read_instance.validate()?;
            read_key.validate()?;
        }
        if let Some(WitnessStepProvenance::ProcedureSummary { fingerprint }) =
            self.provenance.as_deref()
        {
            validate_report_identifier(fingerprint)?;
        }
        if let Some(provenance @ WitnessStepProvenance::AdmittedPatternProjection { binder, .. }) =
            self.provenance.as_deref()
            && (self.kind != WitnessStepKind::Source
                || self.location.as_ref() != Some(binder)
                || !admitted_pattern_provenance_is_valid(provenance))
        {
            return Err(ReportValueError::InvalidPatternProvenance);
        }
        Ok(())
    }

    pub const fn kind(&self) -> WitnessStepKind {
        self.kind
    }

    pub const fn location(&self) -> Option<&PolicySourceLocation> {
        self.location.as_ref()
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn evidence_refs(&self) -> &[EvidenceRef] {
        &self.evidence_refs
    }

    pub fn provenance(&self) -> Option<&WitnessStepProvenance> {
        self.provenance.as_deref()
    }
}

impl RetainedSize for WitnessStep {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(retained_extra(&self.location))
            .saturating_add(self.label.capacity())
            .saturating_add(retained_extra(&self.evidence_refs))
            .saturating_add(
                self.provenance
                    .as_deref()
                    .map_or(0, RetainedSize::retained_size),
            )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
// Keep the existing DeclaredStore public fields and serialized shape intact.
#[allow(clippy::large_enum_variant)]
pub enum WitnessStepProvenance {
    /// Exact selected procedure-summary key for a modeled transfer.
    ProcedureSummary { fingerprint: String },
    /// Selected external tuple field and the reads that admitted its binder.
    AdmittedPatternProjection {
        pack_digest: String,
        record_id: String,
        constructor: String,
        import_chain: Vec<String>,
        /// A written alias or a long route was shortened to fit the report's
        /// bounded-evidence limits. It says only that something was shortened.
        import_chain_truncated: bool,
        /// Whether the chain shows every hop the resolver followed. A name
        /// reached through a re-export in another module, a namespace alias or
        /// a glob is not fully shown, whether or not anything was shortened.
        import_route_complete: bool,
        position: u32,
        layout_arity: u32,
        field_id: String,
        binder: PolicySourceLocation,
        receipt_digest: [u8; 32],
    },
    DeclaredStore {
        write_model: ResolvedEndpointIdentity,
        read_model: ResolvedEndpointIdentity,
        store: String,
        write_instance: StoreDimensionEvidence,
        write_key: StoreDimensionEvidence,
        read_instance: StoreDimensionEvidence,
        read_key: StoreDimensionEvidence,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum StoreDimensionEvidence {
    Undeclared,
    Unproven,
    Proven { identities: Vec<String> },
}

impl StoreDimensionEvidence {
    fn validate(&self) -> Result<(), ReportValueError> {
        if let Self::Proven { identities } = self {
            if identities.is_empty() || identities.len() > MAX_EVIDENCE_REFS {
                return Err(ReportValueError::TooManyItems {
                    field: "store_dimension_identities",
                    max_items: MAX_EVIDENCE_REFS,
                });
            }
            for identity in identities {
                validate_report_identifier(identity)?;
            }
        }
        Ok(())
    }
}

/// Whether an admitted-pattern provenance satisfies the report's evidence
/// bounds. The record and field IDs take the pack format's stable-ID limit; the
/// constructor and the declaration entry that ends the route are qualified
/// names, which the pack bounds as text, so they take that larger limit and
/// every name a pack accepts is reportable. The written route entries before the
/// declaration take the report's shorter identifier limit, which
/// `bound_import_chain` enforces. Anything else is not provenance this report
/// can carry.
pub(crate) fn admitted_pattern_provenance_is_valid(provenance: &WitnessStepProvenance) -> bool {
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        DEFAULT_MAX_TEXT_BYTES, MAX_STABLE_ID_BYTES,
    };
    let WitnessStepProvenance::AdmittedPatternProjection {
        pack_digest,
        record_id,
        constructor,
        import_chain,
        position,
        layout_arity,
        field_id,
        binder,
        receipt_digest,
        ..
    } = provenance
    else {
        return false;
    };
    let id_ok = [record_id, field_id]
        .into_iter()
        .all(|value| !value.is_empty() && value.len() <= MAX_STABLE_ID_BYTES);
    let name_ok = !constructor.is_empty() && constructor.len() <= DEFAULT_MAX_TEXT_BYTES;
    let declaration_ok = id_ok && name_ok;
    let route_ok = import_chain.iter().enumerate().all(|(index, value)| {
        let limit = if index + 1 == import_chain.len() {
            DEFAULT_MAX_TEXT_BYTES
        } else {
            MAX_REPORT_IDENTIFIER_BYTES
        };
        !value.is_empty() && value.len() <= limit
    });
    binder.byte_span().is_some()
        && *layout_arity != 0
        && *position < *layout_arity
        && (2..=8).contains(&import_chain.len())
        && import_chain.last() == Some(constructor)
        && pack_digest.len() == 64
        && pack_digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        && *receipt_digest != [0; 32]
        && declaration_ok
        && route_ok
}

impl RetainedSize for WitnessStepProvenance {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::ProcedureSummary { fingerprint } => fingerprint.capacity(),
            Self::AdmittedPatternProjection {
                pack_digest,
                record_id,
                constructor,
                import_chain,
                field_id,
                binder,
                ..
            } => pack_digest
                .capacity()
                .saturating_add(record_id.capacity())
                .saturating_add(constructor.capacity())
                .saturating_add(retained_extra(import_chain))
                .saturating_add(field_id.capacity())
                .saturating_add(retained_extra(binder)),
            Self::DeclaredStore {
                write_model,
                read_model,
                store,
                write_instance,
                write_key,
                read_instance,
                read_key,
            } => retained_extra(write_model)
                .saturating_add(retained_extra(read_model))
                .saturating_add(store.capacity())
                .saturating_add(retained_extra(write_instance))
                .saturating_add(retained_extra(write_key))
                .saturating_add(retained_extra(read_instance))
                .saturating_add(retained_extra(read_key)),
        })
    }
}

impl RetainedSize for StoreDimensionEvidence {
    fn retained_size(&self) -> usize {
        retained_size_with_extra(
            self,
            match self {
                Self::Proven { identities } => retained_extra(identities),
                Self::Undeclared | Self::Unproven => 0,
            },
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WitnessStepKind {
    Source,
    Propagation,
    Call,
    Return,
    Sanitizer,
    Transform,
    StoreWrite,
    DeclaredStore,
    StoreRead,
    Transition,
    Violation,
}

impl WitnessStepKind {
    /// The stable snake_case tag, byte-identical to the serde serialization.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Propagation => "propagation",
            Self::Call => "call",
            Self::Return => "return",
            Self::Sanitizer => "sanitizer",
            Self::Transform => "transform",
            Self::StoreWrite => "store_write",
            Self::DeclaredStore => "declared_store",
            Self::StoreRead => "store_read",
            Self::Transition => "transition",
            Self::Violation => "violation",
        }
    }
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

/// Exact rendered omissions for a refused call. Native non-UTF-8 sites are
/// excluded from both counts and declared separately by the flag.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallBindingRefusalOmissions {
    pub bound_trimmed: u64,
    pub unrepresentable_path: u64,
    pub has_non_utf8_refusal: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyDiagnostic {
    code: PolicyDiagnosticCode,
    severity: PolicyDiagnosticSeverity,
    impact: PolicyDiagnosticImpact,
    #[serde(skip)]
    execution_cause: PolicyDiagnosticExecutionCause,
    family: String,
    message: String,
    /// How many produced diagnostics this entry stands for. It is 1 for a
    /// verbatim diagnostic and the family's total once a capped list has been
    /// folded by family.
    family_count: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exhausted_roots: Vec<brokk_bifrost_rql::structural::CodeQueryExhaustedRoot>,
    // Request-local lane metadata survives bounded witness sampling and folding.
    // The complete set is serialized on PolicyRun, not on each diagnostic.
    #[serde(skip)]
    budget_refusals: Vec<String>,
    primary: Option<PolicySourceLocation>,
    related: Vec<RelatedPolicyLocation>,
    /// Exact for call-binding refusals, excluding native non-UTF-8 sites;
    /// those are declared by refusal_omissions.has_non_utf8_refusal.
    omitted_related_locations_lower_bound: RelatedLocationOmissions,
    /// Exact refusal inventory, absent when family folding loses exact
    /// location knowledge. Unknown public omissions never carry exact counts.
    #[serde(skip_serializing_if = "Option::is_none")]
    refusal_omissions: Option<CallBindingRefusalOmissions>,
    /// The structured account of an incomplete selector discovery, for the
    /// concise human view. The message keeps the complete diagnostic list, so
    /// JSON and SARIF need nothing from this.
    #[serde(skip)]
    selector_gap: Option<PolicySelectorGapSummary>,
}

// Execution provenance has its own lossless inventory. It must not duplicate
// otherwise identical presentation details or consume their retention slots.
impl PartialEq for PolicyDiagnostic {
    fn eq(&self, other: &Self) -> bool {
        let Self {
            execution_cause: _,
            code,
            severity,
            impact,
            family,
            message,
            family_count,
            exhausted_roots,
            budget_refusals,
            primary,
            related,
            omitted_related_locations_lower_bound,
            refusal_omissions,
            selector_gap,
        } = self;
        let Self {
            execution_cause: _,
            code: other_code,
            severity: other_severity,
            impact: other_impact,
            family: other_family,
            message: other_message,
            family_count: other_family_count,
            exhausted_roots: other_exhausted_roots,
            budget_refusals: other_budget_refusals,
            primary: other_primary,
            related: other_related,
            omitted_related_locations_lower_bound: other_omitted_related_locations_lower_bound,
            refusal_omissions: other_refusal_omissions,
            selector_gap: other_selector_gap,
        } = other;
        refusal_omissions == other_refusal_omissions
            && (
                code,
                severity,
                impact,
                family,
                message,
                family_count,
                exhausted_roots,
                budget_refusals,
                primary,
                related,
                omitted_related_locations_lower_bound,
                selector_gap,
            ) == (
                other_code,
                other_severity,
                other_impact,
                other_family,
                other_message,
                other_family_count,
                other_exhausted_roots,
                other_budget_refusals,
                other_primary,
                other_related,
                other_omitted_related_locations_lower_bound,
                other_selector_gap,
            )
    }
}
impl Eq for PolicyDiagnostic {}

/// A finite diagnostic discriminator, without site or scope payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct PolicyDiagnosticCause {
    code: &'static str,
    impact: PolicyDiagnosticImpact,
    execution_cause: PolicyDiagnosticExecutionCause,
}
impl PolicyDiagnosticCause {
    pub const fn code(&self) -> &'static str {
        self.code
    }
    pub const fn impact(&self) -> PolicyDiagnosticImpact {
        self.impact
    }
    pub const fn execution_cause(&self) -> PolicyDiagnosticExecutionCause {
        self.execution_cause
    }
}

/// Product admission metadata, with unknown distinct from proven content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PolicyDiagnosticExecutionCause {
    Known(Option<brokk_bifrost_rql::DiagnosticExecutionCause>),
    /// Existing ExecutionCause::Other: known execution dependence without a
    /// finer category (core/analyzer/reuse_verdict.rs).
    Other,
    Unknown,
    DetailRetention,
    FindingRetention,
}

impl PolicyDiagnosticExecutionCause {
    fn index(self) -> usize {
        use brokk_bifrost_rql::DiagnosticExecutionCause;
        match self {
            Self::Known(None) => 0,
            Self::Known(Some(DiagnosticExecutionCause::Cancelled)) => 1,
            Self::Known(Some(DiagnosticExecutionCause::Budget)) => 2,
            Self::Known(Some(DiagnosticExecutionCause::Snapshot)) => 3,
            Self::Known(Some(DiagnosticExecutionCause::Provider)) => 4,
            Self::Other => 5,
            Self::Unknown => 6,
            Self::DetailRetention => 7,
            Self::FindingRetention => 8,
        }
    }
}

impl Serialize for PolicyDiagnosticExecutionCause {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Known(cause) => cause.serialize(serializer),
            Self::Other => serializer.serialize_str("other"),
            Self::Unknown => serializer.serialize_str("unknown"),
            Self::DetailRetention => serializer.serialize_str("detail_retention"),
            Self::FindingRetention => serializer.serialize_str("finding_retention"),
        }
    }
}

const DIAGNOSTIC_EXECUTION_CAUSES: &[PolicyDiagnosticExecutionCause] = &[
    PolicyDiagnosticExecutionCause::Known(None),
    PolicyDiagnosticExecutionCause::Known(Some(
        brokk_bifrost_rql::DiagnosticExecutionCause::Cancelled,
    )),
    PolicyDiagnosticExecutionCause::Known(Some(
        brokk_bifrost_rql::DiagnosticExecutionCause::Budget,
    )),
    PolicyDiagnosticExecutionCause::Known(Some(
        brokk_bifrost_rql::DiagnosticExecutionCause::Snapshot,
    )),
    PolicyDiagnosticExecutionCause::Known(Some(
        brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
    )),
    PolicyDiagnosticExecutionCause::Other,
    PolicyDiagnosticExecutionCause::Unknown,
    PolicyDiagnosticExecutionCause::DetailRetention,
    PolicyDiagnosticExecutionCause::FindingRetention,
];

// This is the existing policy vocabulary, not an additional cause vocabulary.
// Query labels come directly from their single declared enum table.
const ROOT_DIAGNOSTIC_LABELS: &[&str] = &[
    "unsupported_analysis",
    "stable_anchor_unavailable",
    "endpoint_dominance_undecidable",
    "evaluation_failure",
    "empty_selection",
    "guard_removal_vocabulary_note",
    "unknown_verdict_fail_closed",
    "batch_finding_limit",
    "report_retention_budget",
    "cvss_variant_budget",
    "projection_scenario_membership_budget",
    "organizational_risk_overlay_budget",
    "duplicate_finding_id",
    "internal_error",
];
const DIAGNOSTIC_IMPACTS: &[PolicyDiagnosticImpact] = &[
    PolicyDiagnosticImpact::Advisory,
    PolicyDiagnosticImpact::DeclaredNonExhaustive,
    PolicyDiagnosticImpact::FindingPartial,
    PolicyDiagnosticImpact::RunIncomplete,
    PolicyDiagnosticImpact::RunUnsupported,
    PolicyDiagnosticImpact::RunFailed,
];
const DIAGNOSTIC_CODE_COUNT: usize =
    CodeQueryDiagnosticCode::LABELS.len() + ROOT_DIAGNOSTIC_LABELS.len();
const DIAGNOSTIC_CAUSE_WORDS: usize =
    (DIAGNOSTIC_CODE_COUNT * DIAGNOSTIC_EXECUTION_CAUSES.len() * DIAGNOSTIC_IMPACTS.len())
        .div_ceil(64);

/// All observed code/cause pairs in the closed vocabulary. No site-dependent allocation
/// or retention cap is needed, even when detail admission has zero allowance.
#[derive(Clone, PartialEq, Eq)]
pub struct PolicyDiagnosticCauses {
    words: [u64; DIAGNOSTIC_CAUSE_WORDS],
}
impl Default for PolicyDiagnosticCauses {
    fn default() -> Self {
        Self {
            words: [0; DIAGNOSTIC_CAUSE_WORDS],
        }
    }
}
impl PolicyDiagnosticCauses {
    fn insert_index(
        &mut self,
        code: usize,
        impact: PolicyDiagnosticImpact,
        execution_cause: PolicyDiagnosticExecutionCause,
    ) {
        let impact = DIAGNOSTIC_IMPACTS
            .iter()
            .position(|value| *value == impact)
            .expect("new impacts must enter the cause inventory");
        let cause = execution_cause.index();
        let bit =
            (code * DIAGNOSTIC_EXECUTION_CAUSES.len() + cause) * DIAGNOSTIC_IMPACTS.len() + impact;
        self.words[bit / 64] |= 1u64 << (bit % 64);
    }
    fn insert(&mut self, code: &PolicyDiagnosticCode, impact: PolicyDiagnosticImpact) {
        self.insert_with_execution_cause(code, impact, PolicyDiagnosticExecutionCause::Unknown);
    }
    fn insert_with_execution_cause(
        &mut self,
        code: &PolicyDiagnosticCode,
        impact: PolicyDiagnosticImpact,
        execution_cause: PolicyDiagnosticExecutionCause,
    ) {
        if matches!(code, PolicyDiagnosticCode::InternalError { .. }) {
            assert_eq!(impact, PolicyDiagnosticImpact::RunFailed);
            assert_ne!(execution_cause, PolicyDiagnosticExecutionCause::Known(None));
        }
        let index = match code {
            PolicyDiagnosticCode::CodeQuery { code } => code.raw_code() as usize,
            code => {
                CodeQueryDiagnosticCode::LABELS.len()
                    + ROOT_DIAGNOSTIC_LABELS
                        .iter()
                        .position(|value| *value == code.cause_label())
                        .expect("new policy codes must enter the cause inventory")
            }
        };
        self.insert_index(index, impact, execution_cause);
    }
    fn insert_query(&mut self, code: CodeQueryDiagnosticCode, impact: PolicyDiagnosticImpact) {
        self.insert_index(
            code as usize,
            impact,
            PolicyDiagnosticExecutionCause::Unknown,
        );
    }
    fn contains(&self, diagnostic: &PolicyDiagnostic) -> bool {
        let mut required = Self::default();
        required.insert_with_execution_cause(
            diagnostic.code(),
            diagnostic.impact(),
            diagnostic.execution_cause,
        );
        self.words
            .iter()
            .zip(required.words)
            .all(|(actual, required)| *actual & required == required)
    }
    fn union(&mut self, other: &Self) {
        for (left, right) in self.words.iter_mut().zip(other.words) {
            *left |= right;
        }
    }
    pub fn iter(&self) -> impl Iterator<Item = PolicyDiagnosticCause> + '_ {
        (0..DIAGNOSTIC_CODE_COUNT * DIAGNOSTIC_EXECUTION_CAUSES.len()).filter_map(|pair| {
            // A code/cause pair can have several impacts. Keep the strongest
            // existing impact, independently of producer or retention order.
            let impact = (0..DIAGNOSTIC_IMPACTS.len()).rev().find(|impact| {
                let bit = pair * DIAGNOSTIC_IMPACTS.len() + impact;
                self.words[bit / 64] & (1u64 << (bit % 64)) != 0
            })?;
            let code = pair / DIAGNOSTIC_EXECUTION_CAUSES.len();
            let code = if code < CodeQueryDiagnosticCode::LABELS.len() {
                CodeQueryDiagnosticCode::LABELS[code]
            } else {
                ROOT_DIAGNOSTIC_LABELS[code - CodeQueryDiagnosticCode::LABELS.len()]
            };
            Some(PolicyDiagnosticCause {
                code,
                impact: DIAGNOSTIC_IMPACTS[impact],
                execution_cause: DIAGNOSTIC_EXECUTION_CAUSES
                    [pair % DIAGNOSTIC_EXECUTION_CAUSES.len()],
            })
        })
    }
}
impl std::fmt::Debug for PolicyDiagnosticCauses {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_set().entries(self.iter()).finish()
    }
}
impl Serialize for PolicyDiagnosticCauses {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}
impl RetainedSize for PolicyDiagnosticCauses {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
    }
}

/// One producer stream: detail retention never removes its cause inventory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PolicyDiagnostics {
    entries: Vec<PolicyDiagnostic>,
    causes: PolicyDiagnosticCauses,
    worst_omitted_diagnostic_severity: Option<PolicyDiagnosticSeverity>,
}
impl PolicyDiagnostics {
    pub(crate) fn new() -> Self {
        Self::default()
    }
    pub(crate) fn causes(&self) -> &PolicyDiagnosticCauses {
        &self.causes
    }
    pub(crate) fn record_omitted_severity(&mut self, severity: PolicyDiagnosticSeverity) {
        self.worst_omitted_diagnostic_severity =
            self.worst_omitted_diagnostic_severity.max(Some(severity));
    }
    pub(crate) fn omitted_summary(&self) -> Self {
        Self {
            entries: Vec::new(),
            causes: self.causes.clone(),
            worst_omitted_diagnostic_severity: self
                .worst_omitted_diagnostic_severity
                .max(self.entries.iter().map(PolicyDiagnostic::severity).max()),
        }
    }
    pub(crate) fn merge_omitted_summary(&mut self, summary: &Self) {
        debug_assert!(summary.entries.is_empty());
        self.causes.union(&summary.causes);
        self.worst_omitted_diagnostic_severity = self
            .worst_omitted_diagnostic_severity
            .max(summary.worst_omitted_diagnostic_severity);
    }
    pub(crate) fn worst_omitted_diagnostic_severity(&self) -> Option<PolicyDiagnosticSeverity> {
        self.worst_omitted_diagnostic_severity
    }
    pub(crate) fn record_cause(
        &mut self,
        code: &PolicyDiagnosticCode,
        impact: PolicyDiagnosticImpact,
    ) {
        self.causes.insert(code, impact);
    }
    pub(crate) fn record_typed_cause(
        &mut self,
        code: &PolicyDiagnosticCode,
        impact: PolicyDiagnosticImpact,
        cause: PolicyDiagnosticExecutionCause,
    ) {
        self.causes.insert_with_execution_cause(code, impact, cause);
    }
    pub(crate) fn record_query_cause(
        &mut self,
        code: CodeQueryDiagnosticCode,
        impact: PolicyDiagnosticImpact,
    ) {
        self.causes.insert_query(code, impact);
    }
    pub(crate) fn record_query_diagnostic(
        &mut self,
        diagnostic: &brokk_bifrost_rql::structural::CodeQueryDiagnostic,
        impact: PolicyDiagnosticImpact,
    ) {
        self.causes.insert_index(
            diagnostic.code as usize,
            impact,
            PolicyDiagnosticExecutionCause::Known(diagnostic.incompleteness.execution_cause()),
        );
    }
    pub(crate) fn push(&mut self, diagnostic: PolicyDiagnostic) {
        self.record_diagnostic(&diagnostic);
        self.entries.push(diagnostic);
    }
    pub(crate) fn record_diagnostic(&mut self, diagnostic: &PolicyDiagnostic) {
        self.causes.insert_with_execution_cause(
            &diagnostic.code,
            diagnostic.impact,
            diagnostic.execution_cause,
        );
    }
    pub(crate) fn replace(&mut self, index: usize, diagnostic: PolicyDiagnostic) {
        self.record_diagnostic(&diagnostic);
        self.entries[index] = diagnostic;
    }
    pub(crate) fn insert(&mut self, index: usize, diagnostic: PolicyDiagnostic) {
        self.causes.insert_with_execution_cause(
            &diagnostic.code,
            diagnostic.impact,
            diagnostic.execution_cause,
        );
        self.entries.insert(index, diagnostic);
    }
    pub(crate) fn extend(&mut self, diagnostics: impl IntoIterator<Item = PolicyDiagnostic>) {
        for diagnostic in diagnostics {
            self.push(diagnostic);
        }
    }
    pub(crate) fn pop(&mut self) -> Option<PolicyDiagnostic> {
        let diagnostic = self.entries.pop();
        if let Some(diagnostic) = &diagnostic {
            self.record_omitted_severity(diagnostic.severity());
        }
        diagnostic
    }
    pub(crate) fn truncate(&mut self, len: usize) {
        if let Some(severity) = self
            .entries
            .iter()
            .skip(len)
            .map(PolicyDiagnostic::severity)
            .max()
        {
            self.record_omitted_severity(severity);
        }
        self.entries.truncate(len);
    }
    pub(crate) fn clear(&mut self) {
        self.truncate(0);
    }
    pub(crate) fn dedup(&mut self) {
        self.entries.dedup();
    }
    pub(crate) fn sort_by(
        &mut self,
        compare: impl FnMut(&PolicyDiagnostic, &PolicyDiagnostic) -> std::cmp::Ordering,
    ) {
        self.entries.sort_by(compare);
    }
    pub(crate) fn retain(&mut self, mut f: impl FnMut(&PolicyDiagnostic) -> bool) {
        let mut worst = self.worst_omitted_diagnostic_severity;
        self.entries.retain(|diagnostic| {
            let keep = f(diagnostic);
            if !keep {
                worst = worst.max(Some(diagnostic.severity()));
            }
            keep
        });
        self.worst_omitted_diagnostic_severity = worst;
    }
    /// These diagnostics describe semantic incompleteness superseded by a
    /// failure. Selecting the failed-run presentation is not a retention cut.
    pub(crate) fn retain_failed_run_diagnostics(&mut self) {
        self.entries.retain(|diagnostic| {
            !matches!(
                diagnostic.impact(),
                PolicyDiagnosticImpact::RunIncomplete
                    | PolicyDiagnosticImpact::DeclaredNonExhaustive
            )
        });
    }
    pub(crate) fn capacity(&self) -> usize {
        self.entries.capacity()
    }
    pub(crate) fn reserve_exact(&mut self, additional: usize) {
        self.entries.reserve_exact(additional);
    }
}
impl RetainedSize for PolicyDiagnostics {
    fn retained_size(&self) -> usize {
        size_of::<Self>() + retained_extra(&self.entries)
    }
}
impl std::ops::Deref for PolicyDiagnostics {
    type Target = [PolicyDiagnostic];
    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}
impl From<Vec<PolicyDiagnostic>> for PolicyDiagnostics {
    fn from(entries: Vec<PolicyDiagnostic>) -> Self {
        entries.into_iter().collect()
    }
}
impl FromIterator<PolicyDiagnostic> for PolicyDiagnostics {
    fn from_iter<T: IntoIterator<Item = PolicyDiagnostic>>(iter: T) -> Self {
        let mut result = Self::new();
        result.extend(iter);
        result
    }
}
impl<'a> IntoIterator for &'a PolicyDiagnostics {
    type Item = &'a PolicyDiagnostic;
    type IntoIter = std::slice::Iter<'a, PolicyDiagnostic>;
    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter()
    }
}

/// One endpoint selector whose discovery did not finish, summarized for a
/// person: which endpoint, how many diagnostics of each code, and the source
/// sites those diagnostics named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySelectorGapSummary {
    endpoint: String,
    codes: Vec<(String, u64)>,
    sites: Vec<(String, Option<usize>)>,
}

impl PolicySelectorGapSummary {
    /// `codes` and `sites` may repeat; they are counted and deduplicated here.
    pub fn new(
        endpoint: impl Into<String>,
        codes: impl IntoIterator<Item = String>,
        sites: impl IntoIterator<Item = (String, Option<usize>)>,
    ) -> Self {
        let mut counts = Vec::<(String, u64)>::new();
        for code in codes {
            match counts.iter_mut().find(|(known, _)| *known == code) {
                Some((_, count)) => *count = count.saturating_add(1),
                None => counts.push((code, 1)),
            }
        }
        counts.sort();
        let mut sites = sites.into_iter().collect::<Vec<_>>();
        sites.sort();
        sites.dedup();
        Self {
            endpoint: endpoint.into(),
            codes: counts,
            sites,
        }
    }

    /// The endpoint's role and display name, such as `source Foo.bar()`.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Each diagnostic code with the number of diagnostics that carried it,
    /// sorted by code.
    pub fn codes(&self) -> &[(String, u64)] {
        &self.codes
    }

    /// Distinct workspace-relative paths, each with its one-based line when
    /// the diagnostic named an exact site rather than only a file; sorted.
    pub fn sites(&self) -> &[(String, Option<usize>)] {
        &self.sites
    }
}

impl PolicyDiagnostic {
    /// One diagnostic whose reason family is its code.
    ///
    /// Use [`PolicyDiagnostic::try_new_in_family`] when the message repeats one
    /// named reason across many sites and only the site differs; the family is
    /// what a capped report keeps a count of.
    pub fn try_new(
        code: PolicyDiagnosticCode,
        severity: PolicyDiagnosticSeverity,
        impact: PolicyDiagnosticImpact,
        message: impl Into<String>,
        primary: Option<PolicySourceLocation>,
        related: Vec<RelatedPolicyLocation>,
        omitted_related_locations_lower_bound: RelatedLocationOmissions,
    ) -> Result<Self, ReportValueError> {
        let family = code.stable_label();
        Self::try_new_in_family(
            code,
            severity,
            impact,
            family,
            message,
            primary,
            related,
            omitted_related_locations_lower_bound,
        )
    }

    /// One diagnostic that declares the reason family its message belongs to.
    ///
    /// `family` must name only the repeating reason, never the per-site
    /// procedure, path, or count: a corpus-scale run produces one diagnostic
    /// per site, and the per-policy diagnostic cap then drops all but the first
    /// `max_diagnostics` of them. Folding the capped list by family is what
    /// keeps every reason visible with its count (#2356).
    #[allow(clippy::too_many_arguments)]
    pub fn try_new_in_family(
        code: PolicyDiagnosticCode,
        severity: PolicyDiagnosticSeverity,
        impact: PolicyDiagnosticImpact,
        family: impl Into<String>,
        message: impl Into<String>,
        primary: Option<PolicySourceLocation>,
        mut related: Vec<RelatedPolicyLocation>,
        omitted_related_locations_lower_bound: RelatedLocationOmissions,
    ) -> Result<Self, ReportValueError> {
        let mut message = message.into();
        let mut family = family.into();
        validate_report_prose(&message)?;
        validate_report_prose(&family)?;
        tighten_string(&mut message);
        tighten_string(&mut family);
        if related.len() > MAX_RELATED_LOCATIONS {
            return Err(ReportValueError::TooManyItems {
                field: "diagnostic_related_locations",
                max_items: MAX_RELATED_LOCATIONS,
            });
        }
        related.sort();
        related.dedup();
        tighten_vec(&mut related);
        // A typed store failure is known execution dependence. Its producer
        // supplies no finer derivation cause, so retain the existing core
        // ExecutionCause::Other meaning (reuse_verdict.rs:14-18).
        let execution_cause = if matches!(&code, PolicyDiagnosticCode::InternalError { .. }) {
            assert_eq!(impact, PolicyDiagnosticImpact::RunFailed);
            PolicyDiagnosticExecutionCause::Other
        } else {
            PolicyDiagnosticExecutionCause::Unknown
        };
        Ok(Self {
            code,
            severity,
            impact,
            execution_cause,
            family,
            message,
            family_count: 1,
            exhausted_roots: Vec::new(),
            budget_refusals: Vec::new(),
            primary,
            related,
            omitted_related_locations_lower_bound,
            refusal_omissions: None,
            selector_gap: None,
        })
    }

    pub(crate) fn with_execution_cause(
        self,
        cause: Option<brokk_bifrost_rql::DiagnosticExecutionCause>,
    ) -> Self {
        self.with_policy_execution_cause(PolicyDiagnosticExecutionCause::Known(cause))
    }

    pub(crate) fn with_policy_execution_cause(
        mut self,
        cause: PolicyDiagnosticExecutionCause,
    ) -> Self {
        assert!(
            !matches!(self.code, PolicyDiagnosticCode::InternalError { .. })
                || cause != PolicyDiagnosticExecutionCause::Known(None),
            "an internal error cannot be deterministic"
        );
        self.execution_cause = cause;
        self
    }

    /// Representative admission witnesses; the run retains every refused lane.
    pub fn exhausted_roots(&self) -> &[brokk_bifrost_rql::structural::CodeQueryExhaustedRoot] {
        &self.exhausted_roots
    }

    pub(crate) fn with_exhausted_roots(
        mut self,
        roots: Vec<brokk_bifrost_rql::structural::CodeQueryExhaustedRoot>,
    ) -> Self {
        self.budget_refusals = roots
            .iter()
            .filter(|root| root.is_budget_refusal())
            .map(|root| root.lane.clone())
            .collect();
        self.budget_refusals.sort();
        self.budget_refusals.dedup();
        tighten_vec(&mut self.budget_refusals);
        self.exhausted_roots.clear();
        for root in roots {
            self.retain_exhausted_root_witness(root);
        }
        tighten_vec(&mut self.exhausted_roots);
        self
    }

    fn retain_exhausted_root_witness(
        &mut self,
        mut root: brokk_bifrost_rql::structural::CodeQueryExhaustedRoot,
    ) {
        // Match report prose normalization: spare producer capacity must not
        // decide which otherwise identical witness fits the retained bytes.
        tighten_string(&mut root.path);
        tighten_string(&mut root.lane);
        if let Some(procedure) = &mut root.procedure {
            tighten_string(procedure);
        }
        if let Some(stage) = &mut root.stage {
            tighten_string(stage);
        }
        // A family can cover arbitrarily many sites. Retain one witness per
        // lane, bounded in both count and owned bytes, independently of the
        // complete refused-lane set carried into the run.
        let retained_bytes = self
            .exhausted_roots
            .iter()
            .map(RetainedSize::retained_size)
            .sum::<usize>();
        if self.exhausted_roots.len() < MAX_RELATED_LOCATIONS
            && !self
                .exhausted_roots
                .iter()
                .any(|known| known.lane == root.lane)
            && retained_bytes.saturating_add(root.retained_size()) <= MAX_REPORT_PROSE_BYTES
        {
            self.exhausted_roots.push(root);
        }
    }

    pub fn with_selector_gap(mut self, summary: PolicySelectorGapSummary) -> Self {
        self.selector_gap = Some(summary);
        self
    }

    /// The advisory a policy publishes when one of its own selections matched
    /// nothing in the scanned workspace.
    ///
    /// Nothing about such a run is incomplete: zero findings over an empty
    /// selection is the correct answer, and downgrading the completion would
    /// make an honest negative unusable. What the run must not do is look like
    /// a run that proved something about rows it did find, so the note is
    /// advisory and the verdict stays clean and complete (#2659).
    ///
    /// The taint evaluator states this for an endpoint set that bound nothing,
    /// and the relational evaluator for an assertion whose group relation held
    /// no group at all. The code, severity and impact are the contract, so they
    /// live here and neither side restates them.
    pub fn empty_selection(message: impl Into<String>) -> Result<Self, ReportValueError> {
        Self::try_new(
            PolicyDiagnosticCode::EmptySelection,
            PolicyDiagnosticSeverity::Note,
            PolicyDiagnosticImpact::Advisory,
            message,
            None,
            Vec::new(),
            RelatedLocationOmissions::Known(0),
        )
        .map(|diagnostic| diagnostic.with_execution_cause(None))
    }

    /// One location-free diagnostic whose message is bounded, never rejected.
    ///
    /// A run-level failure explanation must not be dropped for being too
    /// long: the refusal it explains is often the only account of a whole
    /// run's outcome (#2779 shipped a 455-case category refusal with an
    /// empty diagnostics list exactly this way). Oversized prose is cut at a
    /// char boundary and marked, and construction cannot fail.
    pub fn new_bounded(
        code: PolicyDiagnosticCode,
        severity: PolicyDiagnosticSeverity,
        impact: PolicyDiagnosticImpact,
        message: impl Into<String>,
    ) -> Self {
        let message = bounded_report_prose(message);
        Self::try_new(
            code,
            severity,
            impact,
            message,
            None,
            Vec::new(),
            RelatedLocationOmissions::Known(0),
        )
        .expect("a bounded location-free diagnostic must construct")
    }

    pub const fn code(&self) -> &PolicyDiagnosticCode {
        &self.code
    }

    pub fn family(&self) -> &str {
        &self.family
    }

    /// Aggregate losses without allocating one diagnostic per lost candidate.
    pub(crate) fn with_family_count(mut self, count: u64) -> Self {
        assert!(count > 0, "a diagnostic represents at least one occurrence");
        self.family_count = count;
        self
    }

    pub const fn family_count(&self) -> u64 {
        self.family_count
    }

    pub const fn severity(&self) -> PolicyDiagnosticSeverity {
        self.severity
    }

    pub const fn impact(&self) -> PolicyDiagnosticImpact {
        self.impact
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub(crate) fn with_refusal_subjects(
        mut self,
        primary: Option<PolicySourceLocation>,
        related: Vec<RelatedPolicyLocation>,
        omissions: CallBindingRefusalOmissions,
        reason: &str,
    ) -> Self {
        self.primary = primary;
        self.related = related;
        self.omitted_related_locations_lower_bound = RelatedLocationOmissions::Known(
            omissions
                .bound_trimmed
                .saturating_add(omissions.unrepresentable_path),
        );
        self.refusal_omissions = Some(omissions);
        self.message = bounded_report_prose(format!("{}\n{}", self.message, reason));
        self
    }

    pub const fn refusal_omissions(&self) -> Option<&CallBindingRefusalOmissions> {
        self.refusal_omissions.as_ref()
    }

    pub const fn primary(&self) -> Option<&PolicySourceLocation> {
        self.primary.as_ref()
    }

    pub fn related(&self) -> &[RelatedPolicyLocation] {
        &self.related
    }

    pub const fn omitted_related_locations_lower_bound(&self) -> RelatedLocationOmissions {
        self.omitted_related_locations_lower_bound
    }

    pub const fn selector_gap(&self) -> Option<&PolicySelectorGapSummary> {
        self.selector_gap.as_ref()
    }
}

/// Attribution is mandatory only for a policy typestate-partial diagnostic.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TypestatePartialScope {
    Evaluation,
    Root { subject_key: AnalysisSubjectRef },
}

/// A raw RQL partial cannot cross the policy boundary without attribution.
/// Other codes use a private validated payload and cannot carry a scope.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "code")]
pub enum PolicyCodeQueryDiagnostic {
    #[serde(rename = "typestate_analysis_partial")]
    TypestatePartial { scope: TypestatePartialScope },
    #[serde(untagged)]
    Other(OtherPolicyCodeQueryDiagnostic),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct OtherPolicyCodeQueryDiagnostic {
    code: CodeQueryDiagnosticCode,
}

impl TryFrom<CodeQueryDiagnosticCode> for PolicyCodeQueryDiagnostic {
    type Error = ReportValueError;

    fn try_from(code: CodeQueryDiagnosticCode) -> Result<Self, Self::Error> {
        if code == CodeQueryDiagnosticCode::TypestateAnalysisPartial {
            return Err(ReportValueError::TypestatePartialScopeRequired);
        }
        Ok(Self::Other(OtherPolicyCodeQueryDiagnostic { code }))
    }
}

impl PolicyCodeQueryDiagnostic {
    pub fn raw_code(&self) -> CodeQueryDiagnosticCode {
        match self {
            Self::TypestatePartial { .. } => CodeQueryDiagnosticCode::TypestateAnalysisPartial,
            Self::Other(other) => other.code,
        }
    }

    pub fn as_str(&self) -> &'static str {
        self.raw_code().as_str()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PolicyDiagnosticCode {
    CodeQuery {
        #[serde(flatten)]
        code: PolicyCodeQueryDiagnostic,
    },
    UnsupportedAnalysis,
    StableAnchorUnavailable,
    EndpointDominanceUndecidable,
    EvaluationFailure,
    InternalError {
        cause: PolicyInternalErrorCause,
        policy_id: PolicyId,
        error: String,
    },
    /// A declared selection bound no location in the scanned workspace, so the
    /// verdict it participates in is vacuous rather than proven (#2659). The
    /// run stays honest about what it did -- zero findings over an empty
    /// selection is still a correct verdict -- but the report says the
    /// selection was empty instead of looking identical to a proven-clean run.
    EmptySelection,
    /// A Match `:guard-barriers` entry referenced a relation without a
    /// registered removal vocabulary or an unknown removal kind at load time.
    GuardRemovalVocabularyNote,
    /// The policy declared `(on-unknown :verdict fail-closed)` and its run
    /// could not reach a verdict, so the blocked verdict gates as a failure
    /// and this diagnostic names the unknowns that blocked it (#2506).
    UnknownVerdictFailClosed,
    BatchFindingLimit,
    ReportRetentionBudget,
    CvssVariantBudget,
    ProjectionScenarioMembershipBudget,
    OrganizationalRiskOverlayBudget,
    /// Two or more findings of one run share a finding id. Both are kept and
    /// the run goes on; this advisory names the rule and their anchors so the
    /// collision can be fixed (#12029).
    DuplicateFindingId,
}

impl PolicyDiagnosticCode {
    /// The stable rendering label and default diagnostic reason family.
    pub fn stable_label(&self) -> String {
        match self {
            Self::CodeQuery { code } => format!("code_query/{}", code.as_str()),
            code => code.cause_label().to_owned(),
        }
    }
    fn cause_label(&self) -> &'static str {
        match self {
            Self::CodeQuery { code } => code.as_str(),
            Self::UnsupportedAnalysis => "unsupported_analysis",
            Self::StableAnchorUnavailable => "stable_anchor_unavailable",
            Self::EndpointDominanceUndecidable => "endpoint_dominance_undecidable",
            Self::InternalError { .. } => "internal_error",
            Self::EvaluationFailure => "evaluation_failure",
            Self::EmptySelection => "empty_selection",
            Self::GuardRemovalVocabularyNote => "guard_removal_vocabulary_note",
            Self::UnknownVerdictFailClosed => "unknown_verdict_fail_closed",
            Self::BatchFindingLimit => "batch_finding_limit",
            Self::ReportRetentionBudget => "report_retention_budget",
            Self::CvssVariantBudget => "cvss_variant_budget",
            Self::ProjectionScenarioMembershipBudget => "projection_scenario_membership_budget",
            Self::OrganizationalRiskOverlayBudget => "organizational_risk_overlay_budget",
            Self::DuplicateFindingId => "duplicate_finding_id",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyInternalErrorCause {
    StoreRead,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDiagnosticImpact {
    Advisory,
    DeclaredNonExhaustive,
    FindingPartial,
    RunIncomplete,
    RunUnsupported,
    RunFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDiagnosticSeverity {
    Note,
    Warning,
    Error,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PolicyWorkReport {
    scanned_files: u64,
    scanned_source_bytes: u64,
    fact_nodes: u64,
    pipeline_rows: u64,
    examined_references: u64,
    retained_findings: u64,
    omitted_findings_lower_bound: u64,
    retention_omitted_findings_lower_bound: u64,
    retention_omitted_findings_by_dimension: std::collections::BTreeMap<String, u64>,
    semantic_omitted_findings_lower_bound: u64,
    retained_report_bytes: u64,
    metrics: Vec<PolicyWorkMetric>,
    // Transfer to PolicyRun before diagnostic retention can discard a family.
    #[serde(skip)]
    budget_refusals: Vec<String>,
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

impl PolicyWorkReport {
    #[allow(clippy::too_many_arguments)]
    pub fn try_new(
        scanned_files: u64,
        scanned_source_bytes: u64,
        fact_nodes: u64,
        pipeline_rows: u64,
        examined_references: u64,
        retained_findings: u64,
        omitted_findings_lower_bound: u64,
        retained_report_bytes: u64,
        mut metrics: Vec<PolicyWorkMetric>,
    ) -> Result<Self, ReportValueError> {
        if metrics.len() > MAX_WORK_METRICS {
            return Err(ReportValueError::TooManyItems {
                field: "work_metrics",
                max_items: MAX_WORK_METRICS,
            });
        }
        metrics.sort_by(|left, right| left.name.cmp(&right.name));
        if metrics.windows(2).any(|pair| pair[0].name == pair[1].name) {
            return Err(ReportValueError::DuplicateWorkMetric);
        }
        tighten_vec(&mut metrics);
        Ok(Self {
            scanned_files,
            scanned_source_bytes,
            fact_nodes,
            pipeline_rows,
            examined_references,
            retained_findings,
            omitted_findings_lower_bound,
            retention_omitted_findings_lower_bound: 0,
            retention_omitted_findings_by_dimension: Default::default(),
            semantic_omitted_findings_lower_bound: omitted_findings_lower_bound,
            retained_report_bytes,
            metrics,
            budget_refusals: Vec::new(),
        })
    }

    pub(crate) fn record_budget_refusal(&mut self, dimension: &str) {
        if !self.budget_refusals.iter().any(|known| known == dimension) {
            self.budget_refusals.push(dimension.to_string());
            self.budget_refusals.sort();
        }
    }

    pub(crate) fn with_budget_refusals(mut self, dimensions: &[String]) -> Self {
        for dimension in dimensions {
            self.record_budget_refusal(dimension);
        }
        self
    }

    pub(crate) fn record_diagnostic_refusals(&mut self, diagnostics: &[PolicyDiagnostic]) {
        for diagnostic in diagnostics {
            for lane in &diagnostic.budget_refusals {
                self.record_budget_refusal(lane);
            }
        }
    }

    pub(crate) fn record_finding_refusals(&mut self, findings: &[PolicyFinding]) {
        // Match projections also carry upstream source omissions. Their
        // assembly records the actual local budget cut before combining counts.
        // Other finding evidence still uses this flag for local projection cuts.
        if findings.iter().any(|finding| {
            finding.related_truncated()
                && !matches!(finding.evidence(), PolicyFindingEvidence::Match { .. })
        }) {
            self.record_budget_refusal("policy/related_locations_per_finding");
        }
    }

    pub const fn scanned_files(&self) -> u64 {
        self.scanned_files
    }

    pub const fn scanned_source_bytes(&self) -> u64 {
        self.scanned_source_bytes
    }

    pub const fn fact_nodes(&self) -> u64 {
        self.fact_nodes
    }

    pub const fn pipeline_rows(&self) -> u64 {
        self.pipeline_rows
    }

    pub const fn examined_references(&self) -> u64 {
        self.examined_references
    }

    pub const fn retained_findings(&self) -> u64 {
        self.retained_findings
    }

    pub const fn retention_omitted_findings_lower_bound(&self) -> u64 {
        self.retention_omitted_findings_lower_bound
    }
    pub const fn semantic_omitted_findings_lower_bound(&self) -> u64 {
        self.semantic_omitted_findings_lower_bound
    }
    pub fn retention_omitted_findings_by_dimension(
        &self,
    ) -> &std::collections::BTreeMap<String, u64> {
        &self.retention_omitted_findings_by_dimension
    }

    pub(crate) fn add_retention_omitted_findings(&mut self, count: u64) {
        self.add_retention_omitted_findings_for_dimension("policy/evaluator_retention", count);
    }

    pub(crate) fn add_retention_omitted_findings_for_dimension(
        &mut self,
        dimension: &str,
        count: u64,
    ) {
        if count == 0 {
            return;
        }
        let entry = self
            .retention_omitted_findings_by_dimension
            .entry(dimension.to_owned())
            .or_default();
        *entry = entry.saturating_add(count);
        self.retention_omitted_findings_lower_bound = self
            .retention_omitted_findings_lower_bound
            .saturating_add(count);
        self.omitted_findings_lower_bound = self
            .semantic_omitted_findings_lower_bound
            .saturating_add(self.retention_omitted_findings_lower_bound);
    }
    pub(crate) fn add_omitted_findings(&mut self, count: u64) {
        self.semantic_omitted_findings_lower_bound = self
            .semantic_omitted_findings_lower_bound
            .saturating_add(count);
        self.omitted_findings_lower_bound = self
            .semantic_omitted_findings_lower_bound
            .saturating_add(self.retention_omitted_findings_lower_bound);
    }

    pub const fn omitted_findings_lower_bound(&self) -> u64 {
        self.omitted_findings_lower_bound
    }

    pub const fn retained_report_bytes(&self) -> u64 {
        self.retained_report_bytes
    }

    pub fn metrics(&self) -> &[PolicyWorkMetric] {
        &self.metrics
    }

    /// Add one metric to a constructed report, keeping the name order and the
    /// uniqueness that `try_new` established.
    pub(crate) fn try_push_metric(
        &mut self,
        metric: PolicyWorkMetric,
    ) -> Result<(), ReportValueError> {
        if self.metrics.len() >= MAX_WORK_METRICS {
            return Err(ReportValueError::TooManyItems {
                field: "work_metrics",
                max_items: MAX_WORK_METRICS,
            });
        }
        match self
            .metrics
            .binary_search_by(|existing| existing.name.cmp(&metric.name))
        {
            Ok(_) => Err(ReportValueError::DuplicateWorkMetric),
            Err(index) => {
                self.metrics.insert(index, metric);
                tighten_vec(&mut self.metrics);
                Ok(())
            }
        }
    }

    pub(crate) fn set_retention(
        &mut self,
        retained_findings: u64,
        omitted_findings_lower_bound: u64,
        retained_report_bytes: u64,
    ) {
        self.retained_findings = retained_findings;
        assert!(
            omitted_findings_lower_bound >= self.retention_omitted_findings_lower_bound,
            "retention total cannot discard producer omissions"
        );
        self.semantic_omitted_findings_lower_bound =
            omitted_findings_lower_bound - self.retention_omitted_findings_lower_bound;
        self.omitted_findings_lower_bound = omitted_findings_lower_bound;
        self.retained_report_bytes = retained_report_bytes;
    }

    pub(crate) fn set_retained_report_bytes(&mut self, retained_report_bytes: u64) {
        self.retained_report_bytes = retained_report_bytes;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyWorkMetric {
    name: String,
    unit: PolicyWorkUnit,
    value: u64,
}

/// Append the same all-lane accounting vocabulary for every policy surface.
/// The fixed metric set keeps report retention independent of counter values.
pub(crate) fn append_semantic_budget_metrics(
    metrics: &mut Vec<PolicyWorkMetric>,
    prefix: &str,
    cumulative: brokk_bifrost_analysis::analyzer::semantic::SemanticWork,
    resident: brokk_bifrost_analysis::analyzer::semantic::SemanticWork,
    root_work: brokk_bifrost_analysis::analyzer::semantic::SemanticWork,
) {
    use brokk_bifrost_analysis::analyzer::semantic::SemanticBudgetDimension as Dimension;
    for dimension in Dimension::ALL {
        let unit = if matches!(
            dimension,
            Dimension::SourceBytes | Dimension::OwnedTextBytes
        ) {
            PolicyWorkUnit::Bytes
        } else {
            PolicyWorkUnit::Rows
        };
        for (category, value) in [
            ("cumulative", cumulative.get(dimension)),
            ("resident_peak", resident.get(dimension)),
            ("root_work_peak", root_work.get(dimension)),
        ] {
            let name = format!("{prefix}.semantic_{category}_{}", dimension.label());
            if metrics.iter().any(|metric| metric.name() == name) {
                continue;
            }
            metrics.push(
                PolicyWorkMetric::try_new(name, unit, u64::try_from(value).unwrap_or(u64::MAX))
                    .expect("semantic lane metric is valid"),
            );
        }
    }
}

impl PolicyWorkMetric {
    pub fn try_new(
        name: impl Into<String>,
        unit: PolicyWorkUnit,
        value: u64,
    ) -> Result<Self, ReportValueError> {
        let mut name = name.into();
        validate_namespaced_metric(&name)?;
        tighten_string(&mut name);
        Ok(Self { name, unit, value })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub const fn unit(&self) -> PolicyWorkUnit {
        self.unit
    }

    pub const fn value(&self) -> u64 {
        self.value
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyWorkUnit {
    Count,
    Bytes,
    Rows,
    Milliseconds,
}

/// Whether a head finding's identity also existed at the diff base revision.
///
/// This is not [`crate::classification::FindingClassification`], the CWE-style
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
    pub(crate) const fn new(disposition: FindingDiffDisposition, weak_identity: bool) -> Self {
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

impl RetainedSize for PolicyFindingDiff {}

/// The causal role of a selected approximate Rust model record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelAttributionRole {
    Source,
    Sink,
    Summary,
    Declaration,
    Store,
    ReadDependency,
}

/// One approximation-bearing record considered in a finding derivation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelAttributionContributor {
    pub role: ModelAttributionRole,
    pub pack_digest: String,
    pub record_id: String,
    pub built_from: String,
    pub resolved: String,
    pub direction: String,
    pub mismatch_kinds: Vec<String>,
    pub selection_rule_id: String,
    pub selection_rule_version: u32,
}

pub(crate) const MAX_MODEL_ATTRIBUTION_CONTRIBUTORS: usize = 16;

/// The claim-derived part of one approximate contributor: the artifact
/// direction, mismatch kinds and selection rule for one resolved version.
/// Both the causal receipt path and the family backstop build contributors
/// from this, so their labels cannot drift.
pub(crate) struct ArtifactSelectionReason {
    pub(crate) built_from: String,
    pub(crate) resolved: String,
    pub(crate) direction: String,
    pub(crate) mismatch_kinds: Vec<String>,
    pub(crate) selection_rule_id: String,
    pub(crate) selection_rule_version: u32,
}

impl ArtifactSelectionReason {
    /// Why `claim` activated for `resolved`, or the reason it does not.
    pub(crate) fn new(
        claim: &brokk_bifrost_analysis::analyzer::semantic_model::RustArtifactApproximation,
        resolved: &semver::Version,
    ) -> Result<Self, String> {
        use brokk_bifrost_analysis::analyzer::semantic_model::RustArtifactMismatchKind;
        let built =
            semver::Version::parse(&claim.built_from_version).map_err(|error| error.to_string())?;
        claim.activation_reason(resolved)?;
        let direction = match built.cmp(resolved) {
            std::cmp::Ordering::Less => "older_artifact",
            std::cmp::Ordering::Greater => "newer_artifact",
            std::cmp::Ordering::Equal => "same_version",
        };
        let mut mismatch_kinds = claim
            .mismatch_kinds
            .iter()
            .map(|kind| match kind {
                RustArtifactMismatchKind::VersionNearby => "version_nearby",
                RustArtifactMismatchKind::FeatureSuperset => "feature_superset",
                RustArtifactMismatchKind::FormatConverted => "format_converted",
            })
            .map(str::to_owned)
            .collect::<Vec<_>>();
        if built != *resolved {
            mismatch_kinds.push("version_nearby".to_owned());
        }
        mismatch_kinds.sort();
        mismatch_kinds.dedup();
        Ok(Self {
            built_from: claim.built_from_version.clone(),
            resolved: resolved.to_string(),
            direction: direction.to_owned(),
            mismatch_kinds,
            selection_rule_id: claim.selection_rule_id.clone(),
            selection_rule_version: claim.selection_rule_version,
        })
    }
}

/// Bounded detail about an approximation whose marker cannot be dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelAttribution {
    pub approximate: bool,
    pub contributors: Vec<ModelAttributionContributor>,
    pub contributors_complete: bool,
    pub omitted_at_least: u32,
}

impl ModelAttribution {
    pub fn from_full(contributors: Vec<ModelAttributionContributor>, cap: usize) -> Self {
        Self::from_bounded(BoundedContributors::from_full(contributors, cap))
    }

    pub fn from_bounded(bounded: BoundedContributors<ModelAttributionContributor>) -> Self {
        let contributors_complete = bounded.contributors_complete();
        let omitted_at_least = bounded.omitted_at_least().try_into().unwrap_or(u32::MAX);
        Self {
            approximate: bounded.approximate_contributed,
            contributors: bounded.contributors,
            contributors_complete,
            omitted_at_least,
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.approximate || self.contributors.is_empty() && self.omitted_at_least == 0 {
            return Err("approximate attribution needs a marker and contributor evidence");
        }
        if self.contributors_complete == (self.omitted_at_least > 0) {
            return Err("model-attribution completeness disagrees with omitted lower bound");
        }
        if self.contributors.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err("approximate contributors must be sorted and distinct");
        }
        for pair in self.contributors.windows(2) {
            if pair[0].role == pair[1].role
                && pair[0].pack_digest == pair[1].pack_digest
                && pair[0].record_id == pair[1].record_id
                && pair[0].built_from == pair[1].built_from
                && pair[0].resolved == pair[1].resolved
                && pair[0].direction == pair[1].direction
            {
                return Err("one approximate contributor key has conflicting selection reasons");
            }
        }
        for contributor in &self.contributors {
            if contributor.pack_digest.is_empty() || contributor.record_id.is_empty() {
                return Err("approximate contributor needs pack and record identity");
            }
            let built = semver::Version::parse(&contributor.built_from)
                .map_err(|_| "invalid built-from version in model attribution")?;
            let resolved = semver::Version::parse(&contributor.resolved)
                .map_err(|_| "invalid resolved version in model attribution")?;
            let expected = match built.cmp(&resolved) {
                std::cmp::Ordering::Less => "older_artifact",
                std::cmp::Ordering::Greater => "newer_artifact",
                std::cmp::Ordering::Equal => "same_version",
            };
            if contributor.direction != expected {
                return Err("model-attribution direction disagrees with artifact versions");
            }
            if contributor.selection_rule_id != "cargo-compatible-nearest"
                || contributor.selection_rule_version != 1
            {
                return Err("unsupported model-attribution selection rule");
            }
            if built != resolved && contributor.mismatch_kinds.is_empty() {
                return Err("model-attribution mismatch kinds cannot be empty");
            }
            if contributor
                .mismatch_kinds
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
            {
                return Err("model-attribution mismatch kinds must be sorted and distinct");
            }
            if contributor.mismatch_kinds.iter().any(|kind| {
                !matches!(
                    kind.as_str(),
                    "version_nearby" | "feature_superset" | "format_converted"
                )
            }) {
                return Err("unknown model-attribution mismatch kind");
            }
        }
        Ok(())
    }

    pub fn merge(&self, other: &Self, cap: usize) -> Self {
        Self::from_bounded(self.as_bounded().merge(&other.as_bounded(), cap))
    }

    /// The same marker with every contributor shed into `omitted_at_least`.
    pub(crate) fn without_detail(&self) -> Self {
        // Build the empty list directly: truncating a merged list would keep
        // its allocation, which retained-size accounting counts.
        let total = self.contributors.len() as u64 + u64::from(self.omitted_at_least);
        Self {
            approximate: self.approximate,
            contributors: Vec::new(),
            contributors_complete: false,
            omitted_at_least: u32::try_from(total).unwrap_or(u32::MAX),
        }
    }

    pub fn as_bounded(&self) -> BoundedContributors<ModelAttributionContributor> {
        BoundedContributors {
            approximate_contributed: self.approximate,
            contributors: self.contributors.clone(),
            total_lower_bound: self
                .contributors
                .len()
                .saturating_add(self.omitted_at_least as usize),
            truncated: !self.contributors_complete,
        }
    }
}

impl RetainedSize for ModelAttributionContributor {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.pack_digest.capacity())
            .saturating_add(self.record_id.capacity())
            .saturating_add(self.built_from.capacity())
            .saturating_add(self.resolved.capacity())
            .saturating_add(self.direction.capacity())
            .saturating_add(self.mismatch_kinds.capacity() * size_of::<String>())
            .saturating_add(
                self.mismatch_kinds
                    .iter()
                    .map(String::capacity)
                    .sum::<usize>(),
            )
            .saturating_add(self.selection_rule_id.capacity())
    }
}

impl RetainedSize for ModelAttribution {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(retained_extra(&self.contributors))
    }
}

fn serialize_related_omissions<S: serde::Serializer>(
    omitted: &brokk_bifrost_core::omission::OmissionCount,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap as _;
    let mut fields = serializer.serialize_map(Some(3))?;
    fields.serialize_entry("related_truncated", &!omitted.is_empty())?;
    fields.serialize_entry("omitted_related_locations_lower_bound", &omitted.count())?;
    fields.serialize_entry("omitted_related_locations_exactness", &omitted.exactness())?;
    fields.end()
}

/// One normalized finding in the canonical policy report model.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PolicyFinding {
    #[serde(skip_serializing_if = "crate::ValueTypeBarrierNotes::is_empty")]
    value_type_barrier_notes: crate::ValueTypeBarrierNotes,
    id: PolicyFindingId,
    identity_stability: FindingIdentityStability,
    policy_id: PolicyId,
    policy_hash: PolicySemanticHash,
    analysis_type: PolicyAnalysisType,
    severity: FindingSeverity,
    message: String,
    classification: FindingClassification,
    certainty: FindingCertainty,
    completeness: FindingCompleteness,
    primary: PolicySourceLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    evaluation_location: Option<PolicySourceLocation>,
    related: Vec<RelatedPolicyLocation>,
    #[serde(flatten, serialize_with = "serialize_related_omissions")]
    related_omissions: brokk_bifrost_core::omission::OmissionCount,
    evidence: PolicyFindingEvidence,
    #[serde(skip_serializing_if = "Option::is_none")]
    model_attribution: Option<ModelAttribution>,
    evidence_refs_truncated: bool,
    omitted_evidence_refs_lower_bound: u64,
    cvss: Option<CvssAssessmentSet>,
    organizational_risk: Option<OrganizationalRiskAssessment>,
    proof: ProofMetadata,
    witnesses: Vec<BoundedWitness>,
    witnesses_truncated: bool,
    omitted_witnesses_lower_bound: u64,
    #[serde(skip_serializing_if = "super::display_path::TaintDisplayPathCache::is_empty")]
    display_path: super::display_path::TaintDisplayPathCache,
    suppression: Option<PolicyFindingSuppression>,
    #[serde(skip_serializing_if = "Option::is_none")]
    inline_suppression: Option<super::inline_suppression::PolicyFindingInlineSuppression>,
    scope: Option<PolicyFindingScope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    diff: Option<PolicyFindingDiff>,
    #[serde(skip_serializing_if = "Option::is_none")]
    baseline: Option<PolicyFindingBaseline>,
}

impl PolicyFinding {
    /// Release optional presentation detail without changing finding identity.
    pub(crate) fn omit_optional_detail(&mut self) -> bool {
        let mut changed =
            !self.related.is_empty() || !self.witnesses.is_empty() || !self.display_path.is_empty();
        let before_refs = distinct_evidence_ref_count(
            &self.classification,
            &self.related,
            &self.evidence,
            self.cvss.as_ref(),
            self.organizational_risk.as_ref(),
            &self.proof,
            &self.witnesses,
        );
        changed |= self.value_type_barrier_notes.omit_optional_detail();
        let related = self.related.len() as u64;
        self.related_omissions = self
            .related_omissions
            .combined(brokk_bifrost_core::omission::OmissionCount::exact(related));
        self.related = Vec::new();
        let witnesses = self.witnesses.len() as u64;
        self.witnesses_truncated |= witnesses > 0;
        self.omitted_witnesses_lower_bound =
            self.omitted_witnesses_lower_bound.saturating_add(witnesses);
        self.witnesses = Vec::new();
        self.display_path = Default::default();
        if let Some(attribution) = &mut self.model_attribution {
            let minimal = attribution.without_detail();
            changed |= *attribution != minimal;
            *attribution = minimal;
        }
        match &mut self.evidence {
            PolicyFindingEvidence::Match { evidence } => {
                changed |= !evidence.provenance.is_empty();
                evidence.provenance_truncated |= !evidence.provenance.is_empty();
                evidence.provenance = Vec::new();
            }
            PolicyFindingEvidence::Taint { evidence } => {
                changed |= evidence.omit_optional_detail();
            }
            PolicyFindingEvidence::Flow { evidence } => {
                changed |= evidence.omit_optional_detail();
            }
            PolicyFindingEvidence::Typestate { evidence } => {
                changed |= evidence.omit_optional_detail();
            }
            PolicyFindingEvidence::Assertion { evidence } => {
                changed |= evidence.observed.take().is_some();
                if !evidence.effect_derivations.is_empty() {
                    changed = true;
                    evidence.effect_derivations_truncated = true;
                    evidence.omitted_effect_derivations_lower_bound = evidence
                        .omitted_effect_derivations_lower_bound
                        .saturating_add(evidence.effect_derivations.len() as u64);
                    evidence.effect_derivations = Vec::new();
                }
            }
        }
        if let Some(cvss) = &mut self.cvss {
            changed |= cvss.omit_optional_detail();
        }
        let after_refs = distinct_evidence_ref_count(
            &self.classification,
            &self.related,
            &self.evidence,
            self.cvss.as_ref(),
            self.organizational_risk.as_ref(),
            &self.proof,
            &self.witnesses,
        );
        let removed_refs = before_refs.saturating_sub(after_refs) as u64;
        self.evidence_refs_truncated |= removed_refs > 0;
        self.omitted_evidence_refs_lower_bound = self
            .omitted_evidence_refs_lower_bound
            .saturating_add(removed_refs);
        // Preserve every existing reason, adding those required by omissions.
        while let Err(PolicyFindingError::MissingCompletenessReason { reason }) =
            validate_required_completeness_reasons(
                &self.completeness,
                &self.evidence,
                &self.related,
                !self.related_omissions.is_empty(),
                self.evidence_refs_truncated,
                &self.proof,
                &self.witnesses,
                self.witnesses_truncated,
                self.cvss.as_ref(),
            )
        {
            let mut reasons = self.completeness.reasons().to_vec();
            reasons.push(reason);
            reasons.sort();
            reasons.dedup();
            self.completeness = FindingCompleteness::Partial { reasons };
        }
        changed
    }

    /// Trusted producers may shed optional detail before applying the request
    /// budget. Readers continue using the strict constructor below.
    /// Shape validation precedes budget admission, so oversized optional detail
    /// can be removed without relaxing the final request limits.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn try_new_shedding_detail(
        policy_id: PolicyId,
        policy_hash: PolicySemanticHash,
        severity: FindingSeverity,
        message: String,
        classification: FindingClassification,
        certainty: FindingCertainty,
        completeness: FindingCompleteness,
        primary: PolicySourceLocation,
        related: Vec<RelatedPolicyLocation>,
        related_truncated: bool,
        omitted_related_locations_lower_bound: u64,
        evidence: PolicyFindingEvidence,
        evidence_refs_truncated: bool,
        omitted_evidence_refs_lower_bound: u64,
        cvss: Option<CvssAssessmentSet>,
        organizational_risk: Option<OrganizationalRiskAssessment>,
        proof: ProofMetadata,
        witnesses: Vec<BoundedWitness>,
        witnesses_truncated: bool,
        omitted_witnesses_lower_bound: u64,
        budget: &PolicyBudget,
    ) -> Result<(Self, bool), PolicyFindingError> {
        let mut finding = Self::try_new_shape(
            policy_id,
            policy_hash,
            severity,
            message,
            classification,
            certainty,
            completeness,
            primary,
            related,
            related_truncated,
            omitted_related_locations_lower_bound,
            evidence,
            evidence_refs_truncated,
            omitted_evidence_refs_lower_bound,
            cvss,
            organizational_risk,
            proof,
            witnesses,
            witnesses_truncated,
            omitted_witnesses_lower_bound,
        )?;
        let mut detail_omitted = false;
        if let Err(error) = finding.validate_against_budget(budget) {
            if !error.is_budget_limit_exceeded() {
                return Err(error);
            }
            detail_omitted = finding.omit_optional_detail();
            finding.validate_against_budget(budget)?;
        }
        Ok((finding, detail_omitted))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn try_new(
        policy_id: PolicyId,
        policy_hash: PolicySemanticHash,
        severity: FindingSeverity,
        message: String,
        classification: FindingClassification,
        certainty: FindingCertainty,
        completeness: FindingCompleteness,
        primary: PolicySourceLocation,
        related: Vec<RelatedPolicyLocation>,
        related_truncated: bool,
        omitted_related_locations_lower_bound: u64,
        evidence: PolicyFindingEvidence,
        evidence_refs_truncated: bool,
        omitted_evidence_refs_lower_bound: u64,
        cvss: Option<CvssAssessmentSet>,
        organizational_risk: Option<OrganizationalRiskAssessment>,
        proof: ProofMetadata,
        witnesses: Vec<BoundedWitness>,
        witnesses_truncated: bool,
        omitted_witnesses_lower_bound: u64,
        budget: &PolicyBudget,
    ) -> Result<Self, PolicyFindingError> {
        let finding = Self::try_new_shape(
            policy_id,
            policy_hash,
            severity,
            message,
            classification,
            certainty,
            completeness,
            primary,
            related,
            related_truncated,
            omitted_related_locations_lower_bound,
            evidence,
            evidence_refs_truncated,
            omitted_evidence_refs_lower_bound,
            cvss,
            organizational_risk,
            proof,
            witnesses,
            witnesses_truncated,
            omitted_witnesses_lower_bound,
        )?;
        finding.validate_against_budget(budget)?;
        Ok(finding)
    }

    #[allow(clippy::too_many_arguments)]
    fn try_new_shape(
        policy_id: PolicyId,
        policy_hash: PolicySemanticHash,
        severity: FindingSeverity,
        mut message: String,
        classification: FindingClassification,
        certainty: FindingCertainty,
        completeness: FindingCompleteness,
        primary: PolicySourceLocation,
        mut related: Vec<RelatedPolicyLocation>,
        related_truncated: bool,
        omitted_related_locations_lower_bound: u64,
        evidence: PolicyFindingEvidence,
        evidence_refs_truncated: bool,
        omitted_evidence_refs_lower_bound: u64,
        cvss: Option<CvssAssessmentSet>,
        organizational_risk: Option<OrganizationalRiskAssessment>,
        proof: ProofMetadata,
        mut witnesses: Vec<BoundedWitness>,
        witnesses_truncated: bool,
        omitted_witnesses_lower_bound: u64,
    ) -> Result<Self, PolicyFindingError> {
        if message.is_empty() {
            return Err(PolicyFindingError::EmptyMessage);
        }
        validate_report_prose(&message)?;
        tighten_string(&mut message);
        validate_truncation_pair(
            "related_locations",
            related_truncated,
            omitted_related_locations_lower_bound,
        )?;
        validate_truncation_pair(
            "evidence_refs",
            evidence_refs_truncated,
            omitted_evidence_refs_lower_bound,
        )?;
        validate_truncation_pair(
            "witnesses",
            witnesses_truncated,
            omitted_witnesses_lower_bound,
        )?;

        related.sort();
        related.dedup();
        tighten_vec(&mut related);

        witnesses.sort_by(|left, right| left.id().cmp(right.id()));
        if witnesses
            .windows(2)
            .any(|pair| pair[0].id() == pair[1].id())
        {
            return Err(PolicyFindingError::DuplicateWitnessId);
        }
        tighten_vec(&mut witnesses);

        let analysis_type = evidence.analysis_type();
        let identity_stability = evidence.identity_stability();
        validate_primary_evidence_shape(&primary, &evidence)?;
        validate_required_completeness_reasons(
            &completeness,
            &evidence,
            &related,
            related_truncated,
            evidence_refs_truncated,
            &proof,
            &witnesses,
            witnesses_truncated,
            cvss.as_ref(),
        )?;
        certainty.validate()?;
        completeness.validate()?;

        let id = match &evidence {
            PolicyFindingEvidence::Match { evidence } => {
                PolicyFindingId::from_match_anchor(&policy_id, evidence.anchor())
            }
            PolicyFindingEvidence::Taint { evidence } => {
                PolicyFindingId::from_taint_anchor(&policy_id, evidence.anchor())
            }
            // A flow finding's identity is the same anchor digest: the anchor
            // states the exact origin/observation meeting, and the policy id --
            // which is in the digest -- already separates a flow policy from a
            // taint policy.
            PolicyFindingEvidence::Flow { evidence } => {
                PolicyFindingId::from_taint_anchor(&policy_id, evidence.anchor())
            }
            PolicyFindingEvidence::Typestate { evidence } => {
                PolicyFindingId::from_typestate_anchor(&policy_id, evidence.anchor())
            }
            PolicyFindingEvidence::Assertion { evidence } => {
                PolicyFindingId::from_assertion_anchor(&policy_id, evidence.anchor())
            }
        };
        let finding = Self {
            value_type_barrier_notes: Default::default(),
            id,
            identity_stability,
            policy_id,
            policy_hash,
            analysis_type,
            severity,
            message,
            classification,
            certainty,
            completeness,
            primary,
            related,
            related_omissions: if omitted_related_locations_lower_bound == 0 {
                brokk_bifrost_core::omission::OmissionCount::exact(0)
            } else {
                brokk_bifrost_core::omission::OmissionCount::lower_bound(
                    omitted_related_locations_lower_bound,
                )
            },
            evidence,
            model_attribution: None,
            evidence_refs_truncated,
            omitted_evidence_refs_lower_bound,
            cvss,
            organizational_risk,
            proof,
            witnesses,
            witnesses_truncated,
            omitted_witnesses_lower_bound,
            display_path: super::display_path::TaintDisplayPathCache::default(),
            suppression: None,
            inline_suppression: None,
            evaluation_location: None,
            scope: None,
            diff: None,
            baseline: None,
        };
        validate_retained_witness_references(
            &finding.evidence,
            finding.cvss.as_ref(),
            &finding.witnesses,
        )?;
        validate_cvss_finding_join_optional(finding.cvss.as_ref(), &finding.evidence)?;
        Ok(finding)
    }

    pub fn value_type_barrier_notes(&self) -> &crate::ValueTypeBarrierNotes {
        &self.value_type_barrier_notes
    }

    pub(crate) fn with_value_type_barrier_notes(
        mut self,
        notes: crate::ValueTypeBarrierNotes,
        budget: &PolicyBudget,
    ) -> Result<Self, PolicyFindingError> {
        notes.validate()?;
        self.value_type_barrier_notes = notes;
        self.validate_against_budget(budget)?;
        Ok(self)
    }

    pub(crate) fn with_model_attribution(
        mut self,
        attribution: Option<ModelAttribution>,
        budget: &PolicyBudget,
    ) -> Result<Self, PolicyFindingError> {
        if let Some(value) = &attribution {
            value
                .validate()
                .map_err(PolicyFindingError::InvalidModelAttribution)?;
        }
        self.model_attribution = attribution;
        self.validate_against_budget(budget)?;
        Ok(self)
    }

    /// Attach attribution, shedding contributor detail before failing. The
    /// approximate marker is never dropped for want of room.
    pub(crate) fn with_model_attribution_shedding_detail(
        self,
        attribution: Option<ModelAttribution>,
        budget: &PolicyBudget,
    ) -> Result<(Self, bool), PolicyFindingError> {
        match self
            .clone()
            .with_model_attribution(attribution.clone(), budget)
        {
            Err(error) if error.is_budget_limit_exceeded() && attribution.is_some() => {
                let omitted = attribution
                    .as_ref()
                    .is_some_and(|value| !value.contributors.is_empty());
                self.with_model_attribution(attribution.map(|value| value.without_detail()), budget)
                    .map(|finding| (finding, omitted))
            }
            result => result.map(|finding| (finding, false)),
        }
    }

    pub const fn model_attribution(&self) -> Option<&ModelAttribution> {
        self.model_attribution.as_ref()
    }

    // All report renderers consume this canonical order. Semantic IDs can hash
    // adapter-derived AST identities; source coordinates keep unrelated lever
    // rotations from shuffling findings at distinct locations (#12026).
    fn report_order_key(&self) -> (&str, Option<(u64, u64)>, &str, PolicyFindingId) {
        (
            self.primary.path(),
            self.primary
                .region()
                .map(|region| (region.start_line(), region.start_column())),
            self.policy_id.as_str(),
            self.id,
        )
    }

    pub const fn id(&self) -> PolicyFindingId {
        self.id
    }
    pub const fn identity_stability(&self) -> FindingIdentityStability {
        self.identity_stability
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
    pub const fn severity(&self) -> FindingSeverity {
        self.severity
    }
    pub fn message(&self) -> &str {
        &self.message
    }
    pub const fn classification(&self) -> &FindingClassification {
        &self.classification
    }
    pub const fn certainty(&self) -> &FindingCertainty {
        &self.certainty
    }
    pub const fn completeness(&self) -> &FindingCompleteness {
        &self.completeness
    }
    /// The evaluation point when the rendered evidence has a different location.
    /// Absent means equal to primary, including when replaying older reports.
    pub const fn evaluation_location(&self) -> Option<&PolicySourceLocation> {
        self.evaluation_location.as_ref()
    }

    pub(crate) fn with_evaluation_location(
        mut self,
        location: Option<PolicySourceLocation>,
    ) -> Self {
        self.evaluation_location = location.filter(|location| location != &self.primary);
        self
    }

    pub const fn primary(&self) -> &PolicySourceLocation {
        &self.primary
    }
    pub fn related(&self) -> &[RelatedPolicyLocation] {
        &self.related
    }
    pub const fn related_truncated(&self) -> bool {
        !self.related_omissions.is_empty()
    }
    pub const fn omitted_related_locations_lower_bound(&self) -> u64 {
        self.related_omissions.count()
    }
    pub const fn related_locations_omitted(&self) -> brokk_bifrost_core::omission::OmissionCount {
        self.related_omissions
    }

    /// Refine the count guarantee without changing truncation or identity.
    pub(crate) fn with_related_locations_omitted(
        mut self,
        omitted: brokk_bifrost_core::omission::OmissionCount,
    ) -> Self {
        assert_eq!(
            self.related_omissions.count(),
            omitted.count(),
            "omission refinement keeps the validated count"
        );
        self.related_omissions = omitted;
        self
    }
    pub const fn evidence(&self) -> &PolicyFindingEvidence {
        &self.evidence
    }
    pub const fn evidence_refs_truncated(&self) -> bool {
        self.evidence_refs_truncated
    }
    pub const fn omitted_evidence_refs_lower_bound(&self) -> u64 {
        self.omitted_evidence_refs_lower_bound
    }
    pub const fn cvss(&self) -> Option<&CvssAssessmentSet> {
        self.cvss.as_ref()
    }
    pub const fn organizational_risk(&self) -> Option<&OrganizationalRiskAssessment> {
        self.organizational_risk.as_ref()
    }
    pub const fn proof(&self) -> &ProofMetadata {
        &self.proof
    }
    pub fn witnesses(&self) -> &[BoundedWitness] {
        &self.witnesses
    }
    pub const fn witnesses_truncated(&self) -> bool {
        self.witnesses_truncated
    }
    pub const fn omitted_witnesses_lower_bound(&self) -> u64 {
        self.omitted_witnesses_lower_bound
    }
    pub(crate) fn display_path(&self) -> Option<&super::display_path::TaintDisplayPath> {
        self.display_path.get()
    }
    pub(crate) fn attach_display_path(
        &mut self,
        display_path: Option<super::display_path::TaintDisplayPath>,
    ) {
        self.display_path.attach(display_path);
    }
    pub const fn suppression(&self) -> Option<&PolicyFindingSuppression> {
        self.suppression.as_ref()
    }

    pub(crate) fn attach_suppression(
        &mut self,
        suppression: PolicyFindingSuppression,
    ) -> Result<(), PolicyFindingError> {
        if self.identity_stability != FindingIdentityStability::Strong {
            return Err(PolicyFindingError::SuppressionRequiresStrongIdentity);
        }
        if self.suppression.is_some() {
            return Err(PolicyFindingError::DuplicateSuppressionAttachment);
        }
        self.suppression = Some(suppression);
        Ok(())
    }

    pub(crate) fn clear_suppression(&mut self) {
        self.suppression = None;
    }

    /// The inline comment directive that accepted this finding, if any.
    pub const fn inline_suppression(
        &self,
    ) -> Option<&super::inline_suppression::PolicyFindingInlineSuppression> {
        self.inline_suppression.as_ref()
    }

    pub(crate) fn attach_inline_suppression(
        &mut self,
        inline_suppression: super::inline_suppression::PolicyFindingInlineSuppression,
    ) {
        assert!(
            !self.is_explicitly_accepted(),
            "an inline directive must not claim an accepted finding"
        );
        self.inline_suppression = Some(inline_suppression);
    }

    pub(crate) fn clear_inline_suppression(&mut self) {
        self.inline_suppression = None;
    }

    /// Whether a suppression record, an inline directive or a scope entry
    /// accepted this finding. The baseline claims only findings none of these
    /// claimed.
    pub fn is_explicitly_accepted(&self) -> bool {
        self.suppression.is_some() || self.inline_suppression.is_some() || self.scope.is_some()
    }

    /// Whether any acceptance decision, the baseline included, claims this
    /// finding, so it no longer counts as active.
    pub fn is_accepted(&self) -> bool {
        self.is_explicitly_accepted() || self.baseline.is_some()
    }

    pub const fn scope(&self) -> Option<&PolicyFindingScope> {
        self.scope.as_ref()
    }

    pub(crate) fn attach_scope(
        &mut self,
        scope: PolicyFindingScope,
    ) -> Result<(), PolicyFindingError> {
        if self.scope.is_some() {
            return Err(PolicyFindingError::DuplicateScopeAttachment);
        }
        self.scope = Some(scope);
        Ok(())
    }

    pub(crate) fn clear_scope(&mut self) {
        self.scope = None;
    }

    pub const fn diff(&self) -> Option<&PolicyFindingDiff> {
        self.diff.as_ref()
    }

    pub(crate) fn attach_diff(
        &mut self,
        diff: PolicyFindingDiff,
    ) -> Result<(), PolicyFindingError> {
        if self.diff.is_some() {
            return Err(PolicyFindingError::DuplicateDiffAttachment);
        }
        self.diff = Some(diff);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn clear_diff(&mut self) {
        self.diff = None;
    }

    pub const fn baseline(&self) -> Option<&PolicyFindingBaseline> {
        self.baseline.as_ref()
    }

    pub(crate) fn attach_baseline(
        &mut self,
        baseline: PolicyFindingBaseline,
    ) -> Result<(), PolicyFindingError> {
        if self.identity_stability != FindingIdentityStability::Strong {
            return Err(PolicyFindingError::BaselineRequiresStrongIdentity);
        }
        if self.baseline.is_some() {
            return Err(PolicyFindingError::DuplicateBaselineAttachment);
        }
        self.baseline = Some(baseline);
        Ok(())
    }

    pub(crate) fn clear_baseline(&mut self) {
        self.baseline = None;
    }

    pub(crate) fn validate_against_budget(
        &self,
        budget: &PolicyBudget,
    ) -> Result<(), PolicyFindingError> {
        self.value_type_barrier_notes.validate()?;
        if self.suppression.is_some() && self.identity_stability != FindingIdentityStability::Strong
        {
            return Err(PolicyFindingError::SuppressionRequiresStrongIdentity);
        }
        if self.related.len() > budget.max_related_locations_per_finding() {
            return Err(ReportValueError::TooManyItems {
                field: "finding_related_locations",
                max_items: budget.max_related_locations_per_finding(),
            }
            .into());
        }
        if self.witnesses.len() > budget.max_witnesses_per_finding() {
            return Err(ReportValueError::TooManyItems {
                field: "finding_witnesses",
                max_items: budget.max_witnesses_per_finding(),
            }
            .into());
        }
        for witness in &self.witnesses {
            if witness.steps().len() > budget.max_witness_steps() {
                return Err(ReportValueError::TooManyItems {
                    field: "witness_steps",
                    max_items: budget.max_witness_steps(),
                }
                .into());
            }
            if usize::try_from(witness.retained_bytes()).unwrap_or(usize::MAX)
                > budget.max_witness_bytes()
            {
                return Err(ReportValueError::TooManyBytes {
                    field: "witness",
                    max_bytes: u64::try_from(budget.max_witness_bytes()).unwrap_or(u64::MAX),
                }
                .into());
            }
        }
        let scenario_cap = budget.max_projection_scenario_memberships();
        let evidence_scenarios = match &self.evidence {
            PolicyFindingEvidence::Match { .. } => 0,
            PolicyFindingEvidence::Taint { evidence } => evidence.source_scenarios().len(),
            PolicyFindingEvidence::Typestate { evidence } => evidence.scenario_ids().len(),
            PolicyFindingEvidence::Flow { .. } | PolicyFindingEvidence::Assertion { .. } => 0,
        };
        if evidence_scenarios > scenario_cap
            || self.cvss.as_ref().is_some_and(|cvss| {
                cvss.variants()
                    .iter()
                    .any(|variant| variant.source_scenarios().len() > scenario_cap)
            })
        {
            return Err(ReportValueError::TooManyItems {
                field: "finding_scenario_memberships",
                max_items: scenario_cap,
            }
            .into());
        }
        if self
            .cvss
            .as_ref()
            .is_some_and(|cvss| cvss.variants().len() > budget.max_cvss_variants_per_finding())
        {
            return Err(ReportValueError::TooManyItems {
                field: "cvss_variants",
                max_items: budget.max_cvss_variants_per_finding(),
            }
            .into());
        }
        if self.cvss.as_ref().is_some_and(|cvss| {
            cvss.evidence_record_count() > budget.max_cvss_evidence_records_per_finding()
        }) {
            return Err(ReportValueError::TooManyItems {
                field: "cvss_evidence_records",
                max_items: budget.max_cvss_evidence_records_per_finding(),
            }
            .into());
        }
        let evidence_ref_count = distinct_evidence_ref_count(
            &self.classification,
            &self.related,
            &self.evidence,
            self.cvss.as_ref(),
            self.organizational_risk.as_ref(),
            &self.proof,
            &self.witnesses,
        );
        if evidence_ref_count > budget.max_evidence_refs_per_finding() {
            return Err(ReportValueError::TooManyItems {
                field: "finding_evidence_refs",
                max_items: budget.max_evidence_refs_per_finding(),
            }
            .into());
        }
        let evidence_bytes = self
            .evidence
            .retained_size()
            .saturating_add(
                self.model_attribution
                    .as_ref()
                    .map_or(0, RetainedSize::retained_size),
            )
            .saturating_add(self.classification.retained_size())
            .saturating_add(self.proof.retained_size())
            .saturating_add(self.cvss.as_ref().map_or(0, RetainedSize::retained_size))
            .saturating_add(
                self.organizational_risk
                    .as_ref()
                    .map_or(0, RetainedSize::retained_size),
            );
        if evidence_bytes > budget.max_evidence_bytes_per_finding() {
            return Err(ReportValueError::TooManyBytes {
                field: "finding_evidence",
                max_bytes: u64::try_from(budget.max_evidence_bytes_per_finding())
                    .unwrap_or(u64::MAX),
            }
            .into());
        }
        validate_cvss_finding_join_optional(self.cvss.as_ref(), &self.evidence)?;
        validate_retained_witness_references(&self.evidence, self.cvss.as_ref(), &self.witnesses)?;
        Ok(())
    }
}

impl RetainedSize for PolicyFinding {
    fn retained_size(&self) -> usize {
        // The optional display path is a non-canonical presentation cache. Do
        // not let it change canonical report-retention decisions.
        size_of::<Self>()
            .saturating_sub(size_of::<super::display_path::TaintDisplayPathCache>())
            .saturating_sub(size_of::<Option<ModelAttribution>>())
            .saturating_add(retained_extra(&self.value_type_barrier_notes))
            .saturating_add(retained_extra(&self.policy_id))
            .saturating_add(self.message.capacity())
            .saturating_add(retained_extra(&self.classification))
            .saturating_add(retained_extra(&self.certainty))
            .saturating_add(retained_extra(&self.completeness))
            .saturating_add(retained_extra(&self.primary))
            .saturating_add(retained_extra(&self.related))
            .saturating_add(retained_extra(&self.evidence))
            .saturating_add(
                self.model_attribution
                    .as_ref()
                    .map_or(0, RetainedSize::retained_size),
            )
            .saturating_add(retained_extra(&self.cvss))
            .saturating_add(retained_extra(&self.organizational_risk))
            .saturating_add(retained_extra(&self.proof))
            .saturating_add(retained_extra(&self.witnesses))
            .saturating_add(retained_extra(&self.suppression))
            .saturating_add(retained_extra(&self.inline_suppression))
            .saturating_add(retained_extra(&self.evaluation_location))
            .saturating_add(retained_extra(&self.scope))
            .saturating_add(retained_extra(&self.diff))
            .saturating_add(retained_extra(&self.baseline))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum PolicyFindingError {
    Value(ReportValueError),
    EmptyMessage,
    InvalidModelAttribution(&'static str),
    PrimaryEvidencePathMismatch,
    PrimaryLocationDomainMismatch,
    PrimaryTerminalLocationMismatch,
    MissingCompletenessReason { reason: FindingIncompleteReason },
    DuplicateWitnessId,
    DanglingWitnessReference { witness_id: WitnessId },
    CvssVulnerabilityIdentityMismatch,
    CvssSourceScenarioJoinMismatch,
    SuppressionRequiresStrongIdentity,
    DuplicateSuppressionAttachment,
    DuplicateScopeAttachment,
    DuplicateDiffAttachment,
    BaselineRequiresStrongIdentity,
    DuplicateBaselineAttachment,
}

impl PolicyFindingError {
    pub(crate) const fn is_budget_limit_exceeded(&self) -> bool {
        matches!(
            self,
            Self::Value(
                ReportValueError::TooManyItems { .. } | ReportValueError::TooManyBytes { .. }
            )
        )
    }
}

impl From<ReportValueError> for PolicyFindingError {
    fn from(value: ReportValueError) -> Self {
        Self::Value(value)
    }
}

impl fmt::Display for PolicyFindingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Value(error) => error.fmt(formatter),
            Self::EmptyMessage => formatter.write_str("finding message must not be empty"),
            Self::InvalidModelAttribution(reason) => formatter.write_str(reason),
            Self::PrimaryEvidencePathMismatch => {
                formatter.write_str("finding primary location does not match its semantic anchor")
            }
            Self::PrimaryLocationDomainMismatch => formatter
                .write_str("finding primary location shape does not match its analysis domain"),
            Self::PrimaryTerminalLocationMismatch => formatter.write_str(
                "finding primary location does not match its typed terminal result location",
            ),
            Self::MissingCompletenessReason { reason } => {
                write!(
                    formatter,
                    "finding completeness is missing reason {reason:?}"
                )
            }
            Self::DuplicateWitnessId => {
                formatter.write_str("finding witness identifiers must be unique")
            }
            Self::DanglingWitnessReference { witness_id } => write!(
                formatter,
                "finding evidence references unretained witness {witness_id}"
            ),
            Self::CvssVulnerabilityIdentityMismatch => formatter
                .write_str("CVSS variant vulnerability identity does not match the finding anchor"),
            Self::CvssSourceScenarioJoinMismatch => formatter
                .write_str("CVSS variant source scenarios do not resolve to the finding evidence"),
            Self::SuppressionRequiresStrongIdentity => {
                formatter.write_str("only a strong finding identity can carry a suppression")
            }
            Self::DuplicateSuppressionAttachment => {
                formatter.write_str("finding already carries a suppression")
            }
            Self::DuplicateScopeAttachment => {
                formatter.write_str("finding already carries a scope decision")
            }
            Self::DuplicateDiffAttachment => {
                formatter.write_str("finding already carries a diff decision")
            }
            Self::BaselineRequiresStrongIdentity => {
                formatter.write_str("only a strong finding identity can carry a baseline decision")
            }
            Self::DuplicateBaselineAttachment => {
                formatter.write_str("finding already carries a baseline decision")
            }
        }
    }
}

impl std::error::Error for PolicyFindingError {}

/// Why one assertion could not publish the verdict its rows suggested.
///
/// This is the published spelling of the evaluator's typed obligation kind
/// (`crate::relational::RelationalObligationKind`). The wire strings are a
/// report contract: a renamed or added kind is a schema change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyObligationKind {
    /// The verdict is a claim about rows that were not observed -- a clean
    /// pass of an upper bound, or a violation of a lower bound. Only an
    /// exhaustively covered derivation can support it.
    AbsenceRequiresExhaustiveCoverage,
    /// The contributing rows are not witness-sound, so the aggregate value
    /// itself is not established and neither verdict may be published.
    VerdictRequiresWitnessedRows,
}

impl PolicyObligationKind {
    /// The wire spelling, which the human and SARIF renderers print verbatim
    /// so one obligation reads the same in all three outputs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AbsenceRequiresExhaustiveCoverage => "absence_requires_exhaustive_coverage",
            Self::VerdictRequiresWitnessedRows => "verdict_requires_witnessed_rows",
        }
    }
}

/// One negative-proof obligation a run could **not** meet.
///
/// A run lists unmet obligations only. A met obligation is never reported and
/// there can be one per observed group key, so retaining them would be an
/// unbounded list nothing reads (issue #2435). Because every obligation folds
/// at least one typed reason into the run before this list is built, a
/// non-empty list means the run published no verdict for at least one
/// assertion -- which is why [`PolicyRun`] admits obligations only under an
/// `Inconclusive` completion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyObligation {
    /// The authored assertion whose verdict is blocked.
    assertion: String,
    kind: PolicyObligationKind,
    /// The authored group whose derived relation the assertion read.
    group: String,
    /// The group key the obligation is about, rendered the way the matching
    /// diagnostic renders it. Absent when the obligation is about the group
    /// relation as a whole rather than one observed group.
    group_key: Option<String>,
    /// The analysis partitions the blocked claim is about: the value-flow
    /// plans, typestate protocols, taint sinks, class sets or call sites whose
    /// coverage did not support the verdict (#3205). Empty when the blocked
    /// claim is about the executed query's own scope rather than about one
    /// solver root, which is the case for a row set that was simply short.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    partitions: Vec<PolicyCoveragePartition>,
    /// Whether the partition list dropped a name against its bound. The extent
    /// and the reasons are complete either way; only the attribution is
    /// shortened.
    #[serde(skip_serializing_if = "is_false")]
    partitions_truncated: bool,
    reasons: Vec<PolicyIncompleteReason>,
}

/// One analysis partition named on an unmet obligation.
///
/// `family` is the published row-domain label of the analysis that enumerated
/// the partition; `root` is that family's own published identity for it. Both
/// are display and correlation text for a blocked verdict, not an identity that
/// anything joins on.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct PolicyCoveragePartition {
    family: String,
    root: String,
}

impl PolicyCoveragePartition {
    pub(crate) fn new(family: &str, root: &str) -> Self {
        Self {
            family: family.to_owned(),
            root: bound_obligation_group_key(root),
        }
    }

    pub fn family(&self) -> &str {
        &self.family
    }

    pub fn root(&self) -> &str {
        &self.root
    }
}

impl RetainedSize for PolicyCoveragePartition {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(self, [self.family.capacity(), self.root.capacity()])
    }
}

impl PolicyObligation {
    pub(crate) fn try_new(
        assertion: &str,
        kind: PolicyObligationKind,
        group: &str,
        group_key: Option<&str>,
        partitions: Vec<PolicyCoveragePartition>,
        partitions_truncated: bool,
        mut reasons: Vec<PolicyIncompleteReason>,
    ) -> Result<Self, ReportValueError> {
        validate_report_identifier(assertion)?;
        validate_report_identifier(group)?;
        if reasons.len() > MAX_TYPED_REASONS {
            return Err(ReportValueError::TooManyItems {
                field: "obligation_reasons",
                max_items: MAX_TYPED_REASONS,
            });
        }
        reasons.sort();
        reasons.dedup();
        // An obligation with no reason would say a verdict was blocked without
        // saying by what, which is the one thing this list exists to state.
        if reasons.is_empty() {
            return Err(ReportValueError::EmptyCollection {
                field: "obligation_reasons",
            });
        }
        tighten_vec(&mut reasons);
        let mut partitions = partitions;
        partitions.sort();
        partitions.dedup();
        tighten_vec(&mut partitions);
        Ok(Self {
            assertion: assertion.to_owned(),
            kind,
            group: group.to_owned(),
            group_key: group_key.map(bound_obligation_group_key),
            partitions,
            partitions_truncated,
            reasons,
        })
    }

    pub fn assertion(&self) -> &str {
        &self.assertion
    }
    pub const fn kind(&self) -> PolicyObligationKind {
        self.kind
    }
    pub fn group(&self) -> &str {
        &self.group
    }
    pub fn group_key(&self) -> Option<&str> {
        self.group_key.as_deref()
    }
    /// The analysis partitions the blocked claim is about.
    pub fn partitions(&self) -> &[PolicyCoveragePartition] {
        &self.partitions
    }
    pub const fn partitions_truncated(&self) -> bool {
        self.partitions_truncated
    }
    pub fn reasons(&self) -> &[PolicyIncompleteReason] {
        &self.reasons
    }
}

impl RetainedSize for PolicyObligation {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.assertion.capacity())
            .saturating_add(self.group.capacity())
            .saturating_add(self.group_key.as_ref().map_or(0, String::capacity))
            .saturating_add(retained_extra(&self.partitions))
            .saturating_add(retained_extra(&self.reasons))
    }
}

/// Bound one obligation's rendered group key on a UTF-8 boundary.
///
/// The key is display text for a blocked verdict, not an identity: nothing
/// joins on it, so an over-long key costs detail rather than the obligation.
fn bound_obligation_group_key(value: &str) -> String {
    if value.len() <= MAX_OBLIGATION_GROUP_KEY_BYTES {
        return value.to_owned();
    }
    let mut end = MAX_OBLIGATION_GROUP_KEY_BYTES;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

/// How a run's roots or endpoints were scoped against a request restriction.
///
/// - `changed-range`: bound sinks only in the procedures it examined, so an
///   empty result says nothing about sinks outside them.
/// - `selected-roots`: restricted eligible positive starting roots to the exact
///   sorted, deduplicated workspace-relative `seed_files` (explicit `[]` for an
///   empty selection). Describes positive starting roots, not finding locations.
/// - `workspace`: considered the whole workspace; `widened` names why the
///   request did not narrow it, and `fallback_origin` carries typed attribution
///   when a resident selected-roots request fell back to whole-repository
///   evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRunScope {
    payload: PolicyRunScopePayload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PolicyRunScopePayload {
    Workspace {
        widened: Vec<String>,
        fallback_origin: Option<PolicyRunScopeFallbackOrigin>,
    },
    ChangedRange {
        examined_procedures: Vec<PolicySourceLocation>,
        widened: Vec<String>,
    },
    #[allow(dead_code)] // Constructed via PolicyRunScope::selected_roots (Slice B).
    SelectedRoots {
        seed_files: Vec<WorkspaceRelativePath>,
    },
}

/// The kinds of [`PolicyRunScope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyRunScopeKind {
    Workspace,
    ChangedRange,
    SelectedRoots,
}

/// Typed attribution for a `workspace` scope that fell back from a narrower
/// request mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyRunScopeFallbackOrigin {
    ResidentSelectedRoots,
}

struct SerializeWorkspacePathSlice<'a>(&'a [WorkspaceRelativePath]);

impl Serialize for SerializeWorkspacePathSlice<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for path in self.0 {
            seq.serialize_element(path.as_str())?;
        }
        seq.end()
    }
}

impl Serialize for PolicyRunScope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.payload {
            PolicyRunScopePayload::Workspace {
                widened,
                fallback_origin,
            } => {
                let mut field_count = 1;
                if !widened.is_empty() {
                    field_count += 1;
                }
                if fallback_origin.is_some() {
                    field_count += 1;
                }
                let mut state = serializer.serialize_struct("PolicyRunScope", field_count)?;
                state.serialize_field("kind", &PolicyRunScopeKind::Workspace)?;
                if !widened.is_empty() {
                    state.serialize_field("widened", widened)?;
                }
                if let Some(origin) = fallback_origin {
                    state.serialize_field("fallback_origin", origin)?;
                }
                state.end()
            }
            PolicyRunScopePayload::ChangedRange {
                examined_procedures,
                widened,
            } => {
                let field_count = if widened.is_empty() { 2 } else { 3 };
                let mut state = serializer.serialize_struct("PolicyRunScope", field_count)?;
                state.serialize_field("kind", &PolicyRunScopeKind::ChangedRange)?;
                state.serialize_field("examined_procedures", examined_procedures)?;
                if !widened.is_empty() {
                    state.serialize_field("widened", widened)?;
                }
                state.end()
            }
            PolicyRunScopePayload::SelectedRoots { seed_files } => {
                let mut state = serializer.serialize_struct("PolicyRunScope", 2)?;
                state.serialize_field("kind", &PolicyRunScopeKind::SelectedRoots)?;
                state.serialize_field("seed_files", &SerializeWorkspacePathSlice(seed_files))?;
                state.end()
            }
        }
    }
}

impl PolicyRunScope {
    /// A run that considered every endpoint of the workspace.
    pub(crate) const fn workspace(widened: Vec<String>) -> Self {
        Self {
            payload: PolicyRunScopePayload::Workspace {
                widened,
                fallback_origin: None,
            },
        }
    }

    /// A resident selected-roots request that fell back to whole-repository
    /// evaluation for this policy, carrying typed resident-fallback attribution
    /// alongside its widening reasons.
    #[allow(dead_code)] // Consumed by Slice B (coordinator.rs) on integration.
    pub(crate) fn resident_workspace_fallback(mut widened: Vec<String>) -> Self {
        tighten_vec(&mut widened);
        Self {
            payload: PolicyRunScopePayload::Workspace {
                widened,
                fallback_origin: Some(PolicyRunScopeFallbackOrigin::ResidentSelectedRoots),
            },
        }
    }

    /// A run that bound sinks only in `examined_procedures`.
    pub(crate) const fn changed_range(
        examined_procedures: Vec<PolicySourceLocation>,
        widened: Vec<String>,
    ) -> Self {
        Self {
            payload: PolicyRunScopePayload::ChangedRange {
                examined_procedures,
                widened,
            },
        }
    }

    /// A run whose eligible positive starting roots were restricted to
    /// `seed_files` in a resident workspace evaluation.
    ///
    /// Paths are canonicalized into exact sorted, deduplicated order; an empty
    /// selection is preserved explicitly as `seed_files: []`.
    #[allow(dead_code)] // Consumed by Slice B (coordinator.rs) on integration.
    pub(crate) fn selected_roots(
        seed_files: impl IntoIterator<Item = WorkspaceRelativePath>,
    ) -> Self {
        let mut seed_files: Vec<WorkspaceRelativePath> = seed_files.into_iter().collect();
        seed_files.sort();
        seed_files.dedup();
        tighten_vec(&mut seed_files);
        Self {
            payload: PolicyRunScopePayload::SelectedRoots { seed_files },
        }
    }

    /// Construct a `selected-roots` scope while reserving its mandatory roster
    /// against `budget` before execution or emission.
    ///
    /// Refuses with [`PolicyRunError::RetainedReportBytesExceeded`] if the
    /// mandatory roster plus minimal `PolicyRun` overhead does not fit; never
    /// omits, truncates, or leaves the roster unaccounted.
    #[allow(dead_code)] // Consumed by Slice B (coordinator.rs) on integration.
    pub(crate) fn try_selected_roots(
        seed_files: impl IntoIterator<Item = WorkspaceRelativePath>,
        budget: &PolicyBudget,
    ) -> Result<Self, PolicyRunError> {
        let scope = Self::selected_roots(seed_files);
        scope.validate_against_budget(budget)?;
        Ok(scope)
    }

    /// Reserve this scope's mandatory retained bytes against a single policy's
    /// report budget before execution or emission.
    #[allow(dead_code)] // Consumed by Slice B (coordinator.rs) on integration.
    pub(crate) fn validate_against_budget(
        &self,
        budget: &PolicyBudget,
    ) -> Result<(), PolicyRunError> {
        let required = size_of::<PolicyRun>()
            .checked_add(retained_extra(self))
            .ok_or(PolicyRunError::RetainedReportBytesExceeded {
                max: budget.max_retained_report_bytes(),
            })?;
        if required > budget.max_retained_report_bytes() {
            return Err(PolicyRunError::RetainedReportBytesExceeded {
                max: budget.max_retained_report_bytes(),
            });
        }
        Ok(())
    }

    pub const fn kind(&self) -> PolicyRunScopeKind {
        match self.payload {
            PolicyRunScopePayload::Workspace { .. } => PolicyRunScopeKind::Workspace,
            PolicyRunScopePayload::ChangedRange { .. } => PolicyRunScopeKind::ChangedRange,
            PolicyRunScopePayload::SelectedRoots { .. } => PolicyRunScopeKind::SelectedRoots,
        }
    }

    pub fn examined_procedures(&self) -> &[PolicySourceLocation] {
        match &self.payload {
            PolicyRunScopePayload::ChangedRange {
                examined_procedures,
                ..
            } => examined_procedures,
            PolicyRunScopePayload::Workspace { .. }
            | PolicyRunScopePayload::SelectedRoots { .. } => &[],
        }
    }

    /// Exact sorted, deduplicated workspace-relative positive starting roots
    /// for a `selected-roots` scope (empty slice for other scope kinds).
    pub fn seed_files(&self) -> &[WorkspaceRelativePath] {
        match &self.payload {
            PolicyRunScopePayload::SelectedRoots { seed_files } => seed_files,
            PolicyRunScopePayload::Workspace { .. }
            | PolicyRunScopePayload::ChangedRange { .. } => &[],
        }
    }

    pub fn widened(&self) -> &[String] {
        match &self.payload {
            PolicyRunScopePayload::Workspace { widened, .. }
            | PolicyRunScopePayload::ChangedRange { widened, .. } => widened,
            PolicyRunScopePayload::SelectedRoots { .. } => &[],
        }
    }

    /// Typed fallback attribution for a `workspace` scope, when present.
    pub const fn fallback_origin(&self) -> Option<PolicyRunScopeFallbackOrigin> {
        match self.payload {
            PolicyRunScopePayload::Workspace {
                fallback_origin, ..
            } => fallback_origin,
            PolicyRunScopePayload::ChangedRange { .. }
            | PolicyRunScopePayload::SelectedRoots { .. } => None,
        }
    }

    /// Whether this scope represents a resident selected-roots request that
    /// fell back to whole-workspace evaluation.
    pub const fn is_resident_workspace_fallback(&self) -> bool {
        matches!(
            self.fallback_origin(),
            Some(PolicyRunScopeFallbackOrigin::ResidentSelectedRoots)
        )
    }
}

impl RetainedSize for PolicyRunScope {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match &self.payload {
            PolicyRunScopePayload::Workspace { widened, .. } => retained_extra(widened),
            PolicyRunScopePayload::ChangedRange {
                examined_procedures,
                widened,
            } => retained_extra(examined_procedures).saturating_add(retained_extra(widened)),
            PolicyRunScopePayload::SelectedRoots { seed_files } => retained_extra(seed_files),
        })
    }
}

/// How a subject selector established its candidate universe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectEnumeration {
    /// The structural candidate universe is proven complete and every
    /// candidate classified: with no omissions, a site with no entry was
    /// ruled out as a subject. Rejected candidates have no report entry.
    Certified,
    /// No completeness proof: the selection may be a proven subset of an
    /// incomplete query, so a site with no entry proves nothing.
    Uncertified,
}

impl SubjectEnumeration {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Certified => "certified",
            Self::Uncertified => "uncertified",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SubjectSelectorEnumeration {
    pub selector: String,
    pub enumeration: SubjectEnumeration,
}

/// The complete domain of possible primary locations under the compiled
/// subject association, not a claim about event discovery or solve completion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FindingLocationBound {
    Unbounded,
    Sites {
        locations: Vec<PolicySourceLocation>,
    },
}

pub const MAX_FINDING_LOCATION_SITES: usize = 256;

impl RetainedSize for FindingLocationBound {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::Unbounded => 0,
            Self::Sites { locations } => retained_extra(locations),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FurtherFindingsAbsent {
    Complete,
    Partial { reasons: Vec<String> },
}

impl FurtherFindingsAbsent {
    pub fn partial(mut reasons: Vec<String>) -> Self {
        reasons.sort();
        reasons.dedup();
        assert!(!reasons.is_empty() && reasons.iter().all(|reason| !reason.is_empty()));
        Self::Partial { reasons }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SubjectVerdict {
    Selected {
        bindings: u32,
        subject_keys: Vec<AnalysisSubjectRef>,
        findings: Vec<PolicyFindingId>,
        further_findings_absent: FurtherFindingsAbsent,
        finding_location_bound: Option<FindingLocationBound>,
    },
    Undecided {
        reasons: Vec<String>,
        finding_location_bound: FindingLocationBound,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicySubjectVerdict {
    pub selector: String,
    pub location: PolicySourceLocation,
    pub verdict: SubjectVerdict,
}

impl PolicySubjectVerdict {
    fn sort_key(&self) -> (bool, &str, Option<PolicyByteSpan>, &str) {
        (
            matches!(self.verdict, SubjectVerdict::Selected { .. }),
            self.location.path(),
            self.location.byte_span(),
            &self.selector,
        )
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct SubjectVerdictOmissions {
    pub selected: u64,
    pub undecided: u64,
}

/// Count records, preserving collisions that share a public finding ID.
pub(crate) fn finding_record_counts(findings: &[PolicyFinding]) -> HashMap<PolicyFindingId, usize> {
    let mut counts = HashMap::new();
    for finding in findings {
        *counts.entry(finding.id()).or_default() += 1;
    }
    counts
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicySubjectVerdicts {
    pub selectors: Vec<SubjectSelectorEnumeration>,
    pub entries: Vec<PolicySubjectVerdict>,
    pub omitted: SubjectVerdictOmissions,
}

impl PolicySubjectVerdicts {
    fn has_uncertainty(&self) -> bool {
        self.omitted.selected > 0
            || self.omitted.undecided > 0
            || self.entries.iter().any(|entry| {
                matches!(
                    entry.verdict,
                    SubjectVerdict::Undecided { .. }
                        | SubjectVerdict::Selected {
                            further_findings_absent: FurtherFindingsAbsent::Partial { .. },
                            ..
                        }
                )
            })
    }

    pub fn new(
        selectors: Vec<SubjectSelectorEnumeration>,
        mut entries: Vec<PolicySubjectVerdict>,
    ) -> Self {
        entries.sort_by(|left, right| left.sort_key().cmp(&right.sort_key()));
        let mut omitted = SubjectVerdictOmissions::default();
        for entry in entries.drain(entries.len().min(crate::budget::MAX_SUBJECT_VERDICTS)..) {
            match entry.verdict {
                SubjectVerdict::Selected { .. } => omitted.selected += 1,
                SubjectVerdict::Undecided { .. } => omitted.undecided += 1,
            }
        }
        tighten_vec(&mut entries);
        Self {
            selectors,
            entries,
            omitted,
        }
    }

    fn validate(&self, findings: &[PolicyFinding]) -> Result<(), PolicyRunError> {
        let invalid = || PolicyRunError::InvalidSubjectVerdicts;
        let selectors = self
            .selectors
            .iter()
            .map(|selector| selector.selector.as_str())
            .collect::<HashSet<_>>();
        if selectors.len() != self.selectors.len()
            || selectors.contains("")
            || self.entries.len() > crate::budget::MAX_SUBJECT_VERDICTS
            || self
                .entries
                .windows(2)
                .any(|pair| pair[0].sort_key() >= pair[1].sort_key())
        {
            return Err(invalid());
        }
        let ids = findings
            .iter()
            .map(PolicyFinding::id)
            .collect::<HashSet<_>>();
        let mut referenced = HashSet::new();
        let mut sites = HashSet::new();
        for entry in &self.entries {
            if !selectors.contains(entry.selector.as_str())
                || entry.location.byte_span().is_none()
                || !sites.insert((
                    &entry.selector,
                    entry.location.path(),
                    entry.location.byte_span(),
                ))
            {
                return Err(invalid());
            }
            match &entry.verdict {
                SubjectVerdict::Selected {
                    bindings,
                    subject_keys,
                    findings,
                    further_findings_absent,
                    finding_location_bound,
                } => {
                    if *bindings == 0
                        || usize::try_from(*bindings).ok() != Some(subject_keys.len())
                        || subject_keys.windows(2).any(|pair| pair[0] >= pair[1])
                        || matches!(
                            further_findings_absent,
                            FurtherFindingsAbsent::Partial { .. }
                        ) != finding_location_bound.is_some()
                    {
                        return Err(invalid());
                    }
                    if let FurtherFindingsAbsent::Partial { reasons } = further_findings_absent
                        && (reasons.is_empty()
                            || reasons.iter().any(String::is_empty)
                            || reasons.windows(2).any(|pair| pair[0] >= pair[1]))
                    {
                        return Err(invalid());
                    }
                    if let Some(FindingLocationBound::Sites { locations }) = finding_location_bound
                        && (locations.len() > MAX_FINDING_LOCATION_SITES
                            || locations
                                .iter()
                                .any(|location| location.byte_span().is_none())
                            || locations.windows(2).any(|pair| pair[0] >= pair[1]))
                    {
                        return Err(invalid());
                    }
                    for id in findings {
                        if !ids.contains(id) || !referenced.insert((&entry.selector, *id)) {
                            return Err(invalid());
                        }
                    }
                }
                SubjectVerdict::Undecided {
                    reasons,
                    finding_location_bound,
                } => {
                    if !matches!(finding_location_bound, FindingLocationBound::Unbounded)
                        || reasons.is_empty()
                        || reasons.iter().any(String::is_empty)
                        || reasons.windows(2).any(|pair| pair[0] >= pair[1])
                    {
                        return Err(invalid());
                    }
                }
            }
        }
        Ok(())
    }

    /// Drop every referenced finding the run did not retain.
    pub(crate) fn retain_findings(
        &mut self,
        original_counts: &HashMap<PolicyFindingId, usize>,
        retained_findings: &[PolicyFinding],
    ) {
        self.retain_finding_counts(original_counts, &finding_record_counts(retained_findings));
    }

    pub(crate) fn retain_finding_counts(
        &mut self,
        original_counts: &HashMap<PolicyFindingId, usize>,
        retained_counts: &HashMap<PolicyFindingId, usize>,
    ) {
        for (id, original_count) in original_counts {
            if retained_counts.get(id).copied().unwrap_or(0) < *original_count {
                self.mark_finding_incomplete(*id);
            }
        }
        let retained = retained_counts.keys().copied().collect::<HashSet<_>>();
        let dropped = self
            .entries
            .iter()
            .flat_map(|entry| match &entry.verdict {
                SubjectVerdict::Selected { findings, .. } => findings.as_slice(),
                SubjectVerdict::Undecided { .. } => &[],
            })
            .filter(|id| !retained.contains(id))
            .copied()
            .collect::<Vec<_>>();
        for id in dropped {
            self.drop_finding(id);
        }
    }

    pub(crate) fn drop_finding(&mut self, id: PolicyFindingId) {
        self.mark_finding_incomplete(id);
        for entry in &mut self.entries {
            if let SubjectVerdict::Selected { findings, .. } = &mut entry.verdict {
                findings.retain(|finding| *finding != id);
            }
        }
    }

    fn mark_finding_incomplete(&mut self, id: PolicyFindingId) {
        for entry in &mut self.entries {
            if let SubjectVerdict::Selected {
                findings,
                further_findings_absent,
                finding_location_bound,
                ..
            } = &mut entry.verdict
                && findings.contains(&id)
            {
                let mut reasons = match further_findings_absent {
                    FurtherFindingsAbsent::Complete => Vec::new(),
                    FurtherFindingsAbsent::Partial { reasons } => std::mem::take(reasons),
                };
                reasons.push("findings_truncated".to_string());
                *further_findings_absent = FurtherFindingsAbsent::partial(reasons);
                *finding_location_bound = Some(FindingLocationBound::Unbounded);
            }
        }
    }
}

impl RetainedSize for SubjectSelectorEnumeration {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(retained_extra(&self.selector))
    }
}

impl RetainedSize for PolicyFindingId {}

impl RetainedSize for PolicySubjectVerdict {
    fn retained_size(&self) -> usize {
        let extra = match &self.verdict {
            SubjectVerdict::Selected {
                findings,
                subject_keys,
                further_findings_absent,
                finding_location_bound,
                ..
            } => {
                let reasons = match further_findings_absent {
                    FurtherFindingsAbsent::Complete => 0,
                    FurtherFindingsAbsent::Partial { reasons } => retained_extra(reasons),
                };
                retained_extra(findings)
                    .saturating_add(reasons)
                    .saturating_add(retained_extra(subject_keys))
                    .saturating_add(retained_extra(finding_location_bound))
            }
            SubjectVerdict::Undecided { reasons, .. } => retained_extra(reasons),
        };
        size_of::<Self>()
            .saturating_add(retained_extra(&self.selector))
            .saturating_add(retained_extra(&self.location))
            .saturating_add(extra)
    }
}

impl RetainedSize for PolicySubjectVerdicts {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(retained_extra(&self.selectors))
            .saturating_add(retained_extra(&self.entries))
    }
}

/// One policy's complete, incomplete, unsupported, or failed evaluation run.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PolicyRun {
    policy_id: PolicyId,
    policy_hash: PolicySemanticHash,
    analysis_type: PolicyAnalysisType,
    completion: PolicyRunCompletion,
    findings: Vec<PolicyFinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subjects: Option<PolicySubjectVerdicts>,
    diagnostics: Vec<PolicyDiagnostic>,
    diagnostics_truncated: bool,
    worst_omitted_diagnostic_severity: Option<PolicyDiagnosticSeverity>,
    diagnostic_causes: PolicyDiagnosticCauses,
    budget_refusals: Vec<String>,
    /// The negative-proof obligations this run could not meet, in the
    /// evaluation's own deterministic order. Always serialized, so a reader
    /// can tell "no obligation was unmet" from "this schema has no such
    /// field".
    obligations: Vec<PolicyObligation>,
    obligations_truncated: bool,
    omitted_obligations_lower_bound: u64,
    work: PolicyWorkReport,
    /// Authored identities that closed a residual dispatch arm when this run
    /// is `ProvenBySummary`. Empty for every other tier.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    authored_arm_closures: Vec<AuthoredArmClosureEvidence>,
    /// The engine that answered a taint run. `None` for every
    /// other analysis, and for a taint run that failed before choosing one.
    #[serde(skip_serializing_if = "Option::is_none")]
    engine: Option<crate::taint_policy::TaintEngine>,
    /// How this run's endpoints were scoped against a requested changed range
    /// `None` when the request named no range.
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<PolicyRunScope>,
    /// The policy's declared non-default handling of a blocked verdict, set
    /// only once it actually applied: the run is `Inconclusive` and the policy
    /// authored something other than the default `abstain` (#2506). `None`
    /// therefore reads as "today's fail-safe behavior", and a present value is
    /// the typed marker a reader needs to know that these findings stand on an
    /// incomplete run the gate did not fail on.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_unknown_verdict"
    )]
    unknown_verdict: Option<UnknownVerdict>,
}

fn serialize_unknown_verdict<S>(
    value: &Option<UnknownVerdict>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match value {
        Some(verdict) => serializer.serialize_str(verdict.label()),
        None => serializer.serialize_none(),
    }
}

fn validate_finding_for_run(
    finding: &PolicyFinding,
    policy_id: &PolicyId,
    policy_hash: PolicySemanticHash,
    analysis_type: PolicyAnalysisType,
    budget: &PolicyBudget,
) -> Result<(), PolicyRunError> {
    if &finding.policy_id != policy_id
        || finding.policy_hash != policy_hash
        || finding.analysis_type != analysis_type
    {
        return Err(PolicyRunError::FindingJoinMismatch);
    }
    finding
        .validate_against_budget(budget)
        .map_err(|_| PolicyRunError::FindingBudgetViolation)
}

impl PolicyRun {
    /// Measure the closed admission-metadata envelope from this policy's actual
    /// identities and subject sites. This clone is used only for reservation.
    pub(crate) fn reserve_admission_metadata(
        &mut self,
        findings: &[&PolicyFinding],
        dimensions: &[&str],
    ) {
        self.replace_findings(findings.iter().map(|finding| (*finding).clone()).collect());
        self.take_findings();
        for dimension in dimensions {
            self.work
                .add_retention_omitted_findings_for_dimension(dimension, u64::MAX);
        }
        for dimension in [
            "policy/findings",
            "policy/retained_report_bytes",
            "batch/retained_report_bytes",
        ] {
            self.record_budget_refusal(dimension);
        }
        for reason in [
            PolicyIncompleteReason::BatchFindingLimit,
            PolicyIncompleteReason::ReportRetentionBudget,
            PolicyIncompleteReason::StableAnchorUnavailable,
            PolicyIncompleteReason::PartialDiscovery,
        ] {
            self.mark_inconclusive(reason);
        }
        self.record_detail_retention();
        if let Some(subjects) = &mut self.subjects {
            for finding in findings {
                subjects.mark_finding_incomplete(finding.id());
            }
        }
        self.refresh_retained_bytes();
    }

    /// Exhaust optional finding and diagnostic detail before any finding drop.
    pub(crate) fn omit_optional_detail(&mut self) -> bool {
        let mut changed = false;
        for finding in &mut self.findings {
            changed |= finding.omit_optional_detail();
        }
        if !self.diagnostics.is_empty() {
            changed = true;
            self.worst_omitted_diagnostic_severity = self.worst_omitted_diagnostic_severity.max(
                self.diagnostics
                    .iter()
                    .map(PolicyDiagnostic::severity)
                    .max(),
            );
            self.diagnostics = Vec::new();
            self.diagnostics_truncated = true;
        }
        if changed {
            self.record_detail_retention();
            self.record_budget_refusal("policy/retained_report_bytes");
        }
        self.refresh_retained_bytes();
        changed
    }

    /// Record detail incompleteness; the caller records its budget dimension.
    pub(crate) fn record_detail_retention(&mut self) {
        self.completion
            .mark_inconclusive(PolicyIncompleteReason::ReportRetentionBudget);
        self.diagnostic_causes.insert_with_execution_cause(
            &PolicyDiagnosticCode::ReportRetentionBudget,
            PolicyDiagnosticImpact::RunIncomplete,
            PolicyDiagnosticExecutionCause::DetailRetention,
        );
    }

    fn certify_retention_causes(&mut self) {
        let omitted = self.work.retention_omitted_findings_lower_bound > 0;
        let mut impacts = Vec::new();
        let index = CodeQueryDiagnosticCode::LABELS.len()
            + ROOT_DIAGNOSTIC_LABELS
                .iter()
                .position(|label| *label == "report_retention_budget")
                .expect("registered retention code");
        for cause in self.diagnostic_causes.iter() {
            if cause.code == "report_retention_budget" {
                impacts.push(cause.impact);
            }
        }
        for cause in 0..DIAGNOSTIC_EXECUTION_CAUSES.len() {
            for impact in 0..DIAGNOSTIC_IMPACTS.len() {
                let bit = (index * DIAGNOSTIC_EXECUTION_CAUSES.len() + cause)
                    * DIAGNOSTIC_IMPACTS.len()
                    + impact;
                self.diagnostic_causes.words[bit / 64] &= !(1u64 << (bit % 64));
            }
        }
        let cause = if omitted {
            PolicyDiagnosticExecutionCause::FindingRetention
        } else if self.work.omitted_findings_lower_bound == 0 {
            PolicyDiagnosticExecutionCause::DetailRetention
        } else {
            PolicyDiagnosticExecutionCause::Unknown
        };
        if omitted {
            impacts.push(PolicyDiagnosticImpact::RunIncomplete);
        }
        for impact in impacts {
            self.diagnostic_causes.insert_with_execution_cause(
                &PolicyDiagnosticCode::ReportRetentionBudget,
                impact,
                cause,
            );
        }
        for diagnostic in &mut self.diagnostics {
            if matches!(diagnostic.code, PolicyDiagnosticCode::ReportRetentionBudget) {
                diagnostic.execution_cause = cause;
            }
        }
    }

    /// Attach the request-time subject projection after validating its finding joins.
    pub fn with_subjects(
        mut self,
        subjects: PolicySubjectVerdicts,
        budget: &PolicyBudget,
    ) -> Result<Self, PolicyRunError> {
        subjects.validate(&self.findings)?;
        if subjects.has_uncertainty() {
            self.completion
                .mark_inconclusive(PolicyIncompleteReason::PartialDiscovery);
        }
        self.subjects = Some(subjects);
        self.fit_subjects_to_budget(budget)?;
        Ok(self)
    }

    /// Omit subject entries from the end until the run fits its retained-byte
    /// budget; every omission is counted and makes the run partial.
    fn fit_subjects_to_budget(&mut self, budget: &PolicyBudget) -> Result<(), PolicyRunError> {
        self.refresh_retained_bytes();
        while self.retained_size() > budget.max_retained_report_bytes() {
            self.record_budget_refusal("policy/retained_report_bytes");
            self.completion
                .mark_inconclusive(PolicyIncompleteReason::PartialDiscovery);
            let subjects = self
                .subjects
                .as_mut()
                .expect("subject projection was attached");
            let Some(entry) = subjects.entries.pop() else {
                return Err(PolicyRunError::RetainedReportBytesExceeded {
                    max: budget.max_retained_report_bytes(),
                });
            };
            match entry.verdict {
                SubjectVerdict::Selected { .. } => subjects.omitted.selected += 1,
                SubjectVerdict::Undecided { .. } => subjects.omitted.undecided += 1,
            }
            tighten_vec(&mut subjects.entries);
        }
        if self
            .subjects
            .as_ref()
            .is_some_and(PolicySubjectVerdicts::has_uncertainty)
        {
            self.completion
                .mark_inconclusive(PolicyIncompleteReason::PartialDiscovery);
        }
        self.refresh_retained_bytes();
        Ok(())
    }

    pub(crate) fn validate_subjects(&self) -> Result<(), PolicyRunError> {
        if let Some(subjects) = &self.subjects {
            subjects.validate(&self.findings)?;
            if subjects.has_uncertainty()
                && !completion_has_incomplete_reason(
                    &self.completion,
                    PolicyIncompleteReason::PartialDiscovery,
                )
            {
                return Err(PolicyRunError::InvalidSubjectVerdicts);
            }
        }
        Ok(())
    }

    pub(crate) fn omit_last_subject(&mut self) -> bool {
        let Some(subjects) = &mut self.subjects else {
            return false;
        };
        let Some(entry) = subjects.entries.pop() else {
            return false;
        };
        match entry.verdict {
            SubjectVerdict::Selected { .. } => subjects.omitted.selected += 1,
            SubjectVerdict::Undecided { .. } => subjects.omitted.undecided += 1,
        }
        tighten_vec(&mut subjects.entries);
        self.completion
            .mark_inconclusive(PolicyIncompleteReason::PartialDiscovery);
        self.refresh_retained_bytes();
        true
    }

    pub fn subjects(&self) -> Option<&PolicySubjectVerdicts> {
        self.subjects.as_ref()
    }

    pub fn drop_subject_finding(&mut self, id: PolicyFindingId) {
        if let Some(subjects) = &mut self.subjects {
            if self.findings.iter().any(|finding| finding.id() == id) {
                // Omission does not sever a surviving record's subject link.
                subjects.mark_finding_incomplete(id);
            } else {
                subjects.drop_finding(id);
            }
            if subjects.has_uncertainty() {
                self.completion
                    .mark_inconclusive(PolicyIncompleteReason::PartialDiscovery);
            }
        }
        self.refresh_retained_bytes();
    }

    pub(crate) fn with_engine(mut self, engine: Option<crate::taint_policy::TaintEngine>) -> Self {
        self.engine = engine;
        self
    }

    /// The engine that answered this taint run, when a taint engine ran.
    pub(crate) fn engine(&self) -> Option<&crate::taint_policy::TaintEngine> {
        self.engine.as_ref()
    }

    /// Record how this run's roots or endpoints were scoped, refreshing the
    /// run's retained byte accounting to include the mandatory scope roster.
    pub(crate) fn with_scope(mut self, scope: Option<PolicyRunScope>) -> Self {
        self.scope = scope;
        self.refresh_retained_bytes();
        self
    }

    /// Record how this run's roots or endpoints were scoped and verify the
    /// combined run still fits `budget` before streaming or emission.
    #[allow(dead_code)] // Consumed by Slice B (coordinator.rs) on integration.
    pub(crate) fn try_with_scope(
        mut self,
        scope: Option<PolicyRunScope>,
        budget: &PolicyBudget,
    ) -> Result<Self, PolicyRunError> {
        self.scope = scope;
        self.refresh_retained_bytes();
        self.validate_against_budget(budget)?;
        Ok(self)
    }

    /// How this run's roots or endpoints were scoped, when restricted or
    /// widened from a request restriction.
    pub fn scope(&self) -> Option<&PolicyRunScope> {
        self.scope.as_ref()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn try_new(
        policy_id: PolicyId,
        policy_hash: PolicySemanticHash,
        analysis_type: PolicyAnalysisType,
        completion: PolicyRunCompletion,
        mut findings: Vec<PolicyFinding>,
        diagnostics: impl Into<PolicyDiagnostics>,
        diagnostics_truncated: bool,
        mut work: PolicyWorkReport,
        budget: &PolicyBudget,
    ) -> Result<Self, PolicyRunError> {
        let PolicyDiagnostics {
            entries: mut diagnostics,
            causes: mut diagnostic_causes,
            worst_omitted_diagnostic_severity,
        } = diagnostics.into();
        let diagnostics_truncated =
            diagnostics_truncated || worst_omitted_diagnostic_severity.is_some();
        completion.validate()?;
        if findings.len() > budget.max_findings() {
            return Err(PolicyRunError::TooManyFindings {
                max: budget.max_findings(),
            });
        }
        for finding in &findings {
            validate_finding_for_run(finding, &policy_id, policy_hash, analysis_type, budget)?;
        }
        findings.sort_by(|left, right| left.report_order_key().cmp(&right.report_order_key()));
        tighten_vec(&mut findings);

        if let Some(duplicates) = duplicate_finding_id_diagnostic(&policy_id, &findings) {
            diagnostic_causes.insert_with_execution_cause(
                duplicates.code(),
                duplicates.impact(),
                duplicates.execution_cause,
            );
            if diagnostics.len() < budget.max_diagnostics() {
                diagnostics.push(duplicates);
            }
        }
        diagnostics.sort_by(compare_policy_diagnostics);
        diagnostics.dedup();
        if diagnostics.len() > budget.max_diagnostics() {
            return Err(PolicyRunError::TooManyDiagnostics {
                max: budget.max_diagnostics(),
            });
        }
        tighten_vec(&mut diagnostics);

        if diagnostics_truncated && completion.is_reliable() {
            return Err(PolicyRunError::CompletionDoesNotReflectDiagnostics);
        }
        for diagnostic in &diagnostics {
            if !completion_allows_diagnostic(&completion, diagnostic) {
                return Err(PolicyRunError::CompletionDoesNotReflectDiagnostics);
            }
        }
        if findings
            .iter()
            .any(|finding| finding.identity_stability == FindingIdentityStability::Weak)
            && !completion_has_incomplete_reason(
                &completion,
                PolicyIncompleteReason::StableAnchorUnavailable,
            )
        {
            return Err(PolicyRunError::WeakFindingRequiresIncompleteRun);
        }
        if work.omitted_findings_lower_bound > 0 && completion.is_reliable() {
            return Err(PolicyRunError::OmittedFindingsRequireIncompleteRun);
        }
        // A run is constructed without obligations and receives them through
        // `set_obligations`, which applies the same rule. Stating it here too
        // keeps the invariant with the constructor even though it is vacuous
        // for an empty list.
        validate_obligation_retention(&completion, &[], false, 0, budget)?;
        work.set_retention(
            u64::try_from(findings.len()).unwrap_or(u64::MAX),
            work.omitted_findings_lower_bound,
            0,
        );
        work.record_finding_refusals(&findings);
        let mut run = Self {
            policy_id,
            policy_hash,
            analysis_type,
            completion,
            findings,
            subjects: None,
            diagnostics,
            diagnostics_truncated,
            worst_omitted_diagnostic_severity,
            diagnostic_causes,
            budget_refusals: std::mem::take(&mut work.budget_refusals),
            obligations: Vec::new(),
            obligations_truncated: false,
            omitted_obligations_lower_bound: 0,
            work,
            authored_arm_closures: Vec::new(),
            engine: None,
            scope: None,
            unknown_verdict: None,
        };
        for diagnostic in &run.diagnostics {
            for lane in &diagnostic.budget_refusals {
                if !run.budget_refusals.contains(lane) {
                    run.budget_refusals.push(lane.clone());
                }
            }
        }
        run.budget_refusals.sort();
        run.refresh_retained_bytes();
        if run.retained_size() > budget.max_retained_report_bytes() {
            return Err(PolicyRunError::RetainedReportBytesExceeded {
                max: budget.max_retained_report_bytes(),
            });
        }
        Ok(run)
    }

    pub const fn worst_omitted_diagnostic_severity(&self) -> Option<PolicyDiagnosticSeverity> {
        self.worst_omitted_diagnostic_severity
    }
    pub(crate) fn record_omitted_diagnostic_severity(
        &mut self,
        severity: PolicyDiagnosticSeverity,
    ) {
        self.worst_omitted_diagnostic_severity =
            self.worst_omitted_diagnostic_severity.max(Some(severity));
        self.diagnostics_truncated = true;
        self.refresh_retained_bytes();
    }
    pub(crate) fn merge_diagnostic_summary(&mut self, summary: &PolicyDiagnostics) {
        debug_assert!(summary.entries.is_empty());
        self.diagnostic_causes.union(summary.causes());
        if let Some(severity) = summary.worst_omitted_diagnostic_severity() {
            self.record_omitted_diagnostic_severity(severity);
        }
        self.refresh_retained_bytes();
    }
    pub fn diagnostic_causes(&self) -> &PolicyDiagnosticCauses {
        &self.diagnostic_causes
    }

    pub(crate) fn merge_diagnostic_causes(&mut self, causes: &PolicyDiagnosticCauses) {
        self.diagnostic_causes.union(causes);
        self.refresh_retained_bytes();
    }

    pub fn budget_refusals(&self) -> &[String] {
        &self.budget_refusals
    }

    pub(crate) fn record_budget_refusal(&mut self, dimension: &str) {
        if !self.budget_refusals.iter().any(|known| known == dimension) {
            self.budget_refusals.push(dimension.to_string());
            self.budget_refusals.sort();
        }
        self.refresh_retained_bytes();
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
    pub const fn completion(&self) -> &PolicyRunCompletion {
        &self.completion
    }
    pub fn findings(&self) -> &[PolicyFinding] {
        &self.findings
    }

    pub(crate) fn findings_mut(&mut self) -> &mut [PolicyFinding] {
        &mut self.findings
    }

    pub(crate) fn work_mut(&mut self) -> &mut PolicyWorkReport {
        &mut self.work
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn into_report_parts_for_test(mut self) -> (Self, Vec<PolicyFinding>) {
        let findings = self.take_findings();
        (self, findings)
    }

    pub(crate) fn take_findings(&mut self) -> Vec<PolicyFinding> {
        let findings = std::mem::take(&mut self.findings);
        self.work.retained_findings = 0;
        self.refresh_retained_bytes();
        findings
    }

    /// Copy the shell without cloning the findings that still need acceptance
    /// decisions from the coordinator.
    pub(crate) fn report_skeleton(&mut self) -> Self {
        let findings = std::mem::take(&mut self.findings);
        let mut skeleton = self.clone();
        self.findings = findings;
        skeleton.work.retained_findings = 0;
        skeleton.refresh_retained_bytes();
        skeleton
    }

    pub fn diagnostics(&self) -> &[PolicyDiagnostic] {
        &self.diagnostics
    }
    pub const fn diagnostics_truncated(&self) -> bool {
        self.diagnostics_truncated
    }

    /// The unmet negative-proof obligations this run retained, in the
    /// evaluation's order. Met obligations are never listed.
    pub fn obligations(&self) -> &[PolicyObligation] {
        &self.obligations
    }
    pub const fn obligations_truncated(&self) -> bool {
        self.obligations_truncated
    }
    pub const fn omitted_obligations_lower_bound(&self) -> u64 {
        self.omitted_obligations_lower_bound
    }

    /// Attach the run's unmet obligations.
    ///
    /// Separate from `try_new` because a relational run is assembled through
    /// the shared retention ladder, which owns the constructor's argument
    /// list. The invariants are the constructor's: the truncation pair must
    /// agree, the list must fit the budget, and a non-empty list requires an
    /// `Inconclusive` completion.
    pub(crate) fn set_obligations(
        &mut self,
        obligations: &[PolicyObligation],
        obligations_truncated: bool,
        omitted_obligations_lower_bound: u64,
        budget: &PolicyBudget,
    ) -> Result<(), PolicyRunError> {
        validate_obligation_retention(
            &self.completion,
            obligations,
            obligations_truncated,
            omitted_obligations_lower_bound,
            budget,
        )?;
        let previous = std::mem::replace(&mut self.obligations, obligations.to_vec());
        let previous_truncated =
            std::mem::replace(&mut self.obligations_truncated, obligations_truncated);
        let previous_omitted = std::mem::replace(
            &mut self.omitted_obligations_lower_bound,
            omitted_obligations_lower_bound,
        );
        tighten_vec(&mut self.obligations);
        self.refresh_retained_bytes();
        if self.retained_size() > budget.max_retained_report_bytes() {
            self.obligations = previous;
            self.obligations_truncated = previous_truncated;
            self.omitted_obligations_lower_bound = previous_omitted;
            self.refresh_retained_bytes();
            return Err(PolicyRunError::RetainedReportBytesExceeded {
                max: budget.max_retained_report_bytes(),
            });
        }
        Ok(())
    }

    pub const fn work(&self) -> &PolicyWorkReport {
        &self.work
    }

    pub fn authored_arm_closures(&self) -> &[AuthoredArmClosureEvidence] {
        &self.authored_arm_closures
    }

    pub(crate) fn set_authored_arm_closures(
        &mut self,
        mut closures: Vec<AuthoredArmClosureEvidence>,
    ) {
        if !matches!(self.completion, PolicyRunCompletion::ProvenBySummary) {
            self.authored_arm_closures.clear();
            self.refresh_retained_bytes();
            return;
        }
        closures.sort();
        closures.dedup();
        tighten_vec(&mut closures);
        self.authored_arm_closures = closures;
        self.refresh_retained_bytes();
    }

    /// The policy's declared non-default handling of a blocked verdict, once
    /// it applied to this run.
    pub const fn unknown_verdict(&self) -> Option<UnknownVerdict> {
        self.unknown_verdict
    }

    /// Apply the policy's declared handling of a verdict blocked by unknown or
    /// incomplete evidence (#2506).
    ///
    /// This run-level marker only applies to an `Inconclusive` run. The
    /// evaluator handles explicit may publication before finalizing completion.
    ///
    /// A `Failed` or `Unsupported` run is an engine outcome rather than a policy verdict, and
    /// no authored preference may launder one into a gate the batch passes.
    pub(crate) fn apply_unknown_verdict(
        &mut self,
        verdict: UnknownVerdict,
        budget: &PolicyBudget,
    ) -> Result<(), PolicyRunError> {
        let PolicyRunCompletion::Inconclusive { reasons, .. } = &self.completion else {
            return Ok(());
        };
        match verdict {
            UnknownVerdict::Abstain => return Ok(()),
            UnknownVerdict::WarnUnreliable | UnknownVerdict::TreatMayAsFinding => {}
            UnknownVerdict::FailClosed => {
                let named = reasons
                    .iter()
                    .map(|reason| reason.label())
                    .collect::<Vec<_>>()
                    .join(", ");
                let diagnostic = PolicyDiagnostic::new_bounded(
                    PolicyDiagnosticCode::UnknownVerdictFailClosed,
                    PolicyDiagnosticSeverity::Error,
                    PolicyDiagnosticImpact::RunIncomplete,
                    format!(
                        "the policy declares (on-unknown :verdict fail-closed) and this run reached no verdict: {named}"
                    ),
                );
                self.diagnostic_causes.insert_with_execution_cause(
                    diagnostic.code(),
                    diagnostic.impact(),
                    diagnostic.execution_cause,
                );
                self.diagnostics.push(diagnostic);
                self.diagnostics.sort_by(compare_policy_diagnostics);
                self.diagnostics.dedup();
                if self.diagnostics.len() > budget.max_diagnostics() {
                    return Err(PolicyRunError::TooManyDiagnostics {
                        max: budget.max_diagnostics(),
                    });
                }
                tighten_vec(&mut self.diagnostics);
            }
        }
        self.unknown_verdict = Some(verdict);
        self.refresh_retained_bytes();
        if self.retained_size() > budget.max_retained_report_bytes() {
            return Err(PolicyRunError::RetainedReportBytesExceeded {
                max: budget.max_retained_report_bytes(),
            });
        }
        Ok(())
    }

    /// Retain per-root coverage details after the run-level verdict has
    /// claimed its slot. Keep causes and truncation even for omitted details.
    pub(crate) fn retain_selected_root_diagnostics(
        &mut self,
        diagnostics: impl IntoIterator<Item = PolicyDiagnostic>,
        budget: &PolicyBudget,
    ) {
        let original_count = self.diagnostics.len();
        let mut bytes = self.retained_size();
        let mut byte_truncated = false;
        for diagnostic in diagnostics {
            self.diagnostic_causes.insert_with_execution_cause(
                diagnostic.code(),
                diagnostic.impact(),
                diagnostic.execution_cause,
            );
            let next_bytes = bytes.saturating_add(diagnostic.retained_size());
            if self.diagnostics.len() < budget.max_diagnostics()
                && next_bytes <= budget.max_retained_report_bytes()
            {
                self.diagnostics.push(diagnostic);
                bytes = next_bytes;
            } else {
                byte_truncated |= next_bytes > budget.max_retained_report_bytes();
                self.diagnostics_truncated = true;
                self.worst_omitted_diagnostic_severity = self
                    .worst_omitted_diagnostic_severity
                    .max(Some(diagnostic.severity()));
            }
        }
        tighten_vec(&mut self.diagnostics);
        // The refusal itself needs space. Preserve the original diagnostics
        // and count the refusal when there is space even without the details.
        const RETAINED_BYTES_REFUSAL: &str = "report/retained_bytes";
        if byte_truncated
            && !self
                .budget_refusals
                .iter()
                .any(|lane| lane == RETAINED_BYTES_REFUSAL)
        {
            let refusal = RETAINED_BYTES_REFUSAL.to_owned();
            let refusal_bytes = refusal.retained_size();
            bytes = self.retained_size();
            while bytes.saturating_add(refusal_bytes) > budget.max_retained_report_bytes()
                && self.diagnostics.len() > original_count
            {
                let dropped = self
                    .diagnostics
                    .pop()
                    .expect("an optional diagnostic remains");
                bytes = bytes.saturating_sub(dropped.retained_size());
                self.worst_omitted_diagnostic_severity = self
                    .worst_omitted_diagnostic_severity
                    .max(Some(dropped.severity()));
            }
            if bytes.saturating_add(refusal_bytes) <= budget.max_retained_report_bytes() {
                self.budget_refusals.push(refusal);
                tighten_vec(&mut self.budget_refusals);
                self.budget_refusals.sort();
            }
        }
        self.diagnostics.sort_by(compare_policy_diagnostics);
        self.diagnostics.dedup();
        tighten_vec(&mut self.diagnostics);
        self.refresh_retained_bytes();
    }

    pub(crate) fn replace_incomplete_reason(
        &mut self,
        from: PolicyIncompleteReason,
        to: PolicyIncompleteReason,
    ) -> Result<(), CompletionReasonError> {
        let PolicyRunCompletion::Inconclusive { reasons, .. } = &mut self.completion else {
            return Ok(());
        };
        for reason in reasons.iter_mut().filter(|reason| **reason == from) {
            *reason = to;
        }
        normalize_nonempty(reasons)?;
        self.refresh_retained_bytes();
        Ok(())
    }

    pub(crate) fn validate_against_budget(
        &self,
        budget: &PolicyBudget,
    ) -> Result<(), PolicyRunError> {
        if self.findings.len() > budget.max_findings() {
            return Err(PolicyRunError::TooManyFindings {
                max: budget.max_findings(),
            });
        }
        if self.diagnostics.len() > budget.max_diagnostics() {
            return Err(PolicyRunError::TooManyDiagnostics {
                max: budget.max_diagnostics(),
            });
        }
        if self.diagnostics_truncated && self.completion.is_reliable() {
            return Err(PolicyRunError::CompletionDoesNotReflectDiagnostics);
        }
        validate_obligation_retention(
            &self.completion,
            &self.obligations,
            self.obligations_truncated,
            self.omitted_obligations_lower_bound,
            budget,
        )?;
        for finding in &self.findings {
            validate_finding_for_run(
                finding,
                &self.policy_id,
                self.policy_hash,
                self.analysis_type,
                budget,
            )?;
        }
        if self.retained_size() > budget.max_retained_report_bytes() {
            return Err(PolicyRunError::RetainedReportBytesExceeded {
                max: budget.max_retained_report_bytes(),
            });
        }
        Ok(())
    }

    pub(crate) fn mark_inconclusive(&mut self, reason: PolicyIncompleteReason) {
        self.completion.mark_inconclusive(reason);
        self.refresh_retained_bytes();
    }

    /// Drop subject-verdict references to findings the run no longer holds,
    /// leaving those sites partial. Callers that rewrite a run's findings
    /// after its verdicts were attached call this once they are done; a
    /// partial list mid-rewrite would drop findings still to be restored.
    pub(crate) fn reconcile_subject_findings(
        &mut self,
        original_counts: &HashMap<PolicyFindingId, usize>,
        budget: &PolicyBudget,
    ) -> Result<(), PolicyRunError> {
        let Some(subjects) = &mut self.subjects else {
            return Ok(());
        };
        subjects.retain_findings(original_counts, &self.findings);
        // The reasons a dropped reference adds can take a run that fit over
        // its budget again.
        self.fit_subjects_to_budget(budget)
    }

    pub(crate) fn replace_findings(&mut self, mut findings: Vec<PolicyFinding>) {
        findings.sort_by(|left, right| left.report_order_key().cmp(&right.report_order_key()));
        tighten_vec(&mut findings);
        self.diagnostics
            .retain(|diagnostic| diagnostic.code != PolicyDiagnosticCode::DuplicateFindingId);
        if let Some(duplicates) = duplicate_finding_id_diagnostic(&self.policy_id, &findings) {
            self.diagnostic_causes.insert_with_execution_cause(
                duplicates.code(),
                duplicates.impact(),
                duplicates.execution_cause,
            );
            self.diagnostics.push(duplicates);
            self.diagnostics.sort_by(compare_policy_diagnostics);
        }
        self.findings = findings;
        self.work.retained_findings = u64::try_from(self.findings.len()).unwrap_or(u64::MAX);
        self.refresh_retained_bytes();
    }

    pub(crate) fn add_retention_omitted_findings(&mut self, count: u64) {
        self.work.add_retention_omitted_findings(count);
        self.refresh_retained_bytes();
    }

    #[cfg(test)]
    pub(crate) fn add_omitted_findings(&mut self, count: u64) {
        self.work.add_omitted_findings(count);
        self.refresh_retained_bytes();
    }

    pub(crate) fn replace_diagnostics(
        &mut self,
        diagnostics: impl Into<PolicyDiagnostics>,
        truncated: bool,
    ) {
        let PolicyDiagnostics {
            entries: mut diagnostics,
            causes,
            worst_omitted_diagnostic_severity,
        } = diagnostics.into();
        let replaced = self
            .diagnostics
            .iter()
            .filter(|old| !diagnostics.contains(old))
            .map(PolicyDiagnostic::severity)
            .max();
        self.worst_omitted_diagnostic_severity = self
            .worst_omitted_diagnostic_severity
            .max(worst_omitted_diagnostic_severity)
            .max(replaced);
        self.diagnostic_causes.union(&causes);
        diagnostics.sort_by(compare_policy_diagnostics);
        diagnostics.dedup();
        tighten_vec(&mut diagnostics);
        for diagnostic in &diagnostics {
            for lane in &diagnostic.budget_refusals {
                if !self.budget_refusals.contains(lane) {
                    self.budget_refusals.push(lane.clone());
                }
            }
        }
        self.budget_refusals.sort();
        self.diagnostics = diagnostics;
        self.diagnostics_truncated |= truncated || self.worst_omitted_diagnostic_severity.is_some();
        self.refresh_retained_bytes();
    }

    pub(crate) fn set_retained_report_bytes(&mut self, retained_report_bytes: usize) {
        self.work
            .set_retained_report_bytes(u64::try_from(retained_report_bytes).unwrap_or(u64::MAX));
    }

    fn refresh_retained_bytes(&mut self) {
        self.certify_retention_causes();
        debug_assert!(
            self.diagnostics
                .iter()
                .all(|diagnostic| self.diagnostic_causes.contains(diagnostic)),
            "retained diagnostic missing from its producer cause set"
        );
        self.set_retained_report_bytes(self.retained_size());
    }
}

impl RetainedSize for PolicyRun {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.subjects.as_ref().map_or(0, retained_extra))
            .saturating_add(retained_extra(&self.policy_id))
            .saturating_add(retained_extra(&self.completion))
            .saturating_add(retained_extra(&self.findings))
            .saturating_add(retained_extra(&self.diagnostics))
            .saturating_add(retained_extra(&self.diagnostic_causes))
            .saturating_add(retained_extra(&self.budget_refusals))
            .saturating_add(retained_extra(&self.obligations))
            .saturating_add(retained_extra(&self.work))
            .saturating_add(retained_extra(&self.authored_arm_closures))
            .saturating_add(self.scope.as_ref().map_or(0, retained_extra))
    }
}

/// The rule that makes a false green unrepresentable: a run that lists a
/// blocked verdict cannot also claim a reliable one.
///
/// `Inconclusive` and nothing weaker is required. Every obligation folds its
/// typed reasons into the run's completion upstream, so an obligation on a
/// `Complete` or `ProvenSubset` run would mean that fold was skipped. The
/// stricter-than-`is_reliable` test also keeps obligations off a `Failed` or
/// `Unsupported` run, which published no verdict to block.
fn validate_obligation_retention(
    completion: &PolicyRunCompletion,
    obligations: &[PolicyObligation],
    obligations_truncated: bool,
    omitted_obligations_lower_bound: u64,
    budget: &PolicyBudget,
) -> Result<(), PolicyRunError> {
    validate_truncation_pair(
        "obligations",
        obligations_truncated,
        omitted_obligations_lower_bound,
    )
    .map_err(|_| PolicyRunError::InconsistentObligationTruncation)?;
    if obligations.len() > budget.max_obligations_per_run() {
        return Err(PolicyRunError::TooManyObligations {
            max: budget.max_obligations_per_run(),
        });
    }
    if (!obligations.is_empty() || obligations_truncated)
        && !matches!(completion, PolicyRunCompletion::Inconclusive { .. })
    {
        return Err(PolicyRunError::ObligationsRequireInconclusiveRun);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyRunError {
    InvalidSubjectVerdicts,
    InvalidCompletion(CompletionReasonError),
    TooManyFindings {
        max: usize,
    },
    TooManyDiagnostics {
        max: usize,
    },
    FindingJoinMismatch,
    CompletionDoesNotReflectDiagnostics,
    WeakFindingRequiresIncompleteRun,
    OmittedFindingsRequireIncompleteRun,
    TooManyObligations {
        max: usize,
    },
    InconsistentObligationTruncation,
    ObligationsRequireInconclusiveRun,
    FindingBudgetViolation,
    ApproximateModelAttributionUnavailable,
    /// A finding refused an approximate-model marker for a reason other than
    /// a report budget, so the marker itself is invalid.
    ModelAttributionRejected(String),
    RetainedReportBytesExceeded {
        max: usize,
    },
}

impl PolicyRunError {
    pub(crate) fn model_attribution_rejected(error: &PolicyFindingError) -> Self {
        Self::ModelAttributionRejected(format!("{error:?}"))
    }
}

impl From<CompletionReasonError> for PolicyRunError {
    fn from(value: CompletionReasonError) -> Self {
        Self::InvalidCompletion(value)
    }
}

impl fmt::Display for PolicyRunError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSubjectVerdicts => {
                formatter.write_str("invalid subject verdict ordering, shape, or finding join")
            }
            Self::InvalidCompletion(error) => error.fmt(formatter),
            Self::TooManyFindings { max } => {
                write!(formatter, "policy run accepts at most {max} findings")
            }
            Self::TooManyDiagnostics { max } => {
                write!(formatter, "policy run accepts at most {max} diagnostics")
            }
            Self::FindingJoinMismatch => formatter.write_str(
                "every finding must join its run by policy ID, policy hash, and analysis type",
            ),
            Self::CompletionDoesNotReflectDiagnostics => formatter.write_str(
                "policy run completion does not reflect retained or omitted diagnostic impact",
            ),
            Self::WeakFindingRequiresIncompleteRun => formatter.write_str(
                "a weak finding identity requires stable_anchor_unavailable run completion",
            ),
            Self::OmittedFindingsRequireIncompleteRun => {
                formatter.write_str("omitted findings require an incomplete run")
            }
            Self::TooManyObligations { max } => {
                write!(formatter, "policy run accepts at most {max} obligations")
            }
            Self::InconsistentObligationTruncation => formatter
                .write_str("policy run obligation truncation flag and omitted count disagree"),
            Self::ObligationsRequireInconclusiveRun => {
                formatter.write_str("unmet obligations require an inconclusive run completion")
            }
            Self::FindingBudgetViolation => {
                formatter.write_str("a finding exceeds the original host budget")
            }
            Self::ApproximateModelAttributionUnavailable => formatter.write_str(
                "an active approximate model lacks the provenance required to mark findings",
            ),
            Self::ModelAttributionRejected(error) => {
                write!(
                    formatter,
                    "a finding rejected its approximate model marker: {error}"
                )
            }
            Self::RetainedReportBytesExceeded { max } => {
                write!(formatter, "policy run retains more than {max} bytes")
            }
        }
    }
}

impl std::error::Error for PolicyRunError {}

fn validate_truncation_pair(
    field: &'static str,
    truncated: bool,
    omitted_lower_bound: u64,
) -> Result<(), ReportValueError> {
    ensure_truncation_consistency(
        truncated,
        omitted_lower_bound,
        ReportValueError::InconsistentTruncation { field },
    )
}

fn validate_primary_evidence_shape(
    primary: &PolicySourceLocation,
    evidence: &PolicyFindingEvidence,
) -> Result<(), PolicyFindingError> {
    let expected_path = match evidence {
        PolicyFindingEvidence::Match { evidence } => Some(evidence.anchor().path().as_str()),
        PolicyFindingEvidence::Taint { evidence } => evidence
            .anchor()
            .strong_fields()
            .map(|anchor| anchor.sink_identity().path().as_str()),
        PolicyFindingEvidence::Flow { evidence } => evidence
            .anchor()
            .strong_fields()
            .map(|anchor| anchor.sink_identity().path().as_str()),
        PolicyFindingEvidence::Typestate { evidence } => evidence
            .anchor()
            .strong_fields()
            .map(|anchor| anchor.violation_site_identity().path().as_str())
            .or_else(|| evidence.violation_site().map(|site| site.path().as_str())),
        PolicyFindingEvidence::Assertion { evidence } => Some(evidence.anchor().path().as_str()),
    };
    if expected_path.is_some_and(|path| path != primary.path()) {
        return Err(PolicyFindingError::PrimaryEvidencePathMismatch);
    }
    let artifact_expected = matches!(
        evidence,
        PolicyFindingEvidence::Match { evidence }
            if evidence.result_domain() == MatchResultDomain::File
    );
    if primary.is_artifact_only() != artifact_expected {
        return Err(PolicyFindingError::PrimaryLocationDomainMismatch);
    }
    if let PolicyFindingEvidence::Match { evidence } = evidence
        && let Some((_, _, Some(terminal_location))) = evidence.terminal().terminal_shape()
        && terminal_location != primary
    {
        return Err(PolicyFindingError::PrimaryTerminalLocationMismatch);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_required_completeness_reasons(
    completeness: &FindingCompleteness,
    evidence: &PolicyFindingEvidence,
    _related: &[RelatedPolicyLocation],
    related_truncated: bool,
    evidence_refs_truncated: bool,
    proof: &ProofMetadata,
    witnesses: &[BoundedWitness],
    witnesses_truncated: bool,
    cvss: Option<&CvssAssessmentSet>,
) -> Result<(), PolicyFindingError> {
    let mut required = Vec::new();
    if evidence.identity_stability() == FindingIdentityStability::Weak {
        required.push(FindingIncompleteReason::StableAnchorWeak);
    }
    if related_truncated {
        required.push(FindingIncompleteReason::RelatedLocationsTruncated);
    }
    if evidence_refs_truncated {
        required.push(FindingIncompleteReason::EvidenceTruncated);
    }
    if proof.state() != ProofState::Proven {
        required.push(FindingIncompleteReason::ProofPartial);
    }
    if witnesses_truncated
        || witnesses.iter().any(BoundedWitness::truncated)
        || cvss.is_some_and(CvssAssessmentSet::has_truncated_witness_refs)
    {
        required.push(FindingIncompleteReason::WitnessTruncated);
    }
    if cvss.is_some_and(CvssAssessmentSet::has_truncated_source_scenarios) {
        required.push(FindingIncompleteReason::SourceScenariosTruncated);
    }
    match evidence {
        PolicyFindingEvidence::Match { evidence } if evidence.provenance_truncated() => {
            required.push(FindingIncompleteReason::QueryProvenanceTruncated);
        }
        PolicyFindingEvidence::Taint { evidence } => {
            if evidence.origins_truncated() {
                required.push(FindingIncompleteReason::OriginsTruncated);
            }
            if evidence.source_scenarios_truncated() {
                required.push(FindingIncompleteReason::SourceScenariosTruncated);
            }
            if evidence.witness_refs_truncated() {
                required.push(FindingIncompleteReason::WitnessTruncated);
            }
        }
        PolicyFindingEvidence::Flow { evidence } => {
            if evidence.origins_truncated() {
                required.push(FindingIncompleteReason::OriginsTruncated);
            }
            if evidence.witness_refs_truncated() {
                required.push(FindingIncompleteReason::WitnessTruncated);
            }
        }
        PolicyFindingEvidence::Typestate { evidence } => {
            if evidence.scenarios_truncated() {
                required.push(FindingIncompleteReason::TypestateScenariosTruncated);
            }
            if evidence.witness_refs_truncated() {
                required.push(FindingIncompleteReason::WitnessTruncated);
            }
        }
        // An assertion finding's incompleteness lives in the run's diagnostics,
        // not in per-finding evidence: a violation is only ever assembled over a
        // complete joined row set.
        PolicyFindingEvidence::Match { .. } | PolicyFindingEvidence::Assertion { .. } => {}
    }
    required.sort();
    required.dedup();
    for reason in required {
        if !completeness.reasons().contains(&reason) {
            return Err(PolicyFindingError::MissingCompletenessReason { reason });
        }
    }
    Ok(())
}

fn append_witness_refs<'a>(evidence: &'a PolicyFindingEvidence, output: &mut Vec<&'a WitnessId>) {
    match evidence {
        PolicyFindingEvidence::Match { .. } | PolicyFindingEvidence::Assertion { .. } => {}
        PolicyFindingEvidence::Taint { evidence } => output.extend(evidence.witness_refs()),
        PolicyFindingEvidence::Flow { evidence } => output.extend(evidence.witness_refs()),
        PolicyFindingEvidence::Typestate { evidence } => output.extend(evidence.witness_refs()),
    }
}

fn validate_retained_witness_references(
    evidence: &PolicyFindingEvidence,
    cvss: Option<&CvssAssessmentSet>,
    witnesses: &[BoundedWitness],
) -> Result<(), PolicyFindingError> {
    let mut referenced_witnesses = Vec::new();
    append_witness_refs(evidence, &mut referenced_witnesses);
    if let Some(cvss) = cvss {
        cvss.append_witness_refs(&mut referenced_witnesses);
    }
    for referenced in referenced_witnesses {
        if witnesses
            .binary_search_by(|witness| witness.id().cmp(referenced))
            .is_err()
        {
            return Err(PolicyFindingError::DanglingWitnessReference {
                witness_id: referenced.clone(),
            });
        }
    }
    Ok(())
}

fn validate_cvss_finding_join_optional(
    cvss: Option<&CvssAssessmentSet>,
    evidence: &PolicyFindingEvidence,
) -> Result<(), PolicyFindingError> {
    if let Some(cvss) = cvss {
        validate_cvss_finding_join(cvss, evidence)?;
    }
    Ok(())
}

fn validate_cvss_finding_join(
    cvss: &CvssAssessmentSet,
    evidence: &PolicyFindingEvidence,
) -> Result<(), PolicyFindingError> {
    let vulnerability = VulnerabilityIdentity::from_bytes(match evidence {
        PolicyFindingEvidence::Match { evidence } => {
            super::finding_identity::match_vulnerability_digest(evidence.anchor())
        }
        PolicyFindingEvidence::Taint { evidence } => {
            super::future_evidence::taint_vulnerability_digest(evidence.anchor())
        }
        PolicyFindingEvidence::Flow { evidence } => {
            super::future_evidence::taint_vulnerability_digest(evidence.anchor())
        }
        PolicyFindingEvidence::Typestate { evidence } => {
            super::future_evidence::typestate_vulnerability_digest(evidence.anchor())
        }
        PolicyFindingEvidence::Assertion { evidence } => {
            super::finding_identity::assertion_vulnerability_digest(evidence.anchor())
        }
    });
    let empty_scenario_hash = super::future_evidence::empty_source_scenario_set_hash();
    for variant in cvss.variants() {
        if variant.vulnerability_identity() != vulnerability {
            return Err(PolicyFindingError::CvssVulnerabilityIdentityMismatch);
        }
        match evidence {
            PolicyFindingEvidence::Taint { evidence } => {
                if variant.source_scenario_set_hash() != evidence.source_scenario_set_hash()
                    || variant
                        .source_scenarios()
                        .iter()
                        .any(|scenario| !evidence.source_scenarios().contains(scenario))
                {
                    return Err(PolicyFindingError::CvssSourceScenarioJoinMismatch);
                }
            }
            PolicyFindingEvidence::Match { .. }
            | PolicyFindingEvidence::Typestate { .. }
            | PolicyFindingEvidence::Flow { .. }
            | PolicyFindingEvidence::Assertion { .. } => {
                if !variant.source_scenarios().is_empty()
                    || variant.source_scenarios_truncated()
                    || variant.omitted_source_scenarios_lower_bound() != 0
                    || variant.source_scenario_set_hash() != empty_scenario_hash
                {
                    return Err(PolicyFindingError::CvssSourceScenarioJoinMismatch);
                }
            }
        }
    }
    Ok(())
}

fn distinct_evidence_ref_count(
    classification: &FindingClassification,
    related: &[RelatedPolicyLocation],
    evidence: &PolicyFindingEvidence,
    cvss: Option<&CvssAssessmentSet>,
    organizational_risk: Option<&OrganizationalRiskAssessment>,
    proof: &ProofMetadata,
    witnesses: &[BoundedWitness],
) -> usize {
    let mut refs = Vec::new();
    if let Some(broad) = classification.broad() {
        append_classification_refs(broad.provenance(), &mut refs);
    }
    for refinement in classification.refinements() {
        append_classification_refs(refinement.provenance(), &mut refs);
    }
    for location in related {
        refs.extend(location.evidence_refs());
    }
    match evidence {
        PolicyFindingEvidence::Taint { evidence } => {
            for origin in evidence.origins() {
                refs.extend(origin.evidence_refs());
            }
        }
        PolicyFindingEvidence::Flow { evidence } => {
            for origin in evidence.origins() {
                refs.extend(origin.evidence_refs());
            }
        }
        PolicyFindingEvidence::Match { .. }
        | PolicyFindingEvidence::Typestate { .. }
        | PolicyFindingEvidence::Assertion { .. } => {}
    }
    if let Some(cvss) = cvss {
        cvss.append_evidence_refs(&mut refs);
    }
    if let Some(risk) = organizational_risk {
        refs.extend(risk.evidence_refs());
    }
    refs.extend(proof.evidence_refs());
    for witness in witnesses {
        for step in witness.steps() {
            refs.extend(step.evidence_refs());
        }
    }
    refs.sort();
    refs.dedup();
    refs.len()
}

fn append_classification_refs<'a>(
    provenance: &'a ClassificationProvenance,
    output: &mut Vec<&'a EvidenceRef>,
) {
    if let ClassificationProvenance::AnalysisEvidence { evidence_refs, .. } = provenance {
        output.extend(evidence_refs);
    }
}

pub(crate) fn insert_policy_diagnostic_bounded(
    diagnostics: &mut PolicyDiagnostics,
    diagnostic: PolicyDiagnostic,
    max_diagnostics: usize,
) -> bool {
    let truncated = normalize_policy_diagnostics_bounded(diagnostics, max_diagnostics);
    match diagnostics.binary_search_by(|current| compare_policy_diagnostics(current, &diagnostic)) {
        Ok(_) => truncated,
        Err(index) => {
            diagnostics.insert(index, diagnostic);
            truncated | normalize_policy_diagnostics_bounded(diagnostics, max_diagnostics)
        }
    }
}

pub(crate) fn normalize_policy_diagnostics_bounded(
    diagnostics: &mut PolicyDiagnostics,
    max_diagnostics: usize,
) -> bool {
    diagnostics.sort_by(compare_policy_diagnostics);
    diagnostics.dedup();
    if diagnostics.len() <= max_diagnostics {
        return false;
    }
    // A corpus produces one diagnostic per site, so a plain truncation here
    // kept whichever reasons sorted first and silently dropped every later
    // one: the report then named some abstention causes and hid the rest
    // (#2356). Folding by declared reason family keeps every cause with the
    // count of the sites it covers, and only then does the cap apply.
    if let Some(severity) = fold_policy_diagnostics_by_family(&mut diagnostics.entries) {
        diagnostics.record_omitted_severity(severity);
    }
    if diagnostics.len() > max_diagnostics {
        diagnostics.truncate(max_diagnostics);
    }
    true
}

/// Collapse a diagnostic list to one entry per reason family, summing how many
/// produced diagnostics each family covers.
///
/// A family that covers more than one diagnostic gets the family label as its
/// message and loses the per-site locations, because a message and a location
/// that named one site cannot stand for many. A family that covers exactly one
/// diagnostic keeps that diagnostic verbatim.
fn fold_policy_diagnostics_by_family(
    diagnostics: &mut Vec<PolicyDiagnostic>,
) -> Option<PolicyDiagnosticSeverity> {
    let mut worst = None;
    let mut folded = Vec::<PolicyDiagnostic>::new();
    for mut diagnostic in std::mem::take(diagnostics) {
        if diagnostic.family_count > 1 {
            diagnostic.omitted_related_locations_lower_bound = RelatedLocationOmissions::Unknown;
        }
        match folded.iter_mut().find(|candidate| {
            candidate.family == diagnostic.family
                && candidate.code == diagnostic.code
                && candidate.severity == diagnostic.severity
                && candidate.impact == diagnostic.impact
        }) {
            Some(existing) => {
                worst = worst.max(Some(diagnostic.severity()));
                existing.budget_refusals.extend(diagnostic.budget_refusals);
                existing.budget_refusals.sort();
                existing.budget_refusals.dedup();
                tighten_vec(&mut existing.budget_refusals);
                for root in diagnostic.exhausted_roots {
                    existing.retain_exhausted_root_witness(root);
                }
                tighten_vec(&mut existing.exhausted_roots);
                let merged_omissions = match (
                    existing.omitted_related_locations_lower_bound,
                    diagnostic.omitted_related_locations_lower_bound,
                ) {
                    (RelatedLocationOmissions::Known(0), RelatedLocationOmissions::Known(0))
                        if existing.related.is_empty() && diagnostic.related.is_empty() =>
                    {
                        RelatedLocationOmissions::Known(0)
                    }
                    _ => RelatedLocationOmissions::Unknown,
                };
                existing.related.clear();
                existing.family_count = existing
                    .family_count
                    .saturating_add(diagnostic.family_count);
                existing.omitted_related_locations_lower_bound = merged_omissions;
                let has_non_utf8_refusal = existing
                    .refusal_omissions
                    .is_some_and(|omissions| omissions.has_non_utf8_refusal)
                    || diagnostic
                        .refusal_omissions
                        .is_some_and(|omissions| omissions.has_non_utf8_refusal);
                existing.refusal_omissions =
                    if merged_omissions == RelatedLocationOmissions::Known(0) {
                        // Keep an already rendered zero inventory; only the
                        // native-name presence flag needs to be joined.
                        existing
                            .refusal_omissions
                            .or(diagnostic.refusal_omissions)
                            .map(|mut omissions| {
                                omissions.has_non_utf8_refusal = has_non_utf8_refusal;
                                omissions
                            })
                    } else {
                        None
                    };
            }
            None => folded.push(diagnostic),
        }
    }
    for entry in &mut folded {
        if entry.family_count > 1 {
            entry.message = entry.family.clone();
            entry.primary = None;
            if !entry.related.is_empty()
                && entry.omitted_related_locations_lower_bound == RelatedLocationOmissions::Known(0)
            {
                entry.omitted_related_locations_lower_bound = RelatedLocationOmissions::Unknown;
            }
            entry.related = Vec::new();
            if entry.omitted_related_locations_lower_bound == RelatedLocationOmissions::Unknown {
                entry.refusal_omissions = None;
            }
            entry.selector_gap = None;
        }
    }
    folded.sort_by(compare_policy_diagnostics);
    *diagnostics = folded;
    worst
}

fn compare_policy_diagnostics(
    left: &PolicyDiagnostic,
    right: &PolicyDiagnostic,
) -> std::cmp::Ordering {
    (
        &left.code,
        left.severity,
        left.impact,
        &left.family,
        &left.message,
        &left.primary,
        &left.related,
    )
        .cmp(&(
            &right.code,
            right.severity,
            right.impact,
            &right.family,
            &right.message,
            &right.primary,
            &right.related,
        ))
}

/// The advisory for findings of one run that share an id, or `None` when every
/// id in `findings` is distinct. `findings` may be in any order.
///
/// A collision is a defect in a finding anchor, not in the analyzed code, so
/// it never aborts the run or drops a finding: both findings are kept and this
/// names the rule, the id and every colliding anchor (#12029).
pub(crate) fn duplicate_finding_id_diagnostic(
    policy_id: &PolicyId,
    findings: &[PolicyFinding],
) -> Option<PolicyDiagnostic> {
    let mut by_id = findings.iter().collect::<Vec<_>>();
    by_id.sort_by_key(|finding| finding.id);
    let mut collisions = Vec::new();
    for group in by_id.chunk_by(|left, right| left.id == right.id) {
        if group.len() < 2 {
            continue;
        }
        let anchors = group
            .iter()
            .map(|finding| match &finding.evidence {
                PolicyFindingEvidence::Match { evidence } => format!("{:?}", evidence.anchor()),
                PolicyFindingEvidence::Taint { evidence } => format!("{:?}", evidence.anchor()),
                PolicyFindingEvidence::Flow { evidence } => format!("{:?}", evidence.anchor()),
                PolicyFindingEvidence::Typestate { evidence } => {
                    format!("{:?}", evidence.anchor())
                }
                PolicyFindingEvidence::Assertion { evidence } => {
                    format!("{:?}", evidence.anchor())
                }
            })
            .collect::<Vec<_>>();
        collisions.push(format!(
            "{} from anchors [{}]",
            group[0].id,
            anchors.join(", ")
        ));
    }
    (!collisions.is_empty()).then(|| {
        PolicyDiagnostic::new_bounded(
            PolicyDiagnosticCode::DuplicateFindingId,
            PolicyDiagnosticSeverity::Warning,
            PolicyDiagnosticImpact::Advisory,
            brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                format_args!(
                    "policy {policy_id} gave more than one finding the same id; all are kept: {}",
                    collisions.join("; ")
                ),
                format_args!(
                    "policy {policy_id} gave more than one finding the same id; all are kept"
                ),
                collisions.iter(),
            ),
        )
    })
}

pub(crate) fn completion_allows_diagnostic(
    completion: &PolicyRunCompletion,
    diagnostic: &PolicyDiagnostic,
) -> bool {
    (matches!(completion, PolicyRunCompletion::Failed { .. })
        && diagnostic.impact == PolicyDiagnosticImpact::RunIncomplete
        && (matches!(diagnostic.code, PolicyDiagnosticCode::InternalError { .. })
            || matches!(completion, PolicyRunCompletion::Failed { reasons }
                if reasons.contains(&PolicyFailureReason::EndpointRoleUnresolved))))
        || completion_allows_diagnostic_impact(completion, diagnostic.impact)
}

pub(crate) fn completion_allows_diagnostic_impact(
    completion: &PolicyRunCompletion,
    impact: PolicyDiagnosticImpact,
) -> bool {
    match impact {
        PolicyDiagnosticImpact::Advisory | PolicyDiagnosticImpact::FindingPartial => true,
        PolicyDiagnosticImpact::DeclaredNonExhaustive => {
            matches!(
                completion,
                PolicyRunCompletion::ProvenSubset { .. } | PolicyRunCompletion::Inconclusive { .. }
            )
        }
        PolicyDiagnosticImpact::RunIncomplete => {
            matches!(completion, PolicyRunCompletion::Inconclusive { .. })
        }
        PolicyDiagnosticImpact::RunUnsupported => {
            matches!(completion, PolicyRunCompletion::Unsupported { .. })
        }
        PolicyDiagnosticImpact::RunFailed => {
            matches!(completion, PolicyRunCompletion::Failed { .. })
        }
    }
}

fn completion_has_incomplete_reason(
    completion: &PolicyRunCompletion,
    reason: PolicyIncompleteReason,
) -> bool {
    matches!(completion, PolicyRunCompletion::Inconclusive { reasons, .. } if reasons.contains(&reason))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportValueError {
    TypestatePartialScopeRequired,
    EmptyIdentifier,
    EmptyCollection {
        field: &'static str,
    },
    IdentifierTooLong {
        max_bytes: usize,
    },
    InvalidIdentifier,
    InvalidPatternProvenance,
    ProseTooLong {
        max_bytes: usize,
    },
    InvalidWorkspacePath,
    AnchorDomainMismatch,
    TerminalDomainMismatch,
    TerminalAnchorPathMismatch,
    UnsupportedTerminalResult,
    ResultLocationMustHaveSpan,
    StableIdentityPathMismatch,
    TooManyItems {
        field: &'static str,
        max_items: usize,
    },
    TooManyBytes {
        field: &'static str,
        max_bytes: u64,
    },
    InconsistentTruncation {
        field: &'static str,
    },
    DuplicateWorkMetric,
    WorkMetricMustBeNamespaced,
    NonCanonicalSet {
        field: &'static str,
    },
}

impl fmt::Display for ReportValueError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TypestatePartialScopeRequired => formatter.write_str("policy typestate partial requires explicit scope"),
            Self::EmptyIdentifier => formatter.write_str("report identifier must not be empty"),
            Self::EmptyCollection { field } => {
                write!(formatter, "{field} must contain at least one item")
            }
            Self::IdentifierTooLong { max_bytes } => {
                write!(
                    formatter,
                    "report identifier must be at most {max_bytes} bytes"
                )
            }
            Self::InvalidIdentifier => formatter.write_str(
                "report identifier must use lowercase ASCII alphanumerics, `.`, `-`, or `_`",
            ),
            Self::InvalidPatternProvenance => formatter.write_str(
                "admitted pattern witness provenance must identify one bounded field and exact binder",
            ),
            Self::ProseTooLong { max_bytes } => {
                write!(formatter, "report text must be at most {max_bytes} bytes")
            }
            Self::InvalidWorkspacePath => {
                formatter.write_str("report path must be normalized and workspace-relative")
            }
            Self::AnchorDomainMismatch => {
                formatter.write_str("match evidence domain does not match its anchor domain")
            }
            Self::TerminalDomainMismatch => formatter
                .write_str("match evidence terminal domain does not match its declared domain"),
            Self::TerminalAnchorPathMismatch => {
                formatter.write_str("match evidence terminal path does not match its anchor path")
            }
            Self::UnsupportedTerminalResult => formatter
                .write_str("match evidence terminal must be an accepted diagnostic result domain"),
            Self::ResultLocationMustHaveSpan => formatter
                .write_str("non-file query provenance requires a span-bearing source location"),
            Self::StableIdentityPathMismatch => formatter
                .write_str("stable semantic identity path does not match its source location"),
            Self::TooManyItems { field, max_items } => {
                write!(formatter, "{field} must contain at most {max_items} items")
            }
            Self::TooManyBytes { field, max_bytes } => {
                write!(formatter, "{field} must retain at most {max_bytes} bytes")
            }
            Self::InconsistentTruncation { field } => write!(
                formatter,
                "{field} truncation and omitted-count fields are inconsistent"
            ),
            Self::DuplicateWorkMetric => {
                formatter.write_str("policy work metric names must be unique")
            }
            Self::WorkMetricMustBeNamespaced => {
                formatter.write_str("extension work metrics must have a namespaced name")
            }
            Self::NonCanonicalSet { field } => {
                write!(formatter, "{field} must be sorted, unique, and non-empty")
            }
        }
    }
}

impl std::error::Error for ReportValueError {}

pub(crate) fn validate_report_identifier(value: &str) -> Result<(), ReportValueError> {
    if value.is_empty() {
        return Err(ReportValueError::EmptyIdentifier);
    }
    if value.len() > MAX_REPORT_IDENTIFIER_BYTES {
        return Err(ReportValueError::IdentifierTooLong {
            max_bytes: MAX_REPORT_IDENTIFIER_BYTES,
        });
    }
    if !is_valid_namespaced_identifier(value) {
        return Err(ReportValueError::InvalidIdentifier);
    }
    Ok(())
}

/// Keep an explanation within the report prose cap without losing its diagnostic.
pub(crate) fn bounded_report_prose(message: impl Into<String>) -> String {
    const TRUNCATION_MARKER: &str = " [truncated]";
    let mut message = message.into();
    if message.len() > MAX_REPORT_PROSE_BYTES {
        let mut boundary = MAX_REPORT_PROSE_BYTES - TRUNCATION_MARKER.len();
        while boundary > 0 && !message.is_char_boundary(boundary) {
            boundary -= 1;
        }
        message.truncate(boundary);
        message.push_str(TRUNCATION_MARKER);
    }
    message
}

pub(crate) fn validate_report_prose(value: &str) -> Result<(), ReportValueError> {
    if value.len() > MAX_REPORT_PROSE_BYTES {
        return Err(ReportValueError::ProseTooLong {
            max_bytes: MAX_REPORT_PROSE_BYTES,
        });
    }
    Ok(())
}

fn validate_namespaced_metric(value: &str) -> Result<(), ReportValueError> {
    validate_report_identifier(value)?;
    if !value.contains('.') {
        return Err(ReportValueError::WorkMetricMustBeNamespaced);
    }
    Ok(())
}

pub(crate) fn tighten_vec<T>(values: &mut Vec<T>) {
    *values = std::mem::take(values).into_boxed_slice().into_vec();
}

pub(crate) fn tighten_string(value: &mut String) {
    *value = std::mem::take(value).into_boxed_str().into_string();
}

impl RetainedSize for PolicyRunCompletion {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::Complete | Self::ProvenBySummary => 0,
            Self::ProvenSubset { codes } => codes
                .capacity()
                .saturating_mul(size_of::<CodeQueryDiagnosticCode>()),
            Self::Inconclusive { reasons, scope } => {
                retained_extra(reasons).saturating_add(retained_extra(scope))
            }
            Self::NotRun {
                unavailable_capabilities,
                ..
            } => retained_extra(unavailable_capabilities),
            Self::Unsupported { capability } => retained_extra(capability),
            Self::Failed { reasons } => retained_extra(reasons),
        })
    }
}

impl RetainedSize for UnavailablePolicyCapability {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.label.capacity())
            .saturating_add(self.reason.capacity())
    }
}

impl RetainedSize for PolicyCapability {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::TaintEvaluation | Self::TypestateEvaluation => 0,
            Self::QueryFeature { language, feature } => {
                language.capacity().saturating_add(feature.capacity())
            }
            Self::QueryDomain {
                domain,
                capability,
                reason,
            } => domain
                .capacity()
                .saturating_add(capability.as_ref().map_or(0, String::capacity))
                .saturating_add(reason.capacity()),
        })
    }
}

impl RetainedSize for FindingCertainty {
    fn retained_size(&self) -> usize {
        retained_size_with_extra(
            self,
            match self {
                Self::Definite => 0,
                Self::Possible { reasons } => retained_extra(reasons),
            },
        )
    }
}

impl RetainedSize for FindingCompleteness {
    fn retained_size(&self) -> usize {
        retained_size_with_extra(
            self,
            match self {
                Self::Complete => 0,
                Self::Partial { reasons } => retained_extra(reasons),
            },
        )
    }
}

impl RetainedSize for CertaintyReason {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::AnalyzerAmbiguity { code } => code.capacity(),
            Self::MayEvidence { reason } => reason.capacity(),
            _ => 0,
        })
    }
}

impl RetainedSize for PolicyDiagnosticCode {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::CodeQuery {
                code:
                    PolicyCodeQueryDiagnostic::TypestatePartial {
                        scope: TypestatePartialScope::Root { subject_key },
                    },
            } => retained_extra(subject_key),
            Self::InternalError {
                policy_id, error, ..
            } => retained_extra(policy_id).saturating_add(error.capacity()),
            _ => 0,
        })
    }
}

impl RetainedSize for brokk_bifrost_rql::structural::CodeQueryExhaustedRoot {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.path.capacity())
            .saturating_add(self.lane.capacity())
            .saturating_add(self.procedure.as_ref().map_or(0, String::capacity))
            .saturating_add(self.stage.as_ref().map_or(0, String::capacity))
    }
}

impl RetainedSize for PolicySelectorGapSummary {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.endpoint.capacity())
            .saturating_add(
                self.codes
                    .capacity()
                    .saturating_mul(size_of::<(String, u64)>())
                    .saturating_add(
                        self.codes
                            .iter()
                            .map(|(code, _)| code.capacity())
                            .sum::<usize>(),
                    ),
            )
            .saturating_add(
                self.sites
                    .capacity()
                    .saturating_mul(size_of::<(String, Option<usize>)>())
                    .saturating_add(
                        self.sites
                            .iter()
                            .map(|(site, _)| site.capacity())
                            .sum::<usize>(),
                    ),
            )
    }
}

impl RetainedSize for PolicyDiagnostic {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(retained_extra(&self.code))
            .saturating_add(self.family.capacity())
            .saturating_add(self.message.capacity())
            .saturating_add(retained_extra(&self.exhausted_roots))
            .saturating_add(retained_extra(&self.budget_refusals))
            .saturating_add(retained_extra(&self.primary))
            .saturating_add(retained_extra(&self.related))
            .saturating_add(retained_extra(&self.selector_gap))
    }
}

impl RetainedSize for PolicyWorkReport {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(
                self.retention_omitted_findings_by_dimension
                    .keys()
                    .map(|key| size_of::<String>() + size_of::<u64>() + key.capacity())
                    .sum::<usize>(),
            )
            .saturating_add(retained_extra(&self.metrics))
            .saturating_add(retained_extra(&self.budget_refusals))
    }
}

impl RetainedSize for PolicyWorkMetric {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(self, [self.name.capacity()])
    }
}

macro_rules! fixed_report_retained_size {
    ($($type:ty),+ $(,)?) => {
        $(
            impl RetainedSize for $type {
                fn retained_size(&self) -> usize {
                    size_of::<Self>()
                }
            }
        )+
    };
}

fixed_report_retained_size!(
    PolicyIncompleteReason,
    FindingIncompleteReason,
    PolicyFailureReason,
    PolicyQueryProof,
    ProofState,
    PolicyLocationRelationship,
    WitnessStepKind,
    PolicyDiagnosticImpact,
    PolicyDiagnosticSeverity,
    PolicyWorkUnit,
    PolicyAnalysisType,
    FindingSeverity,
    PolicyObligationKind,
);

impl Serialize for PolicyAnalysisType {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.label())
    }
}

impl Serialize for FindingSeverity {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.label())
    }
}

impl Serialize for PolicyId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl Serialize for PolicySemanticHash {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

// ---------------------------------------------------------------------------
// Reading a finding back
// ---------------------------------------------------------------------------
//
// A persisted policy evaluation unit carries the findings one file's asserts
// produced, so a
// later run has to read a finding back out of the analyzer cache. Every value
// below goes back through the constructor that minted it: a stored value that
// no longer validates is a deserialization error and the caller widens, never a
// malformed finding that reaches a report.
//
// Seven of `PolicyFinding`'s fields are required to be absent, because a unit
// product is what one policy evaluation produced and nothing attaches them
// until after that: `cvss` and `organizational_risk` are overlay reductions the
// coordinator applies, `display_path` is a taint rendering cache, and
// `suppression`, `scope`, `diff` and `baseline` are attached by the batch once
// every policy has run. A stored finding carrying one is refused rather than
// dropped: it did not come from an evaluation unit, and reading it as if it had
// would silently discard what it says.

impl<'de> Deserialize<'de> for PolicyAnalysisType {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = String::deserialize(deserializer)?;
        match wire.as_str() {
            "match" => Ok(Self::Match),
            "taint" => Ok(Self::Taint),
            "typestate" => Ok(Self::Typestate),
            "assertion" => Ok(Self::Assertion),
            "flow" => Ok(Self::Flow),
            other => Err(de::Error::custom(format!(
                "`{other}` is not a policy analysis type"
            ))),
        }
    }
}

impl<'de> Deserialize<'de> for FindingSeverity {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = String::deserialize(deserializer)?;
        match wire.as_str() {
            "unrated" => Ok(Self::Unrated),
            "note" => Ok(Self::Note),
            "warning" => Ok(Self::Warning),
            "error" => Ok(Self::Error),
            other => Err(de::Error::custom(format!(
                "`{other}` is not a finding severity"
            ))),
        }
    }
}

impl<'de> Deserialize<'de> for PolicyId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = String::deserialize(deserializer)?;
        Self::new(wire).map_err(de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for PolicySemanticHash {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = String::deserialize(deserializer)?;
        Self::from_lower_hex(&wire).map_err(de::Error::custom)
    }
}

const fn whole_run_scope() -> InconclusiveScope {
    InconclusiveScope::Run
}

impl<'de> Deserialize<'de> for PolicyRunCompletion {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(tag = "type", rename_all = "snake_case")]
        enum Wire {
            Complete,
            ProvenSubset {
                codes: Vec<CodeQueryDiagnosticCode>,
            },
            ProvenBySummary,
            Inconclusive {
                reasons: Vec<PolicyIncompleteReason>,
                /// A report written before #5433 names no scope, which is the
                /// whole run.
                #[serde(default = "whole_run_scope")]
                scope: InconclusiveScope,
            },
            NotRun {
                unavailable_capabilities: Vec<UnavailablePolicyCapability>,
                selected_by: PolicySelectionProvenance,
            },
            Unsupported {
                capability: PolicyCapability,
            },
            Failed {
                reasons: Vec<PolicyFailureReason>,
            },
        }

        let completion = match Wire::deserialize(deserializer)? {
            Wire::Complete => Self::Complete,
            Wire::ProvenSubset { codes } => Self::ProvenSubset { codes },
            Wire::ProvenBySummary => Self::ProvenBySummary,
            Wire::Inconclusive { reasons, scope } => Self::Inconclusive { reasons, scope },
            Wire::NotRun {
                unavailable_capabilities,
                selected_by,
            } => Self::NotRun {
                unavailable_capabilities,
                selected_by,
            },
            Wire::Unsupported { capability } => Self::Unsupported { capability },
            Wire::Failed { reasons } => Self::Failed { reasons },
        };
        completion.validate().map_err(de::Error::custom)?;
        Ok(completion)
    }
}

impl<'de> Deserialize<'de> for PolicyByteSpan {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            start: u64,
            end: u64,
        }

        let wire = Wire::deserialize(deserializer)?;
        Self::new(wire.start, wire.end).map_err(de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for PolicyDisplayRegion {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            start_line: u64,
            start_column: u64,
            end_line: u64,
            end_column: u64,
        }

        let wire = Wire::deserialize(deserializer)?;
        Self::new(
            wire.start_line,
            wire.start_column,
            wire.end_line,
            wire.end_column,
        )
        .map_err(de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for PolicySourceLocation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            path: String,
            byte_span: Option<PolicyByteSpan>,
            region: Option<PolicyDisplayRegion>,
        }

        let wire = Wire::deserialize(deserializer)?;
        let path = WorkspaceRelativePath::new(&wire.path).map_err(de::Error::custom)?;
        Self::try_new(path, wire.byte_span, wire.region).map_err(de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for RelatedPolicyLocation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            relationship: PolicyLocationRelationship,
            location: PolicySourceLocation,
            evidence_refs: Vec<EvidenceRef>,
            #[serde(default)]
            label: Option<String>,
        }

        let wire = Wire::deserialize(deserializer)?;
        let related = Self::try_new(wire.relationship, wire.location, wire.evidence_refs)
            .map_err(de::Error::custom)?;
        match wire.label {
            Some(label) => related.with_label(label).map_err(de::Error::custom),
            None => Ok(related),
        }
    }
}

impl<'de> Deserialize<'de> for ProofMetadata {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            state: ProofState,
            reasons: Vec<ProofReason>,
            evidence_refs: Vec<EvidenceRef>,
        }

        let wire = Wire::deserialize(deserializer)?;
        Self::try_new(wire.state, wire.reasons, wire.evidence_refs).map_err(de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for WitnessStep {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            kind: WitnessStepKind,
            location: Option<PolicySourceLocation>,
            label: String,
            evidence_refs: Vec<EvidenceRef>,
            #[serde(default)]
            provenance: Option<WitnessStepProvenance>,
        }

        let wire = Wire::deserialize(deserializer)?;
        Self::try_new_with_provenance(
            wire.kind,
            wire.location,
            wire.label,
            wire.evidence_refs,
            wire.provenance,
        )
        .map_err(de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for BoundedWitness {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        // `retained_bytes` is recomputed by the constructor rather than trusted,
        // so a row that claimed a smaller size than its steps occupy cannot buy
        // itself past the witness byte cap.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            id: WitnessId,
            steps: Vec<WitnessStep>,
            truncated: bool,
            omitted_steps_lower_bound: u64,
            retained_bytes: u64,
        }

        let wire = Wire::deserialize(deserializer)?;
        let witness = Self::try_new(
            wire.id,
            wire.steps,
            wire.truncated,
            wire.omitted_steps_lower_bound,
        )
        .map_err(de::Error::custom)?;
        if witness.retained_bytes() != wire.retained_bytes {
            return Err(de::Error::custom(
                "a stored witness declares a retained size its steps do not occupy",
            ));
        }
        Ok(witness)
    }
}

impl<'de> Deserialize<'de> for PolicyQueryProvenanceStep {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            operation: String,
            result: PolicyQueryResultRef,
            via: Option<PolicyQueryResultRef>,
        }

        let wire = Wire::deserialize(deserializer)?;
        Self::try_new(wire.operation, wire.result, wire.via).map_err(de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for PolicyQueryProvenance {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            branch: Vec<u32>,
            seed: PolicyQueryResultRef,
            steps: Vec<PolicyQueryProvenanceStep>,
        }

        let wire = Wire::deserialize(deserializer)?;
        Self::try_new(wire.branch, wire.seed, wire.steps).map_err(de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for MatchFindingEvidence {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            result_domain: MatchResultDomain,
            anchor: MatchFindingAnchor,
            terminal: PolicyQueryResultRef,
            provenance: Vec<PolicyQueryProvenance>,
            provenance_truncated: bool,
        }

        let wire = Wire::deserialize(deserializer)?;
        Self::try_new(
            wire.result_domain,
            wire.anchor,
            wire.terminal,
            wire.provenance,
            wire.provenance_truncated,
        )
        .map_err(de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for EffectDerivationEvidence {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            effect_id: String,
            classification: String,
            derivation: String,
            #[serde(default)]
            certainty: Option<String>,
            #[serde(default)]
            timing: Option<String>,
            #[serde(default)]
            execution_timing: Option<String>,
            #[serde(default)]
            depth: Option<u64>,
            coverage: String,
            #[serde(default)]
            witness_chain: Option<String>,
            witness_steps: u64,
            witness_truncated: bool,
        }

        let wire = Wire::deserialize(deserializer)?;
        Self::try_new(
            wire.effect_id,
            wire.classification,
            wire.derivation,
            wire.certainty,
            wire.timing,
            wire.execution_timing,
            wire.depth,
            wire.coverage,
            wire.witness_chain,
            wire.witness_steps,
            wire.witness_truncated,
        )
        .map_err(de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for AssertionFindingEvidence {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            anchor: super::finding_identity::AssertionFindingAnchor,
            assert_kind: String,
            asserted_role: String,
            expected_class: String,
            expectation: String,
            #[serde(default)]
            observed: Option<String>,
            actual_count: u64,
            capability: Vec<PolicyCapability>,
            #[serde(default)]
            effect_derivations: Vec<EffectDerivationEvidence>,
            effect_derivations_truncated: bool,
            omitted_effect_derivations_lower_bound: u64,
        }

        let wire = Wire::deserialize(deserializer)?;
        if wire.effect_derivations_truncated != (wire.omitted_effect_derivations_lower_bound > 0) {
            return Err(de::Error::custom(
                "assertion effect-derivation truncation disagrees with its omitted lower bound",
            ));
        }
        Self::try_new(
            wire.anchor,
            wire.assert_kind,
            wire.asserted_role,
            wire.expected_class,
            wire.expectation,
            wire.observed,
            wire.actual_count,
            wire.capability,
            wire.effect_derivations,
            wire.omitted_effect_derivations_lower_bound,
        )
        .map_err(de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for PolicyFindingEvidence {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        // Only the two families whose work is partitioned into evaluation units
        // are read back. Taint, flow and typestate evidence has no
        // deserialization at all -- their families are evaluated whole, so no
        // stored product ever carries one, and an evidence tree nothing can
        // produce is not a shape to accept.
        #[derive(Deserialize)]
        #[serde(tag = "type", rename_all = "snake_case")]
        enum Wire {
            Match {
                evidence: Box<MatchFindingEvidence>,
            },
            Assertion {
                evidence: Box<AssertionFindingEvidence>,
            },
        }

        Ok(match Wire::deserialize(deserializer)? {
            Wire::Match { evidence } => Self::Match {
                evidence: *evidence,
            },
            Wire::Assertion { evidence } => Self::Assertion {
                evidence: *evidence,
            },
        })
    }
}

/// Read one finding back under the budget its caps are stated in.
///
/// `PolicyFinding::try_new` enforces the per-finding related-location, witness
/// and byte caps from a `PolicyBudget`, so reading a finding back needs one
/// too; a seed is how serde carries a value into a deserialization. The budget
/// is the reader's, not the writer's, which is the point: a finding stored
/// under a larger budget than this run allows is refused rather than admitted
/// because someone else once allowed it.
pub(crate) struct PolicyFindingSeed<'a> {
    budget: &'a PolicyBudget,
}

impl<'a> PolicyFindingSeed<'a> {
    pub(crate) const fn new(budget: &'a PolicyBudget) -> Self {
        Self { budget }
    }
}

impl<'de> de::DeserializeSeed<'de> for PolicyFindingSeed<'_> {
    type Value = PolicyFinding;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            #[serde(default)]
            value_type_barrier_notes: crate::ValueTypeBarrierNotes,
            id: PolicyFindingId,
            identity_stability: FindingIdentityStability,
            policy_id: PolicyId,
            policy_hash: PolicySemanticHash,
            analysis_type: PolicyAnalysisType,
            severity: FindingSeverity,
            message: String,
            classification: FindingClassification,
            certainty: FindingCertainty,
            completeness: FindingCompleteness,
            primary: PolicySourceLocation,
            #[serde(default)]
            evaluation_location: Option<PolicySourceLocation>,
            related: Vec<RelatedPolicyLocation>,
            related_truncated: bool,
            omitted_related_locations_lower_bound: u64,
            #[serde(default)]
            omitted_related_locations_exactness:
                Option<brokk_bifrost_core::omission::OmissionExactness>,
            evidence: PolicyFindingEvidence,
            #[serde(default)]
            model_attribution: Option<ModelAttribution>,
            evidence_refs_truncated: bool,
            omitted_evidence_refs_lower_bound: u64,
            cvss: Option<de::IgnoredAny>,
            organizational_risk: Option<de::IgnoredAny>,
            proof: ProofMetadata,
            witnesses: Vec<BoundedWitness>,
            witnesses_truncated: bool,
            omitted_witnesses_lower_bound: u64,
            #[serde(default)]
            display_path: Option<de::IgnoredAny>,
            suppression: Option<de::IgnoredAny>,
            scope: Option<de::IgnoredAny>,
            #[serde(default)]
            diff: Option<de::IgnoredAny>,
            #[serde(default)]
            baseline: Option<de::IgnoredAny>,
        }

        let wire = Wire::deserialize(deserializer)?;
        for (field, present) in [
            ("cvss", wire.cvss.is_some()),
            ("organizational_risk", wire.organizational_risk.is_some()),
            ("display_path", wire.display_path.is_some()),
            ("suppression", wire.suppression.is_some()),
            ("scope", wire.scope.is_some()),
            ("diff", wire.diff.is_some()),
            ("baseline", wire.baseline.is_some()),
        ] {
            if present {
                return Err(de::Error::custom(format!(
                    "a stored finding carries `{field}`, which is attached to a finding after the \
                     evaluation that produced it and is never part of what an evaluation unit \
                     published"
                )));
            }
        }

        let related_omissions = match wire.omitted_related_locations_exactness {
            Some(brokk_bifrost_core::omission::OmissionExactness::Exact) => {
                brokk_bifrost_core::omission::OmissionCount::exact(
                    wire.omitted_related_locations_lower_bound,
                )
            }
            Some(brokk_bifrost_core::omission::OmissionExactness::LowerBound) => {
                brokk_bifrost_core::omission::OmissionCount::lower_bound(
                    wire.omitted_related_locations_lower_bound,
                )
            }
            None if wire.omitted_related_locations_lower_bound == 0 => {
                brokk_bifrost_core::omission::OmissionCount::exact(0)
            }
            None => brokk_bifrost_core::omission::OmissionCount::lower_bound(
                wire.omitted_related_locations_lower_bound,
            ),
        };
        let finding = PolicyFinding::try_new(
            wire.policy_id,
            wire.policy_hash,
            wire.severity,
            wire.message,
            wire.classification,
            wire.certainty,
            wire.completeness,
            wire.primary,
            wire.related,
            wire.related_truncated,
            wire.omitted_related_locations_lower_bound,
            wire.evidence,
            wire.evidence_refs_truncated,
            wire.omitted_evidence_refs_lower_bound,
            None,
            None,
            wire.proof,
            wire.witnesses,
            wire.witnesses_truncated,
            wire.omitted_witnesses_lower_bound,
            self.budget,
        )
        .map_err(de::Error::custom)?
        .with_related_locations_omitted(related_omissions)
        .with_evaluation_location(wire.evaluation_location)
        .with_value_type_barrier_notes(wire.value_type_barrier_notes, self.budget)
        .map_err(de::Error::custom)?
        .with_model_attribution(wire.model_attribution, self.budget)
        .map_err(de::Error::custom)?;

        // The identity, the analysis type and the identity stability are
        // derived from the evidence rather than read, so a stored finding whose
        // recorded identity disagrees with the one its own content mints is a
        // load error. Nothing downstream could tell such a finding from a real
        // one: the identity is what a diff joins on.
        if finding.id() != wire.id {
            return Err(de::Error::custom(
                "a stored finding's identity is not the identity its evidence mints",
            ));
        }
        if finding.analysis_type() != wire.analysis_type {
            return Err(de::Error::custom(
                "a stored finding's analysis type is not the one its evidence names",
            ));
        }
        if finding.identity_stability() != wire.identity_stability {
            return Err(de::Error::custom(
                "a stored finding's identity stability is not the one its anchor states",
            ));
        }

        Ok(finding)
    }
}

#[cfg(test)]
mod tests {
    mod completion_contract_tests;
    mod finding_contract_tests;
    use super::*;
    use crate::cvss::{
        CvssAssessment, CvssAssessmentProvenance, CvssAssessmentSet, CvssAssessmentVariant,
        CvssEvidenceSetHash, CvssUnscoredReason, SourceScenarioSetHash, VulnerabilityIdentity,
    };
    use crate::definition::{CvssBaseMetric, CvssVersion};
    use crate::finding_identity::{OpaqueFindingKey, SourceSliceHash};
    use crate::resolved::LoadedPolicy;
    use brokk_bifrost_test_macros::hardwon;
    use serde_json::json;

    #[test]
    #[hardwon("#12316: selector_gap heap was not counted in PolicyDiagnostic RetainedSize")]
    fn selector_gap_heap_is_included_in_diagnostic_retained_size() {
        let endpoint = "endpoint".repeat(256);
        let codes = (0..128).map(|index| format!("code-{index}-{}", "c".repeat(64)));
        let sites = (0..128).map(|index| (format!("site-{index}-{}", "s".repeat(64)), Some(index)));
        let summary = PolicySelectorGapSummary::new(endpoint, codes, sites);
        let summary_size = summary.retained_size();
        let string_capacities = summary.endpoint.capacity()
            + summary
                .codes
                .iter()
                .map(|(code, _)| code.capacity())
                .sum::<usize>()
            + summary
                .sites
                .iter()
                .map(|(site, _)| site.capacity())
                .sum::<usize>();
        let diagnostic = PolicyDiagnostic::try_new(
            PolicyDiagnosticCode::EvaluationFailure,
            PolicyDiagnosticSeverity::Warning,
            PolicyDiagnosticImpact::RunIncomplete,
            "selector gap",
            None,
            Vec::new(),
            RelatedLocationOmissions::Known(0),
        )
        .unwrap();
        // The diagnostic's own size_of already holds the summary's inline
        // headers, so attaching it adds exactly the summary's heap bytes.
        let summary_heap = summary_size - size_of::<PolicySelectorGapSummary>();
        let with_gap = diagnostic.clone().with_selector_gap(summary);
        assert_eq!(
            with_gap.retained_size() - diagnostic.retained_size(),
            summary_heap
        );
        // The heap covers the vector allocations as well as every string.
        assert!(summary_heap > string_capacities);
    }

    /// #2779: an oversized message must be truncated, never rejected, so a
    /// run-level failure explanation cannot vanish for being too complete.
    #[test]
    #[hardwon(
        "#2779: oversized diagnostic prose must be bounded instead of dropping the run explanation"
    )]
    fn a_bounded_diagnostic_truncates_oversized_prose_instead_of_failing() {
        let oversized = PolicyDiagnostic::new_bounded(
            PolicyDiagnosticCode::EvaluationFailure,
            PolicyDiagnosticSeverity::Warning,
            PolicyDiagnosticImpact::RunIncomplete,
            "m".repeat(MAX_REPORT_PROSE_BYTES * 4),
        );
        assert!(oversized.message().len() <= MAX_REPORT_PROSE_BYTES);
        assert!(oversized.message().ends_with(" [truncated]"));
        let short = PolicyDiagnostic::new_bounded(
            PolicyDiagnosticCode::EvaluationFailure,
            PolicyDiagnosticSeverity::Warning,
            PolicyDiagnosticImpact::RunIncomplete,
            "short",
        );
        assert_eq!(short.message(), "short");
    }

    /// #2356: the per-policy diagnostic cap must not hide a reason family.
    ///
    /// A corpus-scale run emits one diagnostic per site, so the three abstention
    /// families of the OWASP bakeoff arrive as thousands of distinct messages.
    /// A plain truncation kept whichever messages sorted first, which on that
    /// corpus meant one family filled the whole cap and the report never named
    /// the other two. Folding by declared family keeps every family with the
    /// number of sites it covers.
    #[test]
    #[hardwon("#2356: a diagnostic cap must retain each incomplete reason family and its count")]
    fn a_capped_diagnostic_list_keeps_every_reason_family_with_its_count() {
        let families = ["alpha cause", "beta cause", "gamma cause"];
        let per_family = 200_u64;
        let mut diagnostics = Vec::new();
        for family in families {
            for site in 0..per_family {
                diagnostics.push(
                    PolicyDiagnostic::try_new_in_family(
                        PolicyDiagnosticCode::EvaluationFailure,
                        PolicyDiagnosticSeverity::Warning,
                        PolicyDiagnosticImpact::RunIncomplete,
                        family,
                        format!("{family} at site {site}"),
                        None,
                        Vec::new(),
                        crate::RelatedLocationOmissions::Known(0),
                    )
                    .expect("a valid diagnostic"),
                );
            }
        }
        let produced = u64::try_from(diagnostics.len()).expect("the fixture is small");

        let mut diagnostics: PolicyDiagnostics = diagnostics.into();
        let truncated = normalize_policy_diagnostics_bounded(&mut diagnostics, 256);

        assert!(truncated, "a condensed list is not the verbatim list");
        assert_eq!(
            diagnostics.len(),
            families.len(),
            "one entry per family: {diagnostics:#?}"
        );
        for family in families {
            let entry = diagnostics
                .iter()
                .find(|diagnostic| diagnostic.family() == family)
                .unwrap_or_else(|| {
                    panic!("family {family} must survive the cap: {diagnostics:#?}")
                });
            assert_eq!(
                entry.family_count(),
                per_family,
                "the family must carry the count of the sites it covers"
            );
        }
        assert_eq!(
            diagnostics
                .iter()
                .map(PolicyDiagnostic::family_count)
                .sum::<u64>(),
            produced,
            "the counts must account for every produced diagnostic"
        );
    }

    #[test]
    #[hardwon("#1916: authored-complete summary evidence is reliable but not exhaustive")]
    fn issue_1916_proven_by_summary_ranks_between_complete_and_inconclusive() {
        let tier = PolicyRunCompletion::ProvenBySummary;
        // Reliable enough for the batch exit status, like Complete and ProvenSubset.
        assert!(tier.is_reliable(), "the tier passes the reliability gate");
        // But never exhaustive: absence is proven only under authored trust, not
        // from analyzed code.
        assert!(!tier.is_exhaustive());
        assert!(!tier.is_complete(), "the tier never claims Complete");
        // A clean, no-finding summary-backed run may still exit clean...
        assert!(
            tier.permits_clean_negative(),
            "a clean summary-backed run may still exit clean"
        );
        // ...whereas a proven subset, though reliable, may not: it never searched
        // the whole program.
        let subset =
            PolicyRunCompletion::proven_subset(vec![CodeQueryDiagnosticCode::ResultLimitReached])
                .unwrap();
        assert!(subset.is_reliable());
        assert!(
            !subset.permits_clean_negative(),
            "a proven subset never searched the whole program"
        );
        // The tier is a valid, canonical completion carrying no reason payload.
        assert!(tier.validate().is_ok());
        assert_eq!(tier.retained_size(), size_of::<PolicyRunCompletion>());
    }

    fn path() -> WorkspaceRelativePath {
        WorkspaceRelativePath::new("src/app.rs").unwrap()
    }

    fn location() -> PolicySourceLocation {
        PolicySourceLocation::span(
            path(),
            PolicyByteSpan::new(4, 9).unwrap(),
            PolicyDisplayRegion::new(2, 3, 2, 8).unwrap(),
        )
    }

    fn call_terminal_at(location: PolicySourceLocation) -> PolicyQueryResultRef {
        PolicyQueryResultRef::CallSite {
            location,
            caller_fq_name: "crate::caller".to_string(),
            caller_identity: None,
            callee_fq_name: "crate::callee".to_string(),
            callee_identity: None,
            proof: PolicyQueryProof::Exact,
        }
    }

    fn call_terminal() -> PolicyQueryResultRef {
        call_terminal_at(location())
    }

    fn loaded_match_policy() -> LoadedPolicy {
        let source = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/policies/dynamic-eval.rqlp"
        ));
        crate::test_support::load_match_policy(source)
    }

    fn match_evidence() -> PolicyFindingEvidence {
        let anchor = MatchFindingAnchor::strong(
            MatchResultDomain::CallSite,
            path(),
            None,
            Some(SourceSliceHash::from_bytes([4; 32])),
            0,
        )
        .unwrap();
        PolicyFindingEvidence::Match {
            evidence: MatchFindingEvidence::try_new(
                MatchResultDomain::CallSite,
                anchor,
                call_terminal(),
                Vec::new(),
                false,
            )
            .unwrap(),
        }
    }

    fn unscored_cvss(
        vulnerability: VulnerabilityIdentity,
        source_scenarios: Vec<super::super::finding_identity::SourceScenarioId>,
        source_scenario_set_hash: SourceScenarioSetHash,
        include_conflict_record: bool,
    ) -> CvssAssessmentSet {
        let mut reasons = vec![CvssUnscoredReason::MissingBaseEvidence];
        if include_conflict_record {
            reasons.push(
                CvssUnscoredReason::conflicting_metric_evidence(
                    super::super::definition::CvssMetric::Base {
                        metric: CvssBaseMetric::Av,
                    },
                    CvssEvidenceSetHash::from_bytes([7; 32]),
                    vec![EvidenceRef::try_new("cvss", "conflict").unwrap()],
                    false,
                    0,
                )
                .unwrap(),
            );
        }
        let assessment = CvssAssessment::unscored(
            CvssVersion::V4_0,
            Vec::new(),
            vec![CvssBaseMetric::Av],
            reasons,
            CvssAssessmentProvenance::try_new(
                "bifrost.test".to_string(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
        let variant = CvssAssessmentVariant::try_new(
            vulnerability,
            source_scenarios,
            false,
            0,
            source_scenario_set_hash,
            Vec::new(),
            false,
            assessment,
        )
        .unwrap();
        CvssAssessmentSet::try_new(vec![variant], None).unwrap()
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12105: default staging rejected optional evidence before it could be shed"
    )]
    fn retention_sheds_detail_above_default_before_admission() {
        let budget = PolicyBudget::default();
        let loaded = loaded_match_policy();
        let mut finding =
            finding_with(&loaded, match_evidence(), Vec::new(), None, &budget).unwrap();
        for i in 0..3 {
            let refs = (0..150)
                .map(|j| {
                    EvidenceRef::try_new("query", format!("{}-{i}-{j}", "a".repeat(100))).unwrap()
                })
                .collect();
            finding.related.push(
                RelatedPolicyLocation::try_new(
                    PolicyLocationRelationship::CallTarget,
                    location(),
                    refs,
                )
                .unwrap(),
            );
        }
        assert!(
            finding
                .validate_against_budget(&budget)
                .unwrap_err()
                .is_budget_limit_exceeded()
        );
        let id = finding.id;
        let (shed, detail_omitted) = PolicyFinding::try_new_shedding_detail(
            finding.policy_id,
            finding.policy_hash,
            finding.severity,
            finding.message,
            finding.classification,
            finding.certainty,
            finding.completeness,
            finding.primary,
            finding.related,
            false,
            0,
            finding.evidence,
            false,
            0,
            finding.cvss,
            finding.organizational_risk,
            finding.proof,
            finding.witnesses,
            false,
            0,
            &budget,
        )
        .unwrap();
        assert!(detail_omitted);
        assert_eq!(shed.id, id);
        assert!(shed.related.is_empty());
        assert_eq!(round_trip(&shed, &budget), shed);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12105: semantic projection omissions were mislabeled report-budget loss"
    )]
    fn retention_origin_is_structural_and_semantic_omissions_stay_semantic() {
        for (semantic, retention, detail, expected) in [
            (1, 0, false, None),
            (
                0,
                0,
                true,
                Some(PolicyDiagnosticExecutionCause::DetailRetention),
            ),
            (1, 0, true, Some(PolicyDiagnosticExecutionCause::Unknown)),
            (
                0,
                1,
                false,
                Some(PolicyDiagnosticExecutionCause::FindingRetention),
            ),
            (
                1,
                1,
                true,
                Some(PolicyDiagnosticExecutionCause::FindingRetention),
            ),
        ] {
            let mut run = run_at(
                PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::PartialDiscovery])
                    .unwrap(),
            );
            let mut diagnostics: PolicyDiagnostics = vec![
                PolicyDiagnostic::new_bounded(
                    PolicyDiagnosticCode::EvaluationFailure,
                    PolicyDiagnosticSeverity::Warning,
                    PolicyDiagnosticImpact::RunIncomplete,
                    "semantic projection gap",
                )
                .with_execution_cause(None),
            ]
            .into();
            if detail {
                diagnostics.push(PolicyDiagnostic::new_bounded(
                    PolicyDiagnosticCode::ReportRetentionBudget,
                    PolicyDiagnosticSeverity::Warning,
                    PolicyDiagnosticImpact::RunIncomplete,
                    "detail omitted",
                ));
            }
            run.replace_diagnostics(diagnostics, detail);
            run.add_omitted_findings(semantic);
            run.add_retention_omitted_findings(retention);
            assert_eq!(
                run.work.omitted_findings_lower_bound(),
                semantic + retention
            );
            assert_eq!(run.work.semantic_omitted_findings_lower_bound(), semantic);
            assert_eq!(run.work.retention_omitted_findings_lower_bound(), retention);
            assert_eq!(
                run.diagnostic_causes
                    .iter()
                    .find(|c| c.code == "report_retention_budget")
                    .map(|c| c.execution_cause),
                expected
            );
            assert!(
                run.diagnostic_causes
                    .iter()
                    .any(|c| c.code == "evaluation_failure"
                        && c.execution_cause == PolicyDiagnosticExecutionCause::Known(None))
            );
            run.work.set_retention(0, semantic + retention + 2, 0);
            assert_eq!(
                run.work.semantic_omitted_findings_lower_bound(),
                semantic + 2
            );
            assert_eq!(run.work.retention_omitted_findings_lower_bound(), retention);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12105: report retention dropped identities before exhausting optional detail"
    )]
    fn retention_detail_preserves_identity_and_drop_is_certified() {
        let budget = PolicyBudget::default();
        let loaded = loaded_match_policy();
        let mut finding =
            finding_with(&loaded, match_evidence(), Vec::new(), None, &budget).unwrap();
        finding.related.push(
            RelatedPolicyLocation::try_new(
                PolicyLocationRelationship::CallTarget,
                location(),
                Vec::new(),
            )
            .unwrap(),
        );
        let original = serde_json::to_value(&finding).unwrap();
        let mut run = PolicyRun::try_new(
            loaded.definition().metadata.id.clone(),
            loaded.semantic_hash(),
            PolicyAnalysisType::Match,
            PolicyRunCompletion::Complete,
            vec![finding],
            Vec::new(),
            false,
            PolicyWorkReport::default(),
            &budget,
        )
        .unwrap();
        assert!(run.omit_optional_detail());
        assert_eq!(run.findings.len(), 1);
        let trimmed = serde_json::to_value(&run.findings[0]).unwrap();
        for key in [
            "id",
            "identity_stability",
            "policy_id",
            "policy_hash",
            "primary",
        ] {
            assert_eq!(
                serde_json::to_vec(&original[key]).unwrap(),
                serde_json::to_vec(&trimmed[key]).unwrap(),
                "{key}"
            );
        }
        let anchor = &original["evidence"]["evidence"]["anchor"];
        assert!(!anchor.is_null());
        assert_eq!(
            serde_json::to_vec(anchor).unwrap(),
            serde_json::to_vec(&trimmed["evidence"]["evidence"]["anchor"]).unwrap()
        );
        assert_eq!(round_trip(&run.findings[0], &budget), run.findings[0]);
        assert!(
            run.diagnostic_causes
                .iter()
                .any(|c| c.execution_cause == PolicyDiagnosticExecutionCause::DetailRetention)
        );
        assert!(!run.omit_optional_detail(), "minimal form is idempotent");
        run.findings.clear();
        run.add_retention_omitted_findings(1);
        assert!(
            run.diagnostic_causes
                .iter()
                .any(|c| c.execution_cause == PolicyDiagnosticExecutionCause::FindingRetention)
        );
        assert!(
            !run.diagnostic_causes
                .iter()
                .any(|c| c.execution_cause == PolicyDiagnosticExecutionCause::DetailRetention)
        );
        run.replace_diagnostics(Vec::new(), true);
        assert!(
            run.diagnostic_causes
                .iter()
                .any(|c| c.execution_cause == PolicyDiagnosticExecutionCause::FindingRetention)
        );
    }

    fn finding_with(
        loaded: &LoadedPolicy,
        evidence: PolicyFindingEvidence,
        witnesses: Vec<BoundedWitness>,
        cvss: Option<CvssAssessmentSet>,
        budget: &PolicyBudget,
    ) -> Result<PolicyFinding, PolicyFindingError> {
        PolicyFinding::try_new(
            loaded.definition().metadata.id.clone(),
            loaded.semantic_hash(),
            FindingSeverity::Warning,
            "finding".to_string(),
            FindingClassification::Unclassified,
            FindingCertainty::Definite,
            FindingCompleteness::Complete,
            location(),
            Vec::new(),
            false,
            0,
            evidence,
            false,
            0,
            cvss,
            None,
            ProofMetadata::try_new(
                ProofState::Proven,
                vec![ProofReason::DirectStructuralMatch],
                Vec::new(),
            )
            .unwrap(),
            witnesses,
            false,
            0,
            budget,
        )
    }

    /// A finding read back out of its own canonical bytes is the finding that
    /// was written.
    ///
    /// This is the contract a persisted evaluation unit depends on: an assert
    /// unit's product is the findings one file produced, and a later run merges
    /// them into a report that must be byte-identical to the one a full
    /// evaluation produces. Every value on the way back goes through the
    /// constructor that minted it, so the equality proved here is equality of
    /// validated values, not of two parses of the same text.
    fn round_trip(finding: &PolicyFinding, budget: &PolicyBudget) -> PolicyFinding {
        let json = serde_json::to_string(finding).expect("a finding renders canonically");
        let mut deserializer = serde_json::Deserializer::from_str(&json);
        serde::de::DeserializeSeed::deserialize(PolicyFindingSeed::new(budget), &mut deserializer)
            .unwrap_or_else(|error| panic!("a finding reads back: {error}\n{json}"))
    }

    fn assertion_evidence() -> PolicyFindingEvidence {
        PolicyFindingEvidence::Assertion {
            evidence: AssertionFindingEvidence::try_new(
                super::super::finding_identity::AssertionFindingAnchor::new(
                    path(),
                    "ast:7",
                    "no_reads",
                ),
                "occurrence",
                "value_reference",
                "cardinality",
                "none",
                Some("one value reference".to_string()),
                1,
                vec![PolicyCapability::query_feature("rust", "occurrences").unwrap()],
                Vec::new(),
                0,
            )
            .unwrap(),
        }
    }

    /// A finding whose related locations, witnesses, classification and
    /// provenance are all populated round-trips too, so the equality above is
    /// not an equality of two nearly empty values.
    #[test]
    fn a_fully_populated_finding_reads_back_as_the_finding_that_was_written() {
        let budget = PolicyBudget::default();
        let loaded = loaded_match_policy();
        let anchor = MatchFindingAnchor::strong(
            MatchResultDomain::CallSite,
            path(),
            Some(
                StableSemanticIdentity::try_new(
                    "bifrost.test",
                    path(),
                    super::super::finding_identity::StableIdentityDerivation::CatalogEntry,
                    "crate::callee",
                )
                .unwrap(),
            ),
            Some(SourceSliceHash::from_bytes([9; 32])),
            3,
        )
        .unwrap();
        let evidence = PolicyFindingEvidence::Match {
            evidence: MatchFindingEvidence::try_new(
                MatchResultDomain::CallSite,
                anchor,
                call_terminal(),
                vec![
                    PolicyQueryProvenance::try_new(
                        vec![0, 1],
                        PolicyQueryResultRef::file(path()),
                        vec![
                            PolicyQueryProvenanceStep::try_new(
                                "callers",
                                call_terminal(),
                                Some(PolicyQueryResultRef::file(path())),
                            )
                            .unwrap(),
                        ],
                    )
                    .unwrap(),
                ],
                true,
            )
            .unwrap(),
        };
        let witness = BoundedWitness::try_new(
            super::super::finding_identity::WitnessId::try_new("bifrost.test", "w1").unwrap(),
            vec![
                WitnessStep::try_new(
                    WitnessStepKind::Call,
                    Some(location()),
                    "the caller reaches the callee",
                    vec![EvidenceRef::try_new("bifrost.test", "e1").unwrap()],
                )
                .unwrap(),
            ],
            true,
            4,
        )
        .unwrap();
        let finding = PolicyFinding::try_new(
            loaded.definition().metadata.id.clone(),
            loaded.semantic_hash(),
            FindingSeverity::Error,
            "finding".to_string(),
            FindingClassification::classified(
                super::super::classification::TaxonomyClassification::try_new(
                    "cwe",
                    "94",
                    Some("Code Injection".to_string()),
                    ClassificationProvenance::PolicyFallback,
                )
                .unwrap(),
                vec![
                    super::super::classification::TaxonomyClassification::try_new(
                        "owasp",
                        "A03",
                        None,
                        ClassificationProvenance::policy_refinement(1).unwrap(),
                    )
                    .unwrap(),
                ],
            )
            .unwrap(),
            FindingCertainty::possible(vec![
                CertaintyReason::AmbiguousDispatch,
                CertaintyReason::analyzer_ambiguity("dispatch_open").unwrap(),
            ])
            .unwrap(),
            FindingCompleteness::partial(vec![
                FindingIncompleteReason::WitnessTruncated,
                FindingIncompleteReason::QueryProvenanceTruncated,
                FindingIncompleteReason::EvidenceTruncated,
                FindingIncompleteReason::ProofPartial,
            ])
            .unwrap(),
            location(),
            vec![
                RelatedPolicyLocation::try_new(
                    PolicyLocationRelationship::CallTarget,
                    location(),
                    vec![EvidenceRef::try_new("bifrost.test", "e2").unwrap()],
                )
                .unwrap(),
            ],
            false,
            0,
            evidence,
            true,
            2,
            None,
            None,
            ProofMetadata::try_new(
                ProofState::Ambiguous,
                vec![
                    ProofReason::AmbiguousTarget,
                    ProofReason::analyzer_evidence("cha_open").unwrap(),
                ],
                vec![EvidenceRef::try_new("bifrost.test", "e3").unwrap()],
            )
            .unwrap(),
            vec![witness],
            true,
            5,
            &budget,
        )
        .unwrap();

        assert_eq!(round_trip(&finding, &budget), finding);
    }

    /// A stored identity that its own evidence does not mint is a load error.
    ///
    /// The identity is what a diff joins on, so a finding admitted under an
    /// identity nothing derives would classify against the wrong base finding
    /// and nothing downstream could tell.
    #[test]
    fn a_finding_whose_stored_identity_is_not_its_own_is_a_load_error() {
        let budget = PolicyBudget::default();
        let loaded = loaded_match_policy();
        let finding =
            finding_with(&loaded, assertion_evidence(), Vec::new(), None, &budget).unwrap();
        let mut document: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&finding).unwrap()).unwrap();
        document["id"] = serde_json::Value::from(
            "0000000000000000000000000000000000000000000000000000000000000000",
        );

        let json = document.to_string();
        let mut deserializer = serde_json::Deserializer::from_str(&json);
        let error = serde::de::DeserializeSeed::deserialize(
            PolicyFindingSeed::new(&budget),
            &mut deserializer,
        )
        .expect_err("a tampered identity must not load");

        assert!(
            error.to_string().contains("identity its evidence mints"),
            "{error}"
        );
    }

    /// A finding that carries a value nothing attaches until after evaluation
    /// is not a finding an evaluation unit published.
    #[test]
    fn a_finding_carrying_a_post_evaluation_attachment_is_a_load_error() {
        let budget = PolicyBudget::default();
        let loaded = loaded_match_policy();
        let finding =
            finding_with(&loaded, assertion_evidence(), Vec::new(), None, &budget).unwrap();
        let mut document: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&finding).unwrap()).unwrap();
        document["diff"] = serde_json::json!({"disposition": "new", "in_base": false});

        let json = document.to_string();
        let mut deserializer = serde_json::Deserializer::from_str(&json);
        let error = serde::de::DeserializeSeed::deserialize(
            PolicyFindingSeed::new(&budget),
            &mut deserializer,
        )
        .expect_err("a post-evaluation attachment must not load");

        assert!(error.to_string().contains("`diff`"), "{error}");
    }

    #[test]
    fn locations_require_paired_byte_and_display_ranges() {
        let artifact = PolicySourceLocation::artifact(path());
        assert!(artifact.is_artifact_only());
        assert_eq!(artifact.path(), "src/app.rs");
        assert_eq!(
            PolicySourceLocation::try_new(path(), Some(PolicyByteSpan::new(0, 1).unwrap()), None,)
                .unwrap_err(),
            PolicyLocationError::SpanRegionMismatch
        );
        assert!(PolicyByteSpan::new(2, 1).is_err());
        assert!(PolicyDisplayRegion::new(0, 1, 1, 1).is_err());
        assert!(PolicyDisplayRegion::new(2, 4, 2, 3).is_err());
        assert_eq!(
            serde_json::to_value(location()).unwrap(),
            json!({
                "path": "src/app.rs",
                "byte_span": { "start": 4, "end": 9 },
                "region": {
                    "start_line": 2,
                    "start_column": 3,
                    "end_line": 2,
                    "end_column": 8,
                }
            })
        );
    }

    #[test]
    fn match_evidence_rejects_anchor_terminal_mismatches_and_unbounded_provenance() {
        let anchor = MatchFindingAnchor::strong(
            MatchResultDomain::CallSite,
            path(),
            None,
            Some(SourceSliceHash::from_bytes([4; 32])),
            0,
        )
        .unwrap();
        assert_eq!(
            MatchFindingEvidence::try_new(
                MatchResultDomain::Declaration,
                anchor.clone(),
                call_terminal(),
                Vec::new(),
                false,
            )
            .unwrap_err(),
            ReportValueError::AnchorDomainMismatch
        );
        assert_eq!(
            MatchFindingEvidence::try_new(
                MatchResultDomain::CallSite,
                anchor.clone(),
                PolicyQueryResultRef::Declaration {
                    kind: "function".to_string(),
                    fq_name: "crate::callee".to_string(),
                    location: location(),
                    identity: None,
                },
                Vec::new(),
                false,
            )
            .unwrap_err(),
            ReportValueError::TerminalDomainMismatch
        );
        let other_location = PolicySourceLocation::span(
            WorkspaceRelativePath::new("src/other.rs").unwrap(),
            PolicyByteSpan::new(4, 9).unwrap(),
            PolicyDisplayRegion::new(2, 3, 2, 8).unwrap(),
        );
        assert_eq!(
            MatchFindingEvidence::try_new(
                MatchResultDomain::CallSite,
                anchor.clone(),
                call_terminal_at(other_location),
                Vec::new(),
                false,
            )
            .unwrap_err(),
            ReportValueError::TerminalAnchorPathMismatch
        );
        assert_eq!(
            MatchFindingEvidence::try_new(
                MatchResultDomain::CallSite,
                anchor.clone(),
                PolicyQueryResultRef::ReceiverAnalysis {
                    location: location(),
                    analysis_kind: "receiver_targets".to_string(),
                    outcome: "unknown".to_string(),
                    capture: None,
                },
                Vec::new(),
                false,
            )
            .unwrap_err(),
            ReportValueError::UnsupportedTerminalResult
        );

        let seed = PolicyQueryResultRef::file(path());
        let provenance = PolicyQueryProvenance::try_new(Vec::new(), seed, Vec::new()).unwrap();
        assert!(
            MatchFindingEvidence::try_new(
                MatchResultDomain::CallSite,
                anchor,
                call_terminal(),
                vec![provenance; MAX_QUERY_PROVENANCE + 1],
                true,
            )
            .is_err()
        );
    }

    #[test]
    fn finding_primary_must_equal_the_typed_terminal_location() {
        let loaded = loaded_match_policy();
        let anchor = MatchFindingAnchor::strong(
            MatchResultDomain::CallSite,
            path(),
            None,
            Some(SourceSliceHash::from_bytes([4; 32])),
            0,
        )
        .unwrap();
        let terminal_location = PolicySourceLocation::span(
            path(),
            PolicyByteSpan::new(10, 15).unwrap(),
            PolicyDisplayRegion::new(3, 1, 3, 6).unwrap(),
        );
        let evidence = PolicyFindingEvidence::Match {
            evidence: MatchFindingEvidence::try_new(
                MatchResultDomain::CallSite,
                anchor,
                call_terminal_at(terminal_location),
                Vec::new(),
                false,
            )
            .unwrap(),
        };

        assert_eq!(
            finding_with(
                &loaded,
                evidence,
                Vec::new(),
                None,
                &PolicyBudget::default(),
            )
            .unwrap_err(),
            PolicyFindingError::PrimaryTerminalLocationMismatch
        );
    }

    #[test]
    fn weak_match_anchor_remains_partial_evidence_not_a_stable_fingerprint() {
        let anchor = MatchFindingAnchor::weak(
            MatchResultDomain::CallSite,
            path(),
            OpaqueFindingKey::try_new("query", "run-key").unwrap(),
        );
        let evidence = MatchFindingEvidence::try_new(
            MatchResultDomain::CallSite,
            anchor,
            call_terminal(),
            Vec::new(),
            false,
        )
        .unwrap();
        assert_eq!(
            evidence.anchor().stability(),
            super::super::finding_identity::FindingIdentityStability::Weak
        );
        let completeness =
            FindingCompleteness::partial(vec![FindingIncompleteReason::StableAnchorWeak]).unwrap();
        assert!(!completeness.is_complete());
    }

    #[test]
    fn query_result_refs_enforce_domain_locations_and_identity_paths() {
        let artifact = PolicySourceLocation::artifact(path());
        let artifact_structural = PolicyQueryResultRef::StructuralMatch {
            kind: "call".to_string(),
            location: artifact,
            identity: None,
        };
        assert_eq!(
            artifact_structural.validate().unwrap_err(),
            ReportValueError::ResultLocationMustHaveSpan
        );

        let cross_file_identity = StableSemanticIdentity::analyzer_declaration_id(
            "rust",
            WorkspaceRelativePath::new("src/target.rs").unwrap(),
            format!("decl:v1:{}", "1".repeat(64)),
        )
        .unwrap();
        let structural = PolicyQueryResultRef::StructuralMatch {
            kind: "call".to_string(),
            location: location(),
            identity: Some(cross_file_identity.clone()),
        };
        assert_eq!(
            structural.validate().unwrap_err(),
            ReportValueError::StableIdentityPathMismatch
        );

        // A reference target may legitimately live in another file; it is not
        // the identity of the span-bearing reference site itself.
        let reference = PolicyQueryResultRef::ReferenceSite {
            location: location(),
            target_fq_name: "crate::Target::run".to_string(),
            target_identity: Some(cross_file_identity),
            usage_kind: Some("call".to_string()),
            reference_facets: UnitRowReferenceFacets::default(),
            proof: PolicyQueryProof::Resolved,
        };
        assert!(reference.validate().is_ok());
    }

    /// Build one run at the given completion with no findings.
    fn run_at(completion: PolicyRunCompletion) -> PolicyRun {
        let loaded = loaded_match_policy();
        PolicyRun::try_new(
            loaded.definition().metadata.id.clone(),
            loaded.semantic_hash(),
            PolicyAnalysisType::Match,
            completion,
            Vec::new(),
            Vec::new(),
            false,
            PolicyWorkReport::default(),
            &PolicyBudget::default(),
        )
        .unwrap()
    }

    fn obligation() -> PolicyObligation {
        PolicyObligation::try_new(
            "by-site-winners",
            PolicyObligationKind::AbsenceRequiresExhaustiveCoverage,
            "by-site",
            None,
            Vec::new(),
            false,
            vec![PolicyIncompleteReason::PipelineRowBudget],
        )
        .unwrap()
    }

    /// Issue #2435: a run that lists a blocked verdict cannot also claim a
    /// reliable one. This is what keeps a false green unrepresentable in the
    /// report model rather than only in the evaluator that fills it.
    #[test]
    fn obligations_require_an_inconclusive_run() {
        let budget = PolicyBudget::default();
        for completion in [
            PolicyRunCompletion::Complete,
            PolicyRunCompletion::ProvenBySummary,
            PolicyRunCompletion::proven_subset(vec![
                CodeQueryDiagnosticCode::SemanticBudgetExhausted,
            ])
            .unwrap(),
            PolicyRunCompletion::failed(vec![PolicyFailureReason::InternalInvariant]).unwrap(),
            PolicyRunCompletion::Unsupported {
                capability: PolicyCapability::TaintEvaluation,
            },
        ] {
            let mut run = run_at(completion.clone());
            assert_eq!(
                run.set_obligations(&[obligation()], false, 0, &budget)
                    .unwrap_err(),
                PolicyRunError::ObligationsRequireInconclusiveRun,
                "completion {completion:?} must refuse an unmet obligation"
            );
            // Truncation alone is the same claim with the list elided.
            assert_eq!(
                run.set_obligations(&[], true, 1, &budget).unwrap_err(),
                PolicyRunError::ObligationsRequireInconclusiveRun,
            );
            assert!(
                run.obligations().is_empty(),
                "a refused set changes nothing"
            );
            assert!(!run.obligations_truncated());
        }

        let mut run = run_at(
            PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::PipelineRowBudget])
                .unwrap(),
        );
        run.set_obligations(&[obligation()], false, 0, &budget)
            .unwrap();
        assert_eq!(run.obligations().len(), 1);
        assert_eq!(
            run.validate_against_budget(&budget),
            Ok(()),
            "a validated run re-validates"
        );
    }

    /// The schema-5 run shape: the three obligation fields are always present,
    /// so a reader distinguishes "nothing was blocked" from "this producer
    /// does not report obligations".
    #[test]
    fn every_run_publishes_the_obligation_fields() {
        let clean = serde_json::to_value(run_at(PolicyRunCompletion::Complete)).unwrap();
        assert_eq!(clean["obligations"], json!([]));
        assert_eq!(clean["obligations_truncated"], json!(false));
        assert_eq!(clean["omitted_obligations_lower_bound"], json!(0));

        let mut run = run_at(
            PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::PipelineRowBudget])
                .unwrap(),
        );
        run.set_obligations(&[obligation()], false, 0, &PolicyBudget::default())
            .unwrap();
        let blocked = serde_json::to_value(&run).unwrap();
        assert_eq!(
            blocked["obligations"],
            json!([{
                "assertion": "by-site-winners",
                "kind": "absence_requires_exhaustive_coverage",
                "group": "by-site",
                "group_key": null,
                "reasons": ["pipeline_row_budget"],
            }])
        );
    }

    /// The partition an analysis-backed obligation is about is report data, not
    /// prose: a reader joins the blocked verdict to the solve that left it open
    /// without parsing a diagnostic message. A query-scope obligation publishes
    /// no partition at all, so an absent list reads as "the row set was short",
    /// not as "this producer does not report partitions".
    #[test]
    fn an_obligation_publishes_the_analysis_partitions_that_blocked_it() {
        let mut run = run_at(
            PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::PartialDiscovery])
                .unwrap(),
        );
        let blocked = PolicyObligation::try_new(
            "no-tainted-sink",
            PolicyObligationKind::AbsenceRequiresExhaustiveCoverage,
            "by-sink",
            None,
            vec![
                PolicyCoveragePartition::new("taint_finding", "sink-b"),
                PolicyCoveragePartition::new("flow_endpoint", "plan-a"),
            ],
            true,
            vec![PolicyIncompleteReason::PartialDiscovery],
        )
        .unwrap();
        run.set_obligations(&[blocked], false, 0, &PolicyBudget::default())
            .unwrap();
        assert_eq!(
            serde_json::to_value(&run).unwrap()["obligations"],
            json!([{
                "assertion": "no-tainted-sink",
                "kind": "absence_requires_exhaustive_coverage",
                "group": "by-sink",
                "group_key": null,
                "partitions": [
                    { "family": "flow_endpoint", "root": "plan-a" },
                    { "family": "taint_finding", "root": "sink-b" },
                ],
                "partitions_truncated": true,
                "reasons": ["partial_discovery"],
            }]),
            "partitions are canonical and the truncation flag travels with them"
        );

        let mut unpartitioned = run_at(
            PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::PipelineRowBudget])
                .unwrap(),
        );
        unpartitioned
            .set_obligations(&[obligation()], false, 0, &PolicyBudget::default())
            .unwrap();
        let value = serde_json::to_value(&unpartitioned).unwrap();
        assert!(value["obligations"][0].get("partitions").is_none());
        assert!(
            value["obligations"][0]
                .get("partitions_truncated")
                .is_none()
        );
    }

    #[test]
    fn cvss_variants_must_join_the_finding_anchor_and_scenario_domain() {
        let loaded = loaded_match_policy();
        let evidence = match_evidence();
        let empty_hash = super::super::future_evidence::empty_source_scenario_set_hash();
        let wrong_identity = unscored_cvss(
            VulnerabilityIdentity::from_bytes([9; 32]),
            Vec::new(),
            empty_hash,
            false,
        );
        assert!(matches!(
            finding_with(
                &loaded,
                evidence.clone(),
                Vec::new(),
                Some(wrong_identity),
                &PolicyBudget::default(),
            ),
            Err(PolicyFindingError::CvssVulnerabilityIdentityMismatch)
        ));

        let PolicyFindingEvidence::Match {
            evidence: match_evidence,
        } = &evidence
        else {
            unreachable!()
        };
        let vulnerability = VulnerabilityIdentity::from_bytes(
            super::super::finding_identity::match_vulnerability_digest(match_evidence.anchor()),
        );
        let scenario =
            super::super::finding_identity::SourceScenarioId::try_new("taint", "s1").unwrap();
        let nonempty_hash =
            SourceScenarioSetHash::try_from_scenarios(vec![scenario.clone()]).unwrap();
        let wrong_scenario = unscored_cvss(vulnerability, vec![scenario], nonempty_hash, false);
        assert!(matches!(
            finding_with(
                &loaded,
                evidence,
                Vec::new(),
                Some(wrong_scenario),
                &PolicyBudget::default(),
            ),
            Err(PolicyFindingError::CvssSourceScenarioJoinMismatch)
        ));
    }

    #[test]
    fn complete_run_cannot_claim_truncated_diagnostics() {
        let loaded = loaded_match_policy();
        assert_eq!(
            PolicyRun::try_new(
                loaded.definition().metadata.id.clone(),
                loaded.semantic_hash(),
                PolicyAnalysisType::Match,
                PolicyRunCompletion::Complete,
                Vec::new(),
                Vec::new(),
                true,
                PolicyWorkReport::default(),
                &PolicyBudget::default(),
            )
            .unwrap_err(),
            PolicyRunError::CompletionDoesNotReflectDiagnostics
        );
    }

    #[test]
    #[hardwon("#2356: duplicate diagnostics must be folded before the representative-family cap")]
    fn bounded_diagnostic_insertion_deduplicates_before_applying_the_cap() {
        let diagnostic = |message: &str| {
            PolicyDiagnostic::try_new(
                PolicyDiagnosticCode::EvaluationFailure,
                PolicyDiagnosticSeverity::Warning,
                PolicyDiagnosticImpact::RunIncomplete,
                message,
                None,
                Vec::new(),
                crate::RelatedLocationOmissions::Known(0),
            )
            .unwrap()
        };
        let mut retained = PolicyDiagnostics::new();
        assert!(!insert_policy_diagnostic_bounded(
            &mut retained,
            diagnostic("same cause"),
            1,
        ));
        assert!(!insert_policy_diagnostic_bounded(
            &mut retained,
            diagnostic("same cause"),
            1,
        ));
        assert_eq!(retained.len(), 1);

        // Past the cap the list is no longer verbatim. It used to keep
        // whichever message sorted first and drop the rest without trace; it
        // now folds to one entry per reason family carrying the count of the
        // diagnostics that family covers (#2356). Neither cause is lost.
        retained.clear();
        assert!(!insert_policy_diagnostic_bounded(
            &mut retained,
            diagnostic("z cause"),
            1,
        ));
        assert!(insert_policy_diagnostic_bounded(
            &mut retained,
            diagnostic("a cause"),
            1,
        ));
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].family(), "evaluation_failure");
        assert_eq!(retained[0].message(), "evaluation_failure");
        assert_eq!(retained[0].family_count(), 2);
    }

    #[test]
    #[hardwon("#10984: diagnostic family folding must preserve omission knowledge")]
    fn folded_diagnostics_preserve_only_proven_empty_related_knowledge() {
        let related = |path: &str| {
            RelatedPolicyLocation::try_new(
                PolicyLocationRelationship::Evidence,
                PolicySourceLocation::artifact(WorkspaceRelativePath::new(path).unwrap()),
                Vec::new(),
            )
            .unwrap()
        };
        let diagnostic = |message: &str,
                          related: Vec<RelatedPolicyLocation>,
                          omissions: RelatedLocationOmissions| {
            PolicyDiagnostic::try_new(
                PolicyDiagnosticCode::EvaluationFailure,
                PolicyDiagnosticSeverity::Warning,
                PolicyDiagnosticImpact::RunIncomplete,
                message,
                None,
                related,
                omissions,
            )
            .unwrap()
        };

        let duplicate = related("src/shared.rs");
        let mut exact: PolicyDiagnostics = vec![
            diagnostic(
                "first",
                vec![duplicate.clone()],
                RelatedLocationOmissions::Known(0),
            ),
            diagnostic(
                "second",
                vec![duplicate],
                RelatedLocationOmissions::Known(0),
            ),
        ]
        .into();
        assert!(normalize_policy_diagnostics_bounded(&mut exact, 1));
        assert_eq!(exact.len(), 1);
        assert!(exact[0].related().is_empty());
        assert_eq!(exact[0].family_count(), 2);
        assert_eq!(
            exact[0].omitted_related_locations_lower_bound(),
            RelatedLocationOmissions::Unknown
        );

        let mut unknown: PolicyDiagnostics = vec![
            diagnostic(
                "first",
                vec![related("src/first.rs")],
                RelatedLocationOmissions::Known(0),
            ),
            diagnostic(
                "second",
                vec![related("src/second.rs")],
                RelatedLocationOmissions::Unknown,
            ),
        ]
        .into();
        assert!(normalize_policy_diagnostics_bounded(&mut unknown, 1));
        assert_eq!(
            unknown[0].omitted_related_locations_lower_bound(),
            RelatedLocationOmissions::Unknown
        );

        let mut lower_bounds: PolicyDiagnostics = vec![
            diagnostic("first", Vec::new(), RelatedLocationOmissions::Known(3)),
            diagnostic("second", Vec::new(), RelatedLocationOmissions::Known(4)),
        ]
        .into();
        assert!(normalize_policy_diagnostics_bounded(&mut lower_bounds, 1));
        assert_eq!(
            lower_bounds[0].omitted_related_locations_lower_bound(),
            RelatedLocationOmissions::Unknown
        );

        let mut empty: PolicyDiagnostics = vec![
            diagnostic("first", Vec::new(), RelatedLocationOmissions::Known(0)),
            diagnostic("second", Vec::new(), RelatedLocationOmissions::Known(0)),
        ]
        .into();
        assert!(normalize_policy_diagnostics_bounded(&mut empty, 1));
        assert_eq!(
            empty[0].omitted_related_locations_lower_bound(),
            RelatedLocationOmissions::Known(0)
        );
        assert!(empty[0].related().is_empty());

        let mut already_aggregated: PolicyDiagnostics = vec![
            diagnostic(
                "aggregated",
                vec![related("src/representative.rs")],
                RelatedLocationOmissions::Known(0),
            )
            .with_family_count(2),
            diagnostic(
                "another representative",
                vec![related("src/another.rs")],
                RelatedLocationOmissions::Known(0),
            ),
        ]
        .into();
        assert!(normalize_policy_diagnostics_bounded(
            &mut already_aggregated,
            1
        ));
        assert_eq!(
            already_aggregated[0].omitted_related_locations_lower_bound(),
            RelatedLocationOmissions::Unknown
        );
        assert!(already_aggregated[0].related().is_empty());
        // Later aggregate retention may fold diagnostics after exact refusal
        // metadata was attached. Losing locations must also lose exact counts.
        for already_folded in [false, true] {
            let counts = CallBindingRefusalOmissions {
                bound_trimmed: 1,
                unrepresentable_path: 2,
                has_non_utf8_refusal: true,
            };
            let mut first = diagnostic(
                "first refusal",
                Vec::new(),
                RelatedLocationOmissions::Known(0),
            )
            .with_refusal_subjects(
                None,
                vec![related("src/first.rs")],
                counts,
                "call-binding refusal: CalleeUnresolved",
            );
            if already_folded {
                first = first.with_family_count(2);
            }
            let second = diagnostic(
                "second refusal",
                Vec::new(),
                RelatedLocationOmissions::Known(0),
            )
            .with_refusal_subjects(
                None,
                vec![related("src/second.rs")],
                counts,
                "call-binding refusal: CalleeUnresolved",
            );
            let mut refusals: PolicyDiagnostics = vec![first, second].into();
            let mut baseline = refusals.clone();
            for entry in &mut baseline.entries {
                entry.refusal_omissions = None;
            }
            assert!(normalize_policy_diagnostics_bounded(&mut refusals, 1));
            assert!(normalize_policy_diagnostics_bounded(&mut baseline, 1));
            assert_eq!(
                refusals, baseline,
                "the existing cap decision and folded public fields stay unchanged"
            );
            assert_eq!(
                refusals[0].omitted_related_locations_lower_bound(),
                RelatedLocationOmissions::Unknown
            );
            assert!(refusals[0].refusal_omissions().is_none());
            assert!(
                serde_json::to_value(&refusals[0])
                    .unwrap()
                    .get("refusal_omissions")
                    .is_none()
            );
        }
        // A proven zero remains exact. Keep the ORed native-name flag even
        // when a generic member of the same family had no refusal metadata.
        for (left, right) in [
            (Some(false), Some(true)),
            (Some(true), Some(false)),
            (None, Some(true)),
            (Some(true), None),
        ] {
            let make = |message, flag| {
                let diagnostic =
                    diagnostic(message, Vec::new(), RelatedLocationOmissions::Known(0));
                match flag {
                    Some(has_non_utf8_refusal) => diagnostic.with_refusal_subjects(
                        None,
                        Vec::new(),
                        CallBindingRefusalOmissions {
                            has_non_utf8_refusal,
                            ..Default::default()
                        },
                        "call-binding refusal: CalleeUnresolved",
                    ),
                    None => diagnostic,
                }
            };
            let mut refusals: PolicyDiagnostics =
                vec![make("first", left), make("second", right)].into();
            assert!(normalize_policy_diagnostics_bounded(&mut refusals, 1));
            assert_eq!(
                refusals[0].omitted_related_locations_lower_bound(),
                RelatedLocationOmissions::Known(0)
            );
            let counts = refusals[0].refusal_omissions().unwrap();
            assert_eq!(counts.bound_trimmed, 0);
            assert_eq!(counts.unrepresentable_path, 0);
            assert!(counts.has_non_utf8_refusal);
        }
    }

    #[test]
    fn an_assertion_finding_reads_back_as_the_finding_that_was_written() {
        let budget = PolicyBudget::default();
        let loaded = loaded_match_policy();
        let finding =
            finding_with(&loaded, assertion_evidence(), Vec::new(), None, &budget).unwrap();

        assert_eq!(round_trip(&finding, &budget), finding);
    }

    #[test]
    fn a_match_finding_reads_back_as_the_finding_that_was_written() {
        let budget = PolicyBudget::default();
        let loaded = loaded_match_policy();
        let finding = finding_with(&loaded, match_evidence(), Vec::new(), None, &budget).unwrap();

        assert_eq!(round_trip(&finding, &budget), finding);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11267: source omission metadata disappeared from policy JSON and renderers"
    )]
    fn related_omissions_round_trip_and_leave_ids_fingerprints_and_baselines_unchanged() {
        use brokk_bifrost_core::omission::OmissionCount;
        let budget = PolicyBudget::default();
        let loaded = loaded_match_policy();
        let original = finding_with(&loaded, match_evidence(), Vec::new(), None, &budget).unwrap();
        let report = |finding: PolicyFinding| {
            let run = PolicyRun::try_new(
                loaded.definition().metadata.id.clone(),
                loaded.semantic_hash(),
                PolicyAnalysisType::Match,
                PolicyRunCompletion::Complete,
                vec![finding],
                Vec::new(),
                false,
                PolicyWorkReport::default(),
                &budget,
            )
            .unwrap();
            crate::PolicyReportDocument::try_new(
                vec![crate::PolicyRuleDescriptor::from_loaded(&loaded)],
                vec![run],
                Vec::new(),
                false,
                0,
                None,
            )
            .unwrap()
        };
        let baseline = |report: &crate::PolicyReportDocument| {
            crate::PolicyBaselineDocument::from_completed_report(
                report,
                "reviewed",
                None,
                "2026-11-10".parse().unwrap(),
            )
            .unwrap()
            .0
            .to_canonical_json()
        };
        let sarif = |report: &crate::PolicyReportDocument| {
            let mut bytes = Vec::new();
            crate::write_policy_sarif(
                report,
                &crate::SarifToolIdentity::default(),
                &mut bytes,
                usize::MAX,
            )
            .unwrap();
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
        };
        let original_report = report(original.clone());
        let original_sarif = sarif(&original_report);
        for count in [OmissionCount::exact(2), OmissionCount::lower_bound(1)] {
            let mut changed = original.clone();
            changed.related_omissions = count;
            changed.completeness = FindingCompleteness::partial(vec![
                FindingIncompleteReason::RelatedLocationsTruncated,
            ])
            .unwrap();
            assert_eq!(changed.id(), original.id());
            assert_eq!(round_trip(&changed, &budget), changed);
            let json = serde_json::to_value(&changed).unwrap();
            assert_eq!(json["related_truncated"], true);
            assert_eq!(json["omitted_related_locations_lower_bound"], count.count());
            assert_eq!(
                json["omitted_related_locations_exactness"],
                serde_json::to_value(count.exactness()).unwrap()
            );
            let changed_report = report(changed);
            assert_eq!(baseline(&changed_report), baseline(&original_report));
            let changed_sarif = sarif(&changed_report);
            assert_eq!(
                changed_sarif["runs"][0]["results"][0]["partialFingerprints"],
                original_sarif["runs"][0]["results"][0]["partialFingerprints"]
            );
            assert_eq!(
                changed_sarif["runs"][0]["results"][0]["properties"]["bifrost.omittedRelatedLocationsExactness"],
                serde_json::to_value(count.exactness()).unwrap()
            );
            let mut bytes = Vec::new();
            crate::write_policy_human(
                &changed_report,
                &crate::HumanRenderOptions::new(
                    crate::HumanRenderDetail::Verbose,
                    Default::default(),
                ),
                &mut bytes,
                usize::MAX,
            )
            .unwrap();
            let text = String::from_utf8(bytes).unwrap();
            let expected = match count.exactness() {
                brokk_bifrost_core::omission::OmissionExactness::Exact => {
                    "related locations truncated: 2 omitted"
                }
                brokk_bifrost_core::omission::OmissionExactness::LowerBound => {
                    "related locations truncated: at least 1 omitted"
                }
            };
            assert!(text.contains(expected), "{text}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11266: moved evidence must preserve finding identity and old report replay"
    )]
    fn evaluation_location_replays_without_changing_identity() {
        let budget = PolicyBudget::default();
        let loaded = loaded_match_policy();
        let finding = finding_with(&loaded, match_evidence(), Vec::new(), None, &budget).unwrap();
        let bytes = serde_json::to_string(&finding).unwrap();
        assert!(!bytes.contains("evaluation_location"));
        assert_eq!(round_trip(&finding, &budget), finding);
        let same = finding
            .clone()
            .with_evaluation_location(Some(finding.primary().clone()));
        assert_eq!(serde_json::to_string(&same).unwrap(), bytes);
        let evaluation = PolicySourceLocation::span(
            path(),
            PolicyByteSpan::new(0, 10).unwrap(),
            PolicyDisplayRegion::new(1, 1, 2, 9).unwrap(),
        );
        let moved = finding
            .clone()
            .with_evaluation_location(Some(evaluation.clone()));
        assert_eq!(moved.id(), finding.id());
        assert_eq!(round_trip(&moved, &budget), moved);
        assert_eq!(moved.evaluation_location(), Some(&evaluation));
    }

    #[test]
    fn optional_model_attribution_replays_without_changing_finding_identity() {
        let budget = PolicyBudget::default();
        let loaded = loaded_match_policy();
        let exact = finding_with(&loaded, match_evidence(), Vec::new(), None, &budget).unwrap();
        let exact_bytes = serde_json::to_string(&exact).unwrap();
        assert!(!exact_bytes.contains("model_attribution"));
        let contributor = ModelAttributionContributor {
            role: ModelAttributionRole::Summary,
            pack_digest: "a".repeat(64),
            record_id: "summary-1".into(),
            built_from: "0.4.23".into(),
            resolved: "0.4.25".into(),
            direction: "older_artifact".into(),
            mismatch_kinds: vec!["version_nearby".into()],
            selection_rule_id: "cargo-compatible-nearest".into(),
            selection_rule_version: 1,
        };
        let attributed = exact
            .clone()
            .with_model_attribution(
                Some(ModelAttribution::from_full(vec![contributor], 4)),
                &budget,
            )
            .unwrap();
        assert_eq!(exact.id(), attributed.id());
        assert_eq!(exact.completeness(), attributed.completeness());
        assert_eq!(serde_json::to_string(&exact).unwrap(), exact_bytes);
        assert_eq!(round_trip(&attributed, &budget), attributed);
        assert!(
            serde_json::to_string(&attributed)
                .unwrap()
                .contains("model_attribution")
        );
    }

    #[test]
    fn one_contributor_key_cannot_have_two_selection_reasons() {
        let first = ModelAttributionContributor {
            role: ModelAttributionRole::Declaration,
            pack_digest: "a".repeat(64),
            record_id: "decl-1".into(),
            built_from: "0.8.1".into(),
            resolved: "0.8.2".into(),
            direction: "older_artifact".into(),
            mismatch_kinds: vec!["version_nearby".into()],
            selection_rule_id: "cargo-compatible-nearest".into(),
            selection_rule_version: 1,
        };
        let mut conflicting = first.clone();
        conflicting.mismatch_kinds.push("format_converted".into());
        conflicting.mismatch_kinds.sort();
        let attribution = ModelAttribution::from_full(vec![first, conflicting], 16);
        assert_eq!(
            attribution.validate(),
            Err("one approximate contributor key has conflicting selection reasons")
        );
    }

    #[test]
    fn approximation_attribution_requires_a_registered_mismatch_kind() {
        let attribution = ModelAttribution::from_full(
            vec![ModelAttributionContributor {
                role: ModelAttributionRole::Declaration,
                pack_digest: "a".repeat(64),
                record_id: "decl-1".into(),
                built_from: "0.8.1".into(),
                resolved: "0.8.2".into(),
                direction: "older_artifact".into(),
                mismatch_kinds: Vec::new(),
                selection_rule_id: "cargo-compatible-nearest".into(),
                selection_rule_version: 1,
            }],
            16,
        );
        assert_eq!(
            attribution.validate(),
            Err("model-attribution mismatch kinds cannot be empty")
        );
        let mut same_version = attribution.contributors[0].clone();
        same_version.resolved = same_version.built_from.clone();
        same_version.direction = "same_version".into();
        assert!(
            ModelAttribution::from_full(vec![same_version], 16)
                .validate()
                .is_ok()
        );
    }

    mod identity_contract_tests;
    mod wire_and_byte_admission_tests;

    #[test]
    fn a_finding_that_exceeds_the_readers_budget_is_a_load_error() {
        let writer = PolicyBudget::default();
        let loaded = loaded_match_policy();
        let finding = PolicyFinding::try_new(
            loaded.definition().metadata.id.clone(),
            loaded.semantic_hash(),
            FindingSeverity::Warning,
            "finding".to_string(),
            FindingClassification::Unclassified,
            FindingCertainty::Definite,
            FindingCompleteness::Complete,
            location(),
            vec![
                RelatedPolicyLocation::try_new(
                    PolicyLocationRelationship::Subject,
                    location(),
                    Vec::new(),
                )
                .unwrap(),
            ],
            false,
            0,
            assertion_evidence(),
            false,
            0,
            None,
            None,
            ProofMetadata::try_new(
                ProofState::Proven,
                vec![ProofReason::DirectStructuralMatch],
                Vec::new(),
            )
            .unwrap(),
            Vec::new(),
            false,
            0,
            &writer,
        )
        .unwrap();

        let reader = PolicyBudget::builder()
            .with_max_related_locations_per_finding(0)
            .expect("zero related locations is a valid budget")
            .build()
            .expect("a lowered per-finding cap is a valid budget");
        let json = serde_json::to_string(&finding).unwrap();
        let mut deserializer = serde_json::Deserializer::from_str(&json);
        serde::de::DeserializeSeed::deserialize(PolicyFindingSeed::new(&reader), &mut deserializer)
            .expect_err("a finding wider than the reader's budget must not load");
    }

    #[test]
    fn completion_is_typed_sorted_and_never_empty_when_non_complete() {
        assert_eq!(
            PolicyRunCompletion::inconclusive(vec![
                PolicyIncompleteReason::PipelineRowBudget,
                PolicyIncompleteReason::Cancelled,
                PolicyIncompleteReason::PipelineRowBudget,
            ])
            .unwrap(),
            PolicyRunCompletion::inconclusive(vec![
                PolicyIncompleteReason::Cancelled,
                PolicyIncompleteReason::PipelineRowBudget
            ])
            .expect("canonical reasons")
        );
        assert!(PolicyRunCompletion::inconclusive(Vec::new()).is_err());
        assert!(FindingCompleteness::partial(Vec::new()).is_err());
        assert_eq!(
            serde_json::to_value(PolicyRunCompletion::Complete).unwrap(),
            json!({ "type": "complete" })
        );
        let unavailable = UnavailablePolicyCapability {
            label: "python-declaration-models".to_owned(),
            reason: "the active semantic snapshot has no complete Python declaration surface"
                .to_owned(),
        };
        let implicit = PolicyRunCompletion::NotRun {
            unavailable_capabilities: vec![unavailable.clone()],
            selected_by: PolicySelectionProvenance::PackCategoryOrDefault,
        };
        assert!(implicit.is_reliable());
        assert!(!implicit.is_exhaustive());
        assert!(implicit.permits_clean_negative());
        let implicit_json = serde_json::to_value(&implicit).unwrap();
        assert_eq!(implicit_json["selected_by"], "pack_category_or_default");
        assert_eq!(
            serde_json::from_value::<PolicyRunCompletion>(implicit_json).unwrap(),
            implicit
        );
        let explicit = PolicyRunCompletion::NotRun {
            unavailable_capabilities: vec![unavailable],
            selected_by: PolicySelectionProvenance::ExplicitPolicyId,
        };
        assert!(!explicit.is_reliable());
        assert!(!explicit.permits_clean_negative());
        assert!(completion_allows_diagnostic_impact(
            &PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::PipelineRowBudget])
                .unwrap(),
            PolicyDiagnosticImpact::DeclaredNonExhaustive,
        ));
    }

    #[test]
    fn witness_truncation_is_explicit_and_bounded() {
        let witness_id = WitnessId::try_new("query", "path-1").unwrap();
        let step = WitnessStep::try_new(
            WitnessStepKind::Call,
            Some(location()),
            "resolved call",
            vec![EvidenceRef::try_new("query", "edge-1").unwrap()],
        )
        .unwrap();
        assert!(BoundedWitness::try_new(witness_id.clone(), vec![step.clone()], true, 0).is_err());
        let witness = BoundedWitness::try_new(witness_id, vec![step], true, 2).unwrap();
        assert!(witness.truncated());
        assert_eq!(witness.omitted_steps_lower_bound(), 2);
        assert_eq!(
            witness.retained_bytes(),
            u64::try_from(witness.retained_size()).unwrap()
        );
    }

    #[test]
    fn work_metrics_are_namespaced_sorted_and_unique() {
        let metrics = vec![
            PolicyWorkMetric::try_new("typestate.states", PolicyWorkUnit::Count, 2).unwrap(),
            PolicyWorkMetric::try_new("policy.evaluation_steps", PolicyWorkUnit::Count, 4).unwrap(),
            PolicyWorkMetric::try_new("taint.propagation_states", PolicyWorkUnit::Count, 3)
                .unwrap(),
        ];
        let work = PolicyWorkReport::try_new(1, 2, 3, 4, 5, 6, 7, 8, metrics).unwrap();
        assert_eq!(work.metrics()[0].name(), "policy.evaluation_steps");
        assert_eq!(work.metrics()[0].unit(), PolicyWorkUnit::Count);
        assert!(PolicyWorkMetric::try_new("scanned_files", PolicyWorkUnit::Count, 1).is_err());
        let duplicate =
            PolicyWorkMetric::try_new("policy.evaluation_steps", PolicyWorkUnit::Rows, 4).unwrap();
        assert!(
            PolicyWorkReport::try_new(
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                vec![work.metrics()[0].clone(), duplicate],
            )
            .is_err()
        );
    }

    #[test]
    fn provenance_vectors_and_bytes_are_hard_bounded_and_tightly_retained() {
        assert!(matches!(
            PolicyQueryProvenance::try_new(
                vec![0; MAX_QUERY_BRANCH_DEPTH + 1],
                PolicyQueryResultRef::file(path()),
                Vec::new(),
            ),
            Err(ReportValueError::TooManyItems {
                field: "query_provenance_branch",
                ..
            })
        ));

        let step = PolicyQueryProvenanceStep::try_new(
            "query.step",
            PolicyQueryResultRef::file(path()),
            None,
        )
        .unwrap();
        assert!(matches!(
            PolicyQueryProvenance::try_new(
                Vec::new(),
                PolicyQueryResultRef::file(path()),
                vec![step; MAX_QUERY_PROVENANCE_STEPS + 1],
            ),
            Err(ReportValueError::TooManyItems {
                field: "query_provenance_steps",
                ..
            })
        ));

        let mut branch = Vec::with_capacity(4_096);
        branch.push(0);
        let compact =
            PolicyQueryProvenance::try_new(branch, PolicyQueryResultRef::file(path()), Vec::new())
                .unwrap();
        assert_eq!(compact.branch.capacity(), compact.branch.len());

        let large_trace = PolicyQueryProvenance::try_new(
            Vec::new(),
            PolicyQueryResultRef::ReferenceSite {
                location: location(),
                target_fq_name: "x".repeat(MAX_REPORT_PROSE_BYTES),
                target_identity: None,
                usage_kind: None,
                reference_facets: UnitRowReferenceFacets::default(),
                proof: PolicyQueryProof::NameBased,
            },
            Vec::new(),
        )
        .unwrap();
        let anchor = MatchFindingAnchor::strong(
            MatchResultDomain::CallSite,
            path(),
            None,
            Some(SourceSliceHash::from_bytes([9; 32])),
            0,
        )
        .unwrap();
        assert!(matches!(
            MatchFindingEvidence::try_new(
                MatchResultDomain::CallSite,
                anchor,
                call_terminal(),
                vec![large_trace; MAX_QUERY_PROVENANCE],
                false,
            ),
            Err(ReportValueError::TooManyBytes {
                field: "match_evidence",
                ..
            })
        ));
    }

    #[test]
    fn witness_step_evidence_refs_obey_lowered_finding_budget() {
        let loaded = loaded_match_policy();
        let step = WitnessStep::try_new(
            WitnessStepKind::Call,
            Some(location()),
            "call",
            vec![EvidenceRef::try_new("query", "edge").unwrap()],
        )
        .unwrap();
        let witness = BoundedWitness::try_new(
            WitnessId::try_new("query", "witness").unwrap(),
            vec![step],
            false,
            0,
        )
        .unwrap();
        let zero_refs = PolicyBudget::builder()
            .with_max_evidence_refs_per_finding(0)
            .unwrap()
            .build()
            .unwrap();
        assert!(matches!(
            finding_with(
                &loaded,
                match_evidence(),
                vec![witness.clone()],
                None,
                &zero_refs,
            ),
            Err(PolicyFindingError::Value(ReportValueError::TooManyItems {
                field: "finding_evidence_refs",
                ..
            }))
        ));

        let finding = finding_with(
            &loaded,
            match_evidence(),
            vec![witness],
            None,
            &PolicyBudget::default(),
        )
        .unwrap();
        let zero_steps = PolicyBudget::builder()
            .with_max_witness_steps(0)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(
            PolicyRun::try_new(
                loaded.definition().metadata.id.clone(),
                loaded.semantic_hash(),
                PolicyAnalysisType::Match,
                PolicyRunCompletion::Complete,
                vec![finding.clone()],
                Vec::new(),
                false,
                PolicyWorkReport::default(),
                &zero_steps,
            )
            .unwrap_err(),
            PolicyRunError::FindingBudgetViolation
        );

        let run = PolicyRun::try_new(
            loaded.definition().metadata.id.clone(),
            loaded.semantic_hash(),
            PolicyAnalysisType::Match,
            PolicyRunCompletion::Complete,
            vec![finding],
            Vec::new(),
            false,
            PolicyWorkReport::default(),
            &PolicyBudget::default(),
        )
        .unwrap();
        assert_eq!(
            run.validate_against_budget(&zero_steps).unwrap_err(),
            PolicyRunError::FindingBudgetViolation
        );
    }

    #[test]
    fn obligation_truncation_flag_and_omitted_count_must_agree() {
        let budget = PolicyBudget::default();
        let mut run = run_at(
            PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::PipelineRowBudget])
                .unwrap(),
        );
        assert_eq!(
            run.set_obligations(&[obligation()], true, 0, &budget)
                .unwrap_err(),
            PolicyRunError::InconsistentObligationTruncation
        );
        assert_eq!(
            run.set_obligations(&[obligation()], false, 3, &budget)
                .unwrap_err(),
            PolicyRunError::InconsistentObligationTruncation
        );
        run.set_obligations(&[obligation()], true, 3, &budget)
            .unwrap();
        assert!(run.obligations_truncated());
        assert_eq!(run.omitted_obligations_lower_bound(), 3);
    }

    #[test]
    fn a_run_retains_at_most_the_budgeted_number_of_obligations() {
        let budget = PolicyBudget::builder()
            .with_max_obligations_per_run(1)
            .unwrap()
            .build()
            .unwrap();
        let mut run = run_at(
            PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::PipelineRowBudget])
                .unwrap(),
        );
        assert_eq!(
            run.set_obligations(&[obligation(), obligation()], false, 0, &budget)
                .unwrap_err(),
            PolicyRunError::TooManyObligations { max: 1 }
        );
        run.set_obligations(&[obligation()], true, 1, &budget)
            .unwrap();
        assert_eq!(run.obligations().len(), 1);
    }

    #[test]
    fn obligation_values_are_validated_and_the_group_key_is_bounded() {
        assert_eq!(
            PolicyObligation::try_new(
                "by-site-winners",
                PolicyObligationKind::VerdictRequiresWitnessedRows,
                "by-site",
                None,
                Vec::new(),
                false,
                Vec::new(),
            )
            .unwrap_err(),
            ReportValueError::EmptyCollection {
                field: "obligation_reasons"
            }
        );
        assert!(
            PolicyObligation::try_new(
                "Not An Identifier",
                PolicyObligationKind::VerdictRequiresWitnessedRows,
                "by-site",
                None,
                Vec::new(),
                false,
                vec![PolicyIncompleteReason::Cancelled],
            )
            .is_err()
        );

        let key = "é".repeat(MAX_OBLIGATION_GROUP_KEY_BYTES);
        let projected = PolicyObligation::try_new(
            "by-site-winners",
            PolicyObligationKind::VerdictRequiresWitnessedRows,
            "by-site",
            Some(&key),
            Vec::new(),
            false,
            vec![
                PolicyIncompleteReason::Cancelled,
                PolicyIncompleteReason::Cancelled,
            ],
        )
        .unwrap();
        let bounded = projected.group_key().unwrap();
        assert!(bounded.len() <= MAX_OBLIGATION_GROUP_KEY_BYTES);
        assert!(
            key.starts_with(bounded),
            "the key is a prefix, never re-encoded"
        );
        assert_eq!(
            projected.reasons(),
            [PolicyIncompleteReason::Cancelled],
            "reasons are canonical"
        );
    }

    #[test]
    fn obligation_kinds_serialize_as_stable_snake_case() {
        for (kind, expected) in [
            (
                PolicyObligationKind::AbsenceRequiresExhaustiveCoverage,
                "absence_requires_exhaustive_coverage",
            ),
            (
                PolicyObligationKind::VerdictRequiresWitnessedRows,
                "verdict_requires_witnessed_rows",
            ),
        ] {
            assert_eq!(serde_json::to_value(kind).unwrap(), json!(expected));
            assert_eq!(kind.as_str(), expected);
        }
    }

    #[test]
    fn adapter_revalidation_enforces_nested_cvss_record_budget() {
        let loaded = loaded_match_policy();
        let evidence = match_evidence();
        let PolicyFindingEvidence::Match {
            evidence: match_evidence,
        } = &evidence
        else {
            unreachable!()
        };
        let vulnerability = VulnerabilityIdentity::from_bytes(
            super::super::finding_identity::match_vulnerability_digest(match_evidence.anchor()),
        );
        let cvss = unscored_cvss(
            vulnerability,
            Vec::new(),
            super::super::future_evidence::empty_source_scenario_set_hash(),
            true,
        );
        let finding = finding_with(
            &loaded,
            evidence,
            Vec::new(),
            Some(cvss),
            &PolicyBudget::default(),
        )
        .unwrap();
        let run = PolicyRun::try_new(
            loaded.definition().metadata.id.clone(),
            loaded.semantic_hash(),
            PolicyAnalysisType::Match,
            PolicyRunCompletion::Complete,
            vec![finding],
            Vec::new(),
            false,
            PolicyWorkReport::default(),
            &PolicyBudget::default(),
        )
        .unwrap();
        let no_cvss_records = PolicyBudget::builder()
            .with_max_cvss_evidence_records_per_finding(0)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(
            run.validate_against_budget(&no_cvss_records).unwrap_err(),
            PolicyRunError::FindingBudgetViolation
        );
    }

    #[test]
    fn policy_run_constructor_enforces_retained_cap_after_refresh() {
        let loaded = loaded_match_policy();
        let construct = |budget: &PolicyBudget| {
            PolicyRun::try_new(
                loaded.definition().metadata.id.clone(),
                loaded.semantic_hash(),
                PolicyAnalysisType::Match,
                PolicyRunCompletion::Complete,
                Vec::new(),
                Vec::new(),
                false,
                PolicyWorkReport::default(),
                budget,
            )
        };
        let baseline = construct(&PolicyBudget::default()).expect("baseline run");
        let retained_bytes = baseline.retained_size();
        assert_eq!(
            baseline.work().retained_report_bytes(),
            u64::try_from(retained_bytes).unwrap()
        );

        let exact = PolicyBudget::builder()
            .with_max_retained_report_bytes(retained_bytes)
            .unwrap()
            .build()
            .unwrap();
        assert!(construct(&exact).is_ok());

        let too_tight = retained_bytes - 1;
        let budget = PolicyBudget::builder()
            .with_max_retained_report_bytes(too_tight)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(
            construct(&budget).unwrap_err(),
            PolicyRunError::RetainedReportBytesExceeded { max: too_tight }
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "db13bb5ed3ae: incomplete-reason labels must match serialized tags for stable explanation identities"
    )]
    fn incomplete_reason_labels_agree_with_their_serde_tags() {
        use PolicyIncompleteReason as R;
        let reasons = [
            R::Cancelled,
            R::DeadlineExceeded,
            R::QueryResultLimit,
            R::BatchFindingLimit,
            R::ScannedFileBudget,
            R::SourceByteBudget,
            R::FactNodeBudget,
            R::PipelineRowBudget,
            R::ImportGraphBudget,
            R::ReferenceCandidateBudget,
            R::NoAnalyzableFiles,
            R::PartialDiscovery,
            R::CapabilityIncomplete,
            R::EndpointDominanceUndecidable,
            R::StableAnchorUnavailable,
            R::ReportRetentionBudget,
            R::CvssVariantBudget,
            R::ProjectionScenarioMembershipBudget,
            R::OrganizationalRiskOverlayBudget,
        ];
        assert_eq!(
            serde_json::to_value(reasons).expect("reasons are string tags"),
            serde_json::Value::from_iter(reasons.iter().map(|reason| reason.label())),
            "a label diverged from its serde tag"
        );
    }
    mod finding_report_contract_tests {
        include!("finding_report_contract_tests.rs");
    }
    mod diagnostic_cause_contract_tests;
    mod run_contract_tests;
}

#[cfg(test)]
#[path = "finding_ancestry_byte_contract_tests.rs"]
mod finding_ancestry_byte_contract_tests;

#[cfg(test)]
#[path = "finding_closure_budget_tests.rs"]
mod finding_closure_budget_tests;

/// Bound and escape diagnostic prose without dropping the structured error collection.
pub(crate) fn safe_report_text(value: String) -> String {
    const MAX_BYTES: usize = 4_096;
    let mut escaped = String::with_capacity(value.len().min(MAX_BYTES));
    for character in value.chars() {
        let unsafe_character = character.is_control()
            || matches!(
                character,
                '\u{061c}'
                    | '\u{200e}'
                    | '\u{200f}'
                    | '\u{0080}'..='\u{009f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}'
            );
        let fragment = if unsafe_character {
            format!("\\u{{{:X}}}", u32::from(character))
        } else {
            character.to_string()
        };
        if escaped.len().saturating_add(fragment.len()) > MAX_BYTES {
            break;
        }
        escaped.push_str(&fragment);
    }
    if escaped.is_empty() {
        "policy operation failed".to_string()
    } else {
        escaped
    }
}
