//! Stable policy evaluation and canonical match-evidence report types.
//!
//! This module deliberately contains no query-to-finding conversion.  The
//! evaluator must combine a loaded policy, detailed analyzer evidence, and a
//! budget before constructing these diagnostic/report values.

#[cfg(test)]
use crate::finding_identity::PolicyFindingIdExt;
#[cfg(test)]
use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonAncestryBasis;
#[cfg(test)]
use std::mem::size_of;

#[cfg(test)]
use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
#[cfg(test)]
use brokk_bifrost_rql_api::query::{CapabilityEvaluation, UnsupportedReason};
#[cfg(test)]
use brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode;
#[cfg(test)]
use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowReferenceFacets;

#[cfg(test)]
use super::budget::PolicyBudget;
#[cfg(test)]
use super::classification::{ClassificationProvenance, FindingClassification};
#[cfg(test)]
use super::definition::{FindingSeverity, PolicyAnalysisType, PolicyId, UnknownVerdict};
#[cfg(test)]
use super::finding_identity::{
    AnalysisSubjectRef, EvidenceRef, MatchFindingAnchor, MatchResultDomain, PolicyFindingId,
    StableSemanticIdentity, WitnessId,
};
#[cfg(test)]
use super::future_evidence::{FlowFindingEvidence, TaintFindingEvidence};
#[cfg(test)]
use super::resolved::ResolvedEndpointIdentity;
#[cfg(test)]
use super::retained::{RetainedSize, retained_extra};

pub(crate) const MAX_REPORT_PROSE_BYTES: usize =
    brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES;
#[cfg(test)]
use brokk_bifrost_policy_api::MAX_TYPED_REASONS;
#[cfg(test)]
use brokk_bifrost_policy_api::{DIAGNOSTIC_EXECUTION_CAUSES, MAX_REPORT_IDENTIFIER_BYTES};

#[cfg(test)]
#[path = "finding/identifier_contract_tests.rs"]
mod identifier_contract_tests;

#[cfg(test)]
use brokk_bifrost_policy_api::MAX_CAPABILITIES;
#[cfg(test)]
use brokk_bifrost_policy_api::MAX_EFFECT_DERIVATIONS;
#[cfg(test)]
use brokk_bifrost_policy_api::MAX_EVIDENCE_BYTES;
#[cfg(test)]
use brokk_bifrost_policy_api::MAX_EVIDENCE_REFS;
#[cfg(test)]
use brokk_bifrost_policy_api::MAX_OBLIGATION_GROUP_KEY_BYTES;
#[cfg(test)]
use brokk_bifrost_policy_api::MAX_WORK_METRICS;
#[cfg(test)]
use brokk_bifrost_policy_api::{
    MAX_QUERY_BRANCH_DEPTH, MAX_QUERY_PROVENANCE, MAX_QUERY_PROVENANCE_STEPS,
};

pub use brokk_bifrost_policy_api::{
    InconclusiveScope, PolicyCapability, PolicyRunCompletion, PolicySelectionProvenance,
    UnavailablePolicyCapability,
};

#[cfg(test)]
mod query_domain_completion_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::Language;
    use brokk_bifrost_rql_api::query::CapabilityId;
    use brokk_bifrost_rql_api::query::EvaluationEvidence;
    use brokk_bifrost_rql_api::query::IncompleteReason;
    use brokk_bifrost_rql_api::query::InvalidReason;
    use brokk_bifrost_rql_api::query::ProviderId;
    use brokk_bifrost_rql_api::query::QueryDomain;
    use brokk_bifrost_rql_api::query::Version;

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

pub use brokk_bifrost_policy_api::{
    CertaintyReason, CompletionReasonError, FindingCertainty, FindingCompleteness,
    FindingIncompleteReason, PolicyFailureReason, PolicyIncompleteReason,
};

pub use brokk_bifrost_policy_api::{
    PolicyByteSpan, PolicyDisplayRegion, PolicyLocationError, PolicySourceLocation,
};

pub use brokk_bifrost_policy_api::{MatchFindingEvidence, PolicyFindingEvidence};

pub use brokk_bifrost_policy_api::{AssertionFindingEvidence, EffectDerivationEvidence};

pub use brokk_bifrost_policy_api::{
    PolicyDependencyMitigation, PolicyExportLocalDefinition, PolicyQueryProof,
    PolicyQueryProvenance, PolicyQueryProvenanceStep, PolicyQueryResultRef,
};

pub use brokk_bifrost_policy_api::{
    AuthoredArmClosureEvidence, ProofMetadata, ProofReason, ProofState,
};

pub use brokk_bifrost_policy_api::{PolicyLocationRelationship, RelatedPolicyLocation};

pub(crate) use brokk_bifrost_policy_api::admitted_pattern_provenance_is_valid;
pub use brokk_bifrost_policy_api::{
    BoundedWitness, StoreDimensionEvidence, WitnessStep, WitnessStepKind, WitnessStepProvenance,
};

pub use brokk_bifrost_policy_api::RelatedLocationOmissions;

#[cfg(test)]
use brokk_bifrost_policy_api::compare_policy_diagnostics;
pub use brokk_bifrost_policy_api::{
    CallBindingRefusalOmissions, OtherPolicyCodeQueryDiagnostic, PolicyCodeQueryDiagnostic,
    PolicyDiagnostic, PolicyDiagnosticCause, PolicyDiagnosticCauses, PolicyDiagnosticCode,
    PolicyDiagnosticExecutionCause, PolicyDiagnosticImpact, PolicyInternalErrorCause,
    PolicySelectorGapSummary, TypestatePartialScope,
};
pub(crate) use brokk_bifrost_policy_api::{
    PolicyDiagnostics, bounded_report_prose, insert_policy_diagnostic_bounded,
    normalize_policy_diagnostics_bounded,
};

pub use brokk_bifrost_policy_api::PolicyDiagnosticSeverity;

pub use brokk_bifrost_policy_api::PolicyWorkReport;

pub use brokk_bifrost_policy_api::{DiscardedSelectorGap, DiscardedSourceInventory};

pub use brokk_bifrost_policy_api::{
    PolicyWorkMetric, PolicyWorkUnit, is_physical_source_work_metric,
};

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
            let suffix = match (dimension, category) {
                (Dimension::SourceBytes, "cumulative") => {
                    brokk_bifrost_policy_api::SEMANTIC_CUMULATIVE_SOURCE_BYTES.to_owned()
                }
                (Dimension::SourceBytes, "root_work_peak") => {
                    brokk_bifrost_policy_api::SEMANTIC_ROOT_WORK_PEAK_SOURCE_BYTES.to_owned()
                }
                _ => format!("semantic_{category}_{}", dimension.label()),
            };
            let name = format!("{prefix}.{suffix}");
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

pub use brokk_bifrost_policy_api::{FindingDiffDisposition, PolicyFindingDiff};

pub use brokk_bifrost_policy_api::{
    ModelAttribution, ModelAttributionContributor, ModelAttributionRole,
};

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

pub use brokk_bifrost_policy_api::{PolicyFinding, PolicyFindingSeed};

pub use brokk_bifrost_policy_api::PolicyFindingError;

pub use brokk_bifrost_policy_api::{
    PolicyCoveragePartition, PolicyObligation, PolicyObligationKind,
};

pub use brokk_bifrost_policy_api::{
    PolicyRunScope, PolicyRunScopeFallbackOrigin, PolicyRunScopeKind,
};

pub use brokk_bifrost_policy_api::{
    FindingLocationBound, FurtherFindingsAbsent, MAX_FINDING_LOCATION_SITES, PolicySubjectVerdict,
    SubjectEnumeration, SubjectSelectorEnumeration, SubjectVerdict, SubjectVerdictOmissions,
};

pub use brokk_bifrost_policy_api::PolicySubjectVerdicts;
pub(crate) use brokk_bifrost_policy_api::finding_record_counts;

pub use brokk_bifrost_policy_api::PolicyRun;

pub use brokk_bifrost_policy_api::PolicyRunError;

pub(crate) use brokk_bifrost_policy_api::completion_allows_diagnostic;
#[cfg(test)]
use brokk_bifrost_policy_api::completion_allows_diagnostic_impact;

pub use brokk_bifrost_policy_api::ReportValueError;

/// Keep an explanation within the report prose cap without losing its diagnostic.
pub(crate) use brokk_bifrost_policy_api::tighten_vec;

pub(crate) use brokk_bifrost_policy_api::tighten_string;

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

/// Read one finding back under the budget its caps are stated in.
///
/// `PolicyFinding::try_new` enforces the per-finding related-location, witness
/// and byte caps from a `PolicyBudget`, so reading a finding back needs one
/// too; a seed is how serde carries a value into a deserialization. The budget
/// is the reader's, not the writer's, which is the point: a finding stored
/// under a larger budget than this run allows is refused rather than admitted
/// because someone else once allowed it.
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
        let string_capacities = summary.endpoint().len()
            + summary
                .codes()
                .iter()
                .map(|(code, _)| code.capacity())
                .sum::<usize>()
            + summary
                .sites()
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
        let finding = finding_with(&loaded, match_evidence(), Vec::new(), None, &budget).unwrap();
        let mut related = Vec::new();
        for i in 0..3 {
            let refs = (0..150)
                .map(|j| {
                    EvidenceRef::try_new("query", format!("{}-{i}-{j}", "a".repeat(100))).unwrap()
                })
                .collect();
            related.push(
                RelatedPolicyLocation::try_new(
                    PolicyLocationRelationship::CallTarget,
                    location(),
                    refs,
                )
                .unwrap(),
            );
        }
        let id = finding.id();
        let ordinary = PolicyFinding::try_new(
            finding.policy_id().clone(),
            finding.policy_hash(),
            finding.severity(),
            finding.message().to_owned(),
            finding.classification().clone(),
            finding.certainty().clone(),
            finding.completeness().clone(),
            finding.primary().clone(),
            related.clone(),
            false,
            0,
            finding.evidence().clone(),
            false,
            0,
            finding.cvss().cloned(),
            finding.organizational_risk().cloned(),
            finding.proof().clone(),
            finding.witnesses().to_vec(),
            false,
            0,
            &budget,
        );
        assert!(ordinary.unwrap_err().is_budget_limit_exceeded());
        let (shed, detail_omitted) = PolicyFinding::try_new_shedding_detail(
            finding.policy_id().clone(),
            finding.policy_hash(),
            finding.severity(),
            finding.message().to_owned(),
            finding.classification().clone(),
            finding.certainty().clone(),
            finding.completeness().clone(),
            finding.primary().clone(),
            related,
            false,
            0,
            finding.evidence().clone(),
            false,
            0,
            finding.cvss().cloned(),
            finding.organizational_risk().cloned(),
            finding.proof().clone(),
            finding.witnesses().to_vec(),
            false,
            0,
            &budget,
        )
        .unwrap();
        assert!(detail_omitted);
        assert_eq!(shed.id(), id);
        assert!(shed.related().is_empty());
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
                run.work().omitted_findings_lower_bound(),
                semantic + retention
            );
            assert_eq!(run.work().semantic_omitted_findings_lower_bound(), semantic);
            assert_eq!(
                run.work().retention_omitted_findings_lower_bound(),
                retention
            );
            assert_eq!(
                run.diagnostic_causes()
                    .iter()
                    .find(|c| c.code() == "report_retention_budget")
                    .map(|c| c.execution_cause()),
                expected
            );
            assert!(
                run.diagnostic_causes()
                    .iter()
                    .any(|c| c.code() == "evaluation_failure"
                        && c.execution_cause() == PolicyDiagnosticExecutionCause::Known(None))
            );
            run.work_mut().set_retention(0, semantic + retention + 2, 0);
            assert_eq!(
                run.work().semantic_omitted_findings_lower_bound(),
                semantic + 2
            );
            assert_eq!(
                run.work().retention_omitted_findings_lower_bound(),
                retention
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12105: report retention dropped identities before exhausting optional detail"
    )]
    fn retention_detail_preserves_identity_and_drop_is_certified() {
        let budget = PolicyBudget::default();
        let loaded = loaded_match_policy();
        let original_finding =
            finding_with(&loaded, match_evidence(), Vec::new(), None, &budget).unwrap();
        let finding = PolicyFinding::try_new(
            original_finding.policy_id().clone(),
            original_finding.policy_hash(),
            original_finding.severity(),
            original_finding.message().to_owned(),
            original_finding.classification().clone(),
            original_finding.certainty().clone(),
            original_finding.completeness().clone(),
            original_finding.primary().clone(),
            vec![
                RelatedPolicyLocation::try_new(
                    PolicyLocationRelationship::CallTarget,
                    location(),
                    Vec::new(),
                )
                .unwrap(),
            ],
            false,
            0,
            original_finding.evidence().clone(),
            false,
            0,
            original_finding.cvss().cloned(),
            original_finding.organizational_risk().cloned(),
            original_finding.proof().clone(),
            original_finding.witnesses().to_vec(),
            false,
            0,
            &budget,
        )
        .unwrap();
        let original = serde_json::to_value(&finding).unwrap();
        let mut run = PolicyRun::try_new(
            None,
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
        assert_eq!(run.findings().len(), 1);
        let trimmed = serde_json::to_value(&run.findings()[0]).unwrap();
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
        assert_eq!(round_trip(&run.findings()[0], &budget), run.findings()[0]);
        assert!(
            run.diagnostic_causes()
                .iter()
                .any(|c| c.execution_cause() == PolicyDiagnosticExecutionCause::DetailRetention)
        );
        assert!(!run.omit_optional_detail(), "minimal form is idempotent");
        run.take_findings();
        run.add_retention_omitted_findings(1);
        assert!(
            run.diagnostic_causes()
                .iter()
                .any(|c| c.execution_cause() == PolicyDiagnosticExecutionCause::FindingRetention)
        );
        assert!(
            !run.diagnostic_causes()
                .iter()
                .any(|c| c.execution_cause() == PolicyDiagnosticExecutionCause::DetailRetention)
        );
        run.replace_diagnostics(Vec::new(), true);
        assert!(
            run.diagnostic_causes()
                .iter()
                .any(|c| c.execution_cause() == PolicyDiagnosticExecutionCause::FindingRetention)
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
            None,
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
            None,
            None,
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
            None,
            None,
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
                None,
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
            baseline.clear_refusal_omissions_for_test();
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
                None,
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
            let changed = PolicyFinding::try_new(
                original.policy_id().clone(),
                original.policy_hash(),
                original.severity(),
                original.message().to_owned(),
                original.classification().clone(),
                original.certainty().clone(),
                FindingCompleteness::partial(vec![
                    FindingIncompleteReason::RelatedLocationsTruncated,
                ])
                .unwrap(),
                original.primary().clone(),
                original.related().to_vec(),
                true,
                count.count(),
                original.evidence().clone(),
                original.evidence_refs_truncated(),
                original.omitted_evidence_refs_lower_bound(),
                original.cvss().cloned(),
                original.organizational_risk().cloned(),
                original.proof().clone(),
                original.witnesses().to_vec(),
                original.witnesses_truncated(),
                original.omitted_witnesses_lower_bound(),
                &budget,
            )
            .unwrap()
            .with_related_locations_omitted(count);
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
        assert_eq!(
            compact.retained_size(),
            size_of::<PolicyQueryProvenance>()
                + std::mem::size_of_val(compact.branch())
                + retained_extra(compact.seed())
        );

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
                None,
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
            None,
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
                None,
                None,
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
                None,
                None,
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
            None,
            None,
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
            None,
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
                None,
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
            R::ExecutionMemoryBudget,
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
            R::StaleWorkspaceMembership,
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
