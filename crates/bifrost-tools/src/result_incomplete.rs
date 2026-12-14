//! Shared completion evidence for product tool results.
use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerQueryScope, QueryReadIncomplete};
use schemars::JsonSchema;
use serde::Serialize;

/// Retry declaration reads once after preparing Rust outside their read scope.
pub(crate) fn retry_rust_placement<T>(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    wait: Option<&brokk_bifrost_core::CancellationToken>,
    attempt: impl FnMut() -> T,
    on_unready: impl FnOnce(&mut T, String),
) -> T {
    use brokk_bifrost_analysis::analyzer::Language;
    let build = brokk_bifrost_core::CancellationToken::new();
    let wait_token = wait
        .cloned()
        .or_else(brokk_bifrost_analysis::analyzer::i_analyzer::current_query_cancellation)
        .unwrap_or_default();
    brokk_bifrost_analysis::analyzer::i_analyzer::run_with_rust_placement_retry(
        analyzer,
        wait,
        attempt,
        || {
            analyzer.ensure_resolution_for_languages_for_tool(
                &[Language::Rust],
                &build,
                &wait_token,
            )
        },
        |outcome, mut result| {
            on_unready(&mut result, rust_placement_unready_detail(outcome));
            (result, true)
        },
    )
}

fn rust_placement_unready_detail(
    outcome: brokk_bifrost_analysis::analyzer::i_analyzer::RustPlacementRetryUnready<
        brokk_bifrost_analysis::analyzer::store::StoreError,
    >,
) -> String {
    use brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome;
    use brokk_bifrost_analysis::analyzer::i_analyzer::RustPlacementRetryUnready;
    match outcome {
        RustPlacementRetryUnready::InvalidatedAfterEnsure => {
            "Rust declaration placement became unavailable during a concurrent publication"
                .to_owned()
        }
        RustPlacementRetryUnready::Ensure(Ok(ResolutionEnsureOutcome::StillPreparing {
            completed,
            total,
        })) => format!("resolution is still being prepared ({completed}/{total})"),
        RustPlacementRetryUnready::Ensure(Ok(ResolutionEnsureOutcome::NotPrepared {
            missing_count,
        })) => format!("resolution is not prepared for {missing_count} file(s)"),
        RustPlacementRetryUnready::Ensure(Ok(ResolutionEnsureOutcome::Cancelled)) => {
            "resolution preparation was cancelled".to_owned()
        }
        RustPlacementRetryUnready::Ensure(Ok(ResolutionEnsureOutcome::Ready(_))) => {
            unreachable!("ready retries before reporting refusal")
        }
        RustPlacementRetryUnready::Ensure(Err(error)) => {
            format!("resolution preparation failed: {error}")
        }
    }
}

#[cfg(test)]
#[test]
fn invalidated_placement_refusal_has_concurrent_publication_detail() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::RustPlacementRetryUnready;
    assert_eq!(
        rust_placement_unready_detail(RustPlacementRetryUnready::InvalidatedAfterEnsure),
        "Rust declaration placement became unavailable during a concurrent publication"
    );
}

#[derive(Debug)]
pub(crate) enum ResolutionPrepStop {
    TimeBudget,
    Cancelled,
    Unavailable(String),
}

impl std::fmt::Display for ResolutionPrepStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TimeBudget => f.write_str("resolution preparation exceeded its time budget"),
            Self::Cancelled => f.write_str("resolution preparation was cancelled"),
            Self::Unavailable(message) => f.write_str(message),
        }
    }
}

pub(crate) fn ensure_resolution_outcome(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    wait: Option<&brokk_bifrost_core::CancellationToken>,
) -> Result<(), ResolutionPrepStop> {
    use brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome;
    let wait = wait.cloned().unwrap_or_default();
    let stopped = || {
        if wait.is_timed_out() {
            ResolutionPrepStop::TimeBudget
        } else {
            ResolutionPrepStop::Cancelled
        }
    };
    if wait.is_cancelled() {
        return Err(stopped());
    }
    let build = brokk_bifrost_core::CancellationToken::new();
    let outcome = analyzer.ensure_resolution_for_tool(&build, &wait);
    match outcome {
        Ok(ResolutionEnsureOutcome::Ready(_)) => Ok(()),
        Ok(ResolutionEnsureOutcome::Cancelled | ResolutionEnsureOutcome::StillPreparing { .. })
            if wait.is_cancelled() =>
        {
            Err(stopped())
        }
        Ok(ResolutionEnsureOutcome::Cancelled) => Err(ResolutionPrepStop::Cancelled),
        Ok(ResolutionEnsureOutcome::StillPreparing { completed, total }) => {
            Err(ResolutionPrepStop::Unavailable(format!(
                "resolution is still being prepared ({completed}/{total})"
            )))
        }
        Ok(ResolutionEnsureOutcome::NotPrepared { missing_count }) => {
            Err(ResolutionPrepStop::Unavailable(format!(
                "resolution is not prepared for {missing_count} file(s)"
            )))
        }
        Err(error) => Err(ResolutionPrepStop::Unavailable(format!(
            "resolution preparation failed: {error}"
        ))),
    }
}

pub(crate) fn ensure_resolution(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    wait: Option<&brokk_bifrost_core::CancellationToken>,
) -> Result<(), String> {
    ensure_resolution_outcome(analyzer, wait).map_err(|stop| stop.to_string())
}

pub(crate) fn ensure_resolution_allowing_cancellation(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    wait: &brokk_bifrost_core::CancellationToken,
) -> Result<(), String> {
    match ensure_resolution_outcome(analyzer, Some(wait)) {
        Ok(()) | Err(ResolutionPrepStop::Cancelled | ResolutionPrepStop::TimeBudget) => Ok(()),
        Err(ResolutionPrepStop::Unavailable(message)) => Err(message),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ToolResultIncompleteReason {
    Cancelled,
    StructureUnavailable,
    AnalysisFailure,
    SemanticModelsPending,
    SemanticEvidenceIncomplete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ToolResultIncomplete {
    pub reason: ToolResultIncompleteReason,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

pub(crate) fn known_rust_evidence_gap(reason: &str) -> bool {
    matches!(
        reason,
        "rust_placement_gap"
            | "rust_placement_incomplete"
            | "rust_ancestor_anchor_placement_unavailable"
            | "rust_hierarchy_evidence_unavailable"
    )
}

pub fn query_read_incomplete(scope: &AnalyzerQueryScope<'_>) -> Vec<ToolResultIncomplete> {
    scope
        .read_completion()
        .err()
        .map(ToolResultIncomplete::from)
        .into_iter()
        .collect()
}

/// The reason a tool reports for a read gap that its request folded into a
/// result's `SummaryIncompleteReason` (the dispatch tripwire, #15918): one
/// mapping for every search tool whose own incompleteness enum is this one.
impl From<crate::searchtools::summaries::SummaryIncompleteReason> for ToolResultIncompleteReason {
    fn from(reason: crate::searchtools::summaries::SummaryIncompleteReason) -> Self {
        use crate::searchtools::summaries::SummaryIncompleteReason as S;
        match reason {
            S::Cancelled | S::TimeBudget => Self::Cancelled,
            S::StructureUnavailable | S::SourceUnavailable => Self::StructureUnavailable,
            S::SemanticEvidenceGap => Self::SemanticEvidenceIncomplete,
            S::SemanticModelsPending => Self::SemanticModelsPending,
            S::SemanticEvidenceUnavailable
            | S::ArtifactUnavailable
            | S::StoreFailure
            | S::InternalInvariant => Self::AnalysisFailure,
        }
    }
}

impl From<crate::searchtools::summaries::SummaryIncompleteReason> for ToolResultIncomplete {
    fn from(reason: crate::searchtools::summaries::SummaryIncompleteReason) -> Self {
        Self {
            reason: reason.into(),
            detail: Some(crate::searchtools::summaries::read_incomplete_notice(Some(
                reason,
            ))),
        }
    }
}

impl From<QueryReadIncomplete> for ToolResultIncomplete {
    fn from(reason: QueryReadIncomplete) -> Self {
        use ToolResultIncompleteReason as R;
        let (reason, detail) = match reason.base_cause() {
            QueryReadIncomplete::Attributed(_) => {
                unreachable!("base cause has no provenance layer")
            }
            QueryReadIncomplete::ProofStopped { stop, .. } => (
                if stop.cause() == Some(brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause::Cancelled) {
                    R::Cancelled
                } else if stop.cause() == Some(brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause::Provider)
                    && known_rust_evidence_gap(stop.reason()) {
                    R::SemanticEvidenceIncomplete
                } else if stop.cause().is_some() {
                    R::AnalysisFailure
                } else {
                    R::SemanticEvidenceIncomplete
                },
                Some(stop.reason().into()),
            ),
            QueryReadIncomplete::ProviderNotPrepared => (
                R::AnalysisFailure,
                Some("external provider is not prepared".into()),
            ),
            QueryReadIncomplete::SemanticModelsPending => (
                R::SemanticModelsPending,
                Some("semantic models selected but not published".into()),
            ),
            QueryReadIncomplete::Cancelled => (R::Cancelled, None),
            QueryReadIncomplete::BudgetRefusal => (R::AnalysisFailure, Some("execution budget refused".into())),
            QueryReadIncomplete::InternalInvariant(detail) => (
                R::AnalysisFailure,
                Some(format!("internal invariant: {detail}")),
            ),
            QueryReadIncomplete::StructureUnavailable(file) => (
                R::StructureUnavailable,
                Some(format!(
                    "indexed syntax was unavailable for {}",
                    brokk_bifrost_core::path_utils::rel_path_string(file)
                )),
            ),
            QueryReadIncomplete::SemanticEvidenceGap(detail) => {
                (R::SemanticEvidenceIncomplete, Some(detail.to_string()))
            }
            QueryReadIncomplete::RouteEvidenceGap(gap) => {
                (R::SemanticEvidenceIncomplete, Some(gap.render()))
            }
            QueryReadIncomplete::SemanticEvidenceUnavailable(detail) => {
                (R::AnalysisFailure, Some(detail.to_string()))
            }
            QueryReadIncomplete::ArtifactUnavailable(detail) => {
                (R::AnalysisFailure, Some(detail.to_string()))
            }
            QueryReadIncomplete::StoreFailure(error) => (
                R::AnalysisFailure,
                Some(format!("indexed reads failed: {error}")),
            ),
            QueryReadIncomplete::GapOrigin(origin) => (
                if reason.execution_cause().is_none() {
                    R::SemanticEvidenceIncomplete
                } else {
                    R::AnalysisFailure
                },
                Some(format!("stored resolution gap: {origin:?}")),
            ),
        };
        Self { reason, detail }
    }
}

impl std::fmt::Display for ToolResultIncomplete {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let reason = match self.reason {
            ToolResultIncompleteReason::Cancelled => "cancelled",
            ToolResultIncompleteReason::StructureUnavailable => "structure unavailable",
            ToolResultIncompleteReason::AnalysisFailure => "analysis failed",
            ToolResultIncompleteReason::SemanticModelsPending => "semantic models pending",
            ToolResultIncompleteReason::SemanticEvidenceIncomplete => {
                "semantic evidence incomplete"
            }
        };
        formatter.write_str(reason)?;
        if let Some(detail) = &self.detail {
            write!(formatter, ": {detail}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#13024: missing producer causes must retain an internal-bug diagnostic")]
    fn internal_invariant_uses_existing_analysis_failure_wire_shape() {
        let result = ToolResultIncomplete::from(QueryReadIncomplete::InternalInvariant(
            "route_read: failed producer recorded no typed cause",
        ));
        assert_eq!(
            serde_json::to_value(result).unwrap(),
            serde_json::json!({
                "reason": "analysis_failure",
                "detail": "internal invariant: route_read: failed producer recorded no typed cause"
            })
        );
    }

    #[test]
    #[hardwon("#11145: cancelled proof stops surfaced as analysis failures")]
    fn cancelled_proof_stop_uses_public_cancelled_reason() {
        let result = ToolResultIncomplete::from(QueryReadIncomplete::ProofStopped {
            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Cancelled(
                "cancelled",
            ),
            scope: QueryReadIncomplete::GLOBAL_STOP,
        });
        assert_eq!(result.reason, ToolResultIncompleteReason::Cancelled);
    }

    #[test]
    #[hardwon("#11173: expected Rust placement gaps surfaced as analysis failures")]
    fn rust_evidence_gaps_do_not_hide_real_provider_failures() {
        for (reason, expected) in [
            (
                brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustPlacementGap,
                ToolResultIncompleteReason::SemanticEvidenceIncomplete,
            ),
            (
                brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustPlacementIncomplete,
                ToolResultIncompleteReason::SemanticEvidenceIncomplete,
            ),
            (
                brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustAncestorAnchorPlacementUnavailable,
                ToolResultIncompleteReason::SemanticEvidenceIncomplete,
            ),
            (
                brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustHierarchyEvidenceUnavailable,
                ToolResultIncompleteReason::SemanticEvidenceIncomplete,
            ),
            (
                brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AnalyzerUnavailable,
                ToolResultIncompleteReason::AnalysisFailure,
            ),
        ] {
            let internal = QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(reason),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            };
            assert!(internal.is_execution_dependent());
            let result = ToolResultIncomplete::from(internal);
            assert_eq!(result.reason, expected, "{reason:?}");
        }
    }
}
