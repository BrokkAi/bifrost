//! Host-facing policy batch outcome and its out-of-band attribution.

use crate::{
    PolicyExecutionMetadata, PolicyExecutionStage, PolicyIncrementalReview, PolicyReportDocument,
    PolicyReportStatus, PolicyStageTiming, RetainedSize, retained_extra,
};
use brokk_bifrost_analysis::analyzer::ReadKey;
use brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict;
use brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest;
use brokk_bifrost_analysis::analyzer::store::policy_units::PolicyReplayEvidence;
use std::sync::Arc;
use std::time::Duration;

/// Complete canonical report plus the already precedence-resolved CLI status.
pub struct PolicyBatchOutcome {
    cut_hint_digest: Option<[u8; 32]>,
    report: PolicyReportDocument,
    /// Out-of-band wall-clock stage attribution for this run.
    ///
    /// The canonical report stays byte-identical across successful
    /// invocations, so successful runs never carry timings inside the
    /// document (#2611). This side channel always holds the measured stage
    /// timings; a consumer that wants attribution reads it explicitly and a
    /// consumer that hashes, diffs, or baselines the report never sees it.
    stage_attribution: Vec<PolicyStageTiming>,
    taint_findings: Vec<brokk_bifrost_rql_api::structural::results::CodeQueryTaintFinding>,
    taint_analysis_results: Vec<Arc<brokk_bifrost_flow_lib::taint::ProductionTaintAnalysisResult>>,
    taint_output_rows: Vec<brokk_bifrost_rql_api::structural::search::taint_rows::TaintOutputRows>,
    status: PolicyReportStatus,
    max_retained_report_bytes: usize,
    max_serialized_report_bytes: usize,
    /// What this batch reused instead of recomputing, when it was allowed to
    /// reuse anything.
    ///
    /// Out of band exactly as the stage timings are: the canonical report
    /// stays byte-identical whether or not a run reused a unit, so the reuse
    /// telemetry cannot live inside it. The incremental review carries that
    /// telemetry separately.
    incremental: Option<PolicyIncrementalReview>,
    /// Actual execution limits and certified snapshot volume, never rendered.
    replay_evidence: Option<PolicyReplayEvidence>,
    reuse_verdict: ReuseVerdict,
    refusal_origin: Option<(Option<crate::PolicyId>, ReuseVerdict, &'static str)>,
    /// The selection-authority reads this batch consumed, as the evaluation
    /// collector saw them.
    selection_reads: Vec<ReadKey>,
    /// The snapshot this batch published units on: set when the batch flushed
    /// its units, so a later run may name it as a [`WarmBase`] snapshot.
    /// `None` for a batch that published nothing, including a run that
    /// stopped before its units were flushed.
    published_snapshot: Option<StableDigest>,
}

impl PolicyBatchOutcome {
    pub const fn published_snapshot(&self) -> Option<StableDigest> {
        self.published_snapshot
    }

    pub const fn report(&self) -> &PolicyReportDocument {
        &self.report
    }

    /// What this batch reused, per policy, or `None` when it could not reuse
    /// anything: `incremental` off, or a workspace that states no snapshot
    /// identity. A full scan reports its base as `evaluated`, because it has
    /// none to replay.
    pub const fn incremental(&self) -> Option<&PolicyIncrementalReview> {
        self.incremental.as_ref()
    }

    pub fn into_report(self) -> PolicyReportDocument {
        self.report
    }

    /// Wall-clock stage attribution measured for this run, sorted by stage.
    ///
    /// This is the explicit opt-in channel for timings: it is never part of
    /// the canonical report, which stays byte-identical across successful
    /// invocations. On a deadline outcome the report's `execution` block
    /// carries the same stages, because there elapsed time is the reason the
    /// run stopped.
    pub fn stage_attribution(&self) -> &[PolicyStageTiming] {
        &self.stage_attribution
    }

    pub fn record_preparation_timings(
        &mut self,
        selection_elapsed: Duration,
        suppression_preflight_elapsed: Duration,
        snapshot_elapsed: Duration,
    ) {
        for (stage, elapsed) in [
            (PolicyExecutionStage::PolicySelection, selection_elapsed),
            (
                PolicyExecutionStage::SuppressionPreflight,
                suppression_preflight_elapsed,
            ),
            (PolicyExecutionStage::WorkspaceSnapshot, snapshot_elapsed),
        ] {
            if self
                .stage_attribution
                .iter()
                .any(|timing| timing.stage() == stage)
            {
                continue;
            }
            self.stage_attribution
                .push(PolicyStageTiming::from_duration(stage, elapsed));
        }
        self.stage_attribution.sort_by_key(PolicyStageTiming::stage);
        let current = self.report.execution();
        if current.termination().is_none() {
            return;
        }
        let mut stage_timings = current.stage_timings().to_vec();
        let mut preparation_elapsed_ms = 0_u64;
        for (stage, elapsed) in [
            (PolicyExecutionStage::PolicySelection, selection_elapsed),
            (
                PolicyExecutionStage::SuppressionPreflight,
                suppression_preflight_elapsed,
            ),
            (PolicyExecutionStage::WorkspaceSnapshot, snapshot_elapsed),
        ] {
            if stage_timings.iter().any(|timing| timing.stage() == stage) {
                continue;
            }
            let timing = PolicyStageTiming::from_duration(stage, elapsed);
            preparation_elapsed_ms = preparation_elapsed_ms.saturating_add(timing.elapsed_ms());
            stage_timings.push(timing);
        }
        let execution = PolicyExecutionMetadata::try_new(
            current
                .total_elapsed_ms()
                .saturating_add(preparation_elapsed_ms),
            stage_timings,
            current.termination(),
            current.terminal_stage(),
            current.active_policy_id().cloned(),
            current.progress(),
        )
        .expect("preparation stages are unique and preserve validated policy progress");
        let retained_bytes = self
            .report
            .retained_size()
            .saturating_sub(retained_extra(current))
            .saturating_add(retained_extra(&execution));
        assert!(
            retained_bytes <= self.max_retained_report_bytes,
            "reserved execution metadata must fit the policy report budget"
        );
        self.report.replace_execution(execution);
    }

    /// Diagnostic-neutral taint query rows retained by the same propagation
    /// runs that produced the policy report.
    pub fn taint_findings(
        &self,
    ) -> &[brokk_bifrost_rql_api::structural::results::CodeQueryTaintFinding] {
        &self.taint_findings
    }

    /// Immutable production plan/report pairs retained from the propagation
    /// runs that produced this policy outcome.
    pub fn taint_analysis_results(
        &self,
    ) -> &[Arc<brokk_bifrost_flow_lib::taint::ProductionTaintAnalysisResult>] {
        &self.taint_analysis_results
    }

    /// Stable composed taint rows from this run, fresh and reused alike.
    pub fn taint_output_rows(
        &self,
    ) -> &[brokk_bifrost_rql_api::structural::search::taint_rows::TaintOutputRows] {
        &self.taint_output_rows
    }

    pub fn taint_query_results(
        &self,
    ) -> impl ExactSizeIterator<
        Item = brokk_bifrost_rql_api::structural::results::CodeQueryResultValue,
    > + '_ {
        self.taint_findings.iter().cloned().map(|value| {
            brokk_bifrost_rql_api::structural::results::CodeQueryResultValue::TaintFinding {
                value: Box::new(value),
            }
        })
    }

    pub const fn status(&self) -> PolicyReportStatus {
        self.status
    }

    pub const fn exit_status(&self) -> u8 {
        self.status.exit_status()
    }

    pub const fn max_serialized_report_bytes(&self) -> usize {
        self.max_serialized_report_bytes
    }
}

/// Backend construction fields for one fully assembled outcome.
#[doc(hidden)]
pub struct PolicyBatchOutcomeParts {
    pub cut_hint_digest: Option<[u8; 32]>,
    pub report: PolicyReportDocument,
    pub stage_attribution: Vec<PolicyStageTiming>,
    pub taint_findings: Vec<brokk_bifrost_rql_api::structural::results::CodeQueryTaintFinding>,
    pub taint_analysis_results:
        Vec<Arc<brokk_bifrost_flow_lib::taint::ProductionTaintAnalysisResult>>,
    pub taint_output_rows:
        Vec<brokk_bifrost_rql_api::structural::search::taint_rows::TaintOutputRows>,
    pub status: PolicyReportStatus,
    pub max_retained_report_bytes: usize,
    pub max_serialized_report_bytes: usize,
    pub incremental: Option<PolicyIncrementalReview>,
    pub replay_evidence: Option<PolicyReplayEvidence>,
    pub reuse_verdict: ReuseVerdict,
    pub refusal_origin: Option<(Option<crate::PolicyId>, ReuseVerdict, &'static str)>,
    pub selection_reads: Vec<ReadKey>,
    pub published_snapshot: Option<StableDigest>,
}

impl PolicyBatchOutcome {
    #[doc(hidden)]
    pub fn from_parts(parts: PolicyBatchOutcomeParts) -> Self {
        Self {
            cut_hint_digest: parts.cut_hint_digest,
            report: parts.report,
            stage_attribution: parts.stage_attribution,
            taint_findings: parts.taint_findings,
            taint_analysis_results: parts.taint_analysis_results,
            taint_output_rows: parts.taint_output_rows,
            status: parts.status,
            max_retained_report_bytes: parts.max_retained_report_bytes,
            max_serialized_report_bytes: parts.max_serialized_report_bytes,
            incremental: parts.incremental,
            replay_evidence: parts.replay_evidence,
            reuse_verdict: parts.reuse_verdict,
            refusal_origin: parts.refusal_origin,
            selection_reads: parts.selection_reads,
            published_snapshot: parts.published_snapshot,
        }
    }
    #[doc(hidden)]
    pub fn replay_evidence(&self) -> Option<&PolicyReplayEvidence> {
        self.replay_evidence.as_ref()
    }
    #[doc(hidden)]
    pub fn reuse_verdict(&self) -> ReuseVerdict {
        self.reuse_verdict
    }
    #[doc(hidden)]
    pub fn refusal_origin(&self) -> Option<&(Option<crate::PolicyId>, ReuseVerdict, &'static str)> {
        self.refusal_origin.as_ref()
    }
    #[doc(hidden)]
    pub fn selection_reads(&self) -> &[ReadKey] {
        &self.selection_reads
    }
    #[doc(hidden)]
    pub fn cut_hint_digest(&self) -> Option<[u8; 32]> {
        self.cut_hint_digest
    }
}
