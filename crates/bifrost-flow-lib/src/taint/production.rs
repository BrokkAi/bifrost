//! Retained production taint results.
//!
//! A solved taint batch produces an immutable plan/report pair. Both the policy
//! authoring layer (brokk-bifrost-policy) and standalone CodeQuery projection
//! consume that pair, so its shared result type lives in this library
//! rather than in either consumer.

use serde::Serialize;
use std::collections::HashSet;
use std::sync::Arc;

pub use brokk_bifrost_flow_api::taint::production::{
    ProductionTaintPhaseMetrics, TaintProjectionLimits,
};

use crate::taint::{TaintAnalysisPlan, TaintBatchCompatibilityKey, TaintFindingReport};
use crate::value_flow::ValueFlowEventKey;
use brokk_bifrost_analysis::analyzer::semantic::{
    LengthDelimitedDigest, ProcedureHandle, SemanticArtifact, SemanticArtifactKey,
};

/// One immutable production-compiled taint plan and the retained report from
/// its single compatible-batch solve.
///
/// Policy projection and standalone CodeQuery projection both consume this
/// exact plan/report pair. Constructing another plan or invoking propagation is
/// deliberately outside this type's API.
#[derive(Debug)]
pub struct ProductionTaintAnalysisResult {
    plan: Arc<TaintAnalysisPlan>,
    report: Arc<TaintFindingReport>,
    compatibility: TaintBatchCompatibilityKey,
    projection_scope: Box<str>,
    projection_limits: TaintProjectionLimits,
    artifact_keys: Box<[SemanticArtifactKey]>,
    retained_artifact_bytes: usize,
    registration_digest: Box<str>,
    phase_metrics: ProductionTaintPhaseMetrics,
    frontier_sources: Box<[ValueFlowEventKey]>,
}

impl ProductionTaintAnalysisResult {
    pub fn new(
        plan: Arc<TaintAnalysisPlan>,
        report: Arc<TaintFindingReport>,
        compatibility: TaintBatchCompatibilityKey,
        projection_limits: TaintProjectionLimits,
    ) -> Self {
        assert!(
            report.belongs_to(&plan),
            "retained taint plan/report mismatch"
        );
        let mut artifact_keys = HashSet::new();
        let mut artifact_allocations = HashSet::<*const SemanticArtifact>::new();
        let mut retained_artifact_bytes = 0u64;
        plan.for_each_retained_artifact(|artifact| {
            artifact_keys.insert(artifact.key().clone());
            if artifact_allocations.insert(Arc::as_ptr(artifact)) {
                retained_artifact_bytes = retained_artifact_bytes.saturating_add(
                    brokk_bifrost_analysis::analyzer::semantic::semantic_artifact_retained_bytes(
                        artifact,
                    ),
                );
            }
        });
        plan.for_each_retained_artifact_key(|key| {
            artifact_keys.insert(key.clone());
        });
        let mut artifact_keys = artifact_keys.into_iter().collect::<Vec<_>>();
        artifact_keys.sort_unstable();
        let projection_scope = compatibility
            .propagation_semantics()
            .to_string()
            .into_boxed_str();
        Self {
            plan,
            report,
            compatibility,
            projection_scope,
            projection_limits,
            artifact_keys: artifact_keys.into_boxed_slice(),
            retained_artifact_bytes: usize::try_from(retained_artifact_bytes).unwrap_or(usize::MAX),
            registration_digest: "".into(),
            phase_metrics: ProductionTaintPhaseMetrics::default(),
            frontier_sources: Box::default(),
        }
    }

    /// Retain this actual immutable product in the caller's joint census.
    /// Every recorded allocation remains pinned by this result and its fields.
    pub fn retained_heap(
        self: &Arc<Self>,
        heap: &mut brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap,
    ) -> bool {
        use brokk_bifrost_analysis::analyzer::semantic::service::{
            ArtifactRetentionVisitor, RetainedArtifactWalker,
        };
        heap.arc(self, |result, heap| {
            heap.owned_slice(result.projection_scope.as_bytes());
            heap.owned_slice(result.registration_digest.as_bytes());
            heap.owned_slice(result.artifact_keys.as_ref());
            heap.owned_slice(result.frontier_sources.as_ref());
            heap.arc(&result.plan, |plan, heap| plan.retained_heap(heap));
            heap.arc(&result.report, |report, heap| {
                report.retained_inputs_heap(heap)
            });
            let mut census = RetainedArtifactWalker::new(heap);
            for key in &result.artifact_keys {
                census.artifact_key(key);
            }
            for event in &result.frontier_sources {
                census.locator(event.site());
            }
            census.finish();
        });
        !heap.is_refused()
    }

    pub fn plan(&self) -> &Arc<TaintAnalysisPlan> {
        &self.plan
    }

    pub fn report(&self) -> &Arc<TaintFindingReport> {
        &self.report
    }

    pub const fn compatibility(&self) -> &TaintBatchCompatibilityKey {
        &self.compatibility
    }

    pub const fn projection_scope(&self) -> &str {
        &self.projection_scope
    }

    pub const fn projection_limits(&self) -> TaintProjectionLimits {
        self.projection_limits
    }

    pub fn expected_root(&self) -> &ProcedureHandle {
        self.plan.value_flow().root()
    }

    pub fn plan_report_match(&self) -> bool {
        self.report.belongs_to(&self.plan)
    }

    pub fn retained_plan_bytes(&self) -> usize {
        self.plan.retained_bytes()
    }

    pub fn retained_report_bytes(&self) -> usize {
        self.report.retained_bytes()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn finding_count(&self) -> usize {
        self.report.findings().len()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn retained_witnesses(&self) -> usize {
        self.report.retained_witnesses()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn retained_witness_steps(&self) -> usize {
        self.report.retained_witness_steps()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn retained_witness_bytes(&self) -> usize {
        self.report.retained_witness_bytes()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn bound_summary_count(&self) -> usize {
        self.plan.value_flow().external_summaries().entries().len()
    }

    pub fn artifact_keys(&self) -> &[SemanticArtifactKey] {
        &self.artifact_keys
    }

    pub const fn retained_artifact_bytes(&self) -> usize {
        self.retained_artifact_bytes
    }

    pub fn registration_digest(&self) -> &str {
        assert!(
            !self.registration_digest.is_empty(),
            "production taint result must receive its registration digest"
        );
        &self.registration_digest
    }

    pub const fn phase_metrics(&self) -> &ProductionTaintPhaseMetrics {
        &self.phase_metrics
    }

    /// The source events a composed run bound on the frontier, in key order.
    /// The plan holds only a composed run's sinks, so these are the sources
    /// the run observed beside the plan's own; empty for a run whose plan
    /// holds its sources.
    pub fn frontier_sources(&self) -> &[ValueFlowEventKey] {
        &self.frontier_sources
    }

    /// Record the source events the run bound on the frontier. A source may
    /// be bound more than once as the search re-enters a procedure; each
    /// event is kept once.
    pub fn set_frontier_sources(&mut self, sources: impl IntoIterator<Item = ValueFlowEventKey>) {
        let mut sources = sources.into_iter().collect::<Vec<_>>();
        sources.sort();
        sources.dedup();
        self.frontier_sources = sources.into_boxed_slice();
    }

    pub fn set_phase_metrics(&mut self, phase_metrics: ProductionTaintPhaseMetrics) {
        self.phase_metrics = phase_metrics;
    }

    pub fn set_registration_digest<T: Serialize + ?Sized>(
        &mut self,
        findings: &T,
    ) -> Result<(), serde_json::Error> {
        assert!(self.registration_digest.is_empty());
        let mut digest = LengthDelimitedDigest::new(b"bifrost.production_taint_result.v1");
        // The compatibility key already covers the workspace snapshot, the
        // root, the value flow's propagation semantics, and the sanitizers,
        // each length-delimited inside its own domain.
        digest.push(self.compatibility.propagation_semantics().as_bytes());
        digest.push(
            self.compatibility
                .unmodeled_call_behavior()
                .label()
                .as_bytes(),
        );
        digest.push(&self.compatibility.universe().bytes());
        digest.push(
            self.expected_root()
                .artifact()
                .key()
                .fingerprint()
                .as_bytes(),
        );
        self.expected_root()
            .semantics()
            .locator()
            .push_stable_identity(&mut digest);
        for limit in [
            self.projection_limits.max_origins_per_finding,
            self.projection_limits.max_witnesses_per_finding,
            self.projection_limits.max_steps_per_witness,
            self.projection_limits.max_witness_bytes,
        ] {
            digest.push(&digest_length(limit).to_le_bytes());
        }
        // The count keeps a shorter key list followed by the findings from
        // aligning with a longer one.
        digest.push(&digest_length(self.artifact_keys.len()).to_le_bytes());
        for key in &self.artifact_keys {
            digest.push(key.fingerprint().as_bytes());
        }
        let gap_count = self.plan.write_gaps().count();
        if gap_count != 0 {
            // Result registration is distinct from projection_scope: gap
            // bindings and verdicts partition retained results without
            // changing public source, sink, or finding identities.
            digest.push(b"modeled-writeback-observers-v1");
            digest.push(&digest_length(gap_count).to_le_bytes());
            for (_, binding) in self.plan.write_gaps() {
                let crate::value_flow::ValueFlowIncompleteCause::OutputWritebackUnproven {
                    call,
                    port,
                } = &binding.cause
                else {
                    unreachable!("gap bindings retain a write-back cause");
                };
                call.procedure()
                    .semantics()
                    .locator()
                    .push_stable_identity(&mut digest);
                digest.push(&call.id().get().to_le_bytes());
                crate::value_flow::plan::push_summary_port(&mut digest, port);
                let carrier = self
                    .plan
                    .value_flow()
                    .carrier_key(binding.carrier)
                    .expect("gap bindings retain their carrier");
                digest.push(carrier.stable_fingerprint().as_bytes());
                binding.function.push_stable_identity(&mut digest);
            }
            let gaps = self.report.result().write_gaps();
            digest.push(&digest_length(gaps.len()).to_le_bytes());
            for gap in gaps {
                digest.push(&gap.0.to_le_bytes());
            }
        }
        digest.push(&serde_json::to_vec(findings)?);
        self.registration_digest = digest.finish().to_string().into_boxed_str();
        Ok(())
    }
}

fn digest_length(value: usize) -> u64 {
    u64::try_from(value).expect("usize fits in u64 on supported targets")
}
