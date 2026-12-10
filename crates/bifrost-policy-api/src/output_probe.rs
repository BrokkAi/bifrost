//! Test-only policy output order and retry probes.

use std::sync::{Arc, Mutex};

/// How a test reorders the Output anchors a policy evaluates. A stored unit
/// must not depend on the order its siblings ran in, so the order test runs the
/// same workspace under each mode and compares what every Output computed.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputAnchorOrder {
    Default,
    Reversed,
    RotatedByOne,
}

/// What one Output computed under an [`OutputOrderProbe`]: the workspace-relative
/// file of its anchor and the rendered refusal messages it carries, in stored
/// order.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputRefusalProbe {
    pub anchor_path: String,
    pub refusals: Vec<String>,
}

/// Reorders the Output anchors of the one evaluation whose
/// [`PolicyEvaluationOptions`](crate::PolicyEvaluationOptions) carry it, and
/// reports every Output that evaluation computed, in the order it computed
/// them. The handle travels with the evaluation (options, then the run's
/// composition memo), so a concurrent evaluation without it neither appears in
/// its results nor changes order.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone)]
pub struct OutputOrderProbe(Arc<OutputOrderProbeState>);

/// Ephemeral eligibility evidence observed at the whole-batch fallback decision.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputRetryProbe {
    pub anchor: String,
    pub resident_only: bool,
    pub runtime_cache_touched: bool,
    pub stop_lanes: Vec<brokk_bifrost_rql_api::structural::search::taint_rows::TaintBudgetStopLane>,
    pub eligible: bool,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
struct OutputOrderProbeState {
    order: OutputAnchorOrder,
    computed: Mutex<Vec<OutputRefusalProbe>>,
    retry: Mutex<Vec<OutputRetryProbe>>,
    procedure_run_disabled: std::sync::atomic::AtomicBool,
    procedure_reads: Mutex<Vec<(String, bool)>>,
}

#[cfg(any(test, feature = "test-support"))]
impl OutputOrderProbe {
    pub fn new(order: OutputAnchorOrder) -> Self {
        Self(Arc::new(OutputOrderProbeState {
            order,
            computed: Mutex::new(Vec::new()),
            retry: Mutex::new(Vec::new()),
            procedure_run_disabled: std::sync::atomic::AtomicBool::new(false),
            procedure_reads: Mutex::new(Vec::new()),
        }))
    }

    /// Disable run-level procedure reuse for comparison.
    #[doc(hidden)]
    pub fn without_procedure_run_cache(self) -> Self {
        self.0
            .procedure_run_disabled
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self
    }

    #[doc(hidden)]
    pub fn procedure_run_disabled(&self) -> bool {
        self.0
            .procedure_run_disabled
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Cold reads, hits, and distinct eligible identities.
    #[doc(hidden)]
    pub fn procedure_run_counts(&self) -> (usize, usize, usize) {
        let reads = self.0.procedure_reads.lock().unwrap();
        let cold = reads.iter().filter(|(_, hit)| !hit).count();
        let distinct = reads
            .iter()
            .map(|(key, _)| key)
            .collect::<std::collections::HashSet<_>>()
            .len();
        (cold, reads.len() - cold, distinct)
    }

    #[doc(hidden)]
    pub fn record_procedure_read(&self, identity: String, hit: bool) {
        self.0.procedure_reads.lock().unwrap().push((identity, hit));
    }

    #[doc(hidden)]
    pub fn record_retry(&self, probe: OutputRetryProbe) {
        self.0.retry.lock().unwrap().push(probe);
    }

    /// Eligibility at each fallback decision, including complete siblings.
    pub fn retry_decisions(&self) -> Vec<OutputRetryProbe> {
        self.0.retry.lock().unwrap().clone()
    }

    /// The Outputs computed so far, in computation order.
    pub fn computed(&self) -> Vec<OutputRefusalProbe> {
        self.0
            .computed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[doc(hidden)]
    pub fn reorder<T>(&self, groups: &mut [T]) {
        match self.0.order {
            OutputAnchorOrder::Default => {}
            OutputAnchorOrder::Reversed => groups.reverse(),
            OutputAnchorOrder::RotatedByOne => {
                if !groups.is_empty() {
                    groups.rotate_left(1);
                }
            }
        }
    }

    #[doc(hidden)]
    pub fn record(&self, probe: OutputRefusalProbe) {
        self.0
            .computed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(probe);
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for OutputOrderProbe {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for OutputOrderProbe {}
