//! Request-local summary of the ordinary per-gap memo hit path. A cold or refused
//! member poisons the scan; the per-gap loop remains the fallback and oracle.
use super::*;
use crate::analyzer::i_analyzer::QueryReadReceipt;
use crate::analyzer::i_analyzer::gap_sweep_receipts::GapSweepReceipts;
use crate::analyzer::semantic::{GapKey, SemanticMemoFill};
use std::cell::RefCell;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct GapSweepKey {
    allocation: usize,
    procedure: crate::analyzer::semantic::ProcedureId,
    fence: crate::analyzer::request_stability::RequestFence,
}

impl GapSweepKey {
    fn capture(workspace: &WorkspaceAnalyzer, procedure: &ProcedureHandle) -> Option<Self> {
        #[cfg(any(test, feature = "test-support"))]
        super::test_support::note_gap_sweep_fence_capture();
        Some(Self {
            allocation: Arc::as_ptr(procedure.artifact()) as usize,
            procedure: procedure.id(),
            fence: crate::analyzer::request_stability::RequestFence::capture(workspace)?,
        })
    }
}

impl RetainedBytes for GapSweepKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.fence.retained_heap_bytes()
    }
}

pub(super) type GapSweepEntries =
    brokk_bifrost_core::retention_budget::BudgetRegion<GapSweepKey, GapSweepSummary>;

pub(crate) struct GapSweepSummary {
    artifact: std::sync::Weak<crate::analyzer::semantic::SemanticArtifact>,
    discharged: Arc<brokk_bifrost_core::hash::HashSet<GapKey>>,
    source_bytes_max: usize,
    // Keep retained residency and work interleaved with member admissions.
    fills: Vec<SemanticMemoFill>,
    groups: Vec<QueryReadReceipt>,
}

impl RetainedBytes for GapSweepSummary {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        std::mem::size_of::<Self>()
            + brokk_bifrost_core::domain_memo::hash_table_allocation_bytes(
                self.discharged.capacity(),
                std::mem::size_of::<GapKey>(),
            )
            + allocation_size(
                std::mem::size_of_val(self.discharged.as_ref()) + 2 * std::mem::size_of::<usize>(),
            )
            + allocation_size(self.fills.capacity() * std::mem::size_of::<SemanticMemoFill>())
            + self
                .fills
                .iter()
                .map(SemanticMemoFill::retained_bytes)
                .sum::<usize>()
            + allocation_size(self.groups.capacity() * std::mem::size_of::<QueryReadReceipt>())
            + self
                .groups
                .iter()
                .map(|group| group.retained_bytes() - std::mem::size_of::<QueryReadReceipt>())
                .sum::<usize>()
            + std::mem::size_of::<crate::analyzer::semantic::SemanticArtifact>()
            + 2 * std::mem::size_of::<usize>()
    }
}

// The set never escapes independently of the allocation paying for it.
#[derive(Clone)]
pub(crate) struct DischargedGaps(DischargedBacking);
#[derive(Clone)]
enum DischargedBacking {
    Plain(Arc<brokk_bifrost_core::hash::HashSet<GapKey>>),
    Summary(brokk_bifrost_core::retention_budget::BudgetedValue<GapSweepSummary>),
}
impl DischargedGaps {
    pub(crate) fn empty() -> Self {
        Self(DischargedBacking::Plain(Arc::new(Default::default())))
    }

    fn admitted_or_plain(
        plain: Self,
        admission: brokk_bifrost_core::retention_budget::BudgetedValue<GapSweepSummary>,
    ) -> Self {
        match admission {
            brokk_bifrost_core::retention_budget::BudgetedValue::Retained(retained) => {
                Self(DischargedBacking::Summary(
                    brokk_bifrost_core::retention_budget::BudgetedValue::Retained(retained),
                ))
            }
            brokk_bifrost_core::retention_budget::BudgetedValue::RequestOwned { .. } => plain,
        }
    }
}
impl std::ops::Deref for DischargedGaps {
    type Target = brokk_bifrost_core::hash::HashSet<GapKey>;
    fn deref(&self) -> &Self::Target {
        match &self.0 {
            DischargedBacking::Plain(set) => set,
            DischargedBacking::Summary(summary) => &summary.discharged,
        }
    }
}

#[derive(Default)]
struct Recorder {
    poisoned: bool,
    source_bytes_max: usize,
    fills: Vec<SemanticMemoFill>,
    receipts: GapSweepReceipts,
}

thread_local! {
    static RECORDERS: RefCell<Vec<Recorder>> = const { RefCell::new(Vec::new()) };
}

/// Nested scans are isolated, and poison their parent: its hit-only premise
/// cannot include work performed by a nested scan. Drop also runs on unwind.
struct Recording(std::marker::PhantomData<std::rc::Rc<()>>);
impl Recording {
    fn start() -> Self {
        RECORDERS.with_borrow_mut(|stack| {
            for parent in stack.iter_mut() {
                parent.poisoned = true;
            }
            stack.push(Recorder::default());
        });
        Self(std::marker::PhantomData)
    }

    fn finish(self) -> Recorder {
        let result = RECORDERS.with_borrow_mut(|stack| stack.pop().expect("active gap sweep"));
        std::mem::forget(self);
        result
    }
}
impl Drop for Recording {
    fn drop(&mut self) {
        RECORDERS.with_borrow_mut(|stack| {
            stack.pop().expect("active gap sweep");
        });
    }
}

pub(super) fn poison() {
    RECORDERS.with_borrow_mut(|stack| {
        if let Some(recorder) = stack.last_mut() {
            if !recorder.poisoned {
                crate::profiling::note_with(|| {
                    "heap.inert_drop.sweep_poison reason=proof_miss_or_stop".to_owned()
                });
            }
            recorder.poisoned = true;
        }
    });
}

pub(super) fn record(proof: &InertDropQueryProof) {
    RECORDERS.with_borrow_mut(|stack| {
        let Some(recorder) = stack.last_mut().filter(|recorder| !recorder.poisoned) else {
            return;
        };
        recorder.source_bytes_max = recorder.source_bytes_max.max(proof.source_bytes);
        recorder.fills.push(proof.fill.clone());
        match &proof.reads {
            InertDropQueryReads::Content(reads) => reads.append_gap_sweep(&mut recorder.receipts),
            InertDropQueryReads::RequestLocal(receipt) => recorder.receipts.push_local(receipt),
        }
    });
}

pub(crate) struct GapSweep<'a> {
    workspace: &'a WorkspaceAnalyzer,
    procedure: &'a ProcedureHandle,
    entry: Option<(Arc<RequestInertDropQueryMemo>, GapSweepEntries, GapSweepKey)>,
    recording: Option<Recording>,
}

impl<'a> GapSweep<'a> {
    pub(crate) fn new(workspace: &'a WorkspaceAnalyzer, procedure: &'a ProcedureHandle) -> Self {
        // A nested fast hit also performs work the enclosing recorder does
        // not see as individual members. Refuse its enclosing summary.
        poison();
        #[cfg(any(test, feature = "test-support"))]
        if super::test_support::gap_sweep_disabled() {
            return Self {
                workspace,
                procedure,
                entry: None,
                recording: None,
            };
        }
        let entry = (!ambient_proof_authority_present())
            .then(|| {
                RequestInertDropQueryMemo::current_for(workspace.analyzer()).and_then(
                    |(memo, _)| {
                        let key = GapSweepKey::capture(workspace, procedure)?;
                        let registry = workspace.analyzer().owned_lookup_memo()?;
                        let regions = memo
                            .regions
                            .lock()
                            .expect("request inert Drop memo poisoned");
                        let region = regions
                            .as_ref()?
                            .iter()
                            .find(|(owner, id, _, _)| {
                                owner.ptr_eq(registry.owner())
                                    && *id == workspace.analyzer().request_memo_owner_id()
                            })?
                            .3
                            .clone();
                        drop(regions);
                        Some((memo, region, key))
                    },
                )
            })
            .flatten();
        Self {
            workspace,
            procedure,
            entry,
            recording: None,
        }
    }

    fn stopped(&self, request: &SemanticRequest<'_>) -> bool {
        request.stop_observed()
            || request.cancellation.is_cancelled()
            || request.cancellation.soft_deadline_passed()
            || self
                .workspace
                .analyzer()
                .active_query_cancellation()
                .as_ref()
                .is_some_and(|token| token.is_cancelled() || token.soft_deadline_passed())
    }

    pub(crate) fn replay(&self, request: &mut SemanticRequest<'_>) -> Option<DischargedGaps> {
        if ambient_proof_authority_present() {
            return None;
        }
        let (_, region, key) = self.entry.as_ref()?;
        let summary = region.get(key)?;
        if self.stopped(request) {
            return None;
        }
        #[cfg(any(test, feature = "test-support"))]
        let before_touches = request.budget.memo_touch_counts_for_test();
        // Individual fills may succeed before a later member or fence check
        // rejects the sweep. Neither their touches nor refusals may escape.
        let mut probe = request.budget.speculative();
        let touches = probe.isolate_memo_touches();
        let admitted = summary.source_bytes_max <= probe.limits().source_bytes
            && summary
                .artifact
                .upgrade()
                .is_some_and(|artifact| Arc::ptr_eq(&artifact, self.procedure.artifact()))
            && QueryReadReceipt::inspect(self.workspace.analyzer(), || {
                let oracle = WorkspaceSemanticOracle::new(self.workspace);
                for fill in &summary.fills {
                    probe.replay_memo_fill_with(fill, Some(&oracle)).ok()?;
                }
                #[cfg(any(test, feature = "test-support"))]
                super::test_support::run_inert_drop_admission_hook();
                Some(())
            })
            .flatten()
            .is_some();
        if !admitted
            || ambient_proof_authority_present()
            || self.stopped(request)
            || GapSweepKey::capture(self.workspace, self.procedure).as_ref() != Some(key)
            || self.stopped(request)
        {
            crate::profiling::note_with(|| {
                format!(
                    "heap.inert_drop.sweep_refused admitted={admitted} root={:?}",
                    request.budget.root_work_peak()
                )
            });
            #[cfg(any(test, feature = "test-support"))]
            assert_eq!(
                request.budget.memo_touch_counts_for_test(),
                before_touches,
                "rejected sweep published dependencies"
            );
            region.invalidate(key);
            return None;
        }
        probe.commit_memo_touches(touches);
        request.budget.commit_probe(probe);
        for group in &summary.groups {
            group.replay(self.workspace.analyzer());
        }
        crate::profiling::note_with(|| "heap.inert_drop.sweep_hit calls=1".to_owned());
        #[cfg(any(test, feature = "test-support"))]
        super::test_support::note_gap_sweep_hit();
        Some(DischargedGaps(DischargedBacking::Summary(
            brokk_bifrost_core::retention_budget::BudgetedValue::Retained(summary),
        )))
    }

    pub(crate) fn observe_verdict(&self, verdict: GapDischargeVerdict) {
        if matches!(
            verdict,
            GapDischargeVerdict::RefusedByRequestBudget(_)
                | GapDischargeVerdict::RefusedByRequestLimit
        ) {
            poison();
        }
    }

    pub(crate) fn start(&mut self) {
        if self.entry.is_some() {
            self.recording = Some(Recording::start());
        }
    }

    pub(crate) fn finish(
        mut self,
        discharged: Arc<brokk_bifrost_core::hash::HashSet<GapKey>>,
        request: &SemanticRequest<'_>,
    ) -> DischargedGaps {
        let plain = DischargedGaps(DischargedBacking::Plain(Arc::clone(&discharged)));
        let Some(recording) = self.recording.take() else {
            return plain;
        };
        let recorder = recording.finish();
        if recorder.poisoned || self.stopped(request) || ambient_proof_authority_present() {
            return plain;
        }
        let Some((memo, region, key)) = self.entry.as_ref() else {
            return plain;
        };
        if GapSweepKey::capture(self.workspace, self.procedure).as_ref() != Some(key)
            || self.stopped(request)
        {
            return plain;
        }
        let summary = GapSweepSummary {
            artifact: Arc::downgrade(self.procedure.artifact()),
            discharged,
            source_bytes_max: recorder.source_bytes_max,
            fills: recorder.fills,
            groups: recorder.receipts.finish(),
        };
        let regions = memo
            .regions
            .lock()
            .expect("request inert Drop memo poisoned");
        if regions.is_some() && !ambient_proof_authority_present() {
            #[cfg(any(test, feature = "test-support"))]
            super::test_support::note_gap_sweep_insert();
            return DischargedGaps::admitted_or_plain(plain, region.insert(key.clone(), summary));
        }
        plain
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discharged_consumer_keeps_evicted_summary_charged() {
        let budget =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(100_000);
        let region = budget.region::<String, GapSweepSummary>("sweep-consumer", None);
        let summary = GapSweepSummary {
            artifact: std::sync::Weak::new(),
            discharged: Arc::new(Default::default()),
            source_bytes_max: 0,
            fills: Vec::new(),
            groups: Vec::new(),
        };
        let key = "summary".to_owned();
        let consumer = DischargedGaps(DischargedBacking::Summary(
            region.insert(key.clone(), summary),
        ));
        let clone = consumer.clone();
        let charged = budget.accounted_bytes();
        assert!(charged > 0);
        region.invalidate(&key);
        region.run_pending_tasks();
        drop(consumer);
        assert_eq!(budget.accounted_bytes(), charged);
        drop(clone);
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    fn refused_summary_is_dropped_before_returning_the_plain_set() {
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1);
        let region = budget.region::<String, GapSweepSummary>("sweep-refused", None);
        let plain = DischargedGaps::empty();
        let dependency = Arc::new(Default::default());
        let weak = Arc::downgrade(&dependency);
        let summary = GapSweepSummary {
            artifact: std::sync::Weak::new(),
            discharged: dependency,
            source_bytes_max: 0,
            fills: Vec::new(),
            groups: Vec::new(),
        };
        let consumer =
            DischargedGaps::admitted_or_plain(plain, region.insert("refused".to_owned(), summary));
        assert!(
            weak.upgrade().is_none(),
            "refused summary survived in the consumer"
        );
        assert!(consumer.is_empty());
    }

    #[test]
    fn recorder_is_nested_and_cleans_up_on_unwind() {
        let outer = Recording::start();
        let inner = Recording::start();
        assert!(!inner.finish().poisoned);
        assert!(outer.finish().poisoned);
        let panic = std::panic::catch_unwind(|| {
            let _recording = Recording::start();
            panic!("interrupted sweep");
        });
        assert!(panic.is_err());
        RECORDERS.with_borrow(|stack| assert!(stack.is_empty()));
        assert!(!Recording::start().finish().poisoned);
    }
}
