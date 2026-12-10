//! The store's side of the graph-stage contract of `brokk-bifrost-resolution`.
//!
//! The engine owns the generic driver, the adapter contract and the guard.
//! This module owns what is bound to a connection: the read memos and
//! transaction one stage shares across its units, and the scheduling of
//! independent worker operations.

use super::{SelectedResolutionOperation, SelectedResolutionOperationOutcome};
use crate::CancellationToken;
use crate::analyzer::store::Result;
use crate::analyzer::store::resolution_lexical::UnconditionalCandidateCache;
use crate::analyzer::store::worker_transport::schedule_selected_queue;
pub use brokk_bifrost_resolution::graph_stage::{
    GraphBuildSelectionUnavailable, GraphDomainDiscoveryFailure, GraphFileSkipReason,
    GraphSkippedCallers, GraphStageAdapter, GraphStageAdmission, GraphStageBatches,
    GraphStageGuard, GraphStageHelperTables, GraphStageItemPayload, GraphStageMemoStats,
    GraphStageMetrics, GraphStageReadScope, GraphStageReaderStats, GraphStageResult,
    MAX_GRAPH_STAGE_READ_BATCH_SIZE, certify_graph_callers, run_graph_stage_item, run_graph_stages,
};
use brokk_bifrost_resolution::operation::stage::{
    DeliveredAnswer, ErasedWorkerAnswer, GraphStageOperation, GraphStageWorkers,
};

// Test processes isolate these counts; snapshots avoid resetting concurrent workers.
#[cfg(any(test, feature = "test-support"))]
static GRAPH_STAGE_WORKER_ITEMS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn graph_stage_worker_items_for_test() -> usize {
    GRAPH_STAGE_WORKER_ITEMS.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(any(test, feature = "test-support"))]
static GRAPH_STAGE_CHUNKED_UNITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn graph_stage_chunked_units_for_test() -> usize {
    GRAPH_STAGE_CHUNKED_UNITS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Open the graph-stage read memos of `operation` as the engine's opaque scope.
pub(super) fn begin_graph_stage_scope<'operation>(
    operation: &'operation SelectedResolutionOperation<'_, '_>,
) -> Result<Box<dyn GraphStageReadScope + 'operation>> {
    let shared = GraphStageReadMemoGuard::install(
        &operation.ready.inventory,
        &operation.ready.graph_stage_candidate_cache,
    )?;
    Ok(Box::new(shared))
}

/// Worker scheduling of one operation's graph request, over the store's
/// selected-queue scheduler. Each worker opens its own selected operation from
/// the owner's captured input.
pub(super) struct StoreGraphStageWorkers<'operation, 'store, 'input> {
    pub(super) operation: &'operation SelectedResolutionOperation<'store, 'input>,
}

impl GraphStageWorkers for StoreGraphStageWorkers<'_, '_, '_> {
    fn schedule(
        &self,
        item_count: usize,
        dispatch_order: &[usize],
        worker_count: usize,
        cancellation: &CancellationToken,
        work: &(
             dyn for<'worker> Fn(
            &dyn GraphStageOperation<'worker>,
            usize,
        )
            -> Result<SelectedResolutionOperationOutcome<ErasedWorkerAnswer>>
                 + Sync
         ),
        consume: &mut dyn FnMut(usize, DeliveredAnswer<'_>) -> Result<()>,
    ) -> Result<Vec<Option<Result<SelectedResolutionOperationOutcome<()>>>>> {
        let operation = self.operation;
        let items = (0..item_count).collect::<Vec<_>>();
        schedule_selected_queue(
            operation.worker_store(),
            operation.worker_input(),
            &items,
            dispatch_order,
            worker_count,
            cancellation,
            |worker, &index| {
                #[cfg(any(test, feature = "test-support"))]
                GRAPH_STAGE_WORKER_ITEMS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                work(&*worker, index)
            },
            |index, answer| {
                // A graph has no caller-supplied target alias to anchor.
                // Persisted ids are verified and supplemental ids are interned
                // by canonical digest, exactly as in file prefetch.
                consume(
                    index,
                    Box::new(move || answer.reintern(operation, [], cancellation)),
                )
            },
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    fn chunk_target_bytes(&self, computed: u64) -> u64 {
        if std::env::var("BIFROST_GRAPH_TEST_MAXIMAL_CHUNKS").as_deref() == Ok("1") {
            1
        } else {
            computed
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    fn note_chunked_unit(&self) {
        GRAPH_STAGE_CHUNKED_UNITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

struct GraphStageReadMemoGuard<'operation, 'store> {
    owns_read: bool,
    inventory:
        &'operation super::super::resolution_selection::SelectedResolutionMountInventory<'store>,
    candidate_cache:
        &'operation std::cell::RefCell<Option<std::rc::Rc<UnconditionalCandidateCache>>>,
}

impl<'operation, 'store> GraphStageReadMemoGuard<'operation, 'store> {
    fn install(
        inventory: &'operation super::super::resolution_selection::SelectedResolutionMountInventory<
            'store,
        >,
        candidate_cache: &'operation std::cell::RefCell<
            Option<std::rc::Rc<UnconditionalCandidateCache>>,
        >,
    ) -> Result<Self> {
        let previous = inventory
            .authority_validations()
            .replace(Some(Default::default()));
        assert!(previous.is_none(), "graph stages do not nest");
        let previous = candidate_cache.replace(Some(std::rc::Rc::new(
            UnconditionalCandidateCache::for_graph_stage(MAX_GRAPH_STAGE_READ_BATCH_SIZE),
        )));
        assert!(previous.is_none(), "graph-stage reader memos do not nest");
        let owns_read = !inventory.stage_read_active();
        if owns_read && let Err(error) = inventory.begin_stage_read() {
            inventory.authority_validations().take();
            candidate_cache.take();
            return Err(error);
        }
        Ok(Self {
            owns_read,
            inventory,
            candidate_cache,
        })
    }
}

impl GraphStageReadScope for GraphStageReadMemoGuard<'_, '_> {
    fn memo_stats(&self) -> GraphStageMemoStats {
        let (hits, distinct_keys) = self.inventory.authority_validation_memo_stats();
        GraphStageMemoStats {
            hits,
            distinct_keys,
        }
    }

    fn reader_stats(&self) -> GraphStageReaderStats {
        self.candidate_cache
            .borrow()
            .as_ref()
            .expect("graph stage reader memo lives for the guard")
            .graph_stage_reader_stats()
    }
}

impl Drop for GraphStageReadMemoGuard<'_, '_> {
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn drop(&mut self) {
        self.candidate_cache.take();
        self.inventory.authority_validations().take();
        if !self.owns_read {
            return;
        }
        if let Err(error) = self.inventory.end_stage_read() {
            eprintln!("analyzer store could not end a graph stage's read: {error}");
            if let Err(error) = self.inventory.connection().execute_batch("ROLLBACK") {
                eprintln!("analyzer store could not roll back a graph stage's read: {error}");
            }
        }
        assert!(
            std::thread::panicking() || self.inventory.connection().is_autocommit(),
            "a graph stage left its reader inside a transaction"
        );
    }
}
