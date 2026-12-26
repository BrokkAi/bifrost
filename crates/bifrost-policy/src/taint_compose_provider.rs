//! The production [`CompositionProvider`] of a taint policy compile (spec
//! Every answer comes from the workspace or from the plan:
//!
//! - partial flows are the file's stored rows when its complete publication
//!   carries the artifact, and otherwise the file-local relations projected
//!   at query time;
//! - interior runs are the M2 fixpoint over the workspace oracle's relations;
//! - dispatch and bindings are the compile's discovery provider's answers;
//! - models are answered at each call from the policy's bound external
//!   models, the call's own dispatch answer and its semantics: the external
//!   models bound to the call, a format-result identity its dispatch proves,
//!   a Rust std builtin its structure proves, the authored summaries of the
//!   external targets it names, and whether it is a resolved external call.
//!   The plan holds only the sinks; no region is discovered for it;
//! - openness is the workspace host's gap sweep;
//! - endpoints are the policy's sources, sanitizers and transforms matched on
//!   one blob at a time when the search first enters a procedure of it, with
//!   the compile's own selection and binding code.
//!
//! The memos live in this value, which the compile drops when it finishes,
//! except the frontier's endpoint matches and the call dispatches, which live
//! in a [`CompositionMemo`] the policy run holds across its composed batches.
//! A candidate may consume the provider after projection to keep only its
//! query-local input backing and the admitted shared entries it consulted.

use super::taint_policy::language_intrinsic_call;
use brokk_bifrost_analysis::analyzer::read_ledger::ReadKey;
use brokk_bifrost_analysis::analyzer::semantic::IntrinsicCall;
use brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin;
use brokk_bifrost_analysis::analyzer::semantic::service::{
    ArtifactRetentionVisitor, RetainedArtifactWalker,
};
use brokk_bifrost_analysis::analyzer::semantic::type_flow::file_for_locator;
use brokk_bifrost_analysis::analyzer::store::cache_budget::{RetainedHeap, retained_read_key};
use brokk_bifrost_analysis::analyzer::workspace_authority::{
    ReplayingMemo, ReplayingMemoEntry, memo_attribution,
};
use brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause;
use brokk_bifrost_core::retention_budget::SelfCharged;
use brokk_bifrost_flow_lib::composition::LocalTransferDiscovery;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use brokk_bifrost_analysis::analyzer::languages::language_support_for_hook;
use brokk_bifrost_analysis::analyzer::semantic::partial_flow::ports::call_port_values;
use brokk_bifrost_analysis::analyzer::semantic::partial_flow::rules::{
    GuardEdgeKill, conditional_guard_edge_kills,
};
use brokk_bifrost_analysis::analyzer::semantic::partial_flow::{
    CallProjectionMasks, ExtendedPartialFlows, ExtraObservation, ExtraSeed, GuardProjectionMode,
    ImplicitHeapRead, ObservationFilter, PartialFlowOutcome, PartialFlowPort,
    ProcedurePartialFlows, compute_partial_flows_in_mode_with_call_masks,
    file_local_procedure_relations, observation_value,
};
use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::ProcedureOpenness;
use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::{
    ProcedureRangeLookupStatus, procedures_for_definition_with_limits,
};
use brokk_bifrost_analysis::analyzer::semantic::{
    BarrierObservation, CallArgumentEndpoint, CallInvocationMode, CallSiteHandle, CallSiteId,
    CallStorageRelationIndex, CandidateCoverage, DispatchBoundary, DispatchBoundaryKind,
    DispatchOracle, DispatchResult, DurableCallContext, EvidenceCompleteness, ExactCallSiteKey,
    ExactProcedureIdentity, LenientValueTypeBarriers, ObservationPhase, OracleCallContext,
    ProcedureHandle, ProgramPointId, ProofStatus, SemanticArtifactKey, SemanticCallSite,
    SemanticCapability, SemanticExecutionBudget, SemanticGapImpact, SemanticGapKind,
    SemanticGapSubject, SemanticOutcome, SemanticRequest, StrictValueTypeBarriers,
    ValueFlowEndpoint, ValueTypeBarrierDecision, ValueTypeBarrierFilter, ValueTypeBarrierReason,
    ValueTypePredicate,
};
use brokk_bifrost_analysis::analyzer::{Language, ProjectFile, WorkspaceAnalyzer};
use brokk_bifrost_flow_api::dataflow::call_model::UnmodeledCallBehavior;
use brokk_bifrost_flow_api::dataflow::input::SemanticInputStatus;
use brokk_bifrost_flow_api::dataflow::reusable_summary::{
    CuratedCallModel, ExternalSemanticSummarySet, SemanticProcedureSummary, SummaryEffect,
    SummaryEffectKey, SummaryExitKind, SummaryPort, SummaryTransfer,
};
use brokk_bifrost_flow_api::dataflow::summary_key::SummaryOrigin;
use brokk_bifrost_flow_lib::composition::CallStructureProvider;
use brokk_bifrost_flow_lib::taint::compose::{
    BoundSource, CallModel, Callers, ClosedCallCandidates, ClosedCallDecision, ClosedCallTransfer,
    Completeness, CompositionProvider, Dispatch, ExecutionArm, ExecutionCallableInstance,
    ExecutionDispatch, ExecutionDispatchOutcome, ExecutionEndpointStatus, ExecutionEndpoints,
    ExecutionTarget, FallbackPorts, FrontierInteriors, FrontierProjections, HopQuality,
    InteriorFlows, InteriorObservation, InteriorSeed, InvocationSite, Invocations, ModelTransfer,
    Openness, ProcedureEndpointAnswer, ProcedureEndpoints, StoreChannelLink, StoreChannelLinks,
    StoreWriteObservation, ValueTypeBarrierCheck, retained_port, taint_model_kill,
};
use brokk_bifrost_flow_lib::taint::{
    SourceEventKey, TaintAnalysisPlan, TaintClassSet, TaintEdgeFunction, TaintUniverse,
};
use brokk_bifrost_flow_lib::value_flow::{
    AuthoredArmClosure, CallSiteCoverage, DurableCallSiteKey, DurableProcedureKey,
    SummaryCallActual, SummaryCallBinding, ValueFlowCarrier, ValueFlowProvider,
    authored_call_closures, closes_as_resolved_constructor,
};

use crate::definition::PolicyId;
use crate::resolved::ResolvedEndpointIdentity;
use crate::taint_policy::{
    BoundExternalModel, CallResolutionDiscoveryEvidence, CompiledStoreEnd, CompiledTaintEndpoint,
    ConditionalAdmission, DiscoveryMaterializationCache, ExternalCallSeams, FrontierEndpoint,
    FrontierEndpointBinder, FrontierGap, FrontierSelector, PolicyDiscoveryProvider, RefusalNotice,
    SanitizerDecline, TaintPolicyCompileError, UnjudgedSource, intrinsic_call_model,
    intrinsic_format_result_identity,
};
use crate::units::WidenReason;

impl CallStructureProvider for PolicyDiscoveryProvider<'_, '_> {}

#[derive(Default)]
struct ProjectionCounter {
    calls: Cell<u64>,
    cpu_ns: Cell<u64>,
}

impl ProjectionCounter {
    fn start() -> Option<std::time::Duration> {
        brokk_bifrost_analysis::profiling::enabled()
            .then(brokk_bifrost_analysis::profiling::thread_cpu_time)
    }

    fn record(&self, start: Option<std::time::Duration>) {
        self.calls.set(self.calls.get() + 1);
        if let Some(start) = start {
            let elapsed = brokk_bifrost_analysis::profiling::thread_cpu_time()
                .saturating_sub(start)
                .as_nanos();
            self.cpu_ns.set(
                self.cpu_ns
                    .get()
                    .saturating_add(u64::try_from(elapsed).unwrap_or(u64::MAX)),
            );
        }
    }

    fn totals(&self) -> (u64, u64) {
        (self.calls.get(), self.cpu_ns.get())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum PartitionSnapshotKind {
    FileLocalRelations,
    WorkspaceProcedureSnapshot,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct ConditionalPartitions {
    pub(crate) baseline: Option<TaintEdgeFunction>,
    pub(crate) groups: Vec<(TaintEdgeFunction, Vec<GuardEdgeKill>)>,
    pub(crate) guard_declines: Vec<brokk_bifrost_analysis::analyzer::semantic::partial_flow::guard_bindings::GuardBindingDecline>,
    /// Per-procedure declines built for this partition; merged into
    /// `inputs.conditional_declines` in deterministic deduplicated order on
    /// every return (hit and miss) (#12805).
    pub(crate) declines: Vec<SanitizerDecline>,
    pub(crate) selector_gaps: Vec<FrontierGap>,
    /// Typed operational stops encountered while certifying conditional
    /// sanitizers (`sanitizer :when`); content declines remain advisory (#12805).
    pub(crate) sanitizer_operational_stops: Vec<(
        Box<str>,
        brokk_bifrost_analysis::analyzer::semantic::partial_flow::guard_bindings::GuardBindingReason,
    )>,
    /// Procedure-attributed operational selector/proof causes (#12805).
    pub(crate) procedure_operational_causes:
        Vec<brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause>,
    /// Non-complete or budget-limited discharge snapshot status and its
    /// exhaustive cause from `bifrost_flow::composition::snapshot_incomplete_cause`.
    pub(crate) snapshot_incomplete: Option<(
        SemanticInputStatus,
        brokk_bifrost_flow_lib::taint::compose::IncompleteCause,
    )>,
    /// Sorted gap keys whose snapshot discharge was supplied while certifying
    /// these partitions: `Values` gaps plus the selected pattern certificate's
    /// atomically paired opaque payload gap. A caller passing an
    /// already-acquired snapshot reuses this entry only if that snapshot is
    /// non-operational and certifies the exact same `discharged_value_gaps`
    /// (#12805, #17795).
    pub(crate) discharged_value_gaps: Box<[brokk_bifrost_analysis::analyzer::semantic::GapKey]>,
}

impl ConditionalPartitions {
    fn has_operational_stop(&self) -> bool {
        !self.sanitizer_operational_stops.is_empty()
            || !self.procedure_operational_causes.is_empty()
            || self
                .guard_declines
                .iter()
                .any(|decline| decline.reason.execution_cause().is_some())
            || matches!(
                self.snapshot_incomplete,
                Some((
                    _,
                    brokk_bifrost_flow_lib::taint::compose::IncompleteCause::Operational(_)
                ))
            )
    }
}

type PartialFlowProduct = (
    Arc<ProcedurePartialFlows>,
    PartialFlowOrigin,
    ExactProcedureIdentity,
);
type ConditionalPartialFlows = Vec<(
    Option<TaintEdgeFunction>,
    Arc<ProcedurePartialFlows>,
    PartialFlowOrigin,
    brokk_bifrost_flow_lib::taint::compose::HeadReplayReceipt,
)>;

type ProcedureMemo<T, K = ExactProcedureIdentity> = RefCell<HashMap<K, AdmittedReplayEntry<T>>>;
type PartitionProcedureKey = (
    ExactProcedureIdentity,
    Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest>,
    GuardProjectionMode,
    PartitionSnapshotKind,
);
type SweepProcedureKey = (
    ExactProcedureIdentity,
    Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest>,
);
type PayloadProcedureKey = (
    ExactProcedureIdentity,
    Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest>,
    GuardProjectionMode,
);
type PayloadProcedureMemo<T> = ProcedureMemo<T, PayloadProcedureKey>;

// A receipt names the exact selected interpretation and optional immutable
// guard recipe. Slots grow geometrically and are prepaid before allocation.
struct HeadWitnessSelection {
    identity: ExactProcedureIdentity,
    origin: PartialFlowOrigin,
    recipe: Option<Arc<ConditionalPartitions>>,
    ordinary_mask: Option<Option<HashSet<CallSiteId>>>,
    _charge: brokk_bifrost_core::execution_memory_budget::ReclaimableMemoryReservation,
}

#[derive(Default)]
struct HeadWitnessSelections {
    entries: Box<[Option<Arc<HeadWitnessSelection>>]>,
    table_charge: Option<brokk_bifrost_core::execution_memory_budget::ReclaimableMemoryReservation>,
    /// The first live ID and the next never-issued ID. Dropped IDs stay below
    /// `base` so an old receipt can never name a later selection.
    base: usize,
    len: usize,
    // Hashes are only a disposable dedup hint. The referenced selection's
    // complete identity is checked before reusing any receipt.
    index: HashMap<u64, [brokk_bifrost_flow_lib::taint::compose::HeadReplayReceipt; 4]>,
    index_charge: Option<Box<dyn std::any::Any + Send + Sync>>,
}

/// The active provider owns the only evictable reference. A replay pins a
/// selection itself; a captured input backing freezes the entire owner.
struct HeadWitnessOwner {
    state: Mutex<HeadWitnessOwnerState>,
}

#[derive(Default)]
struct HeadWitnessBacking {
    registration: RefCell<
        Option<
            brokk_bifrost_core::execution_memory_budget::ReclaimableRegistration<HeadWitnessOwner>,
        >,
    >,
    captured: RefCell<
        Option<brokk_bifrost_core::execution_memory_budget::ReclaimableOwned<HeadWitnessOwner>>,
    >,
    // IDs are issued only once even if the active optional owner is evicted.
    next: Cell<usize>,
}

impl HeadWitnessBacking {
    fn active_owner(
        &self,
        budget: &Arc<brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget>,
    ) -> Option<brokk_bifrost_core::execution_memory_budget::ReclaimableOwnerPin<HeadWitnessOwner>>
    {
        if let Some(pin) = self
            .registration
            .borrow()
            .as_ref()
            .and_then(|owner| owner.pin())
        {
            return Some(pin);
        }
        // An evicted owner no longer owns its IDs. A later successful owner
        // starts at the mandatory backing's monotonic high-water mark.
        drop(self.registration.borrow_mut().take());
        let base = self.next.get();
        let registration = budget
            .try_register_reclaimable_owner(|| HeadWitnessOwner::new(base))
            .ok()?;
        let pin = registration.pin()?;
        *self.registration.borrow_mut() = Some(registration);
        Some(pin)
    }

    fn with_owner<R>(&self, f: impl FnOnce(&HeadWitnessOwner) -> R) -> Option<R> {
        if let Some(owner) = self.captured.borrow().as_ref() {
            return Some(f(owner));
        }
        let owner = { self.registration.borrow().as_ref()?.pin()? };
        Some(f(&owner))
    }

    fn pin_receipt(&self, index: usize) -> Option<Arc<HeadWitnessSelection>> {
        self.with_owner(|owner| {
            owner
                .state
                .lock()
                .expect("head receipt lock")
                .selections
                .get(index)
                .cloned()
        })
        .flatten()
    }

    #[cfg(test)]
    fn live_count(&self) -> usize {
        self.with_owner(|owner| {
            let state = owner.state.lock().expect("head receipt lock");
            state.selections.len - state.selections.base
        })
        .unwrap_or(0)
    }
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) enum ReceiptComparisonMode {
    EvictCompared,
    ChangeRecipe,
    EvictUnused,
}

#[cfg(test)]
#[derive(Default, Debug)]
pub(crate) struct ReceiptComparisonCounts {
    pub(crate) visited: usize,
    pub(crate) changed: usize,
    pub(crate) issued: usize,
    pub(crate) evicted: usize,
    pub(crate) unused_visits: usize,
    unused_owner: Option<usize>,
    unused_index: Option<usize>,
    admitting: bool,
}

#[cfg(test)]
thread_local! {
    static RECEIPT_COMPARISON_TEST: RefCell<Option<(ReceiptComparisonMode, ReceiptComparisonCounts)>> = const { RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn with_test_receipt_comparison<T>(
    mode: ReceiptComparisonMode,
    run: impl FnOnce() -> T,
) -> (T, ReceiptComparisonCounts) {
    struct Reset(Option<(ReceiptComparisonMode, ReceiptComparisonCounts)>);
    impl Drop for Reset {
        fn drop(&mut self) {
            RECEIPT_COMPARISON_TEST.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }
    let previous = RECEIPT_COMPARISON_TEST.with(|slot| {
        slot.borrow_mut()
            .replace((mode, ReceiptComparisonCounts::default()))
    });
    let mut reset = Reset(previous);
    let result = run();
    let (_, counts) = RECEIPT_COMPARISON_TEST
        .with(|slot| slot.borrow_mut().take())
        .expect("receipt comparison test scope");
    RECEIPT_COMPARISON_TEST.with(|slot| *slot.borrow_mut() = reset.0.take());
    (result, counts)
}

struct HeadWitnessOwnerState {
    selections: HeadWitnessSelections,
}

impl HeadWitnessOwner {
    fn new(base: usize) -> Self {
        Self {
            state: Mutex::new(HeadWitnessOwnerState {
                selections: HeadWitnessSelections {
                    base,
                    len: base,
                    ..HeadWitnessSelections::default()
                },
            }),
        }
    }
}

impl std::fmt::Debug for HeadWitnessOwner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HeadWitnessOwner")
            .finish_non_exhaustive()
    }
}

impl brokk_bifrost_core::execution_memory_budget::ReclaimableMemoryOwner for HeadWitnessOwner {
    fn evict(&self) -> bool {
        // Dropping the unpinned registration reclaims this whole owner after
        // the callback. Replay-pinned selections retain their own leases.
        true
    }
}

impl HeadWitnessSelections {
    fn get(&self, index: usize) -> Option<&Arc<HeadWitnessSelection>> {
        self.entries.get(index.checked_sub(self.base)?)?.as_ref()
    }
}

/// The selected immutable procedure admitted to the query-local memo.
struct ServedProcedure {
    handle: ProcedureHandle,
}

impl std::ops::Deref for ServedProcedure {
    type Target = ProcedureHandle;

    fn deref(&self) -> &Self::Target {
        &self.handle
    }
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScopeOwner {
    Unit(u64),
    Run(u64),
}

#[cfg(any(test, feature = "test-support"))]
fn next_scope_id() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
struct UnitOwner(ScopeOwner);
#[cfg(any(test, feature = "test-support"))]
impl Default for UnitOwner {
    fn default() -> Self {
        Self(ScopeOwner::Unit(next_scope_id()))
    }
}
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
struct RunOwner(ScopeOwner);
#[cfg(any(test, feature = "test-support"))]
impl Default for RunOwner {
    fn default() -> Self {
        Self(ScopeOwner::Run(next_scope_id()))
    }
}
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy)]
struct ScopeReader {
    unit: ScopeOwner,
    run: ScopeOwner,
}
#[cfg(any(test, feature = "test-support"))]
fn assert_scope_owner(
    scope: brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope,
    owner: ScopeOwner,
    reader: ScopeReader,
) {
    use brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope;
    let expected = match scope {
        MemoRetentionScope::Unit => reader.unit,
        MemoRetentionScope::Run => reader.run,
        MemoRetentionScope::Process => panic!("unexpected process scope"),
    };
    assert_eq!(
        owner, expected,
        "memo scope does not match its reader and container owner"
    );
}

/// Existing query-local semantic input caches. The provider reads and fills
/// this same group; extraction moves its admitted owners after report projection.
/// Keys select coordinates, never certify content or admission by themselves.
#[derive(Default)]
pub(crate) struct ProviderInputBacking {
    #[cfg(any(test, feature = "test-support"))]
    scope_owner: UnitOwner,
    head_witness_selections: HeadWitnessBacking,
    served: ProcedureMemo<ServedProcedure>,
    served_memo: ProcedureMemo<ServedProcedure>,
    /// Partial flows by procedure: the first read or computation per compile.
    pub(crate) partial_flows: PayloadProcedureMemo<PartialFlowProduct>,
    partial_flows_memo: PayloadProcedureMemo<PartialFlowProduct>,
    pub(crate) conditional_partitions: ProcedureMemo<ConditionalPartitions, PartitionProcedureKey>,
    pub(crate) conditional_declines: RefCell<Vec<SanitizerDecline>>,
    pub(crate) conditional_selector_gaps: RefCell<Vec<FrontierGap>>,
    /// Deduplicated provider-level operational stops observed while building
    /// conditional partitions (even if the partition entry was not memoized).
    pub(crate) conditional_operational_stops: RefCell<
        std::collections::BTreeSet<
            brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause,
        >,
    >,
    pub(crate) conditional_partial: PayloadProcedureMemo<ConditionalPartialFlows>,
    /// Incoming relation indexes for the compile's immutable procedure snapshots.
    pub(crate) call_storage_indexes: PayloadProcedureMemo<Arc<CallStorageRelationIndex>>,
    pub(crate) filtered_flows: PayloadProcedureMemo<PartialFlowProduct>,
    /// Openness per procedure, decided once per compile.
    pub(crate) openness_memo: PayloadProcedureMemo<Openness>,
    /// The gap sweep of each procedure whose partial flows the search read.
    /// It runs at that read, before the openness decision needs it, so the
    /// procedure's refinement calls join its file's next dispatch batch.
    pub(crate) sweeps: ProcedureMemo<ProcedureOpenness, SweepProcedureKey>,
    /// Query-local certificates emitted only by actual interior requests.
    pub(crate) value_obligation_accounting: RefCell<
        HashMap<ExactProcedureIdentity, Box<[brokk_bifrost_analysis::analyzer::semantic::GapKey]>>,
    >,
    /// Actual admitted dispatch/model answers consulted by this provider.
    pub(crate) models: RefCell<HashMap<ExactCallSiteKey, AdmittedReplayEntry<MemoizedDispatch>>>,
    /// Every dispatched call, recorded in the shape the ICFG engine's
    /// call-resolution diagnostic reads. The first record of a call wins.
    pub(crate) dispatched: RefCell<HashMap<ExactCallSiteKey, RecordedDispatch>>,
    /// The boundaries of every recorded dispatch, for the same diagnostic.
    pub(crate) dispatch_boundaries: RefCell<Vec<DispatchBoundary>>,
    /// Actual admitted frontier matches, never all entries from the run memo.
    pub(crate) consulted_matches:
        RefCell<std::collections::BTreeMap<ConsultedMatch, FrontierMatchEntry>>,
    /// The origin metadata of every source answered, which the projection
    /// reads to attribute a finding's origins to the policy's sources.
    pub(crate) frontier_sources: RefCell<Vec<CompiledTaintEndpoint>>,
    /// The sources answered with unknown evidence, by origin: the row to
    /// judge each from and the endpoint it was bound for.
    pub(crate) unjudged: RefCell<HashMap<SourceEventKey, SourceJudgment>>,
    /// Config-inactive reverse sites excluded during this composition batch.
    /// These are configuration exclusions, never incomplete discovery.
    pub(crate) excluded_callers:
        RefCell<Vec<(ProjectFile, brokk_bifrost_analysis::analyzer::Range)>>,
    pub(crate) store_writes: Vec<StoreWriteObservation>,
    pub(crate) store_links: HashMap<(ExactProcedureIdentity, PartialFlowPort), StoreChannelLinks>,
    pub(crate) store_by_read: HashMap<(ExactProcedureIdentity, PartialFlowPort), HashSet<String>>,
    pub(crate) consulted_stores: RefCell<HashSet<String>>,
    pub(crate) store_calls: HashSet<ExactCallSiteKey>,
    /// Frozen selected source/summary projection capabilities for this query.
    pub(crate) endpoint_projections_enabled: bool,
    pub(crate) barriers: Vec<(Box<str>, ValueTypePredicate)>,
}

fn retained_conditional_partitions(parts: &ConditionalPartitions, heap: &mut RetainedHeap) {
    if let Some(function) = &parts.baseline {
        function.retained_heap(heap);
    }
    heap.vec(&parts.guard_declines);
    for decline in &parts.guard_declines {
        heap.owned_slice(decline.id.as_bytes());
        let mut artifacts = RetainedArtifactWalker::new(heap);
        artifacts.procedure(&decline.procedure);
        artifacts.finish();
    }
    heap.vec(&parts.declines);
    for decline in &parts.declines {
        heap.owned_slice(decline.sanitizer.as_bytes());
        heap.owned_slice(decline.reason.as_bytes());
        let mut artifacts = RetainedArtifactWalker::new(heap);
        artifacts.procedure(decline.point.procedure());
        artifacts.finish();
    }
    heap.vec(&parts.sanitizer_operational_stops);
    for (id, _) in &parts.sanitizer_operational_stops {
        heap.owned_slice(id.as_bytes());
    }
    heap.vec(&parts.procedure_operational_causes);
    heap.vec(&parts.selector_gaps);
    for gap in &parts.selector_gaps {
        gap.retained_heap(heap);
    }
    heap.owned_slice(&parts.discharged_value_gaps);
    heap.vec(&parts.groups);
    for (function, kills) in &parts.groups {
        function.retained_heap(heap);
        heap.vec(kills);
        let mut artifacts = RetainedArtifactWalker::new(heap);
        for kill in kills {
            kill.carrier.retained_artifacts(&mut artifacts);
        }
        artifacts.finish();
    }
}

impl ProviderInputBacking {
    pub(crate) fn head_receipt_failure(
        &self,
        receipt: brokk_bifrost_flow_lib::taint::compose::HeadReplayReceipt,
    ) -> Option<brokk_bifrost_flow_lib::taint::compose::HeadReplayFailure> {
        use brokk_bifrost_flow_lib::taint::compose::{HeadReplayFailure, HeadReplayReceipt};
        if receipt == HeadReplayReceipt::BUDGET_REFUSED {
            return Some(HeadReplayFailure::Budget);
        }
        if receipt == HeadReplayReceipt::UNAVAILABLE {
            return Some(HeadReplayFailure::Content);
        }
        let index = receipt.index()?;
        let Some(present) = self.head_witness_selections.with_owner(|owner| {
            owner
                .state
                .lock()
                .expect("head receipt lock")
                .selections
                .get(index)
                .is_some()
        }) else {
            return Some(if index < self.head_witness_selections.next.get() {
                HeadReplayFailure::Budget
            } else {
                HeadReplayFailure::Content
            });
        };
        if !present {
            Some(if index < self.head_witness_selections.next.get() {
                HeadReplayFailure::Budget
            } else {
                HeadReplayFailure::Content
            })
        } else {
            None
        }
    }

    pub(crate) fn same_head_receipt(
        &self,
        left: brokk_bifrost_flow_lib::taint::compose::HeadReplayReceipt,
        other: &Self,
        right: brokk_bifrost_flow_lib::taint::compose::HeadReplayReceipt,
    ) -> bool {
        use brokk_bifrost_flow_lib::taint::compose::HeadReplayReceipt;
        match (left.index(), right.index()) {
            (Some(left), Some(right)) => {
                let left = self.head_witness_selections.pin_receipt(left);
                let right = other.head_witness_selections.pin_receipt(right);
                match (left, right) {
                    (Some(left), Some(right)) => {
                        left.identity == right.identity
                            && left.origin == right.origin
                            && left.ordinary_mask == right.ordinary_mask
                            && left.recipe == right.recipe
                    }
                    _ => false,
                }
            }
            (None, None) => left == HeadReplayReceipt::LEGACY && right == HeadReplayReceipt::LEGACY,
            _ => false,
        }
    }

    /// Conservative strict-to-relaxed content correspondence only. The caller
    /// separately proves root/search correspondence, admission, completion and
    /// coverage of every removed frontier sanitizer by its declared kill set.
    /// All domains are checked; unrepresented recipes refuse correspondence.
    pub(crate) fn has_same_nonkill_inputs_with(
        &self,
        other: &Self,
        receipt_budget: &Cell<bool>,
    ) -> bool {
        // Store and type-barrier correspondence is not represented here yet.
        if !self.store_writes.is_empty()
            || !other.store_writes.is_empty()
            || !self.store_links.is_empty()
            || !other.store_links.is_empty()
            || !self.store_by_read.is_empty()
            || !other.store_by_read.is_empty()
            || !self.consulted_stores.borrow().is_empty()
            || !other.consulted_stores.borrow().is_empty()
            || !self.store_calls.is_empty()
            || !other.store_calls.is_empty()
            || !self.barriers.is_empty()
            || !other.barriers.is_empty()
        {
            return false;
        }
        if self.endpoint_projections_enabled != other.endpoint_projections_enabled
            || *self.excluded_callers.borrow() != *other.excluded_callers.borrow()
            || *self.dispatch_boundaries.borrow() != *other.dispatch_boundaries.borrow()
        {
            return false;
        }
        if *self.conditional_operational_stops.borrow()
            != *other.conditional_operational_stops.borrow()
        {
            return false;
        }
        if *self.conditional_selector_gaps.borrow() != *other.conditional_selector_gaps.borrow() {
            return false;
        }
        let declines = self.conditional_declines.borrow();
        let other_declines = other.conditional_declines.borrow();
        if declines.len() != other_declines.len()
            || !declines
                .iter()
                .zip(other_declines.iter())
                .all(|(left, right)| left == right)
        {
            return false;
        }
        // Empty admitted recipes only: the cache lost authored selector IDs.
        if !same_provider_memo(
            &self.conditional_partitions,
            &other.conditional_partitions,
            |left, right| {
                left.guard_declines == right.guard_declines
                    && left.declines == right.declines
                    && left.selector_gaps == right.selector_gaps
                    && left.sanitizer_operational_stops == right.sanitizer_operational_stops
                    && left.procedure_operational_causes == right.procedure_operational_causes
                    && left.snapshot_incomplete == right.snapshot_incomplete
                    && left.discharged_value_gaps == right.discharged_value_gaps
                    && left.baseline.is_none()
                    && left.groups.is_empty()
                    && right.baseline.is_none()
                    && right.groups.is_empty()
            },
        ) {
            return false;
        }
        // Exact full projected-flow equality is deliberately conservative.
        // Different kill-filtered flows cannot be justified by skipping a map.
        if !same_provider_memo(&self.served, &other.served, |left, right| left.handle == right.handle && Arc::ptr_eq(left.artifact(), right.artifact()))
            || !same_provider_memo(&self.partial_flows, &other.partial_flows, |left, right| left == right)
            || !same_provider_memo(&self.filtered_flows, &other.filtered_flows, |left, right| left == right)
            || !same_provider_memo(&self.conditional_partial, &other.conditional_partial, |left, right| {
                left.len() == right.len() && left.iter().zip(right).all(|((lf, lp, lo, lr), (rf, rp, ro, rr))| {
                    lf.is_none() && rf.is_none() && lp == rp && lo == ro
                        && self.compare_head_receipts(*lr, other, *rr, receipt_budget)
                })
            })
            // This private index has no complete typed equality. Only the
            // identical immutable owner establishes its whole contents.
            || !same_provider_memo(&self.call_storage_indexes, &other.call_storage_indexes, Arc::ptr_eq)
            || !same_provider_memo(&self.openness_memo, &other.openness_memo, |left, right| left == right)
            || !same_provider_memo(&self.sweeps, &other.sweeps, |left, right| left == right)
            || !same_provider_map(&self.value_obligation_accounting.borrow(), &other.value_obligation_accounting.borrow(), |left, right| left == right)
            || !same_provider_memo(&self.models, &other.models, |left, right| left == right)
            || !same_provider_map(&self.dispatched.borrow(), &other.dispatched.borrow(), |left, right| left == right)
        {
            return false;
        }
        let sources = self.frontier_sources.borrow();
        let other_sources = other.frontier_sources.borrow();
        if sources.len() != other_sources.len()
            || !sources
                .iter()
                .zip(other_sources.iter())
                .all(|(left, right)| {
                    left.evidence_site == right.evidence_site
                        && left.endpoint == right.endpoint
                        && left.event == right.event
                })
        {
            return false;
        }
        // Source judgment is post-report evidence: a strict missing path need
        // not judge the relaxed positive source. The selected question must
        // still correspond in full, and both answers remain independently owned.
        if !same_provider_map(
            &self.unjudged.borrow(),
            &other.unjudged.borrow(),
            |left, right| {
                left.source.origin == right.source.origin
                    && left.source.identity == right.source.identity
                    && left
                        .source
                        .selection
                        .has_same_inputs(&right.source.selection)
            },
        ) {
            return false;
        }
        let matches = self.consulted_matches.borrow();
        let other_matches = other.consulted_matches.borrow();
        if other_matches.keys().any(|key| !matches.contains_key(key)) {
            return false;
        }
        matches
            .iter()
            .all(|(key, left)| match other_matches.get(key) {
                Some(right) => {
                    left.execution_dependent() == right.execution_dependent()
                        && left.value().has_same_nonkill_inputs(right.value())
                }
                None => {
                    matches!(key.1, FrontierSelector::Sanitizer(_))
                        && !left.execution_dependent()
                        && left.value().only_proven_sanitizers()
                }
            })
    }

    pub(crate) fn compare_head_receipts(
        &self,
        left: brokk_bifrost_flow_lib::taint::compose::HeadReplayReceipt,
        other: &Self,
        right: brokk_bifrost_flow_lib::taint::compose::HeadReplayReceipt,
        receipt_budget: &Cell<bool>,
    ) -> bool {
        #[cfg(test)]
        {
            self.apply_test_receipt_comparison(left);
            other.observe_test_receipt_comparison(right);
        }
        use brokk_bifrost_flow_lib::taint::compose::HeadReplayFailure;
        if self.head_receipt_failure(left) == Some(HeadReplayFailure::Budget)
            || other.head_receipt_failure(right) == Some(HeadReplayFailure::Budget)
        {
            receipt_budget.set(true);
            return false;
        }
        self.same_head_receipt(left, other, right)
    }

    #[cfg(test)]
    fn observe_test_receipt_comparison(
        &self,
        receipt: brokk_bifrost_flow_lib::taint::compose::HeadReplayReceipt,
    ) {
        RECEIPT_COMPARISON_TEST.with(|slot| {
            let mut slot = slot.borrow_mut();
            let Some((_, counts)) = slot.as_mut() else {
                return;
            };
            if receipt.index() != counts.unused_index || counts.unused_index.is_none() {
                return;
            }
            let owner = self
                .head_witness_selections
                .with_owner(|owner| owner as *const HeadWitnessOwner as usize);
            if owner == counts.unused_owner {
                counts.unused_visits += 1;
            }
        });
    }

    #[cfg(test)]
    fn apply_test_receipt_comparison(
        &self,
        receipt: brokk_bifrost_flow_lib::taint::compose::HeadReplayReceipt,
    ) {
        self.observe_test_receipt_comparison(receipt);
        RECEIPT_COMPARISON_TEST.with(|slot| {
            let mut slot = slot.borrow_mut();
            let Some((mode, counts)) = slot.as_mut() else {
                return;
            };
            counts.visited += 1;
            if counts.changed != 0 {
                return;
            }
            let Some(index) = receipt.index() else { return };
            let changed = self
                .head_witness_selections
                .with_owner(|owner| {
                    let mut state = owner.state.lock().expect("head receipt lock");
                    let selections = &mut state.selections;
                    let Some(offset) = index.checked_sub(selections.base) else {
                        return false;
                    };
                    match mode {
                        ReceiptComparisonMode::EvictCompared => selections
                            .entries
                            .get_mut(offset)
                            .is_some_and(|entry| entry.take().is_some()),
                        ReceiptComparisonMode::EvictUnused => false,
                        ReceiptComparisonMode::ChangeRecipe => selections
                            .entries
                            .get_mut(offset)
                            .and_then(Option::as_mut)
                            .and_then(Arc::get_mut)
                            .is_some_and(|selection| {
                                use brokk_bifrost_analysis::analyzer::semantic::{
                                    GapKey, SemanticGapId,
                                };
                                let mut recipe =
                                    selection.recipe.as_deref().cloned().unwrap_or_default();
                                let mut gaps = recipe.discharged_value_gaps.to_vec();
                                let marker = GapKey::Gap(SemanticGapId::new(u32::MAX));
                                if gaps.contains(&marker) {
                                    gaps.retain(|gap| *gap != marker);
                                } else {
                                    gaps.push(marker);
                                }
                                recipe.discharged_value_gaps = gaps.into_boxed_slice();
                                selection.recipe = Some(Arc::new(recipe));
                                true
                            }),
                    }
                })
                .unwrap_or(false);
            counts.changed += usize::from(changed);
        });
    }

    #[cfg(test)]
    fn has_same_nonkill_inputs(&self, other: &Self) -> bool {
        self.has_same_nonkill_inputs_with(other, &Cell::new(false))
    }

    /// Borrow every sanitizer recipe in the actual consulted frontier. No
    /// lookup-key equality, allocation or additional frontier read is involved.
    pub(crate) fn all_sanitizers_match(
        &self,
        mut predicate: impl FnMut(&crate::taint_policy::BoundSanitizer) -> bool,
    ) -> bool {
        self.consulted_matches.borrow().values().all(|entry| {
            entry.value().by_procedure.values().all(|endpoints| {
                endpoints.iter().all(|endpoint| match endpoint {
                    FrontierEndpoint::Sanitizer(sanitizer) => predicate(sanitizer),
                    FrontierEndpoint::Source(_) | FrontierEndpoint::Transform(_) => true,
                })
            })
        })
    }

    /// Owned children only: the enclosing candidate charges this group's inline
    /// storage. Every visitor shares its bounded census; no owner is reacquired.
    pub(crate) fn retained_heap(&self, heap: &mut RetainedHeap) {
        let _ = self.head_witness_selections.with_owner(|owner| {
            heap.allocation(
                owner as *const HeadWitnessOwner as usize,
                std::mem::size_of::<HeadWitnessOwner>() + 2 * std::mem::size_of::<usize>(),
            );
            let guard = owner.state.lock().expect("head receipt lock");
            let selections = &guard.selections;
            heap.owned_slice(&selections.entries);
            heap.map(&selections.index);
            if let Some(charge) = &selections.index_charge {
                heap.allocation(
                    (&**charge as *const dyn std::any::Any as *const ()) as usize,
                    std::mem::size_of_val(&**charge),
                );
            }
            for selection in selections.entries.iter().flatten() {
                heap.arc(selection, |selection, heap| {
                    if let Some(recipe) = &selection.recipe {
                        heap.arc(recipe, |recipe, heap| {
                            retained_conditional_partitions(recipe, heap)
                        });
                    }
                    if let Some(Some(mask)) = &selection.ordinary_mask {
                        heap.hash_set(mask);
                    }
                });
            }
        });
        retained_procedure_memo(
            &self.served,
            heap,
            retained_exact_procedure_key,
            |handle, heap| {
                let mut artifacts = RetainedArtifactWalker::new(heap);
                artifacts.procedure(handle);
                artifacts.finish();
            },
        );
        retained_procedure_memo(
            &self.served_memo,
            heap,
            retained_exact_procedure_key,
            |handle, heap| {
                let mut artifacts = RetainedArtifactWalker::new(heap);
                artifacts.procedure(handle);
                artifacts.finish();
            },
        );
        retained_procedure_memo(
            &self.partial_flows,
            heap,
            retained_payload_key,
            |product, heap| retained_partial_flows(&product.0, heap),
        );
        retained_procedure_memo(
            &self.partial_flows_memo,
            heap,
            retained_payload_key,
            |product, heap| retained_partial_flows(&product.0, heap),
        );
        retained_procedure_memo(
            &self.filtered_flows,
            heap,
            retained_payload_key,
            |product, heap| retained_partial_flows(&product.0, heap),
        );
        retained_procedure_memo(
            &self.conditional_partitions,
            heap,
            |key, heap| retained_exact_procedure_key(&key.0, heap),
            retained_conditional_partitions,
        );
        retained_procedure_memo(
            &self.conditional_partial,
            heap,
            retained_payload_key,
            |parts, heap| {
                heap.vec(parts);
                for (function, flows, _, _) in parts {
                    if let Some(function) = function {
                        function.retained_heap(heap);
                    }
                    retained_partial_flows(flows, heap);
                }
            },
        );
        retained_procedure_memo(
            &self.call_storage_indexes,
            heap,
            retained_payload_key,
            |index, heap| {
                heap.arc(index, |index, heap| {
                    let mut artifacts = RetainedArtifactWalker::new(heap);
                    index.retained_artifacts(&mut artifacts);
                    artifacts.finish();
                });
            },
        );
        retained_procedure_memo(
            &self.openness_memo,
            heap,
            retained_payload_key,
            |openness, heap| openness.retained_heap(heap),
        );
        retained_procedure_memo(
            &self.sweeps,
            heap,
            |key, heap| retained_exact_procedure_key(&key.0, heap),
            |sweep, heap| heap.vec(&sweep.relevant_gaps),
        );

        let accounting = self.value_obligation_accounting.borrow();
        heap.map(&accounting);
        for (procedure, gaps) in accounting.iter() {
            retained_exact_procedure_key(procedure, heap);
            heap.slice(gaps);
        }
        drop(accounting);

        let declines = self.conditional_declines.borrow();
        heap.vec(&declines);
        for decline in declines.iter() {
            heap.owned_slice(decline.sanitizer.as_bytes());
            retained_string(&decline.reason, heap);
            let mut artifacts = RetainedArtifactWalker::new(heap);
            artifacts.procedure(decline.point.procedure());
            artifacts.finish();
        }
        let conditional_gaps = self.conditional_selector_gaps.borrow();
        heap.vec(&conditional_gaps);
        for gap in conditional_gaps.iter() {
            gap.retained_heap(heap);
        }
        drop(conditional_gaps);
        let models = self.models.borrow();
        heap.map(&models);
        for (call, entry) in models.iter() {
            retained_exact_procedure_key(&call.0, heap);
            retained_admitted_replay_entry(entry, heap, |entry, heap| entry.retained_heap(heap));
        }
        let dispatched = self.dispatched.borrow();
        heap.map(&dispatched);
        for (call, record) in dispatched.iter() {
            retained_exact_procedure_key(&call.0, heap);
            record.retained_heap(heap);
        }
        let boundaries = self.dispatch_boundaries.borrow();
        heap.vec(&boundaries);
        let mut artifacts = RetainedArtifactWalker::new(heap);
        for boundary in boundaries.iter() {
            boundary.retained_artifacts(&mut artifacts);
        }
        artifacts.finish();
        let matches = self.consulted_matches.borrow();
        heap.btree_map(&matches);
        for ((artifact, _), entry) in matches.iter() {
            retained_artifact_key(artifact, heap);
            retained_admitted_replay_entry(entry, heap, |matched, heap| {
                heap.arc(matched, |matched, heap| matched.retained_heap(heap));
            });
        }
        let sources = self.frontier_sources.borrow();
        heap.vec(&sources);
        for source in sources.iter() {
            retained_endpoint_identity(&source.endpoint, heap);
            let mut artifacts = RetainedArtifactWalker::new(heap);
            artifacts.locator(source.event.site());
            if let Some(site) = &source.evidence_site {
                artifacts.locator(site);
            }
            artifacts.finish();
        }
        let judgments = self.unjudged.borrow();
        heap.map(&judgments);
        for (origin, judgment) in judgments.iter() {
            let mut artifacts = RetainedArtifactWalker::new(heap);
            artifacts.locator(origin.value_flow_key().site());
            artifacts.locator(judgment.source.origin.value_flow_key().site());
            artifacts.finish();
            retained_endpoint_identity(&judgment.source.identity, heap);
            heap.arc(&judgment.source.selection, |selection, heap| {
                selection.retained_heap(heap)
            });
            if let Some(answer) = &judgment.answer {
                retained_admitted_replay_entry(answer, heap, |_, _| {});
            }
        }
        let excluded = self.excluded_callers.borrow();
        heap.vec(&excluded);
        for (file, _) in excluded.iter() {
            let (owner, root, path_capacity) = file.retained_parts();
            heap.arc(owner, |_, heap| {
                heap.add(path_capacity);
                heap.arc(root, |_, _| {});
            });
        }
        heap.vec(&self.store_writes);
        for write in &self.store_writes {
            write.retained_heap(heap);
        }
        heap.map(&self.store_links);
        for ((procedure, port), links) in &self.store_links {
            retained_exact_procedure_key(procedure, heap);
            retained_port(heap, port);
            links.retained_heap(heap);
        }
        heap.map(&self.store_by_read);
        for ((procedure, port), channels) in &self.store_by_read {
            retained_exact_procedure_key(procedure, heap);
            retained_port(heap, port);
            heap.hash_set(channels);
            for channel in channels {
                retained_string(channel, heap);
            }
        }
        let consulted_stores = self.consulted_stores.borrow();
        heap.hash_set(&consulted_stores);
        for channel in consulted_stores.iter() {
            retained_string(channel, heap);
        }
        heap.hash_set(&self.store_calls);
        for call in &self.store_calls {
            retained_exact_procedure_key(&call.0, heap);
        }
        heap.vec(&self.barriers);
        for (name, _) in &self.barriers {
            heap.owned_slice(name.as_bytes());
        }
    }
}

/// Equal domains plus every actual value; keys choose coordinates only.
fn same_provider_map<K: Eq + std::hash::Hash, T, U>(
    left: &HashMap<K, T>,
    right: &HashMap<K, U>,
    mut same: impl FnMut(&T, &U) -> bool,
) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .all(|(key, value)| right.get(key).is_some_and(|other| same(value, other)))
}

fn same_provider_memo<K: Eq + std::hash::Hash, T>(
    left: &ProcedureMemo<T, K>,
    right: &ProcedureMemo<T, K>,
    mut same: impl FnMut(&T, &T) -> bool,
) -> bool {
    same_provider_map(&left.borrow(), &right.borrow(), |left, right| {
        same(left.value(), right.value())
    })
}

fn retained_procedure_memo<T, K>(
    memo: &ProcedureMemo<T, K>,
    heap: &mut RetainedHeap,
    key: impl Fn(&K, &mut RetainedHeap),
    payload: impl Fn(&T, &mut RetainedHeap),
) {
    let memo = memo.borrow();
    heap.map(&memo);
    for (coordinate, entry) in memo.iter() {
        key(coordinate, heap);
        retained_admitted_replay_entry(entry, heap, &payload);
    }
}

pub(crate) fn retained_artifact_key(key: &SemanticArtifactKey, heap: &mut RetainedHeap) {
    heap.owned_slice(key.path().as_str().as_bytes());
    heap.owned_slice(key.adapter().name().as_bytes());
}

pub(crate) fn retained_procedure_key(key: &DurableProcedureKey, heap: &mut RetainedHeap) {
    retained_artifact_key(&key.0, heap);
}

// Exact identities are fixed-width values; map storage accounts their bytes.
// Their admitted values retain and visit the actual semantic owners.
fn retained_exact_procedure_key(_key: &ExactProcedureIdentity, _heap: &mut RetainedHeap) {}

pub(crate) fn retained_payload_key(_key: &PayloadProcedureKey, _heap: &mut RetainedHeap) {}

fn retained_partial_flows(flows: &Arc<ProcedurePartialFlows>, heap: &mut RetainedHeap) {
    heap.arc(flows, |flows, heap| {
        if let Some(detail) = &flows.detail {
            retained_string(detail, heap);
        }
        heap.vec(&flows.ports);
        for port in &flows.ports {
            retained_port(heap, port);
        }
        heap.vec(&flows.flows);
        for flow in &flows.flows {
            heap.owned_slice(&flow.crossed);
            for crossed in &flow.crossed {
                heap.owned_slice(crossed);
            }
        }
        heap.vec(&flows.discharged_gaps);
    });
}

fn retained_endpoint_identity(identity: &ResolvedEndpointIdentity, heap: &mut RetainedHeap) {
    match identity {
        ResolvedEndpointIdentity::Local {
            policy_id,
            entry_id,
        } => {
            heap.owned_slice(policy_id.as_str().as_bytes());
            heap.owned_slice(entry_id.as_str().as_bytes());
        }
        ResolvedEndpointIdentity::Catalog { catalog, entry_id } => {
            heap.owned_slice(catalog.name.as_str().as_bytes());
            heap.owned_slice(entry_id.as_str().as_bytes());
        }
        ResolvedEndpointIdentity::MatchEndpoint { endpoint_id } => {
            heap.owned_slice(endpoint_id.as_str().as_bytes())
        }
    }
}

/// A selected source question and the exact admitted answer, if it was judged.
pub(crate) struct SourceJudgment {
    pub(crate) source: UnjudgedSource,
    pub(crate) answer: Option<AdmittedReplayEntry<HopQuality>>,
}

/// The composition's provider over one workspace, one compile and one plan.
pub(crate) struct PolicyCompositionProvider<'a> {
    #[cfg(any(test, feature = "test-support"))]
    scope_reader: ScopeReader,
    /// Optional, query-owned replay snapshots for products actually built from
    /// file-local relations. Each entry is independently admitted and pinned.
    file_local_witnesses: std::cell::OnceCell<FileLocalWitnessMemo>,
    #[cfg(test)]
    test_local_witness_materializations: Cell<usize>,
    #[cfg(test)]
    test_partial_builds: RefCell<HashMap<PayloadProcedureKey, usize>>,
    #[cfg(test)]
    test_dispatch_builds: Cell<usize>,
    #[cfg(test)]
    test_dispatch_budget_stop: Cell<bool>,
    #[cfg(test)]
    test_refuse_head_receipts: Cell<bool>,
    #[cfg(test)]
    test_first_closed_decision_live_receipts: Cell<Option<usize>>,
    #[cfg(test)]
    test_first_closed_decision_exact: Cell<Option<bool>>,
    #[cfg(test)]
    test_refused_receipt_creations: Cell<usize>,
    #[cfg(test)]
    test_refused_receipt_consults: Cell<usize>,
    #[cfg(test)]
    test_call_inputs: HashMap<DurableCallSiteKey, TestCallInputs>,
    /// Control that reproduces the pre-R9 all-ordinary projection for the
    /// exact same native procedure and endpoints.
    #[cfg(test)]
    test_force_ordinary: bool,
    #[cfg(test)]
    test_legacy_empty_inventory: bool,
    /// Controlled test source at a real call point and exact location.
    #[cfg(test)]
    test_location_source: Option<(
        ExactCallSiteKey,
        brokk_bifrost_analysis::analyzer::semantic::AbstractLocation,
    )>,
    pending_call_models: RefCell<Option<(ExactCallSiteKey, CallModels)>>,
    inputs: ProviderInputBacking,
    workspace: &'a WorkspaceAnalyzer,
    discovery: PolicyDiscoveryProvider<'a, 'a>,
    execution_budget: SemanticExecutionBudget,
    plan: &'a TaintAnalysisPlan,
    /// The policy's bound external models, sorted by call.
    external_models: &'a [BoundExternalModel],
    /// Incoming calls kept per procedure, the composition's caller lane.
    max_callers_per_procedure: usize,
    // Open lazily after candidate discovery; drop operations and memos with this query.
    barrier_service: crate::taint_barriers::ValueTypeBarrierService<'a>,
    barrier_fixpoints: Cell<u64>,
    /// Distinct recomputed chop procedures, retained only for this query's metrics.
    barrier_procedures: RefCell<HashSet<DurableProcedureKey>>,
    barrier_filter: RefCell<Box<dyn ValueTypeBarrierFilter>>,
    barrier_chop: RefCell<HashSet<DurableProcedureKey>>,
    lenient_chop: RefCell<HashSet<DurableProcedureKey>>,
    strict_witnesses: RefCell<
        HashSet<(
            SourceEventKey,
            brokk_bifrost_flow_lib::value_flow::ValueFlowSinkId,
        )>,
    >,
    /// Partial-flow answers computed at query time.
    computed: Cell<u64>,
    baseline_reads_cost: ProjectionCounter,
    interior_cost: ProjectionCounter,
    overlay_cost: ProjectionCounter,
    /// Calls this provider dispatched; the run memo answered every other
    /// dispatch request.
    dispatches_made: Cell<usize>,
    /// Selects and binds the policy's sources, sanitizers and transforms.
    binder: RefCell<FrontierEndpointBinder<'a>>,
    /// The policy whose endpoints the binder matches, the memo's key.
    policy: PolicyId,
    /// The run's frontier matches and dispatches, shared with the run's other
    /// batches.
    memo: &'a CompositionMemo,
    /// Sliced selector evaluations this batch ran; the memo answered the
    /// rest.
    endpoint_evaluations: Cell<u64>,
    /// The selectors this batch could not slice, with the reason, in the
    /// order they were first evaluated.
    endpoint_widened: RefCell<Vec<(FrontierSelector, WidenReason)>>,
    /// Points-to evidence runs this batch made; the memo answered the rest.
    source_evidence_resolved: Cell<u64>,
}

/// Scoped to one test provider: the real selection and projection code still
/// consumes these resolver and model inputs at its normal query boundary.
#[cfg(test)]
struct TestCallInputs {
    answer: SemanticOutcome<DispatchResult>,
    summaries: Option<ExternalSemanticSummarySet>,
    possible_storage_output: bool,
    consults: Cell<usize>,
}

/// What the composition learned over one policy run that its batches share.
/// A policy's composed batches each build their own provider, and a
/// procedure or call two batches reach is the same blob under the same
/// selectors and the same dispatch, so the run holds these and every batch
/// reads them. Nothing here outlives the run.
///
/// - The endpoints the frontier matched: what each selector of
///   each policy bound in each blob, and the workspace-wide rows of each
///   selector that could not be sliced.
/// - Each call's dispatch: the search, the openness refinement
///   and the model lookup read one answer, so a call is dispatched once per
///   policy run. A call's models depend on the policy (its bound external
///   models and label universe), so the answer is keyed by policy too.
/// - Each call's Rust std builtin classification, which reads the call's
///   source and the workspace resolution of its method name and so is shared
///   by every policy.
///
/// Every entry carries the reads of its own build. The unit that fills an
/// entry records them as it builds; every later unit that hits the entry
/// replays them, so the read set of a unit does not depend on which unit
/// reached the shared entry first (#7262).
type ExecutionDiscovery = brokk_bifrost_flow_lib::taint::compose::ExecutionDiscovery;
type ExecutionDiscoveryKey = (PolicyId, usize, usize, usize);
type ExecutionDiscoveryEntry =
    Arc<AdmittedMemoEntry<ReplayingMemoEntry<ExecutionDiscovery, ReadKey>>>;

#[derive(Default)]
pub(crate) struct CompositionMemo {
    #[cfg(any(test, feature = "test-support"))]
    scope_owner: RunOwner,
    pub(crate) procedure_relations:
        std::rc::Rc<RefCell<Option<crate::taint_policy::RunProcedureMemo>>>,
    /// Execution-root discovery depends on the policy's label universe and
    /// the composition limits, not on the anchors a search selects, so every
    /// Output anchor of the policy run reads one answer.
    execution: RefCell<HashMap<ExecutionDiscoveryKey, ExecutionDiscoveryEntry>>,
    matches:
        RefCell<HashMap<(PolicyId, SemanticArtifactKey, FrontierSelector), FrontierMatchEntry>>,
    refusal_history: RefCell<HashMap<PolicyId, Vec<RefusalNotice>>>,
    widened: RefCell<HashMap<(PolicyId, FrontierSelector), WidenedRowsEntry>>,
    dispatches: RefCell<HashMap<(PolicyId, ExactCallSiteKey), Arc<DispatchEntry>>>,
    std_builtins: RefCell<HashMap<ExactCallSiteKey, Arc<StdBuiltinEntry>>>,
    /// The evidence of each frontier matched-value source that reached a
    /// sink, by policy, endpoint and selected site. Judging one is a
    /// points-to question, so the run asks it once for a site however many
    /// batches report a flow from it.
    evidence: RefCell<HashMap<EvidenceKey, Arc<EvidenceEntry>>>,
    /// Reads answered from a kept entry, per map, for the hit-path read
    /// parity test.
    hits: MemoHits,
    /// The order test's handle for this run, if a test asked for one.
    #[cfg(any(test, feature = "test-support"))]
    order_probe: Option<crate::taint_policy::OutputOrderProbe>,
}

#[derive(Default)]
struct MemoHits {
    execution: Cell<u64>,
    matches: Cell<u64>,
    widened: Cell<u64>,
    dispatches: Cell<u64>,
    std_builtins: Cell<u64>,
    evidence: Cell<u64>,
}

type DispatchEntry = AdmittedMemoEntry<ReplayingMemoEntry<MemoizedDispatch, ReadKey>>;
type StdBuiltinEntry = ReplayingMemoEntry<Option<IntrinsicCall>, ReadKey>;
type EvidenceEntry = AdmittedMemoEntry<ReplayingMemoEntry<HopQuality, ReadKey>>;

type AdmittedReplayEntry<T> = Arc<AdmittedMemoEntry<ReplayingMemoEntry<T, ReadKey>>>;

/// A cold fill's admission travels with its value, independently of read replay.
#[derive(Clone)]
pub(crate) struct AdmittedMemoEntry<T> {
    value: Arc<T>,
    admission: brokk_bifrost_analysis::analyzer::semantic::SemanticMemoAdmission,
}
impl<T> std::ops::Deref for AdmittedMemoEntry<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T> AdmittedMemoEntry<T> {
    pub(crate) fn with_value(&self, value: T) -> Self {
        Self {
            value: Arc::new(value),
            admission: self.admission.clone(),
        }
    }

    /// The admission receipt's owned storage, for a store that charges it.
    pub(crate) fn admission_retained_bytes(&self) -> usize {
        self.admission.retained_bytes()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct FileLocalWitnessKey(ExactProcedureIdentity);

impl brokk_bifrost_analysis::retention_budget::RetainedBytes for FileLocalWitnessKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

struct FileLocalWitnessValue {
    outcome: SemanticOutcome<brokk_bifrost_analysis::analyzer::semantic::ValueFlowSnapshot>,
    receipt: brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
}

fn local_witness_cacheable(stopped: bool, value: &FileLocalWitnessValue) -> bool {
    !stopped
        // Stable content-partial verdicts are replayable too;
        // completed_replay excludes cancellation and budget stops.
        && value.outcome.completed_replay().is_some()
        && value.outcome.available_value().is_some_and(|snapshot| !snapshot.is_execution_dependent())
        && value.receipt.reads_allow_request_replay()
        && value.receipt.reusable_closed_component()
}

struct WeightedFileLocalWitness {
    entry: Arc<AdmittedMemoEntry<FileLocalWitnessValue>>,
    bytes: usize,
}

impl brokk_bifrost_analysis::retention_budget::RetainedBytes for WeightedFileLocalWitness {
    fn retained_bytes(&self) -> usize {
        self.bytes
    }
}

struct FileLocalWitnessMemo {
    region: brokk_bifrost_analysis::retention_budget::BudgetRegion<
        FileLocalWitnessKey,
        WeightedFileLocalWitness,
    >,
    scratch: Arc<brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget>,
}

impl FileLocalWitnessMemo {
    fn new(
        budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
        scratch: Arc<brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget>,
    ) -> Self {
        Self {
            region: budget.region("policy.taint_file_local_witness", None),
            scratch,
        }
    }
}

impl Drop for FileLocalWitnessMemo {
    fn drop(&mut self) {
        self.region.invalidate_all();
    }
}

struct FileLocalWitnessHandle(
    brokk_bifrost_analysis::retention_budget::BudgetedValue<WeightedFileLocalWitness>,
);

/// The region pin outlives the cloned snapshot. Field drop order matters if
/// the entry is evicted while this interior computation still uses it.
struct LocalWitnessSnapshot {
    outcome: SemanticOutcome<brokk_bifrost_analysis::analyzer::semantic::ValueFlowSnapshot>,
    _owner: Option<FileLocalWitnessHandle>,
}

impl std::ops::Deref for FileLocalWitnessHandle {
    type Target = AdmittedMemoEntry<FileLocalWitnessValue>;
    fn deref(&self) -> &Self::Target {
        &self.0.entry
    }
}

impl AdmittedMemoStore<FileLocalWitnessKey, FileLocalWitnessValue> for FileLocalWitnessMemo {
    type Handle = FileLocalWitnessHandle;

    fn get(&self, key: &FileLocalWitnessKey) -> Option<Self::Handle> {
        self.region.get(key).map(|value| {
            FileLocalWitnessHandle(
                brokk_bifrost_analysis::retention_budget::BudgetedValue::Retained(value),
            )
        })
    }

    fn remove(&self, key: &FileLocalWitnessKey) {
        self.region.invalidate(key);
    }

    fn insert(
        &self,
        key: FileLocalWitnessKey,
        entry: AdmittedMemoEntry<FileLocalWitnessValue>,
        keep: bool,
    ) -> Self::Handle {
        let entry = Arc::new(entry);
        let bytes = if keep {
            // The census is temporary. Its owner registry and traversal stack
            // are funded incrementally, and dropped before region admission.
            let mut heap = RetainedHeap::bounded_allocated(usize::MAX, Arc::clone(&self.scratch));
            retained_admitted_entry(&entry, &mut heap, |value, heap| {
                value.receipt.retained_heap(heap);
                if let Some(snapshot) = value.outcome.available_value() {
                    let mut visitor = RetainedArtifactWalker::new(heap);
                    snapshot.retained_allocations_for_cache(&mut visitor);
                    visitor.finish();
                }
            });
            if heap.is_refused() {
                None
            } else {
                heap.bytes()
                    .checked_add(std::mem::size_of::<WeightedFileLocalWitness>())
            }
        } else {
            None
        };
        let value = WeightedFileLocalWitness {
            entry,
            bytes: bytes.unwrap_or(0),
        };
        if bytes.is_some() {
            FileLocalWitnessHandle(self.region.insert(key, value))
        } else {
            FileLocalWitnessHandle(
                brokk_bifrost_analysis::retention_budget::BudgetedValue::request_only(value),
            )
        }
    }
}

/// Where [`read_admitted`] keeps entries. A plain map keeps every entry for
/// its owner's lifetime; a budgeted store may drop entries under memory
/// pressure, which only turns a later hit into a cold fill.
pub(crate) trait AdmittedMemoStore<K, T> {
    type Handle: std::ops::Deref<Target = AdmittedMemoEntry<T>>;
    fn get(&self, key: &K) -> Option<Self::Handle>;
    fn remove(&self, key: &K);
    /// Keep `entry` under `key` when `keep` holds, and return a handle to it.
    fn insert(&self, key: K, entry: AdmittedMemoEntry<T>, keep: bool) -> Self::Handle;
}

impl<K: Eq + std::hash::Hash, T> AdmittedMemoStore<K, T>
    for RefCell<HashMap<K, Arc<AdmittedMemoEntry<T>>>>
{
    type Handle = Arc<AdmittedMemoEntry<T>>;
    fn get(&self, key: &K) -> Option<Self::Handle> {
        self.borrow().get(key).cloned()
    }
    fn remove(&self, key: &K) {
        self.borrow_mut().remove(key);
    }
    fn insert(&self, key: K, entry: AdmittedMemoEntry<T>, keep: bool) -> Self::Handle {
        let entry = Arc::new(entry);
        if keep {
            self.borrow_mut().insert(key, Arc::clone(&entry));
        }
        entry
    }
}

/// Visit the actual admitted owner and its value in the caller's single
/// bounded census. The payload callback counts owned children, not inline T.
/// This neither replays reads nor reacquires semantic capabilities.
pub(crate) fn retained_admitted_entry<T>(
    entry: &Arc<AdmittedMemoEntry<T>>,
    heap: &mut RetainedHeap,
    payload: impl FnOnce(&T, &mut RetainedHeap),
) {
    heap.arc(entry, |entry, heap| {
        let mut artifacts = RetainedArtifactWalker::new(heap);
        entry.admission.retained_allocations(&mut artifacts);
        artifacts.finish();
        heap.arc(&entry.value, payload);
    });
}

/// Captured read receipts and the charge control are owners of the selected
/// replay entry too; visiting its payload alone would omit those allocations.
pub(crate) fn retained_admitted_replay_entry<T>(
    entry: &AdmittedReplayEntry<T>,
    heap: &mut RetainedHeap,
    payload: impl FnOnce(&T, &mut RetainedHeap),
) {
    retained_admitted_entry(entry, heap, |entry, heap| {
        let reads = entry.captured_reads();
        if let Some(keys) = reads.replay(
            |keys| Some(Arc::clone(keys)),
            |receipt| {
                receipt.retained_heap(heap);
                None
            },
        ) {
            heap.arc(&keys, |keys, heap| {
                for key in keys {
                    retained_read_key(heap, key);
                }
            });
        }
        for refusal in [&reads.first_refusal, &reads.first_execution_refusal]
            .into_iter()
            .flatten()
        {
            retained_string(&refusal.reason, heap);
        }
        if let Some((identity, bytes)) = entry.allocation_charge().retained_control_allocation() {
            heap.allocation(identity, bytes);
        }
        payload(entry.value(), heap);
    });
}

fn retained_string(value: &String, heap: &mut RetainedHeap) {
    if value.capacity() != 0 {
        heap.allocation(value.as_ptr() as usize, value.capacity());
    }
}

/// A replayed value that also keeps its actual admission descriptor alive.
struct AdmittedReplayValue<T>(AdmittedReplayEntry<T>);
impl<T> std::ops::Deref for AdmittedReplayValue<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.0.value.value()
    }
}

/// Borrow the ledger only for capture/probe, never across the cold build.
/// Rejected entries and borrowed handles close before the replacement fill.
pub(crate) fn read_admitted<K, T: Send + Sync + 'static, E, S: AdmittedMemoStore<K, T>>(
    entries: &S,
    key: K,
    reacquirer: Option<&dyn brokk_bifrost_analysis::analyzer::semantic::MemoDependencyReacquirer>,
    with_budget: impl Fn(
        &mut dyn FnMut(&mut brokk_bifrost_analysis::analyzer::semantic::SemanticBudget),
    ),
    build: impl FnOnce() -> Result<T, E>,
    keep: impl FnOnce(&T) -> bool,
    hit: impl FnOnce(),
) -> Result<S::Handle, E> {
    read_admitted_with_cold(
        entries,
        key,
        None,
        reacquirer,
        with_budget,
        build,
        keep,
        hit,
        |_| false,
        |_, _| {},
    )
}

/// Like `read_admitted`, but lets an eligible retained cold result reuse the
/// already-open admission interval before it is dropped. Hits never invoke it.
/// A supplied lookup result avoids probing the same store twice.
#[allow(clippy::too_many_arguments)]
pub(crate) fn read_admitted_with_cold<
    K,
    T: Send + Sync + 'static,
    E,
    S: AdmittedMemoStore<K, T>,
>(
    entries: &S,
    key: K,
    prefetched: Option<Option<S::Handle>>,
    reacquirer: Option<&dyn brokk_bifrost_analysis::analyzer::semantic::MemoDependencyReacquirer>,
    with_budget: impl Fn(
        &mut dyn FnMut(&mut brokk_bifrost_analysis::analyzer::semantic::SemanticBudget),
    ),
    build: impl FnOnce() -> Result<T, E>,
    keep: impl FnOnce(&T) -> bool,
    hit: impl FnOnce(),
    eligible: impl FnOnce(&S::Handle) -> bool,
    cold: impl FnOnce(
        &brokk_bifrost_analysis::analyzer::semantic::SemanticBudgetReplaySnapshot,
        &S::Handle,
    ),
) -> Result<S::Handle, E> {
    if let Some(entry) = prefetched.unwrap_or_else(|| entries.get(&key)) {
        let mut accepted = false;
        with_budget(&mut |budget| {
            accepted = budget
                .admit_memo_hit_with(&entry.admission, reacquirer)
                .is_ok()
        });
        if accepted {
            hit();
            return Ok(entry);
        }
        entries.remove(&key);
        drop(entry);
    }
    let mut before = None;
    with_budget(&mut |budget| {
        before = Some(budget.replay_snapshot());
    });
    let value = Arc::new(build()?);
    let mut admission = None;
    with_budget(&mut |budget| {
        admission = Some(budget.memo_admission_since(before.as_ref().unwrap(), &value))
    });
    let keep = keep(&value);
    let entry = AdmittedMemoEntry {
        value,
        admission: admission.unwrap(),
    };
    let entry = entries.insert(key, entry, keep);
    if eligible(&entry) {
        cold(before.as_ref().unwrap(), &entry);
    }
    Ok(entry)
}

/// The entry of `entries` under `key`, built by `build` when absent and kept
/// when `keep` accepts the built [`ReplayingMemoEntry`] (allowing callers to
/// check unconditional `entry.execution_dependent()` as well as the value).
#[allow(clippy::too_many_arguments)]
fn read_shared_entry<K: Eq + std::hash::Hash, V: Send + Sync + 'static, E>(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    store: &'static str,
    scope: brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope,
    #[cfg(any(test, feature = "test-support"))] owner: ScopeOwner,
    #[cfg(any(test, feature = "test-support"))] reader: ScopeReader,
    entries: &RefCell<HashMap<K, AdmittedReplayEntry<V>>>,
    hits: &Cell<u64>,
    key: K,
    with_budget: impl Fn(
        &mut dyn FnMut(&mut brokk_bifrost_analysis::analyzer::semantic::SemanticBudget),
    ),
    build: impl FnOnce() -> Result<V, E>,
    keep: impl FnOnce(&ReplayingMemoEntry<V, ReadKey>) -> bool,
) -> Result<AdmittedReplayValue<V>, E> {
    #[cfg(any(test, feature = "test-support"))]
    assert_scope_owner(scope, owner, reader);
    let capability = memo_attribution(analyzer);
    let mut admitted = None;
    let replayed = ReplayingMemo::new(()).read(&capability, |_, capture| {
        let entry = read_admitted(
            entries,
            key,
            None,
            with_budget,
            // The build charges the request's semantic budget directly; its
            // refusals join the entry's capture as their verdict, beside
            // their ambient marks.
            || {
                capture.try_build(|| {
                    brokk_bifrost_analysis::analyzer::i_analyzer::join_semantic_refusals(
                        analyzer, build,
                    )
                })
            },
            |entry| {
                let retainable = entry.retainable_in(scope);
                if !retainable {
                    let counter = match scope {
                        brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Unit => {
                            "memo.not_retained.unit.policy_shared"
                        }
                        _ => "memo.not_retained.run.policy_shared",
                    };
                    brokk_bifrost_core::profiling::profile_count_labeled(counter, store, 1);
                }
                retainable && keep(entry)
            },
            || hits.set(hits.get() + 1),
        )?;
        let value = Arc::clone(&entry.value);
        admitted = Some(entry);
        Ok::<_, E>(value)
    })?;
    drop(replayed);
    Ok(AdmittedReplayValue(
        admitted.expect("a replayed read selected its admitted entry"),
    ))
}

/// The entry of `entries` under `key`, built by `build` when absent and kept
/// when `keep` accepts the built value. The build records its reads into the
/// entry, and every read replays them into the current capture, whether this
/// read built the entry or found it.
#[allow(clippy::too_many_arguments)]
fn read_shared<K: Eq + std::hash::Hash, V: Send + Sync + 'static, E>(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    store: &'static str,
    scope: brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope,
    #[cfg(any(test, feature = "test-support"))] owner: ScopeOwner,
    #[cfg(any(test, feature = "test-support"))] reader: ScopeReader,
    entries: &RefCell<HashMap<K, AdmittedReplayEntry<V>>>,
    hits: &Cell<u64>,
    key: K,
    with_budget: impl Fn(
        &mut dyn FnMut(&mut brokk_bifrost_analysis::analyzer::semantic::SemanticBudget),
    ),
    build: impl FnOnce() -> Result<V, E>,
    keep: impl FnOnce(&V) -> bool,
) -> Result<AdmittedReplayValue<V>, E> {
    read_shared_entry(
        analyzer,
        store,
        scope,
        #[cfg(any(test, feature = "test-support"))]
        owner,
        #[cfg(any(test, feature = "test-support"))]
        reader,
        entries,
        hits,
        key,
        with_budget,
        build,
        |entry| keep(entry.value()),
    )
}

fn read_shared_unbudgeted<K: Eq + std::hash::Hash, V, E>(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    entries: &RefCell<HashMap<K, Arc<ReplayingMemoEntry<V, ReadKey>>>>,
    hits: &Cell<u64>,
    key: K,
    build: impl FnOnce() -> Result<V, E>,
    keep: impl FnOnce(&V) -> bool,
) -> Result<impl std::ops::Deref<Target = V>, E> {
    let capability = memo_attribution(analyzer);
    ReplayingMemo::new(()).read(&capability, |_, capture| {
        if let Some(entry) = entries.borrow().get(&key) {
            hits.set(hits.get() + 1);
            return Ok(Arc::clone(entry));
        }
        let entry = Arc::new(capture.try_build(build)?);
        let retainable = entry
            .retainable_in(brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Run);
        if !retainable {
            brokk_bifrost_core::profile_count!("memo.not_retained.run.policy_unbudgeted", 1);
        }
        if retainable && keep(entry.value()) {
            entries.borrow_mut().insert(key, Arc::clone(&entry));
        }
        Ok(entry)
    })
}

/// The refusals of `entries`, preserving each row's distinct typed causes.
/// A verdict from a build
/// that depended on its execution has an additional uncertified contribution.
/// Preserve its known operational inventory before deduplicating retained detail.
fn merged_refusals<'m>(
    entries: impl Iterator<Item = &'m FrontierMatchEntry>,
) -> Vec<RefusalNotice> {
    let mut messages = entries
        .flat_map(|entry| {
            let execution_dependent = entry.execution_dependent();
            entry
                .value()
                .refusals
                .iter()
                .cloned()
                .flat_map(move |refusal| {
                    if execution_dependent {
                        let unknown = refusal.clone().into_operational();
                        [Some(refusal), Some(unknown)]
                    } else {
                        [Some(refusal), None]
                    }
                    .into_iter()
                    .flatten()
                })
        })
        .collect::<Vec<_>>();
    normalize_refusals(&mut messages);
    messages
}

fn normalize_refusals(messages: &mut Vec<RefusalNotice>) {
    use brokk_bifrost_flow_lib::taint::compose::{BudgetLane, IncompleteCause, OperationalCause};
    let cause_order = |cause| match cause {
        IncompleteCause::Operational(OperationalCause::Provider) => 0,
        IncompleteCause::Operational(OperationalCause::Cancelled) => 1,
        IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Procedures)) => 2,
        IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Hops)) => 3,
        IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::CallersPerProcedure)) => {
            4
        }
        IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Semantic)) => 5,
        IncompleteCause::Content => 6,
    };
    messages.sort_by(|left, right| {
        left.message
            .cmp(&right.message)
            .then_with(|| cause_order(left.cause()).cmp(&cause_order(right.cause())))
    });
    messages.dedup_by(|left, right| left.message == right.message && left.cause() == right.cause());
    // A row's content verdict cannot outrank any operational contributor.
    // Distinct operational causes remain separate existing typed notices.
    let operational = messages
        .iter()
        .filter(|notice| notice.cause() != IncompleteCause::Content)
        .map(|notice| notice.message.clone())
        .collect::<HashSet<_>>();
    messages.retain(|notice| {
        notice.cause() != IncompleteCause::Content || !operational.contains(&notice.message)
    });
}

impl CompositionMemo {
    #[cfg(test)]
    pub(crate) fn dispatch_count_for_test(&self) -> usize {
        self.dispatches.borrow().len()
    }

    #[cfg(test)]
    pub(crate) fn assert_content_dispatches_for_test(&self) {
        let entries = self.dispatches.borrow();
        assert!(!entries.is_empty(), "the fixture must retain dispatches");
        assert!(
            entries.values().all(|entry| !entry.execution_dependent()),
            "dispatch fills must be content-only"
        );
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn with_order_probe(
        mut self,
        probe: Option<crate::taint_policy::OutputOrderProbe>,
    ) -> Self {
        self.order_probe = probe;
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn order_probe(&self) -> Option<&crate::taint_policy::OutputOrderProbe> {
        self.order_probe.as_ref()
    }

    /// Report-only history, independent of memo rollback and unit diagnostics.
    pub(crate) fn run_refusal_messages(&self, policy: &PolicyId) -> Vec<RefusalNotice> {
        self.refusal_history
            .borrow()
            .get(policy)
            .cloned()
            .unwrap_or_default()
    }

    fn record_refusals(&self, policy: &PolicyId, entry: &FrontierMatchEntry) {
        let mut history = self.refusal_history.borrow_mut();
        let notices = history.entry(policy.clone()).or_default();
        notices.extend(merged_refusals(std::iter::once(entry)));
        normalize_refusals(notices);
    }

    pub(crate) fn execution_discovery<E>(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        key: ExecutionDiscoveryKey,
        with_budget: impl Fn(
            &mut dyn FnMut(&mut brokk_bifrost_analysis::analyzer::semantic::SemanticBudget),
        ),
        build: impl FnOnce() -> Result<ExecutionDiscovery, E>,
    ) -> Result<ExecutionDiscovery, E> {
        // A discovery with an operational gap is not kept: another unit
        // repeats it under its own budget and decides its own stop.
        let result = read_shared(
            analyzer,
            "execution",
            brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Run,
            #[cfg(any(test, feature = "test-support"))]
            self.scope_owner.0,
            #[cfg(any(test, feature = "test-support"))]
            ScopeReader {
                unit: ScopeOwner::Unit(0),
                run: self.scope_owner.0,
            },
            &self.execution,
            &self.hits.execution,
            key,
            with_budget,
            build,
            |discovery| {
                !discovery.incomplete.iter().any(|gap| {
                    matches!(
                        gap.cause(),
                        brokk_bifrost_flow_lib::taint::compose::IncompleteCause::Operational(_)
                    )
                })
            },
        )?;
        Ok((*result).clone())
    }

    /// Retry overlays see only the charged entries present at batch entry.
    /// Values are immutable replay receipts; cloning their Arcs preserves reads.
    pub(crate) fn retry_overlay(&self, checkpoint: &ChargedEntriesCheckpoint) -> Self {
        let overlay = Self {
            procedure_relations: std::rc::Rc::clone(&self.procedure_relations),
            execution: RefCell::new(self.execution.borrow().clone()),
            matches: RefCell::new(self.matches.borrow().clone()),
            widened: RefCell::new(self.widened.borrow().clone()),
            dispatches: RefCell::new(self.dispatches.borrow().clone()),
            evidence: RefCell::new(self.evidence.borrow().clone()),
            std_builtins: RefCell::new(self.std_builtins.borrow().clone()),
            #[cfg(any(test, feature = "test-support"))]
            order_probe: self.order_probe.clone(),
            #[cfg(any(test, feature = "test-support"))]
            scope_owner: RunOwner(self.scope_owner.0),
            ..Self::default()
        };
        overlay.restore_charged_entries(checkpoint);
        overlay
    }

    pub(crate) fn merge_retry_history(&self, overlay: &Self) {
        let mut history = self.refusal_history.borrow_mut();
        for (policy, additions) in overlay.refusal_history.borrow().iter() {
            let notices = history.entry(policy.clone()).or_default();
            notices.extend(additions.iter().cloned());
            normalize_refusals(notices);
        }
    }

    /// Publish charged entries only after their unit completes. A stopped
    /// overlay is dropped together with restoration of its budget checkpoint.
    pub(crate) fn merge_retry_overlay(&self, overlay: Self) {
        self.merge_retry_history(&overlay);
        self.execution
            .borrow_mut()
            .extend(overlay.execution.into_inner());
        self.matches
            .borrow_mut()
            .extend(overlay.matches.into_inner());
        self.widened
            .borrow_mut()
            .extend(overlay.widened.into_inner());
        self.dispatches
            .borrow_mut()
            .extend(overlay.dispatches.into_inner());
        self.evidence
            .borrow_mut()
            .extend(overlay.evidence.into_inner());
    }

    /// The keys of `policy`'s entries whose hit skips a semantic charge. These
    /// are the maps a search fills while it charges the run's budget; a hit
    /// there lets a later search skip a charge a from-scratch run pays.
    /// `std_builtins` is not one: it takes no budget. An earlier batch of the
    /// same policy (its sinks split across root plans) may already hold
    /// entries; a from-scratch run holds them too, so they stay.
    pub(crate) fn charged_entries_checkpoint(&self, policy: &PolicyId) -> ChargedEntriesCheckpoint {
        fn keys<K: Clone + Eq + std::hash::Hash, V>(
            map: &RefCell<HashMap<K, V>>,
            owner: impl Fn(&K) -> bool,
        ) -> HashSet<K> {
            map.borrow()
                .keys()
                .filter(|key| owner(key))
                .cloned()
                .collect()
        }
        ChargedEntriesCheckpoint {
            policy: policy.clone(),
            execution: keys(&self.execution, |key| &key.0 == policy),
            matches: keys(&self.matches, |key| &key.0 == policy),
            widened: keys(&self.widened, |key| &key.0 == policy),
            dispatches: keys(&self.dispatches, |key| &key.0 == policy),
            evidence: keys(&self.evidence, |key| &key.0 == policy),
        }
    }

    /// Drop the entries of the checkpoint's policy that were added after it,
    /// when the budget their charges were made against is restored. Entries
    /// are only ever inserted, so this undoes the abandoned attempt exactly.
    /// Reusing one would let the fallback skip a charge a from-scratch run
    /// pays, and the ledger would then bill a later search for rows the
    /// skipped one had already paid for (#10560).
    pub(crate) fn restore_charged_entries(&self, checkpoint: &ChargedEntriesCheckpoint) {
        let policy = &checkpoint.policy;
        self.execution
            .borrow_mut()
            .retain(|key, _| &key.0 != policy || checkpoint.execution.contains(key));
        self.matches
            .borrow_mut()
            .retain(|key, _| &key.0 != policy || checkpoint.matches.contains(key));
        self.widened
            .borrow_mut()
            .retain(|key, _| &key.0 != policy || checkpoint.widened.contains(key));
        self.dispatches
            .borrow_mut()
            .retain(|key, _| &key.0 != policy || checkpoint.dispatches.contains(key));
        self.evidence
            .borrow_mut()
            .retain(|key, _| &key.0 != policy || checkpoint.evidence.contains(key));
    }
}

/// One policy's charged memo keys at a point in the run; see
/// [`CompositionMemo::charged_entries_checkpoint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChargedEntriesCheckpoint {
    policy: PolicyId,
    execution: HashSet<ExecutionDiscoveryKey>,
    matches: HashSet<(PolicyId, SemanticArtifactKey, FrontierSelector)>,
    widened: HashSet<(PolicyId, FrontierSelector)>,
    dispatches: HashSet<(PolicyId, ExactCallSiteKey)>,
    evidence: HashSet<EvidenceKey>,
}

impl PolicyCompositionProvider<'_> {
    fn retain_head_witness_selection(
        &self,
        served: &ServedProcedure,
        origin: PartialFlowOrigin,
        recipe: Option<&ConditionalPartitions>,
        masks: Option<CallProjectionMasks<'_>>,
    ) -> brokk_bifrost_flow_lib::taint::compose::HeadReplayReceipt {
        use brokk_bifrost_flow_lib::taint::compose::HeadReplayReceipt;
        #[cfg(test)]
        if self.test_refuse_head_receipts.get() {
            self.test_refused_receipt_creations
                .set(self.test_refused_receipt_creations.get() + 1);
            return HeadReplayReceipt::BUDGET_REFUSED;
        }
        #[cfg(test)]
        {
            // Admit and discard a distinct, real receipt while this owner is
            // still active. The candidate proof never receives this ID.
            let admit_extra = RECEIPT_COMPARISON_TEST.with(|slot| {
                let mut slot = slot.borrow_mut();
                let Some((ReceiptComparisonMode::EvictUnused, counts)) = slot.as_mut() else {
                    return false;
                };
                if counts.issued != 0 || counts.admitting {
                    return false;
                }
                counts.admitting = true;
                true
            });
            if admit_extra {
                use brokk_bifrost_analysis::analyzer::semantic::{GapKey, SemanticGapId};
                let extra = ConditionalPartitions {
                    discharged_value_gaps: vec![GapKey::Gap(SemanticGapId::new(u32::MAX))]
                        .into_boxed_slice(),
                    ..Default::default()
                };
                let receipt =
                    self.retain_head_witness_selection(served, origin, Some(&extra), None);
                let removed = receipt.index().and_then(|index| {
                    self.inputs
                        .head_witness_selections
                        .with_owner(|owner| {
                            let owner_id = owner as *const HeadWitnessOwner as usize;
                            let mut state = owner.state.lock().expect("head receipt lock");
                            let selections = &mut state.selections;
                            let entry = index
                                .checked_sub(selections.base)
                                .and_then(|offset| selections.entries.get_mut(offset))?;
                            entry.take().map(|_| (owner_id, index))
                        })
                        .flatten()
                });
                if removed.is_some() {
                    assert_eq!(
                        self.inputs.head_receipt_failure(receipt),
                        Some(brokk_bifrost_flow_lib::taint::compose::HeadReplayFailure::Budget),
                        "the discarded issued receipt must report a budget eviction"
                    );
                }
                RECEIPT_COMPARISON_TEST.with(|slot| {
                    let mut slot = slot.borrow_mut();
                    let (_, counts) = slot.as_mut().expect("receipt test scope");
                    counts.admitting = false;
                    if let Some((owner, index)) = removed {
                        counts.issued += 1;
                        counts.evicted += 1;
                        counts.changed += 1;
                        counts.unused_owner = Some(owner);
                        counts.unused_index = Some(index);
                    }
                });
            }
        }
        let slot = match (origin, recipe.is_none() && masks.is_none()) {
            (PartialFlowOrigin::FileLocal, true) => 0,
            (PartialFlowOrigin::Workspace, true) => 1,
            (PartialFlowOrigin::FileLocal, false) => 2,
            (PartialFlowOrigin::Workspace, false) => 3,
        };
        let identity = served.handle.exact_identity();
        use std::hash::{Hash, Hasher};
        let mut identity_hasher = std::collections::hash_map::DefaultHasher::new();
        identity.hash(&mut identity_hasher);
        let identity_hint = identity_hasher.finish();
        let budget = Arc::clone(self.binder.borrow().frontier_memory_budget());
        let Some(owner_pin) = self.inputs.head_witness_selections.active_owner(&budget) else {
            return HeadReplayReceipt::BUDGET_REFUSED;
        };
        let mut owner = owner_pin.state.lock().expect("head receipt lock");
        let selections = &mut owner.selections;
        if let Some(receipt) = selections
            .index
            .get(&identity_hint)
            .map(|recent| recent[slot])
            && let Some(entry) = receipt.index().and_then(|index| selections.get(index))
            && entry.identity == identity
            && entry.origin == origin
            && entry.recipe.as_deref() == recipe
            && entry.ordinary_mask.as_ref().map(|mask| mask.as_ref())
                == masks.map(|mask| mask.ordinary)
        {
            return receipt;
        }
        let Some(receipt) = HeadReplayReceipt::from_index(selections.len) else {
            return HeadReplayReceipt::BUDGET_REFUSED;
        };
        let mut heap = RetainedHeap::bounded_allocated(usize::MAX, Arc::clone(&budget));
        if let Some(recipe) = recipe {
            retained_conditional_partitions(recipe, &mut heap);
            heap.add_allocation(
                std::mem::size_of::<ConditionalPartitions>() + 2 * std::mem::size_of::<usize>(),
            );
        }
        if let Some(mask) = masks.and_then(|masks| masks.ordinary) {
            heap.hash_set(mask);
        }
        heap.add_allocation(
            std::mem::size_of::<HeadWitnessSelection>() + 2 * std::mem::size_of::<usize>(),
        );
        let Some(bytes) = (!heap.is_refused()).then(|| heap.bytes()) else {
            return HeadReplayReceipt::BUDGET_REFUSED;
        };
        drop(heap);
        // Reclaimable optional reservations never invoke pressure callbacks,
        // so holding the selection lock here cannot reenter this owner.
        let Ok(charge) = budget.try_reserve_reclaimable_optional(bytes) else {
            return HeadReplayReceipt::BUDGET_REFUSED;
        };
        let live = selections.len - selections.base;
        if live == selections.entries.len() {
            let Some(capacity) = selections.entries.len().max(4).checked_mul(2) else {
                return HeadReplayReceipt::BUDGET_REFUSED;
            };
            let Some(raw) =
                capacity.checked_mul(std::mem::size_of::<Option<Arc<HeadWitnessSelection>>>())
            else {
                return HeadReplayReceipt::BUDGET_REFUSED;
            };
            let bytes = brokk_bifrost_core::allocation_size::allocation_size(raw);
            let Ok(table_charge) = budget.try_reserve_reclaimable_optional(bytes) else {
                return HeadReplayReceipt::BUDGET_REFUSED;
            };
            let mut slots = Box::<[Option<Arc<HeadWitnessSelection>>]>::new_uninit_slice(capacity);
            for slot in &mut slots {
                slot.write(None);
            }
            // SAFETY: each slot was initialized above.
            let mut slots = unsafe { slots.assume_init() };
            for (destination, source) in slots.iter_mut().zip(selections.entries.iter_mut()) {
                *destination = source.take();
            }
            let old = std::mem::replace(&mut selections.entries, slots);
            drop(old);
            selections.table_charge = Some(table_charge);
        }
        let selection = Arc::new(HeadWitnessSelection {
            identity,
            origin,
            recipe: recipe.map(|recipe| Arc::new(recipe.clone())),
            ordinary_mask: masks.map(|masks| masks.ordinary.cloned()),
            _charge: charge,
        });
        selections.entries[live] = Some(selection);
        selections.len += 1;
        self.inputs.head_witness_selections.next.set(selections.len);
        if !selections.index.contains_key(&identity_hint) {
            let HeadWitnessSelections {
                index,
                index_charge,
                ..
            } = &mut *selections;
            if !brokk_bifrost_flow_lib::taint::compose::grow_frontier_map_with(
                index,
                index_charge,
                |bytes| {
                    budget
                        .try_reserve_reclaimable_optional(bytes.saturating_add(
                            brokk_bifrost_core::allocation_size::allocation_size(
                                std::mem::size_of::<
                                    brokk_bifrost_core::execution_memory_budget::ReclaimableMemoryReservation,
                                >(),
                            ),
                        ))
                        .ok()
                        .map(|owner| Box::new(owner) as Box<dyn std::any::Any + Send + Sync>)
                },
            ) {
                // The receipt remains valid; only the disposable dedup index
                // was refused or reset, so a later projection may allocate again.
                return receipt;
            }
        }
        selections
            .index
            .entry(identity_hint)
            .or_insert([HeadReplayReceipt::LEGACY; 4])[slot] = receipt;
        receipt
    }

    fn local_witness_snapshot(
        &self,
        handle: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<LocalWitnessSnapshot, TaintPolicyCompileError> {
        if request.stop_observed() {
            let outcome =
                file_local_procedure_relations(handle, &OracleCallContext::empty(), request)
                    .map_err(TaintPolicyCompileError::semantic_provider)?;
            return Ok(LocalWitnessSnapshot {
                outcome,
                _owner: None,
            });
        }
        let memo = self.file_local_witnesses.get_or_init(|| {
            FileLocalWitnessMemo::new(
                self.workspace.retention_budget(),
                Arc::clone(self.binder.borrow().frontier_memory_budget()),
            )
        });
        let oracle = self.workspace.semantic_oracle_provider();
        let request = RefCell::new(request);
        let stopped = Cell::new(false);
        let hit = Cell::new(false);
        let owner = read_admitted(
            memo,
            FileLocalWitnessKey(handle.exact_identity()),
            Some(&oracle),
            |f| f(request.borrow_mut().budget),
            || {
                let (outcome, receipt) =
                    brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture(
                        self.workspace.analyzer(),
                        || {
                            #[cfg(test)]
                            self.test_local_witness_materializations.set(
                                self.test_local_witness_materializations
                                    .get()
                                    .saturating_add(1),
                            );
                            let mut request_ref = request.borrow_mut();
                            let request = &mut **request_ref;
                            let outcome = file_local_procedure_relations(
                                handle,
                                &OracleCallContext::empty(),
                                request,
                            )
                            .map_err(TaintPolicyCompileError::semantic_provider);
                            stopped.set(request.stop_observed());
                            outcome
                        },
                    );
                Ok::<_, TaintPolicyCompileError>(FileLocalWitnessValue {
                    outcome: outcome?,
                    receipt,
                })
            },
            |value| local_witness_cacheable(stopped.get(), value),
            || hit.set(true),
        )?;
        owner.receipt.replay(self.workspace.analyzer());
        let outcome = if hit.get() {
            owner
                .outcome
                .completed_replay()
                .expect("only completed verdicts are memoized")
        } else {
            owner.outcome.clone()
        };
        Ok(LocalWitnessSnapshot {
            outcome,
            _owner: Some(owner),
        })
    }

    fn call_structure(
        &self,
        call: &DurableCallSiteKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<brokk_bifrost_flow_lib::composition::CallStructureDispatch, TaintPolicyCompileError>
    {
        #[cfg(test)]
        if let Some(input) = self.test_call_inputs.get(call) {
            input.consults.set(input.consults.get() + 1);
            let handle = self.procedure(&call.0, request)?;
            let site = handle
                .resolve_durable_call(call)
                .map_err(TaintPolicyCompileError::CandidateLocatorRefusal)?
                .ok_or_else(|| {
                    TaintPolicyCompileError::SemanticUnavailable(
                        "test call is not in its selected procedure".into(),
                    )
                })?;
            return Ok(brokk_bifrost_flow_lib::composition::CallStructureDispatch {
                handle: site,
                answer: input.answer.clone(),
            });
        }
        CallStructureProvider::dispatch(&self.discovery, call, request)
    }

    /// Decide one reached call against the same raw answer and selected models
    /// that will be used to construct its ordinary dispatch.
    fn exact_call_eligible(
        &self,
        raw: &brokk_bifrost_flow_lib::composition::CallStructureDispatch,
        models: &CallModels,
        request: &mut SemanticRequest<'_>,
    ) -> Result<bool, TaintPolicyCompileError> {
        let handle = raw.handle.procedure();
        let row = handle
            .semantics()
            .call_site(raw.handle.id())
            .expect("selected call belongs to procedure");
        if brokk_bifrost_analysis::analyzer::semantic::closed_call_transfer(
            handle.semantics().certified_call(row.id),
            brokk_bifrost_analysis::analyzer::semantic::CallContinuationKind::Normal,
        )
        .is_none()
            || self
                .inputs
                .store_calls
                .contains(&(handle.exact_identity(), row.id))
            || self
                .external_models
                .iter()
                .any(|model| model.call.exact_key() == (handle.exact_identity(), row.id))
        {
            return Ok(false);
        }
        let (proof, refusal) = request.judged_with_refusal(|request| {
            brokk_bifrost_analysis::analyzer::semantic::icfg::undischarged_call_evaluation_gaps(
                self.workspace,
                handle,
                row,
                request,
            )
        });
        let gaps = proof
            .value
            .map_err(TaintPolicyCompileError::semantic_provider)?;
        if request.cancellation.is_cancelled() {
            self.discovery.require_outcome(
                &SemanticOutcome::<()>::Cancelled {
                    partial: None,
                    work: Default::default(),
                },
                "closed-call caller evaluation",
            )?;
        }
        if let Some(refusal) = refusal {
            self.discovery.require_outcome(
                &SemanticOutcome::<()>::ExceededBudget {
                    partial: None,
                    exceeded: refusal.exceeded,
                    work: Default::default(),
                },
                "closed-call caller evaluation",
            )?;
        }
        if request.stop_observed() || !gaps.is_empty() {
            return Ok(false);
        }
        self.discovery
            .require_outcome(&raw.answer, "closed-call model selection")?;
        if brokk_bifrost_analysis::analyzer::semantic::icfg::closed_call_outcome(&raw.answer)
            .is_none()
        {
            return Ok(false);
        }
        let conversion = brokk_bifrost_flow_lib::composition::LocalTransferDiscovery::call_conversion_may_run_user_code(
            &self.discovery, &raw.handle, &raw.answer, request,
        )?;
        self.discovery
            .require_outcome(&conversion, "closed-call conversion")?;
        let admissible = raw.answer.available_value().is_some_and(|answer| {
            brokk_bifrost_flow_lib::value_flow::closed_call_arms_admissible(
                row, handle.semantics().certified_call(row.id),
                !answer.candidates().is_empty(), answer.coverage(), answer.boundaries().iter(),
                |boundary| closed_call_summary_eligible(models.summaries.as_ref(), &raw.handle, &boundary.kind),
            ) && !answer.boundaries().iter().any(|boundary| {
                models.summary_for_boundary(&raw.handle, &boundary.kind).is_some_and(|(summary, _)|
                    !brokk_bifrost_flow_lib::semantic_summary::closed_call_may_replace_summary_flows(summary))
            })
        });
        Ok(admissible
            && !conversion.available_value().copied().unwrap_or(true)
            && models.curated.is_none())
    }

    /// Actual matches consulted only through endpoints, not preliminary inventory.
    /// Borrow the retained input owners; do not query or allocate another ledger.
    pub(crate) fn for_each_frontier_gap(&self, mut visit: impl FnMut(&FrontierGap)) {
        let conditional = self.inputs.conditional_selector_gaps.borrow();
        for gap in conditional.iter() {
            visit(gap);
        }
        let matches = self.inputs.consulted_matches.borrow();
        for entry in matches.values() {
            for gap in &entry.value().gaps {
                visit(gap);
            }
        }
    }
}

#[cfg(test)]
impl PolicyCompositionProvider<'_> {
    pub(crate) fn local_witness_materializations_for_test(&self) -> usize {
        self.test_local_witness_materializations.get()
    }

    pub(crate) fn refuse_head_receipts_for_test(&self) {
        self.test_refuse_head_receipts.set(true);
    }

    #[cfg(test)]
    pub(crate) fn set_test_refuse_head_receipts(&self, refuse: bool) {
        self.test_refuse_head_receipts.set(refuse);
    }

    #[cfg(test)]
    pub(crate) fn first_closed_decision_live_receipts_for_test(&self) -> Option<usize> {
        self.test_first_closed_decision_live_receipts.get()
    }

    #[cfg(test)]
    pub(crate) fn first_closed_decision_exact_for_test(&self) -> Option<bool> {
        self.test_first_closed_decision_exact.get()
    }

    #[cfg(test)]
    pub(crate) fn refused_receipt_counts_for_test(&self) -> (usize, usize) {
        (
            self.test_refused_receipt_creations.get(),
            self.test_refused_receipt_consults.get(),
        )
    }

    #[cfg(test)]
    pub(crate) fn pin_head_receipt_for_test(
        &self,
        receipt: brokk_bifrost_flow_lib::taint::compose::HeadReplayReceipt,
    ) -> Option<Box<dyn std::any::Any + Send + Sync>> {
        let selection = self
            .inputs
            .head_witness_selections
            .pin_receipt(receipt.index()?)?;
        Some(Box::new(selection))
    }

    pub(crate) fn local_witness_outcome_for_test(
        &self,
        handle: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticInputStatus, TaintPolicyCompileError> {
        let snapshot = self.local_witness_snapshot(handle, request)?;
        Ok(SemanticInputStatus::from_outcome(&snapshot.outcome))
    }

    pub(crate) fn clear_sweeps_for_test(&self) {
        self.inputs.sweeps.borrow_mut().clear();
    }
    pub(crate) fn seed_partial_receipts_for_test(&self, request: &mut SemanticRequest<'_>) {
        for file in self.workspace.analyzer().analyzed_files() {
            let outcome = self
                .workspace
                .materialize_program_semantics(&file, request)
                .unwrap();
            let artifact = outcome.available_value().expect("fixture artifact");
            for row in artifact.procedures() {
                let procedure = artifact
                    .procedure_handle(row.id())
                    .expect("fixture procedure");
                self.partial_flows(&procedure.durable_key(), request)
                    .expect("selected fixture partial flows");
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn assert_content_partial_flows_for_test(&self) {
        let entries = self.inputs.partial_flows_memo.borrow();
        assert!(!entries.is_empty(), "the fixture must retain partial flows");
        assert!(
            entries.values().all(|entry| !entry.execution_dependent()),
            "partial-flow fills must be content-only"
        );
    }

    pub(crate) fn assert_partial_receipts_for_test(
        &self,
        request: &mut SemanticRequest<'_>,
    ) -> Vec<(bool, ProcedurePartialFlows)> {
        use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
        let mut keys: Vec<_> = self.inputs.partial_flows.borrow().keys().copied().collect();
        keys.sort_unstable();
        let mut signature = Vec::new();
        assert!(!keys.is_empty(), "composition must read a procedure");
        for key in keys {
            let procedure = self
                .inputs
                .served
                .borrow()
                .values()
                .find(|entry| entry.value().exact_identity() == key.0)
                .expect("selected owner is served")
                .value()
                .durable_key();
            self.inputs.partial_flows.borrow_mut().remove(&key);
            self.inputs.partial_flows_memo.borrow_mut().remove(&key);
            let (fill, reads) = capture_query_reads(self.workspace.analyzer(), || {
                self.partial_flows(&procedure, request).unwrap()
            });
            let (hit, hit_reads) = capture_query_reads(self.workspace.analyzer(), || {
                self.partial_flows(&procedure, request).unwrap()
            });
            assert!(
                Arc::ptr_eq(&fill, &hit),
                "second request must hit the policy cache"
            );
            assert_eq!(
                reads.digest(),
                hit_reads.digest(),
                "policy partial-flow hit must replay fill reads"
            );
            signature.push((
                self.served_procedure(&procedure).is_candidate_alternate(),
                (*hit).clone(),
            ));
        }
        signature
    }

    #[cfg(test)]
    pub(crate) fn assert_retained_partial_receipts_for_test(
        &self,
        request: &mut SemanticRequest<'_>,
    ) -> Vec<(bool, ProcedurePartialFlows)> {
        use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;
        let mut keys: Vec<_> = self.inputs.partial_flows.borrow().keys().copied().collect();
        keys.sort_unstable();
        assert!(!keys.is_empty(), "composition must read a procedure");
        let mut signature = Vec::new();
        for key in keys {
            let procedure = self
                .inputs
                .served
                .borrow()
                .values()
                .find(|entry| entry.value().exact_identity() == key.0)
                .expect("selected owner is served")
                .value()
                .durable_key();
            self.inputs.partial_flows.borrow_mut().remove(&key);
            self.inputs.partial_flows_memo.borrow_mut().remove(&key);
            let builds = self
                .test_partial_builds
                .borrow()
                .get(&key)
                .copied()
                .unwrap_or(0);
            let (first, reads) = capture_query_reads(self.workspace.analyzer(), || {
                self.partial_flows(&procedure, request).unwrap()
            });
            let (second, replay) = capture_query_reads(self.workspace.analyzer(), || {
                self.partial_flows(&procedure, request).unwrap()
            });
            assert_eq!(
                self.test_partial_builds
                    .borrow()
                    .get(&key)
                    .copied()
                    .unwrap_or(0)
                    - builds,
                1,
                "the unit reuses its execution-dependent fill"
            );
            assert!(
                Arc::ptr_eq(&first, &second),
                "the unit retains the refused fill"
            );
            assert!(reads.execution_dependences() > 0 && replay.execution_dependences() > 0);
            assert_eq!(
                reads.digest(),
                replay.digest(),
                "the hit must replay the named reads"
            );
            signature.push((
                self.served_procedure(&procedure).is_candidate_alternate(),
                (*second).clone(),
            ));
        }
        signature
    }

    /// Plant a frontier match in the run memo, built by a capture that did or
    /// did not depend on its execution.
    pub(crate) fn plant_match_for_test(
        &self,
        artifact: &SemanticArtifactKey,
        selector: FrontierSelector,
        refusals: Vec<RefusalNotice>,
        gaps: Vec<FrontierGap>,
        execution_dependent: bool,
    ) {
        let capability = memo_attribution(self.workspace.analyzer());
        let entry = ReplayingMemoEntry::capture(&capability, || {
            if execution_dependent {
                brokk_bifrost_analysis::analyzer::i_analyzer::join_execution_dependence(
                    self.workspace.analyzer(),
                );
            }
            Arc::new(FrontierMatch {
                by_procedure: HashMap::new(),
                gaps,
                file_slice_executed: true,
                refusals,
            })
        });
        let entry = Arc::new(entry);
        let mut binder = self.binder.borrow_mut();
        let budget = binder.semantic_budget();
        let before = budget.replay_snapshot();
        let admission = budget.memo_admission_since(&before, &entry);
        let entry = Arc::new(AdmittedMemoEntry {
            value: entry,
            admission,
        });
        self.memo.record_refusals(&self.policy, &entry);
        self.memo
            .matches
            .borrow_mut()
            .insert((self.policy.clone(), artifact.clone(), selector), entry);
    }

    /// Record that this provider's search consulted a planted match.
    pub(crate) fn consult_for_test(
        &self,
        artifact: &SemanticArtifactKey,
        selector: FrontierSelector,
    ) {
        let entry = self
            .memo
            .matches
            .borrow()
            .get(&(self.policy.clone(), artifact.clone(), selector))
            .cloned()
            .expect("a test consult has a planted frontier entry");
        self.inputs
            .consulted_matches
            .borrow_mut()
            .insert((artifact.clone(), selector), entry);
    }

    /// The gaps a consult of a planted match sees.
    pub(crate) fn consulted_gaps_for_test(
        &self,
        artifact: &SemanticArtifactKey,
        selector: FrontierSelector,
    ) -> Vec<FrontierGap> {
        let (matched, execution_dependent) = self
            .frontier_match(artifact, selector)
            .expect("a planted match is served from the memo");
        matched.gaps_for(execution_dependent).collect()
    }
}

#[cfg(test)]
impl CompositionMemo {
    /// Each map's name and its count of reads answered from a kept entry.
    pub(crate) fn hit_counts_for_test(&self) -> [(&'static str, u64); 6] {
        let hits = &self.hits;
        [
            ("execution", hits.execution.get()),
            ("matches", hits.matches.get()),
            ("widened", hits.widened.get()),
            ("dispatches", hits.dispatches.get()),
            ("std_builtins", hits.std_builtins.get()),
            ("evidence", hits.evidence.get()),
        ]
    }

    pub(crate) fn dispatch_calls_for_test(&self) -> Vec<DurableCallSiteKey> {
        self.dispatches
            .borrow()
            .values()
            .map(|entry| entry.value().record.0.handle.durable_key())
            .collect()
    }
}

/// One call's dispatch as the composition answers it, with the model that
/// covers the call and the record its diagnostics read. A model closes the
/// run boundary, but a partial finding still needs the call's dispatch evidence.
#[derive(PartialEq, Eq)]
pub(crate) struct MemoizedDispatch {
    pub(crate) dispatch: Dispatch,
    pub(crate) model: Option<CallModel>,
    pub(crate) record: (RecordedDispatch, Box<[DispatchBoundary]>),
    exact_eligible: bool,
}

/// A frontier source's selected site: the policy, the source endpoint, the
/// file and the byte range of the selected row.
type EvidenceKey = (
    PolicyId,
    ResolvedEndpointIdentity,
    ProjectFile,
    usize,
    usize,
);

/// One frontier match as a provider consults it: the blob and the selector.
/// The policy is the provider's own.
type ConsultedMatch = (SemanticArtifactKey, FrontierSelector);

/// A frontier match and the reads of its own build. A widened selection's
/// reads stay in its own [`WidenedRowsEntry`], shared by every blob.
type FrontierMatchEntry = Arc<AdmittedMemoEntry<ReplayingMemoEntry<Arc<FrontierMatch>, ReadKey>>>;
type WidenedRowsEntry = Arc<AdmittedMemoEntry<ReplayingMemoEntry<Arc<WidenedRows>, ReadKey>>>;

/// What one selector bound in one blob.
pub(crate) struct FrontierMatch {
    pub(crate) by_procedure: HashMap<DurableProcedureKey, Vec<FrontierEndpoint>>,
    pub(crate) gaps: Vec<FrontierGap>,
    pub(crate) file_slice_executed: bool,
    /// Per-row refusals must survive an earlier first-cause diagnostic.
    pub(crate) refusals: Vec<RefusalNotice>,
}

impl FrontierMatch {
    fn only_proven_sanitizers(&self) -> bool {
        self.gaps.is_empty()
            && self.refusals.is_empty()
            && !self.by_procedure.is_empty()
            && self.by_procedure.values().all(|endpoints| {
                !endpoints.is_empty() && endpoints.iter().all(FrontierEndpoint::is_proven_sanitizer)
            })
    }

    fn has_same_nonkill_inputs(&self, other: &Self) -> bool {
        if self.file_slice_executed != other.file_slice_executed
            || self.refusals != other.refusals
            || self.gaps != other.gaps
            || other
                .by_procedure
                .keys()
                .any(|key| !self.by_procedure.contains_key(key))
        {
            return false;
        }
        self.by_procedure.iter().all(|(key, endpoints)| {
            if !endpoints.iter().all(|endpoint| {
                !matches!(endpoint, FrontierEndpoint::Sanitizer(_))
                    || endpoint.is_proven_sanitizer()
            }) {
                return false;
            }
            match other.by_procedure.get(key) {
                Some(other_endpoints) => {
                    if other_endpoints
                        .iter()
                        .any(|endpoint| matches!(endpoint, FrontierEndpoint::Sanitizer(_)))
                    {
                        return false;
                    }
                    let mut remaining = endpoints
                        .iter()
                        .filter(|endpoint| !matches!(endpoint, FrontierEndpoint::Sanitizer(_)));
                    other_endpoints.iter().all(|other_endpoint| {
                        remaining
                            .next()
                            .is_some_and(|endpoint| endpoint.has_same_inputs(other_endpoint))
                    }) && remaining.next().is_none()
                }
                None => {
                    !endpoints.is_empty()
                        && endpoints.iter().all(FrontierEndpoint::is_proven_sanitizer)
                }
            }
        })
    }

    /// The match's gaps as one consult sees them. A match built by an
    /// execution-dependent capture certifies nothing about a refused row.
    fn gaps_for(&self, execution_dependent: bool) -> impl Iterator<Item = FrontierGap> + '_ {
        self.gaps.iter().cloned().map(move |gap| {
            if execution_dependent {
                gap.into_operational()
            } else {
                gap
            }
        })
    }
}

/// One unsliceable selector's workspace-wide rows by file, and the reasons
/// its evaluation may have missed a row.
struct WidenedRows {
    by_file: HashMap<ProjectFile, Vec<crate::taint_policy::SelectedSite>>,
    gaps: Vec<FrontierGap>,
}

/// One dispatched call as the composition's diagnostics need it.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RecordedDispatch {
    pub(crate) handle: CallSiteHandle,
    pub(crate) status: SemanticInputStatus,
    pub(crate) coverage: CallSiteCoverage,
}

impl MemoizedDispatch {
    fn retained_heap(&self, heap: &mut RetainedHeap) {
        self.dispatch.retained_heap(heap);
        if let Some(model) = &self.model {
            model.retained_heap(heap);
        }
        self.record.0.retained_heap(heap);
        heap.owned_slice(&self.record.1);
        let mut artifacts = RetainedArtifactWalker::new(heap);
        for boundary in &self.record.1 {
            boundary.retained_artifacts(&mut artifacts);
        }
        artifacts.finish();
    }
}

impl RecordedDispatch {
    fn retained_heap(&self, heap: &mut RetainedHeap) {
        heap.vec(&self.coverage.entered);
        heap.vec(&self.coverage.bindings);
        if let brokk_bifrost_flow_lib::value_flow::DispatchStatus::ProviderError { detail } =
            &self.coverage.dispatch
        {
            retained_string(detail, heap);
        }
        for binding in &self.coverage.bindings {
            if let brokk_bifrost_flow_lib::value_flow::BindingCoverage::ProviderError { detail } =
                binding
            {
                retained_string(detail, heap);
            }
        }
        let mut artifacts = RetainedArtifactWalker::new(heap);
        artifacts.procedure(self.handle.procedure());
        for handle in &self.coverage.entered {
            artifacts.procedure(handle);
        }
        artifacts.finish();
    }
}

impl FrontierMatch {
    fn retained_heap(&self, heap: &mut RetainedHeap) {
        heap.map(&self.by_procedure);
        for (procedure, endpoints) in &self.by_procedure {
            retained_procedure_key(procedure, heap);
            heap.vec(endpoints);
            for endpoint in endpoints {
                endpoint.retained_heap(heap);
            }
        }
        heap.vec(&self.gaps);
        for gap in &self.gaps {
            gap.retained_heap(heap);
        }
        heap.vec(&self.refusals);
        for refusal in &self.refusals {
            refusal.retained_heap(heap);
        }
    }
}

impl<'a> PolicyCompositionProvider<'a> {
    pub(crate) fn policy_id(&self) -> &PolicyId {
        &self.policy
    }

    pub(crate) fn conditional_declines(&self) -> Vec<SanitizerDecline> {
        self.inputs.conditional_declines.borrow().clone()
    }

    pub(crate) fn for_each_conditional_operational_stop(
        &self,
        mut f: impl FnMut(brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause),
    ) {
        for cause in self.inputs.conditional_operational_stops.borrow().iter() {
            f(*cause);
        }
    }

    fn merge_conditional_declines(&self, declines: &[SanitizerDecline]) {
        if declines.is_empty() {
            return;
        }
        let mut target = self.inputs.conditional_declines.borrow_mut();
        for decline in declines {
            if !target.contains(decline) {
                target.push(decline.clone());
            }
        }
    }

    fn record_conditional_gaps(&self, partitions: &ConditionalPartitions) {
        let mut target = self.inputs.conditional_selector_gaps.borrow_mut();
        for gap in &partitions.selector_gaps {
            if !target.contains(gap) {
                target.push(gap.clone());
            }
        }
    }

    fn record_conditional_operational_stops(&self, partitions: &ConditionalPartitions) {
        use brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause;
        use brokk_bifrost_flow_lib::taint::compose::{IncompleteCause, OperationalCause};
        if !partitions.has_operational_stop() {
            return;
        }
        let mut stops = self.inputs.conditional_operational_stops.borrow_mut();
        for (_, reason) in &partitions.sanitizer_operational_stops {
            if let Some(cause) = reason.execution_cause() {
                stops.insert(cause);
            }
        }
        for &cause in &partitions.procedure_operational_causes {
            stops.insert(cause);
        }
        for decline in &partitions.guard_declines {
            if let Some(cause) = decline.reason.execution_cause() {
                stops.insert(cause);
            }
        }
        if let Some((_, IncompleteCause::Operational(op))) = partitions.snapshot_incomplete {
            let cause = match op {
                OperationalCause::Cancelled => DerivationExecutionCause::Cancelled,
                OperationalCause::Budget(_) => DerivationExecutionCause::Budget,
                OperationalCause::Provider => DerivationExecutionCause::Provider,
            };
            stops.insert(cause);
        }
    }

    fn acquire_partition_snapshot(
        &self,
        handle: &ProcedureHandle,
        kind: PartitionSnapshotKind,
        request: &mut SemanticRequest<'_>,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::semantic::SemanticOutcome<
            brokk_bifrost_analysis::analyzer::semantic::ValueFlowSnapshot,
        >,
        TaintPolicyCompileError,
    > {
        match kind {
            PartitionSnapshotKind::WorkspaceProcedureSnapshot => {
                self.discovery
                    .procedure_snapshot(handle, &OracleCallContext::empty(), request)
            }
            PartitionSnapshotKind::FileLocalRelations => {
                file_local_procedure_relations(handle, &OracleCallContext::empty(), request)
                    .map_err(TaintPolicyCompileError::semantic_provider)
            }
        }
    }

    fn build_conditional_partitions(
        &self,
        handle: &ProcedureHandle,
        kind: PartitionSnapshotKind,
        has_values_gap: bool,
        provided_snapshot: Option<
            &brokk_bifrost_analysis::analyzer::semantic::SemanticOutcome<
                brokk_bifrost_analysis::analyzer::semantic::ValueFlowSnapshot,
            >,
        >,
        request: &mut SemanticRequest<'_>,
        staged_stopped: &Cell<bool>,
    ) -> Result<ConditionalPartitions, TaintPolicyCompileError> {
        self.served_procedure(&handle.durable_key());
        if !self.binder.borrow().has_conditional_sanitizers()
            && !self.binder.borrow().has_guard_barriers()
        {
            return Ok(ConditionalPartitions::default());
        }
        let observations = self
            .plan
            .value_flow()
            .sinks()
            .filter(|(_, sink)| sink.point().procedure().durable_key() == handle.durable_key())
            .map(|(_, sink)| sink.point().id())
            .collect::<Vec<_>>();
        let mut discharged_gaps = HashSet::new();
        let mut snapshot_incomplete = None;
        if has_values_gap {
            let owned_outcome;
            let outcome = if let Some(provided) = provided_snapshot {
                provided
            } else {
                let mut snapshot_request =
                    request.staged_with_execution_budget(&self.execution_budget);
                owned_outcome =
                    self.acquire_partition_snapshot(handle, kind, &mut snapshot_request)?;
                if snapshot_request.stop_observed() {
                    staged_stopped.set(true);
                }
                &owned_outcome
            };
            let status = SemanticInputStatus::from_outcome(outcome);
            let admitted =
                crate::taint_policy::guard_barriers::admit_complete_snapshot_value_gap_discharges(
                    handle,
                    outcome.available_value(),
                    status,
                );
            discharged_gaps = admitted.discharged;
            if let Some(cause) = brokk_bifrost_flow_lib::composition::snapshot_incomplete_cause(
                handle,
                status,
                outcome.available_value(),
            ) {
                snapshot_incomplete = Some((status, cause));
            }
        }
        let mut discharged_value_gaps = discharged_gaps.iter().copied().collect::<Vec<_>>();
        discharged_value_gaps.sort();
        let (selected, procedure_operational_causes, selector_gaps, refusals) = self
            .binder
            .borrow_mut()
            .conditional_in_with_observations(handle, &observations, &discharged_gaps)?;
        let mut selector_gaps: Vec<FrontierGap> = selector_gaps
            .into_iter()
            .map(FrontierGap::from_selector)
            .collect();
        selector_gaps.extend(
            refusals
                .iter()
                .filter(|refusal| {
                    refusal.impact
                        == brokk_bifrost_policy_api::PolicyDiagnosticImpact::RunIncomplete
                })
                .map(|refusal| {
                    FrontierGap::from_refusal(
                        refusal,
                        crate::selector_compiler::TaintSelectorEffect::FlowRemoving,
                    )
                }),
        );
        let sanitizer_operational_stops = selected
            .iter()
            .filter_map(|entry| {
                entry
                    .operational_stop
                    .filter(|reason| reason.execution_cause().is_some())
                    .map(|reason| (entry.id.clone(), reason))
            })
            .collect::<Vec<_>>();
        let policy_guards =
            self.binder
                .borrow_mut()
                .guards_in(handle, &observations, &discharged_gaps)?;
        for decline in &policy_guards.declines {
            let Some(incompleteness) =
                crate::taint_policy::guard_barriers::selector_incompleteness(decline.reason)
            else {
                continue;
            };
            selector_gaps.push(FrontierGap {
                effect: crate::selector_compiler::TaintSelectorEffect::FlowRemoving,
                message: format!("guard `{}` is undecided: {:?}", decline.id, decline.reason),
                incompleteness: vec![incompleteness],
                codes: Vec::new(),
                truncated: false,
                refusal_cause: None,
                refusal: None,
                selector_causes: Vec::new(),
            });
        }
        if request
            .staged_with_execution_budget(&self.execution_budget)
            .stop_observed()
        {
            staged_stopped.set(true);
        }
        let universe = self.plan.universe();
        let guards = selected
            .iter()
            .map(|entry| entry.guard.clone())
            .collect::<Vec<_>>();
        let derived = conditional_guard_edge_kills(handle, &guards);
        let mut by_sanitizer = vec![Vec::new(); selected.len()];
        let mut declines = Vec::new();
        for decline in derived.declines {
            let kind = if matches!(
                selected[decline.sanitizer].admission,
                ConditionalAdmission::ProvenFalse(_)
            ) {
                brokk_bifrost_flow_api::taint::output_product::OutputSanitizerDeclineKind::ProvenFalse
            } else {
                brokk_bifrost_flow_api::taint::output_product::OutputSanitizerDeclineKind::Unproven
            };
            declines.push(SanitizerDecline {
                crossing: crate::taint_policy::SanitizerDeclineCrossing::Point,
                policy_id: Some(self.policy.clone()),
                removes: selected[decline.sanitizer].removes.to_vec(),
                sanitizer: selected[decline.sanitizer].id.clone(),
                point: handle
                    .point_handle(decline.point)
                    .expect("validated guard point"),
                target: None,
                reason: decline.reason.into(),
                kind,
            });
        }
        for kill in derived.kills {
            if let ConditionalAdmission::ProvenFalse(reason)
            | ConditionalAdmission::Unproven(reason) = &selected[kill.sanitizer].admission
            {
                let kind = match selected[kill.sanitizer].admission { ConditionalAdmission::ProvenFalse(_) => brokk_bifrost_flow_api::taint::output_product::OutputSanitizerDeclineKind::ProvenFalse, _ => brokk_bifrost_flow_api::taint::output_product::OutputSanitizerDeclineKind::Unproven };
                declines.push(SanitizerDecline {
                    crossing: crate::taint_policy::SanitizerDeclineCrossing::Point,
                    policy_id: Some(self.policy.clone()),
                    removes: selected[kill.sanitizer].removes.to_vec(),
                    sanitizer: selected[kill.sanitizer].id.clone(),
                    point: handle
                        .point_handle(kill.kill.point)
                        .expect("validated guard point"),
                    target: Some(kill.kill.target_point),
                    reason: reason.clone(),
                    kind,
                });
            } else {
                by_sanitizer[kill.sanitizer].push(kill.kill);
            }
        }
        for decline in &policy_guards.declines {
            declines.push(crate::taint_policy::guard_barriers::taint_guard_decline(
                decline,
                Some(self.policy.clone()),
                self.binder.borrow().guard_decline_labels(&decline.id),
            ));
        }
        let mut removes = selected
            .iter()
            .map(|entry| {
                entry
                    .removes
                    .iter()
                    .map(|label| label.as_str().to_owned())
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        for guard in &policy_guards.bindings {
            removes.push(
                guard
                    .removes
                    .taint_labels()
                    .iter()
                    .map(|label| label.to_string())
                    .collect(),
            );
            by_sanitizer.push(guard.binding.kills().cloned().collect());
        }
        if by_sanitizer.iter().all(Vec::is_empty) {
            return Ok(ConditionalPartitions {
                guard_declines: policy_guards.declines,
                declines,
                sanitizer_operational_stops,
                procedure_operational_causes,
                selector_gaps,
                snapshot_incomplete,
                discharged_value_gaps: discharged_value_gaps.into_boxed_slice(),
                ..ConditionalPartitions::default()
            });
        }
        let mut classes_by_kills: HashMap<
            Vec<usize>,
            Vec<&brokk_bifrost_flow_lib::taint::SourceClassId>,
        > = HashMap::new();
        for class in universe.classes() {
            let kills = removes
                .iter()
                .enumerate()
                .filter_map(|(index, removes)| {
                    (!by_sanitizer[index].is_empty()
                        && removes.iter().any(|label| label == class.as_str()))
                    .then_some(index)
                })
                .collect::<Vec<_>>();
            classes_by_kills.entry(kills).or_default().push(class);
        }
        let all = universe
            .class_set(universe.classes().iter())
            .expect("the universe contains its own classes");
        let baseline = classes_by_kills.remove(&Vec::new()).map(|classes| {
            let keep = universe
                .class_set(classes)
                .expect("the universe contains its own classes");
            TaintEdgeFunction::kill(&all.subtract(&keep))
        });
        let mut groups = classes_by_kills
            .into_iter()
            .map(|(indexes, classes)| {
                let keep = universe
                    .class_set(classes)
                    .expect("the universe contains its own classes");
                let function = TaintEdgeFunction::kill(&all.subtract(&keep));
                let kills = indexes
                    .into_iter()
                    .flat_map(|index| by_sanitizer[index].clone())
                    .collect();
                (function, kills)
            })
            .collect::<Vec<_>>();
        groups.sort_by(|left, right| left.0.cmp(&right.0));
        Ok(ConditionalPartitions {
            baseline,
            groups,
            guard_declines: policy_guards.declines,
            declines,
            sanitizer_operational_stops,
            procedure_operational_causes,
            selector_gaps,
            snapshot_incomplete,
            discharged_value_gaps: discharged_value_gaps.into_boxed_slice(),
        })
    }

    /// Build or read memoized conditional partitions for `(handle, digest, mode, kind)`.
    ///
    /// When `provided_snapshot` is `Some`, it MUST be the exact snapshot acquired
    /// under `kind` so guard `Values`-gap discharges and downstream flow
    /// projection always share one snapshot outcome (#12805). Before reusing any
    /// cached entry on a procedure with `Values` gaps, revalidate that
    /// `provided_snapshot` is neither operationally stopped/truncated nor
    /// certifying a different `Values`-gap discharge set; otherwise bypass the
    /// memo so a partial snapshot never inherits kills certified only by an
    /// earlier snapshot.
    fn conditional_partitions_with_snapshot(
        &self,
        handle: &ProcedureHandle,
        digest: Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest>,
        kind: PartitionSnapshotKind,
        provided_snapshot: Option<
            &brokk_bifrost_analysis::analyzer::semantic::SemanticOutcome<
                brokk_bifrost_analysis::analyzer::semantic::ValueFlowSnapshot,
            >,
        >,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ConditionalPartitions, TaintPolicyCompileError> {
        let mode = self.plan.value_flow().guard_projection_mode();
        let partition_key = (handle.exact_identity(), digest, mode, kind);
        let has_values_gap = handle
            .semantics()
            .logical_gaps()
            .any(|gap| gap.base.capability == SemanticCapability::Values);
        if has_values_gap && let Some(provided) = provided_snapshot {
            let bypass_memo = {
                let status = SemanticInputStatus::from_outcome(provided);
                let provided_operational = matches!(
                    brokk_bifrost_flow_lib::composition::snapshot_incomplete_cause(
                        handle,
                        status,
                        provided.available_value(),
                    ),
                    Some(brokk_bifrost_flow_lib::taint::compose::IncompleteCause::Operational(_))
                );
                provided_operational
                    || self
                        .inputs
                        .conditional_partitions
                        .borrow()
                        .get(&partition_key)
                        .is_some_and(|entry| {
                            !cached_partitions_valid_for_provided_snapshot(
                                entry.value(),
                                handle,
                                provided,
                            )
                        })
            };
            if bypass_memo {
                let staged_stopped = Cell::new(false);
                let fresh = self.build_conditional_partitions(
                    handle,
                    kind,
                    has_values_gap,
                    Some(provided),
                    request,
                    &staged_stopped,
                )?;
                self.merge_conditional_declines(&fresh.declines);
                self.record_conditional_gaps(&fresh);
                self.record_conditional_operational_stops(&fresh);
                return Ok(fresh);
            }
        }
        let hits = Cell::new(0);
        let staged_stopped = Cell::new(false);
        let request = RefCell::new(request);
        let cached = read_shared_entry(
            self.workspace.analyzer(),
            "conditional_partitions",
            brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Unit,
            #[cfg(any(test, feature = "test-support"))]
            self.inputs.scope_owner.0,
            #[cfg(any(test, feature = "test-support"))]
            self.scope_reader,
            &self.inputs.conditional_partitions,
            &hits,
            partition_key,
            |f| f(self.binder.borrow_mut().semantic_budget()),
            || {
                self.build_conditional_partitions(
                    handle,
                    kind,
                    has_values_gap,
                    provided_snapshot,
                    *request.borrow_mut(),
                    &staged_stopped,
                )
            },
            |entry| !staged_stopped.get() && !entry.value().has_operational_stop(),
        )?;
        // Merge declines in deterministic deduplicated order and record any
        // provider-level operational stops on EVERY return (hits and misses).
        self.merge_conditional_declines(&cached.declines);
        self.record_conditional_gaps(&cached);
        self.record_conditional_operational_stops(&cached);
        Ok(cached.clone())
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        workspace: &'a WorkspaceAnalyzer,
        execution_budget: SemanticExecutionBudget,
        cache: &'a DiscoveryMaterializationCache<'a>,
        plan: &'a TaintAnalysisPlan,
        external_models: &'a [BoundExternalModel],
        max_callers_per_procedure: usize,
        binder: FrontierEndpointBinder<'a>,
        memo: &'a CompositionMemo,
    ) -> Self {
        {
            let mut region = memo.procedure_relations.borrow_mut();
            match &mut *region {
                Some(region) => region.begin_unit(workspace),
                None => *region = Some(crate::taint_policy::RunProcedureMemo::new(workspace)),
            }
        }
        let inputs = ProviderInputBacking {
            barriers: binder.barriers(),
            endpoint_projections_enabled: binder.has_projected_summary_endpoints()
                || binder.has_projected_return_sources(),
            ..ProviderInputBacking::default()
        };
        Self {
            #[cfg(any(test, feature = "test-support"))]
            scope_reader: ScopeReader {
                unit: inputs.scope_owner.0,
                run: memo.scope_owner.0,
            },
            file_local_witnesses: std::cell::OnceCell::new(),
            #[cfg(test)]
            test_local_witness_materializations: Cell::new(0),
            #[cfg(test)]
            test_partial_builds: RefCell::new(HashMap::new()),
            #[cfg(test)]
            test_dispatch_builds: Cell::new(0),
            #[cfg(test)]
            test_dispatch_budget_stop: Cell::new(false),
            #[cfg(test)]
            test_refuse_head_receipts: Cell::new(false),
            #[cfg(test)]
            test_first_closed_decision_live_receipts: Cell::new(None),
            #[cfg(test)]
            test_first_closed_decision_exact: Cell::new(None),
            #[cfg(test)]
            test_refused_receipt_creations: Cell::new(0),
            #[cfg(test)]
            test_refused_receipt_consults: Cell::new(0),
            #[cfg(test)]
            test_call_inputs: HashMap::new(),
            #[cfg(test)]
            test_force_ordinary: false,
            #[cfg(test)]
            test_legacy_empty_inventory: false,
            #[cfg(test)]
            test_location_source: None,
            pending_call_models: RefCell::new(None),
            inputs,
            workspace,
            discovery: PolicyDiscoveryProvider::with_dispatch_pool(
                workspace,
                execution_budget.clone(),
                cache,
            )
            .with_run_memo(memo)
            .with_run_scratch(Arc::clone(binder.frontier_memory_budget())),
            execution_budget: execution_budget.clone(),
            plan,
            external_models,
            max_callers_per_procedure,
            barrier_service: crate::taint_barriers::ValueTypeBarrierService::new(
                workspace,
                execution_budget,
            ),
            barrier_fixpoints: Cell::new(0),
            barrier_procedures: RefCell::new(HashSet::new()),
            barrier_filter: RefCell::new(Box::new(LenientValueTypeBarriers)),
            barrier_chop: RefCell::new(HashSet::new()),
            lenient_chop: RefCell::new(HashSet::new()),
            strict_witnesses: RefCell::new(HashSet::new()),
            computed: Cell::new(0),
            baseline_reads_cost: ProjectionCounter::default(),
            interior_cost: ProjectionCounter::default(),
            overlay_cost: ProjectionCounter::default(),
            dispatches_made: Cell::new(0),
            policy: binder.policy_id().clone(),
            binder: RefCell::new(binder),
            memo,
            endpoint_evaluations: Cell::new(0),
            endpoint_widened: RefCell::new(Vec::new()),
            source_evidence_resolved: Cell::new(0),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_test_call_inputs(
        mut self,
        call: DurableCallSiteKey,
        answer: SemanticOutcome<DispatchResult>,
        summaries: ExternalSemanticSummarySet,
    ) -> Self {
        assert!(
            self.test_call_inputs
                .insert(
                    call,
                    TestCallInputs {
                        answer,
                        summaries: Some(summaries),
                        possible_storage_output: true,
                        consults: Cell::new(0),
                    }
                )
                .is_none(),
            "one controlled answer per occurrence"
        );
        self
    }

    /// Supply only a raw resolver answer: real model selection remains active.
    #[cfg(test)]
    pub(crate) fn with_test_call_answer(
        mut self,
        call: DurableCallSiteKey,
        answer: SemanticOutcome<DispatchResult>,
    ) -> Self {
        assert!(
            self.test_call_inputs
                .insert(
                    call,
                    TestCallInputs {
                        answer,
                        summaries: None,
                        possible_storage_output: false,
                        consults: Cell::new(0),
                    }
                )
                .is_none(),
            "one controlled answer per occurrence"
        );
        self
    }

    #[cfg(test)]
    pub(crate) fn with_test_force_ordinary(mut self) -> Self {
        self.test_force_ordinary = true;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_test_legacy_empty_inventory(mut self) -> Self {
        self.test_legacy_empty_inventory = true;
        self
    }

    #[cfg(test)]
    fn test_ordinary_calls(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<HashSet<CallSiteId>, TaintPolicyCompileError> {
        let handle = self.procedure(procedure, request)?;
        Ok(handle
            .semantics()
            .certified_calls()
            .iter()
            .map(|row| row.call())
            .collect())
    }

    /// Replace the receiver-bound source carrier only for a controlled test
    /// of a native call site's independently established child location.
    #[cfg(test)]
    pub(crate) fn with_test_location_source(
        mut self,
        call: ExactCallSiteKey,
        location: brokk_bifrost_analysis::analyzer::semantic::AbstractLocation,
    ) -> Self {
        self.test_location_source = Some((call, location));
        self
    }

    #[cfg(test)]
    pub(crate) fn with_test_call_refusal(
        self,
        call: DurableCallSiteKey,
        exceeded: brokk_bifrost_analysis::analyzer::semantic::SemanticBudgetExceeded,
    ) -> Self {
        self.with_test_call_answer(
            call,
            SemanticOutcome::ExceededBudget {
                partial: None,
                exceeded,
                work: Default::default(),
            },
        )
    }

    #[cfg(test)]
    pub(crate) fn test_call_consults(&self) -> usize {
        self.test_call_inputs
            .values()
            .map(|input| input.consults.get())
            .sum()
    }

    #[cfg(test)]
    pub(crate) fn test_call_consults_for(&self, call: &DurableCallSiteKey) -> usize {
        self.test_call_inputs
            .get(call)
            .map_or(0, |input| input.consults.get())
    }

    /// Move the existing admitted query inputs after final source judgment and
    /// diagnostic reads. Ordinary composition simply drops this group with self.
    pub(crate) fn into_input_backing(self) -> ProviderInputBacking {
        let backing = &self.inputs.head_witness_selections;
        if let Some(mut registration) = backing.registration.borrow_mut().take()
            && let Some(pin) = registration.pin()
            && let Ok(captured) = pin.detach(&mut registration)
        {
            *backing.captured.borrow_mut() = Some(captured);
        }
        self.inputs
    }

    /// Link the compile's selected store ends, once for this query. The
    /// compiled metadata belongs to one policy, so links cannot cross a
    /// policy boundary even when channel names coincide.
    pub(crate) fn with_store_inventory(
        mut self,
        writes: &[CompiledStoreEnd],
        reads: &[CompiledStoreEnd],
    ) -> Self {
        self.inputs
            .store_calls
            .extend(writes.iter().chain(reads).map(|end| end.call.exact_key()));
        self.inputs.store_writes = writes
            .iter()
            .map(|write| StoreWriteObservation {
                procedure: write.call.procedure().durable_key(),
                owner: write.call.procedure().clone(),
                point: write.point.id(),
                phase: write.phase,
                carrier: write.carrier.clone(),
            })
            .collect();
        for read in reads {
            let ValueFlowCarrier::Value(value) = &read.carrier else {
                panic!("a bound store read output has a call-result value carrier")
            };
            let row = read
                .call
                .procedure()
                .semantics()
                .call_site(read.call.id())
                .expect("a selected store read call is live");
            let output =
                brokk_bifrost_flow_lib::composition::result_port(row, read.call.id(), value.id())
                    .expect("a bound store read output is a call result");
            let key = (read.call.procedure().exact_identity(), output);
            self.inputs
                .store_by_read
                .entry(key.clone())
                .or_default()
                .insert(read.channel.store().to_owned());
            let answer = self.inputs.store_links.entry(key).or_default();
            if !matches!(read.proof, ProofStatus::Proven)
                || !matches!(read.completeness, EvidenceCompleteness::Complete)
            {
                answer.incomplete = Some("store read endpoint evidence is incomplete".into());
            }
            for (index, write) in writes.iter().enumerate() {
                if write.channel.may_alias(&read.channel) {
                    if !matches!(write.proof, ProofStatus::Proven)
                        || !matches!(write.completeness, EvidenceCompleteness::Complete)
                    {
                        answer.incomplete =
                            Some("store write endpoint evidence is incomplete".into());
                    }
                    answer.writes.push(StoreChannelLink {
                        write: index,
                        write_call: write.call.durable_key(),
                        read_call: read.call.durable_key(),
                        write_site: write
                            .call
                            .locator()
                            .expect("a selected store write call has a locator")
                            .clone(),
                        read_site: read
                            .call
                            .locator()
                            .expect("a selected store read call has a locator")
                            .clone(),
                        read_origin: brokk_bifrost_flow_lib::taint::SourceEventKey::new(
                            read.event.clone(),
                        ),
                        read_phase: read.phase,
                        read_carrier: read.carrier.clone(),
                        uncertain: !matches!(write.proof, ProofStatus::Proven)
                            || !matches!(write.completeness, EvidenceCompleteness::Complete)
                            || !matches!(read.proof, ProofStatus::Proven)
                            || !matches!(read.completeness, EvidenceCompleteness::Complete),
                    });
                }
            }
        }
        self
    }

    pub(crate) fn excluded_callers(
        &self,
    ) -> std::cell::Ref<'_, [(ProjectFile, brokk_bifrost_analysis::analyzer::Range)]> {
        std::cell::Ref::map(self.inputs.excluded_callers.borrow(), |sites| {
            sites.as_slice()
        })
    }

    fn call_storage_index(
        &self,
        procedure: &ProcedureHandle,
        snapshot: &brokk_bifrost_analysis::analyzer::semantic::ValueFlowSnapshot,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Arc<CallStorageRelationIndex>, TaintPolicyCompileError> {
        let projection_id = self.projection_identity(procedure, request)?;
        let hits = Cell::new(0);
        let request = RefCell::new(request);
        let cached = read_shared(
            self.workspace.analyzer(),
            "call_storage_indexes",
            brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Unit,
            #[cfg(any(test, feature = "test-support"))]
            self.inputs.scope_owner.0,
            #[cfg(any(test, feature = "test-support"))]
            self.scope_reader,
            &self.inputs.call_storage_indexes,
            &hits,
            (
                procedure.exact_identity(),
                projection_id,
                self.plan.value_flow().guard_projection_mode(),
            ),
            |f| f(request.borrow_mut().budget),
            || {
                let mut request_ref = request.borrow_mut();
                let request = &mut **request_ref;
                self.procedure(&procedure.durable_key(), request)?;
                Ok::<_, TaintPolicyCompileError>(Arc::new(CallStorageRelationIndex::new(snapshot)))
            },
            |_| true,
        )?;
        Ok(cached.clone())
    }

    /// Points-to evidence runs for frontier sources so far.
    pub(crate) fn source_evidence_resolved(&self) -> u64 {
        self.source_evidence_resolved.get()
    }

    /// Sliced selector evaluations run so far.
    pub(crate) fn endpoint_evaluations(&self) -> u64 {
        self.endpoint_evaluations.get()
    }

    /// The selectors that could not be sliced and why, in the order they
    /// were first evaluated.
    pub(crate) fn endpoint_widened(&self) -> Vec<(FrontierSelector, WidenReason)> {
        self.endpoint_widened.borrow().clone()
    }

    /// The origin metadata of every source the frontier matched.
    pub(crate) fn frontier_sources(&self) -> Vec<CompiledTaintEndpoint> {
        self.inputs.frontier_sources.borrow().clone()
    }

    pub(crate) fn frontier_source_count(&self) -> usize {
        self.inputs.frontier_sources.borrow().len()
    }

    /// Stores whose read outputs the current anchor search consulted, even
    /// when no writer reached that read and the anchor stayed clean.
    pub(crate) fn consulted_stores(&self) -> Vec<String> {
        let mut stores = self
            .inputs
            .consulted_stores
            .borrow()
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        stores.sort();
        stores
    }

    /// What `selector` bound in the blob `artifact`, evaluated once per blob
    /// in the run: sliced to the blob when the selector's query allows it,
    /// otherwise from the selector's workspace-wide rows of that file. The flag
    /// is whether the build of the match depended on its execution; if it did,
    /// no refusal or refusal-derived gap in the match is content.
    fn frontier_match(
        &self,
        artifact: &SemanticArtifactKey,
        selector: FrontierSelector,
    ) -> Result<(Arc<FrontierMatch>, bool), TaintPolicyCompileError> {
        // A hit and a build both make this Output depend on the admitted
        // match. Keep that actual owner when the read below succeeds; the
        // lookup still replays its build reads into this Output's capture.
        let key = (self.policy.clone(), artifact.clone(), selector);
        #[cfg(any(test, feature = "test-support"))]
        assert_scope_owner(
            brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Run,
            self.memo.scope_owner.0,
            self.scope_reader,
        );
        let capability = memo_attribution(self.workspace.analyzer());
        // A widened selection is one workspace answer for every blob. Read it
        // outside the per-blob entry: each use replays the shared entry's reads
        // into the current capture, and no blob entry retains a copy of them.
        let reason = self.binder.borrow().widen_reason(selector)?;
        let widened = reason
            .map(|reason| self.widened_rows(selector, reason))
            .transpose()?;
        let mut execution_dependent = false;
        let result = ReplayingMemo::new(()).read(&capability, |_, capture| {
            let entry = read_admitted(
                &self.memo.matches,
                key,
                None,
                |f| f(self.binder.borrow_mut().semantic_budget()),
                || {
                    capture.try_build(|| {
                        self.build_frontier_match(artifact, selector, widened.as_ref())
                    })
                },
                |entry| {
                    let retainable = entry.retainable_in(
                        brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Run,
                    );
                    if !retainable {
                        brokk_bifrost_core::profile_count!(
                            "memo.not_retained.run.policy_matches",
                            1
                        );
                    }
                    retainable
                },
                || self.memo.hits.matches.set(self.memo.hits.matches.get() + 1),
            )?;
            execution_dependent = entry.execution_dependent();
            self.memo.record_refusals(&self.policy, &entry);
            self.inputs
                .consulted_matches
                .borrow_mut()
                .insert((artifact.clone(), selector), Arc::clone(&entry));
            Ok::<_, TaintPolicyCompileError>(Arc::clone(&entry.value))
        })?;
        Ok((Arc::clone(&result), execution_dependent))
    }

    /// The selector's workspace-wide rows, evaluated once per policy run. The
    /// read replays the shared entry's reads into the current capture.
    fn widened_rows(
        &self,
        selector: FrontierSelector,
        reason: crate::units::WidenReason,
    ) -> Result<Arc<WidenedRows>, TaintPolicyCompileError> {
        #[cfg(any(test, feature = "test-support"))]
        assert_scope_owner(
            brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Run,
            self.memo.scope_owner.0,
            self.scope_reader,
        );
        let widened_key = (self.policy.clone(), selector);
        let capability = memo_attribution(self.workspace.analyzer());
        ReplayingMemo::new(())
            .read(&capability, |_, capture| {
                let entry = read_admitted(
                    &self.memo.widened,
                    widened_key,
                    None,
                    |f| f(self.binder.borrow_mut().semantic_budget()),
                    || {
                        capture.try_build(|| {
                            let mut binder = self.binder.borrow_mut();
                            self.endpoint_widened.borrow_mut().push((selector, reason));
                            let _timing = brokk_bifrost_analysis::profiling::scope(
                                "taint.compose.endpoints.widened",
                            );
                            let mut by_file: HashMap<ProjectFile, Vec<_>> = HashMap::new();
                            for site in binder.select_workspace(selector)? {
                                by_file.entry(site.file.clone()).or_default().push(site);
                            }
                            // Gaps of the one workspace-wide evaluation belong
                            // to every blob it answers.
                            let gaps = binder.bind(selector, Vec::new())?.gaps;
                            Ok::<_, TaintPolicyCompileError>(Arc::new(WidenedRows {
                                by_file,
                                gaps,
                            }))
                        })
                    },
                    |entry| {
                        let retainable = entry.retainable_in(
                            brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Run,
                        );
                        if !retainable {
                            brokk_bifrost_core::profile_count!(
                                "memo.not_retained.run.policy_widened",
                                1
                            );
                        }
                        retainable
                    },
                    || self.memo.hits.widened.set(self.memo.hits.widened.get() + 1),
                )?;
                Ok(Arc::clone(&entry.value))
            })
            .map(|rows| Arc::clone(&rows))
    }

    fn build_frontier_match(
        &self,
        artifact: &SemanticArtifactKey,
        selector: FrontierSelector,
        widened: Option<&Arc<WidenedRows>>,
    ) -> Result<Arc<FrontierMatch>, TaintPolicyCompileError> {
        let root = self.workspace.analyzer().project().root();
        let file = ProjectFile::new(root.to_path_buf(), artifact.path().as_path());
        let mut binder = self.binder.borrow_mut();
        let (sites, mut gaps, file_slice_executed) = match widened {
            None => {
                self.endpoint_evaluations
                    .set(self.endpoint_evaluations.get() + 1);
                let _timing =
                    brokk_bifrost_analysis::profiling::scope("taint.compose.endpoints.select");
                (binder.select_in_file(selector, &file)?, Vec::new(), true)
            }
            Some(rows) => (
                rows.by_file.get(&file).cloned().unwrap_or_default(),
                rows.gaps.clone(),
                false,
            ),
        };
        let bound = {
            let _timing = brokk_bifrost_analysis::profiling::scope("taint.compose.endpoints.bind");
            binder.bind(selector, sites)?
        };
        gaps.extend(bound.gaps);
        let mut by_procedure: HashMap<DurableProcedureKey, Vec<FrontierEndpoint>> = HashMap::new();
        for endpoint in bound.endpoints {
            by_procedure
                .entry(endpoint.procedure())
                .or_default()
                .push(endpoint);
        }
        let matched = Arc::new(FrontierMatch {
            by_procedure,
            gaps,
            file_slice_executed,
            refusals: bound.refusals,
        });
        Ok(matched)
    }

    /// Refusals of this search only, including on the fresh projection path.
    pub(crate) fn refusal_messages(&self) -> Vec<RefusalNotice> {
        self.consulted_refusal_messages()
    }

    /// The refusals of the frontier matches this provider's search consulted:
    /// the rows of the blobs and selectors one Output depends on, however the
    /// run memo came to hold them. Unlike [`Self::refusal_messages`] the answer
    /// is the same whichever Outputs of the run were computed first.
    pub(crate) fn consulted_refusal_messages(&self) -> Vec<RefusalNotice> {
        merged_refusals(self.inputs.consulted_matches.borrow().values())
    }

    /// Refusals from conditional sanitizers consulted by this search.
    pub(crate) fn conditional_refusal_messages(&self) -> Vec<RefusalNotice> {
        self.inputs
            .conditional_selector_gaps
            .borrow()
            .iter()
            .filter_map(|gap| gap.refusal.clone())
            .collect()
    }

    /// Observed source-selector evaluations, including those served by the run memo.
    pub(crate) fn source_gap_observations(&self) -> Vec<(usize, String, bool, Vec<String>)> {
        self.memo
            .matches
            .borrow()
            .iter()
            .filter_map(|((policy, artifact, selector), matched)| {
                let super::taint_policy::FrontierSelector::Source(index) = selector else {
                    return None;
                };
                (policy == &self.policy).then(|| {
                    (
                        *index,
                        artifact
                            .path()
                            .as_path()
                            .to_string_lossy()
                            .replace('\\', "/"),
                        matched.value().file_slice_executed,
                        matched
                            .value()
                            .gaps
                            .iter()
                            .map(|gap| gap.message.clone())
                            .collect(),
                    )
                })
            })
            .collect()
    }

    /// The partial-flow answers so far: `(read from the store, computed at
    /// query time)`.
    pub(crate) fn partial_flow_counts(&self) -> (u64, u64) {
        let (stored, computed) = self.discovery.selected_flow_origins.get();
        (stored, computed + self.computed.get())
    }

    pub(crate) fn projection_counts(&self) -> ((u64, u64), (u64, u64), (u64, u64)) {
        (
            self.baseline_reads_cost.totals(),
            self.interior_cost.totals(),
            self.overlay_cost.totals(),
        )
    }

    pub(crate) fn barrier_work_counts(&self) -> (u64, u64, usize) {
        (
            self.barrier_service.checks(),
            self.barrier_fixpoints.get(),
            self.barrier_procedures.borrow().len(),
        )
    }

    /// The calls this provider dispatched: every distinct call the search
    /// or the openness refinement asked about that the run memo did not
    /// already hold.
    #[cfg(test)]
    pub(crate) fn force_dispatch_budget_stop_for_test(&self) {
        self.test_dispatch_budget_stop.set(true);
    }

    #[cfg(test)]
    pub(crate) fn retained_dispatches_for_test(&self) -> usize {
        self.memo.dispatches.borrow().len()
    }

    #[cfg(test)]
    pub(crate) fn dispatch_builds_for_test(&self) -> usize {
        self.test_dispatch_builds.get()
    }

    pub(crate) fn dispatches_made(&self) -> usize {
        self.dispatches_made.get()
    }

    /// The handle, dispatch status and coverage of a call this provider
    /// dispatched. `None` for a call it never dispatched.
    pub(crate) fn dispatched_call(
        &self,
        call: &DurableCallSiteKey,
    ) -> Option<(CallSiteHandle, SemanticInputStatus, CallSiteCoverage)> {
        let served = self.inputs.served.borrow();
        let owner = served.values().find(|entry| {
            let key = entry.value().durable_key();
            key.0 == call.0.0 && key.1 == call.0.1
        })?;
        self.inputs
            .dispatched
            .borrow()
            .get(&(owner.value().exact_identity(), call.1))
            .map(|recorded| {
                (
                    recorded.handle.clone(),
                    recorded.status,
                    recorded.coverage.clone(),
                )
            })
    }

    /// The coverage and boundaries of every dispatch this provider recorded,
    /// in the shape the ICFG engine's call-resolution diagnostic reads.
    pub(crate) fn call_resolution_discovery(&self) -> CallResolutionDiscoveryEvidence {
        CallResolutionDiscoveryEvidence {
            coverage: self
                .inputs
                .dispatched
                .borrow()
                .values()
                .map(|recorded| (recorded.handle.durable_key(), recorded.coverage.clone()))
                .collect(),
            boundaries: self.inputs.dispatch_boundaries.borrow().clone(),
            stale_summary_calls: Arc::default(),
        }
    }

    /// The first failure this provider hit.
    pub(crate) fn failure(&self) -> Option<TaintPolicyCompileError> {
        self.discovery.poisoned()
    }

    /// The semantic budget refusal behind [`Self::failure`], when the first
    /// failure was one.
    pub(crate) fn discovery_stop(&self) -> Option<crate::taint_policy::DiscoveryStop> {
        self.discovery.stop()
    }

    /// The live handle of a procedure whose flows this provider served. Its
    /// artifact is the compile's canonical instance, already materialized.
    pub(crate) fn served_procedure(&self, key: &DurableProcedureKey) -> ProcedureHandle {
        let capability = memo_attribution(self.workspace.analyzer());
        ReplayingMemo::new(())
            .read(&capability, |_, _| {
                Ok::<_, std::convert::Infallible>(
                    self.inputs
                        .served
                        .borrow()
                        .values()
                        .find(|entry| {
                            let selected = entry.value().durable_key();
                            selected.0 == key.0 && selected.1 == key.1
                        })
                        .map(|entry| Arc::clone(&entry.value))
                        .expect("served flows have a selected procedure handle"),
                )
            })
            .unwrap()
            .handle
            .clone()
    }

    /// Inspect only the resident procedure requested by a placed observation.
    pub(crate) fn sample_procedure<R>(
        &self,
        key: &DurableProcedureKey,
        inspect: impl FnOnce(&ProcedureHandle) -> R,
    ) -> Option<R> {
        let served = self.inputs.served.borrow();
        let handle = served.values().find(|entry| {
            let selected = entry.value().durable_key();
            selected.0 == key.0 && selected.1 == key.1
        })?;
        Some(inspect(handle.value()))
    }

    /// Inspect a dispatched call without copying the provider's resident maps.
    pub(crate) fn sample_call<R>(
        &self,
        key: &DurableCallSiteKey,
        inspect: impl FnOnce(&CallSiteHandle, &ProcedureHandle) -> R,
    ) -> Option<R> {
        self.sample_procedure(&key.0, |procedure| {
            let dispatched = self.inputs.dispatched.borrow();
            let entry = dispatched.get(&(procedure.exact_identity(), key.1))?;
            Some(inspect(&entry.handle, procedure))
        })
        .flatten()
    }

    /// Check a held locator without reading or enumerating workspace files.
    pub(crate) fn sample_locator_is_workspace(
        &self,
        locator: &brokk_bifrost_analysis::analyzer::semantic::SemanticLocator,
    ) -> bool {
        use brokk_bifrost_analysis::analyzer::semantic::{
            WorkspaceMountId, is_unmaterialized_external_artifact_locator,
        };
        locator.mount() == WorkspaceMountId::from_root(self.workspace.analyzer().project().root())
            && !is_unmaterialized_external_artifact_locator(locator)
            && !brokk_bifrost_core::analyzer::is_synthetic_locator_path(locator.path().as_path())
    }

    fn projection_identity(
        &self,
        handle: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<
        Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest>,
        TaintPolicyCompileError,
    > {
        let projection = self
            .discovery
            .payload_projection_identity(handle, request)?;
        self.discovery
            .require_outcome(&projection, "projection identity")?;
        Ok(projection.available_value().copied().flatten())
    }

    fn payload_flow_key(
        &self,
        key: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<PayloadProcedureKey, TaintPolicyCompileError> {
        let handle = self.procedure(key, request)?;
        let projection_id = self.projection_identity(&handle, request)?;
        Ok((
            handle.exact_identity(),
            projection_id,
            self.plan.value_flow().guard_projection_mode(),
        ))
    }

    fn procedure(
        &self,
        key: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ProcedureHandle, TaintPolicyCompileError> {
        Ok(self.procedure_entry(key, request)?.handle.clone())
    }

    fn procedure_entry(
        &self,
        key: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<AdmittedReplayValue<ServedProcedure>, TaintPolicyCompileError> {
        #[cfg(any(test, feature = "test-support"))]
        assert_scope_owner(
            brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Unit,
            self.inputs.scope_owner.0,
            self.scope_reader,
        );
        let (selected, receipt) =
            brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture(
                self.workspace.analyzer(),
                || self.discovery.selected_procedure(key, request),
            );
        let selected = selected?;
        let hits = Cell::new(0);
        let request = RefCell::new(request);
        let selected_key = selected.exact_identity();
        let handle = read_shared(
            self.workspace.analyzer(),
            "served_memo",
            brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Unit,
            #[cfg(any(test, feature = "test-support"))]
            self.inputs.scope_owner.0,
            #[cfg(any(test, feature = "test-support"))]
            self.scope_reader,
            &self.inputs.served_memo,
            &hits,
            selected_key,
            |f| f(request.borrow_mut().budget),
            || {
                receipt.replay(self.workspace.analyzer());
                Ok::<_, TaintPolicyCompileError>(ServedProcedure { handle: selected })
            },
            |_| true,
        )?;
        self.inputs
            .served
            .borrow_mut()
            .insert(selected_key, Arc::clone(&handle.0));
        Ok(handle)
    }
}

/// The default filter keeps undecided values and removes only a proven
/// predicate match. Its classifier and request are borrowed for one fixpoint;
/// neither the filter nor its answers survive the query.
struct ProcedureBarrierFilter<'a, 'w> {
    provider: &'a PolicyCompositionProvider<'w>,
    procedure: &'a ProcedureHandle,
}

impl ObservationFilter for ProcedureBarrierFilter<'_, '_> {
    type Error = TaintPolicyCompileError;

    fn permits(
        &mut self,
        point: ProgramPointId,
        phase: ObservationPhase,
        endpoint: &ValueFlowEndpoint,
        request: &mut SemanticRequest<'_>,
    ) -> Result<bool, Self::Error> {
        let value = observation_value(endpoint);
        let Some(value) = value else {
            return Ok(true);
        };
        let observation = BarrierObservation::new(
            self.procedure
                .point_handle(point)
                .expect("a fixpoint point is live"),
            value,
            phase,
        );
        for (_, predicate) in &self.provider.inputs.barriers {
            let decision =
                self.provider
                    .barrier_service
                    .classify(&observation, *predicate, request)?;
            if !self.provider.barrier_filter.borrow().permits(decision) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

struct FrontierBarrierFilter<'a, 'w> {
    filter: ProcedureBarrierFilter<'a, 'w>,
    enabled: bool,
}

impl ObservationFilter for FrontierBarrierFilter<'_, '_> {
    type Error = TaintPolicyCompileError;
    fn permits(
        &mut self,
        point: ProgramPointId,
        phase: ObservationPhase,
        endpoint: &ValueFlowEndpoint,
        request: &mut SemanticRequest<'_>,
    ) -> Result<bool, Self::Error> {
        if self.enabled {
            self.filter.permits(point, phase, endpoint, request)
        } else {
            Ok(true)
        }
    }
}

impl PolicyCompositionProvider<'_> {
    fn source_root_interiors(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        masks: CallProjectionMasks<'_>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Vec<InteriorFlows>, TaintPolicyCompileError> {
        let _timing = brokk_bifrost_analysis::profiling::scope("taint.compose.interior");
        let interior_cpu_start = ProjectionCounter::start();
        let handle = self.procedure(procedure, request)?;
        handle
            .validate_durable_locator(procedure)
            .map_err(TaintPolicyCompileError::CandidateLocatorRefusal)?;
        let outcome =
            self.discovery
                .procedure_snapshot(&handle, &OracleCallContext::empty(), request)?;
        let Some(snapshot) = outcome.available_value() else {
            self.interior_cost.record(interior_cpu_start);
            return Ok(vec![
                brokk_bifrost_flow_lib::composition::unavailable_snapshot_interior(
                    handle,
                    SemanticInputStatus::from_outcome(&outcome),
                    "the procedure's value-flow snapshot is unavailable",
                ),
            ]);
        };
        let flows = brokk_bifrost_flow_lib::composition::interior_source_root_products(
            &PolicyMaskedInterior {
                provider: self,
                masks,
            },
            handle,
            snapshot,
            PartialFlowOrigin::Workspace,
            seeds,
            observations,
            witnesses,
            &[],
            &self.execution_budget,
            request,
        )?;
        self.interior_cost.record(interior_cpu_start);
        Ok(flows)
    }
}

enum SelectedFlowError {
    Changed,
    Provider(TaintPolicyCompileError),
}

impl From<TaintPolicyCompileError> for SelectedFlowError {
    fn from(error: TaintPolicyCompileError) -> Self {
        Self::Provider(error)
    }
}

impl SelectedFlowError {
    fn into_provider_error(self) -> TaintPolicyCompileError {
        match self {
            Self::Changed => TaintPolicyCompileError::SemanticUnavailable(
                "the selected procedure changed while acquiring flow projections".into(),
            ),
            Self::Provider(error) => error,
        }
    }
}

impl PolicyCompositionProvider<'_> {
    fn check_selected_flow_identity(
        expected: Option<ExactProcedureIdentity>,
        actual: ExactProcedureIdentity,
    ) -> Result<(), SelectedFlowError> {
        if expected.is_some_and(|expected| expected != actual) {
            return Err(SelectedFlowError::Changed);
        }
        Ok(())
    }

    fn checked_projected_partial_flows(
        &self,
        procedure: &DurableProcedureKey,
        expected: Option<ExactProcedureIdentity>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ConditionalPartialFlows, SelectedFlowError> {
        #[cfg(test)]
        if self.test_force_ordinary {
            let ordinary = self.test_ordinary_calls(procedure, request)?;
            let products = self.projected_partial_flows_for_calls(
                procedure,
                CallProjectionMasks {
                    ordinary: Some(&ordinary),
                },
                request,
            )?;
            if products.refused {
                return Err(TaintPolicyCompileError::SemanticUnavailable(
                    "test ordinary partitions refused".into(),
                )
                .into());
            }
            return Ok(products.partitions);
        }
        use brokk_bifrost_flow_lib::taint::compose::IncompleteCause;
        let projection_key = self.payload_flow_key(procedure, request)?;
        Self::check_selected_flow_identity(expected, projection_key.0)?;
        let budget_receipt = |products: &ConditionalPartialFlows| {
            products.iter().any(|(_, _, _, receipt)| {
                self.inputs.head_receipt_failure(*receipt)
                    == Some(brokk_bifrost_flow_lib::taint::compose::HeadReplayFailure::Budget)
            })
        };
        let stale = self
            .inputs
            .conditional_partial
            .borrow()
            .get(&projection_key)
            .is_some_and(|entry| budget_receipt(entry.value()));
        if stale {
            self.inputs
                .conditional_partial
                .borrow_mut()
                .remove(&projection_key);
        }
        let hits = Cell::new(0);
        let keep_projection = Cell::new(true);
        let request = RefCell::new(request);
        let cached = read_shared_entry(
            self.workspace.analyzer(),
            "conditional_partial",
            brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Unit,
            #[cfg(any(test, feature = "test-support"))]
            self.inputs.scope_owner.0,
            #[cfg(any(test, feature = "test-support"))]
            self.scope_reader,
            &self.inputs.conditional_partial,
            &hits,
            projection_key,
            |f| f(request.borrow_mut().budget),
            || {
                let mut request_ref = request.borrow_mut();
                let request = &mut **request_ref;
                let (baseline, baseline_origin, baseline_identity) =
                    self.checked_partial_flow_product(procedure, Some(projection_key.0), request)?;
                let served = self.procedure_entry(procedure, request)?;
                let handle = served.handle.clone();
                Self::check_selected_flow_identity(
                    Some(projection_key.0),
                    handle.exact_identity(),
                )?;
                let baseline_receipt = |recipe: Option<&ConditionalPartitions>| {
                    if baseline_identity == served.handle.exact_identity() {
                        self.retain_head_witness_selection(&served, baseline_origin, recipe, None)
                    } else {
                        brokk_bifrost_flow_lib::taint::compose::HeadReplayReceipt::UNAVAILABLE
                    }
                };
                let mut fixpoint_request =
                    request.staged_with_execution_budget(&self.execution_budget);
                if !self.binder.borrow().has_conditional_sanitizers()
                    && !self.binder.borrow().has_guard_barriers()
                {
                    if fixpoint_request.stop_observed()
                        || baseline.outcome != PartialFlowOutcome::Complete
                    {
                        keep_projection.set(false);
                    }
                    let receipt = baseline_receipt(None);
                    return Ok::<_, SelectedFlowError>(vec![(
                        None,
                        baseline,
                        baseline_origin,
                        receipt,
                    )]);
                }
                let bypass =
                    brokk_bifrost_flow_lib::composition::LocalTransferDiscovery::bypasses_stored_flows(
                        &self.discovery,
                        &handle,
                        &mut fixpoint_request,
                    )?;
                self.discovery
                    .require_outcome(&bypass, "conditional projection bypass")?;
                let bypass_value = bypass.available_value().copied().unwrap_or(false);
                debug_assert!(
                    projection_key.1.is_some() || !bypass_value,
                    "None projection digest must not bypass stored flows"
                );
                let kind = if bypass_value {
                    PartitionSnapshotKind::WorkspaceProcedureSnapshot
                } else {
                    PartitionSnapshotKind::FileLocalRelations
                };
                let has_values_gap = handle
                    .semantics()
                    .logical_gaps()
                    .any(|gap| gap.base.capability == SemanticCapability::Values);
                let pre_outcome = if has_values_gap {
                    Some(self.acquire_partition_snapshot(&handle, kind, &mut fixpoint_request)?)
                } else {
                    None
                };
                if let Some(snapshot) = pre_outcome.as_ref().and_then(|o| o.available_value()) {
                    Self::check_selected_flow_identity(
                        Some(projection_key.0),
                        snapshot.procedure().exact_identity(),
                    )?;
                }
                let partitions = self.conditional_partitions_with_snapshot(
                    &handle,
                    projection_key.1,
                    kind,
                    pre_outcome.as_ref(),
                    &mut fixpoint_request,
                )?;
                if partitions.has_operational_stop() || fixpoint_request.stop_observed() {
                    keep_projection.set(false);
                }
                if partitions.groups.is_empty() {
                    if baseline.outcome != PartialFlowOutcome::Complete {
                        keep_projection.set(false);
                    }
                    let receipt = baseline_receipt(None);
                    return Ok::<_, SelectedFlowError>(vec![(
                        None,
                        baseline,
                        baseline_origin,
                        receipt,
                    )]);
                }
                let mut projected = Vec::new();
                let baseline_receipt = baseline_receipt(Some(&partitions));
                let group_origin = match kind {
                    PartitionSnapshotKind::WorkspaceProcedureSnapshot => {
                        PartialFlowOrigin::Workspace
                    }
                    PartitionSnapshotKind::FileLocalRelations => PartialFlowOrigin::FileLocal,
                };
                let group_receipt = self.retain_head_witness_selection(
                    &served,
                    group_origin,
                    Some(&partitions),
                    None,
                );
                if let Some(function) = partitions.baseline {
                    projected.push((
                        Some(function),
                        baseline.clone(),
                        baseline_origin,
                        baseline_receipt,
                    ));
                }
                let outcome = match pre_outcome {
                    Some(outcome) => outcome,
                    None => {
                        self.acquire_partition_snapshot(&handle, kind, &mut fixpoint_request)?
                    }
                };
                if let Some(snapshot) = outcome.available_value() {
                    Self::check_selected_flow_identity(
                        Some(projection_key.0),
                        snapshot.procedure().exact_identity(),
                    )?;
                }
                let outcome_status = SemanticInputStatus::from_outcome(&outcome);
                if matches!(
                    brokk_bifrost_flow_lib::composition::snapshot_incomplete_cause(
                        &handle,
                        outcome_status,
                        outcome.available_value(),
                    ),
                    Some(IncompleteCause::Operational(_))
                ) {
                    keep_projection.set(false);
                }
                for (function, kills) in partitions.groups {
                    let partial = if let Some(snapshot) = outcome.available_value() {
                        compute_partial_flows_in_mode_with_call_masks(
                            &handle,
                            snapshot,
                            &[],
                            &[],
                            false,
                            &[],
                            &kills,
                            self.plan.value_flow().guard_projection_mode(),
                            CallProjectionMasks::default(),
                            &mut ProcedureBarrierFilter {
                                provider: self,
                                procedure: &handle,
                            },
                            &mut fixpoint_request,
                        )?
                        .partial
                    } else {
                        (*baseline).clone().with_failed_projection(
                            "conditional sanitizer projection unavailable".into(),
                        )
                    };
                    if partial.outcome != PartialFlowOutcome::Complete {
                        keep_projection.set(false);
                    }
                    let origin = if outcome.available_value().is_none() {
                        baseline_origin
                    } else {
                        match kind {
                            PartitionSnapshotKind::WorkspaceProcedureSnapshot => {
                                PartialFlowOrigin::Workspace
                            }
                            PartitionSnapshotKind::FileLocalRelations => {
                                PartialFlowOrigin::FileLocal
                            }
                        }
                    };
                    let receipt = if outcome.available_value().is_some() {
                        group_receipt
                    } else {
                        brokk_bifrost_flow_lib::taint::compose::HeadReplayReceipt::UNAVAILABLE
                    };
                    projected.push((Some(function), Arc::new(partial), origin, receipt));
                }
                if fixpoint_request.stop_observed() {
                    keep_projection.set(false);
                }
                Ok(projected)
            },
            |entry| keep_projection.get() && !budget_receipt(entry.value()),
        )?;
        // Replay admission may itself evict an old receipt. Rebuild a stale
        // hit once; a freshly refused optional receipt is returned as Budget
        // and is never admitted to the cache.
        if hits.get() > 0 && budget_receipt(&cached) {
            drop(cached);
            self.inputs
                .conditional_partial
                .borrow_mut()
                .remove(&projection_key);
            return self.checked_projected_partial_flows(procedure, expected, request.into_inner());
        }
        Ok(cached.clone())
    }

    fn checked_partial_flow_product(
        &self,
        procedure: &DurableProcedureKey,
        expected: Option<ExactProcedureIdentity>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<PartialFlowProduct, SelectedFlowError> {
        #[cfg(any(test, feature = "test-support"))]
        assert_scope_owner(
            brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Unit,
            self.inputs.scope_owner.0,
            self.scope_reader,
        );
        #[cfg(test)]
        if self.test_force_ordinary {
            let ordinary = self.test_ordinary_calls(procedure, request)?;
            let products = self.projected_partial_flows_for_calls(
                procedure,
                CallProjectionMasks {
                    ordinary: Some(&ordinary),
                },
                request,
            )?;
            if products.refused {
                return Err(TaintPolicyCompileError::SemanticUnavailable(
                    "test ordinary head refused".into(),
                )
                .into());
            }
            let head = products.baseline.ok_or_else(|| {
                TaintPolicyCompileError::SemanticUnavailable(
                    "test ordinary head unavailable".into(),
                )
            })?;
            let origin = products
                .partitions
                .iter()
                .find_map(|(_, flows, origin, _)| Arc::ptr_eq(flows, &head).then_some(*origin))
                .unwrap_or(PartialFlowOrigin::Workspace);
            let identity = self
                .procedure_entry(procedure, request)?
                .handle
                .exact_identity();
            Self::check_selected_flow_identity(expected, identity)?;
            return Ok((head, origin, identity));
        }
        let projection_key = self.payload_flow_key(procedure, request)?;
        Self::check_selected_flow_identity(expected, projection_key.0)?;
        let hits = Cell::new(0);
        let request = RefCell::new(request);
        let cached = read_shared(
            self.workspace.analyzer(),
            "partial_flows",
            brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Unit,
            #[cfg(any(test, feature = "test-support"))]
            self.inputs.scope_owner.0,
            #[cfg(any(test, feature = "test-support"))]
            self.scope_reader,
            if self.barrier_chop.borrow().contains(procedure) {
                &self.inputs.filtered_flows
            } else {
                &self.inputs.partial_flows_memo
            },
            &hits,
            projection_key,
            |f| f(request.borrow_mut().budget),
            || {
                #[cfg(test)]
                {
                    *self
                        .test_partial_builds
                        .borrow_mut()
                        .entry(projection_key)
                        .or_default() += 1;
                }
                let mut request_ref = request.borrow_mut();
                let request = &mut **request_ref;
                if self.barrier_chop.borrow().contains(procedure) {
                    let handle = self.procedure(procedure, request)?;
                    Self::check_selected_flow_identity(
                        Some(projection_key.0),
                        handle.exact_identity(),
                    )?;
                    let mut fixpoint_request =
                        request.staged_with_execution_budget(&self.execution_budget);
                    let bypass = brokk_bifrost_flow_lib::composition::LocalTransferDiscovery::bypasses_stored_flows(
                        &self.discovery,
                        &handle,
                        &mut fixpoint_request,
                    )?;
                    self.discovery
                        .require_outcome(&bypass, "barrier projection bypass")?;
                    let workspace_origin = bypass.available_value().copied().unwrap_or(false);
                    if !workspace_origin
                        && self.inputs.barriers.is_empty()
                        && LocalTransferDiscovery::stored_producer_exceeded_budget(
                            &self.discovery,
                            &handle,
                        )
                    {
                        return Ok::<_, SelectedFlowError>((
                            Arc::new(ProcedurePartialFlows::without_flows(
                                PartialFlowOutcome::ExceededBudget,
                            )),
                            PartialFlowOrigin::FileLocal,
                            handle.exact_identity(),
                        ));
                    }
                    let outcome = if workspace_origin {
                        self.discovery.procedure_snapshot(
                            &handle,
                            &OracleCallContext::empty(),
                            &mut fixpoint_request,
                        )?
                    } else {
                        file_local_procedure_relations(
                            &handle,
                            &OracleCallContext::empty(),
                            &mut fixpoint_request,
                        )
                        .map_err(TaintPolicyCompileError::semantic_provider)?
                    };
                    self.discovery
                        .require_outcome(&outcome, "barrier partial flows")?;
                    let snapshot = outcome.available_value().ok_or_else(|| {
                        TaintPolicyCompileError::SemanticUnavailable(
                            "barrier partial-flow projection is unavailable".to_owned(),
                        )
                    })?;
                    Self::check_selected_flow_identity(
                        Some(projection_key.0),
                        snapshot.procedure().exact_identity(),
                    )?;
                    let _timing =
                        brokk_bifrost_analysis::profiling::scope("taint.barriers.fixpoint");
                    self.barrier_fixpoints.set(self.barrier_fixpoints.get() + 1);
                    self.barrier_procedures
                        .borrow_mut()
                        .insert(procedure.clone());
                    let overlay_cpu_start = ProjectionCounter::start();
                    let filtered = compute_partial_flows_in_mode_with_call_masks(
                        &handle,
                        snapshot,
                        &[],
                        &[],
                        false,
                        &[],
                        &[],
                        projection_key.2,
                        CallProjectionMasks::default(),
                        &mut ProcedureBarrierFilter {
                            provider: self,
                            procedure: &handle,
                        },
                        &mut fixpoint_request,
                    )?
                    .partial;
                    self.overlay_cost.record(overlay_cpu_start);
                    let stored = self.inputs.partial_flows.borrow();
                    if let Some(baseline) = stored.get(&projection_key)
                        && baseline.value().0.outcome == PartialFlowOutcome::Complete
                    {
                        let baseline = &baseline.value().0;
                        debug_assert!(
                            filtered.flows.iter().all(|flow| baseline.flows.iter().any(
                                |original| baseline.ports[original.from.index()]
                                    == filtered.ports[flow.from.index()]
                                    && baseline.ports[original.to.index()]
                                        == filtered.ports[flow.to.index()]
                            )),
                            "barrier filtering only removes stored port flows"
                        );
                    }
                    drop(stored);
                    let filtered = Arc::new(filtered);
                    return Ok::<_, SelectedFlowError>((
                        filtered,
                        if workspace_origin {
                            PartialFlowOrigin::Workspace
                        } else {
                            PartialFlowOrigin::FileLocal
                        },
                        handle.exact_identity(),
                    ));
                }
                let baseline_cpu_start = ProjectionCounter::start();
                let handle = self.procedure(procedure, request)?;
                Self::check_selected_flow_identity(
                    Some(projection_key.0),
                    handle.exact_identity(),
                )?;
                if projection_key.2 == GuardProjectionMode::PolicyProvedOnly {
                    let mut fixpoint_request =
                        request.staged_with_execution_budget(&self.execution_budget);
                    let bypass = brokk_bifrost_flow_lib::composition::LocalTransferDiscovery::bypasses_stored_flows(
                        &self.discovery,
                        &handle,
                        &mut fixpoint_request,
                    )?;
                    self.discovery
                        .require_outcome(&bypass, "policy-proved projection bypass")?;
                    let workspace_origin = bypass.available_value().copied().unwrap_or(false);
                    if !workspace_origin
                        && LocalTransferDiscovery::stored_producer_exceeded_budget(
                            &self.discovery,
                            &handle,
                        )
                    {
                        return Ok::<_, SelectedFlowError>((
                            Arc::new(ProcedurePartialFlows::without_flows(
                                PartialFlowOutcome::ExceededBudget,
                            )),
                            PartialFlowOrigin::FileLocal,
                            handle.exact_identity(),
                        ));
                    }
                    let outcome = if workspace_origin {
                        self.discovery.procedure_snapshot(
                            &handle,
                            &OracleCallContext::empty(),
                            &mut fixpoint_request,
                        )?
                    } else {
                        file_local_procedure_relations(
                            &handle,
                            &OracleCallContext::empty(),
                            &mut fixpoint_request,
                        )
                        .map_err(TaintPolicyCompileError::semantic_provider)?
                    };
                    self.discovery
                        .require_outcome(&outcome, "policy-proved partial flows")?;
                    if let Some(snapshot) = outcome.available_value() {
                        Self::check_selected_flow_identity(
                            Some(projection_key.0),
                            snapshot.procedure().exact_identity(),
                        )?;
                    }
                    let flows = brokk_bifrost_analysis::analyzer::semantic::partial_flow::partial_flows_from_projection_in_mode_with_call_masks(
                        &handle, Ok(outcome), projection_key.2,
                        CallProjectionMasks::default(), &mut fixpoint_request,
                    ).ok_or_else(|| TaintPolicyCompileError::SemanticUnavailable("unfiltered guard baseline cancelled".into()))?;
                    self.baseline_reads_cost.record(baseline_cpu_start);
                    self.computed.set(self.computed.get() + 1);
                    brokk_bifrost_analysis::profiling::note_with(|| {
                        format!(
                            "taint.compose.partial_flow origin=computed procedure={:?}",
                            handle.semantics().locator()
                        )
                    });
                    self.announce_refinement_calls(&handle, request)?;
                    return Ok((
                        Arc::new(flows),
                        if workspace_origin {
                            PartialFlowOrigin::Workspace
                        } else {
                            PartialFlowOrigin::FileLocal
                        },
                        handle.exact_identity(),
                    ));
                }
                let selected = self
                    .discovery
                    .selected_procedure_and_flows_handle(&handle, request)?;
                Self::check_selected_flow_identity(
                    Some(projection_key.0),
                    selected.procedure.exact_identity(),
                )?;
                let origin = selected.origin;
                let flows = Arc::new(selected.flows);
                self.baseline_reads_cost.record(baseline_cpu_start);
                self.announce_refinement_calls(&selected.procedure, request)?;
                Ok((flows, origin, selected.procedure.exact_identity()))
            },
            |_| true,
        )?;
        if !self.barrier_chop.borrow().contains(procedure) {
            self.inputs
                .partial_flows
                .borrow_mut()
                .insert(projection_key, Arc::clone(&cached.0));
        }
        Ok(cached.clone())
    }

    fn stored_source_root_interiors(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        masks: CallProjectionMasks<'_>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Vec<InteriorFlows>, TaintPolicyCompileError> {
        let interior_cpu_start = ProjectionCounter::start();
        let served = self.procedure_entry(procedure, request)?;
        let handle = served.handle.clone();
        handle
            .validate_durable_locator(procedure)
            .map_err(TaintPolicyCompileError::CandidateLocatorRefusal)?;
        // A stored head was computed from file-local relations. Replaying it
        // against workspace relations can change native strong updates.
        let local = self.local_witness_snapshot(&handle, request)?;
        let outcome = &local.outcome;
        let Some(snapshot) = outcome.available_value() else {
            self.interior_cost.record(interior_cpu_start);
            return Ok(vec![
                brokk_bifrost_flow_lib::composition::unavailable_snapshot_interior(
                    handle,
                    SemanticInputStatus::from_outcome(outcome),
                    "file-local witness relations are unavailable",
                ),
            ]);
        };
        let flows = brokk_bifrost_flow_lib::composition::interior_source_root_products(
            &PolicyMaskedInterior {
                provider: self,
                masks,
            },
            handle,
            snapshot,
            PartialFlowOrigin::FileLocal,
            seeds,
            observations,
            witnesses,
            &[],
            &self.execution_budget,
            request,
        )?;
        self.interior_cost.record(interior_cpu_start);
        Ok(flows)
    }
}

struct InteriorProjection<'a> {
    masks: CallProjectionMasks<'a>,
    charge: bool,
}

struct PolicyMaskedInterior<'p, 'w, 'm> {
    provider: &'p PolicyCompositionProvider<'w>,
    masks: CallProjectionMasks<'m>,
}

impl brokk_bifrost_flow_lib::composition::InteriorProjectionClient
    for PolicyMaskedInterior<'_, '_, '_>
{
    type Error = TaintPolicyCompileError;
    fn stored_producer_exceeded_budget(
        &self,
        handle: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<bool, Self::Error> {
        if self.masks.ordinary.is_some_and(|calls| !calls.is_empty()) {
            return Ok(false);
        }
        if !self.provider.inputs.barriers.is_empty()
            && (self.provider.plan.value_flow().guard_projection_mode()
                == GuardProjectionMode::PolicyProvedOnly
                || self
                    .provider
                    .barrier_chop
                    .borrow()
                    .contains(&handle.durable_key()))
        {
            return Ok(false);
        }
        LocalTransferDiscovery::stored_producer_exceeded_without_bypass(
            &self.provider.discovery,
            handle,
            request,
        )
    }
    fn selected_entry_workspace(&self) -> &WorkspaceAnalyzer {
        self.provider.workspace
    }
    fn record_value_obligation_accounting(
        &self,
        handle: &ProcedureHandle,
        gaps: &[brokk_bifrost_analysis::analyzer::semantic::GapKey],
        request: &mut SemanticRequest<'_>,
    ) {
        brokk_bifrost_flow_lib::composition::InteriorProjectionClient::record_value_obligation_accounting(self.provider, handle, gaps, request)
    }
    fn implicit_heap_reads(&self) -> bool {
        brokk_bifrost_flow_lib::composition::InteriorProjectionClient::implicit_heap_reads(
            self.provider,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn run_interior_fixpoint(
        &self,
        handle: &ProcedureHandle,
        snapshot: &brokk_bifrost_analysis::analyzer::semantic::ValueFlowSnapshot,
        seeds: &[ExtraSeed],
        observations: &[ExtraObservation],
        witnesses: bool,
        implicit_reads: &[ImplicitHeapRead],
        edge_kills: &[GuardEdgeKill],
        request: &mut SemanticRequest<'_>,
    ) -> Result<ExtendedPartialFlows, Self::Error> {
        let procedure = handle.durable_key();
        let result = if !edge_kills.is_empty()
            || self.provider.plan.value_flow().guard_projection_mode()
                == GuardProjectionMode::PolicyProvedOnly
        {
            compute_partial_flows_in_mode_with_call_masks(
                handle,
                snapshot,
                seeds,
                observations,
                witnesses,
                implicit_reads,
                edge_kills,
                self.provider.plan.value_flow().guard_projection_mode(),
                self.masks,
                &mut ProcedureBarrierFilter {
                    provider: self.provider,
                    procedure: handle,
                },
                request,
            )
        } else if self.provider.barrier_chop.borrow().contains(&procedure) {
            let _timing = brokk_bifrost_analysis::profiling::scope("taint.barriers.fixpoint");
            self.provider
                .barrier_fixpoints
                .set(self.provider.barrier_fixpoints.get() + 1);
            self.provider
                .barrier_procedures
                .borrow_mut()
                .insert(procedure);
            compute_partial_flows_in_mode_with_call_masks(
                handle,
                snapshot,
                seeds,
                observations,
                witnesses,
                implicit_reads,
                &[],
                GuardProjectionMode::LegacyAutomatic,
                self.masks,
                &mut ProcedureBarrierFilter {
                    provider: self.provider,
                    procedure: handle,
                },
                request,
            )
        } else {
            Ok(brokk_bifrost_analysis::analyzer::semantic::partial_flow::compute_partial_flows_with_implicit_reads_and_call_masks(
                handle,
                snapshot,
                seeds,
                observations,
                witnesses,
                implicit_reads,
                self.masks,
                request,
            ))
        }?;
        brokk_bifrost_analysis::profiling::note_with(|| {
            format!(
                "taint.compose.interior_projection procedure={:?} witnesses={} outcome={:?}",
                handle.semantics().locator(),
                witnesses,
                result.partial.outcome
            )
        });
        Ok(result)
    }
}

impl brokk_bifrost_flow_lib::composition::InteriorProjectionClient
    for PolicyCompositionProvider<'_>
{
    type Error = TaintPolicyCompileError;
    fn stored_producer_exceeded_budget(
        &self,
        handle: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<bool, Self::Error> {
        if !self.inputs.barriers.is_empty()
            && (self.plan.value_flow().guard_projection_mode()
                == GuardProjectionMode::PolicyProvedOnly
                || self.barrier_chop.borrow().contains(&handle.durable_key()))
        {
            return Ok(false);
        }
        LocalTransferDiscovery::stored_producer_exceeded_without_bypass(
            &self.discovery,
            handle,
            request,
        )
    }
    fn selected_entry_workspace(&self) -> &WorkspaceAnalyzer {
        self.workspace
    }

    fn record_value_obligation_accounting(
        &self,
        handle: &ProcedureHandle,
        gaps: &[brokk_bifrost_analysis::analyzer::semantic::GapKey],
        request: &mut SemanticRequest<'_>,
    ) {
        if gaps.is_empty() {
            return;
        }
        let mut accounted = self.inputs.value_obligation_accounting.borrow_mut();
        if accounted.contains_key(&handle.exact_identity()) {
            return;
        }
        if request
            .budget
            .admit(brokk_bifrost_analysis::analyzer::semantic::SemanticWork {
                nested_entries: gaps.len().saturating_add(1),
                ..Default::default()
            })
            .is_err()
        {
            return;
        }
        accounted.insert(handle.exact_identity(), gaps.into());
    }
    fn implicit_heap_reads(&self) -> bool {
        self.binder.borrow().analysis_type() == crate::definition::PolicyAnalysisType::Taint
    }

    #[allow(clippy::too_many_arguments)]
    fn run_interior_fixpoint(
        &self,
        handle: &ProcedureHandle,
        snapshot: &brokk_bifrost_analysis::analyzer::semantic::ValueFlowSnapshot,
        seeds: &[ExtraSeed],
        observations: &[ExtraObservation],
        witnesses: bool,
        implicit_reads: &[ImplicitHeapRead],
        edge_kills: &[GuardEdgeKill],
        request: &mut SemanticRequest<'_>,
    ) -> Result<ExtendedPartialFlows, Self::Error> {
        brokk_bifrost_flow_lib::composition::InteriorProjectionClient::run_interior_fixpoint(
            &PolicyMaskedInterior {
                provider: self,
                masks: CallProjectionMasks::default(),
            },
            handle,
            snapshot,
            seeds,
            observations,
            witnesses,
            implicit_reads,
            edge_kills,
            request,
        )
    }
}

/// Local value coverage never closes an operational refusal or supersedes a
/// policy-selected store channel. Content-only dispatch gaps are answered by
/// the local certificate once the selected head's ports are also covered.
fn permits_closed_call(selected_store: bool, completeness: &Completeness) -> bool {
    !selected_store
        && !matches!(
            completeness,
            Completeness::Incomplete {
                cause: brokk_bifrost_flow_lib::taint::compose::IncompleteCause::Operational(_),
                ..
            }
        )
}

/// The selected summary must have a resolver-validated binding for this
/// exact target. A same-spelled sibling does not supply that binding.
fn closed_call_summary_eligible(
    summaries: Option<&ExternalSemanticSummarySet>,
    call: &CallSiteHandle,
    boundary: &DispatchBoundaryKind,
) -> bool {
    summaries.and_then(|summaries| summaries.summary_for_call_boundary(call, boundary))
        .is_some_and(|(summary, shape)| {
            shape.authority == brokk_bifrost_flow_api::dataflow::reusable_summary::ExternalSummaryShapeAuthority::ResolverValidated
                && matches!(summary.origin(), SummaryOrigin::External(_))
                && brokk_bifrost_flow_lib::semantic_summary::closed_call_may_replace_summary_flows(summary)
        })
}

#[cfg(test)]
mod closed_call_eligibility_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::Language;
    use brokk_bifrost_analysis::analyzer::semantic::*;
    use brokk_bifrost_analysis::test_support::source_anchor;
    use brokk_bifrost_flow_lib::dataflow::*;
    use brokk_bifrost_flow_lib::taint::compose::{IncompleteCause, OperationalCause};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22050: (review round 5) possible summary transfer proof cannot make a composition hop proven"
    )]
    fn possible_summary_transfer_is_unproven_in_composition() {
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::AnalyzerConfig;
        use brokk_bifrost_flow_api::dataflow::reusable_summary::{
            ExternalSummaryCallShape, ExternalSummaryShapeAuthority,
        };
        use brokk_bifrost_flow_lib::taint::TaintUniverse;

        let project = InlineTestProject::with_language(Language::Ruby)
            .file("app.rb", "def run(x)\n Foo.bar(x)\nend\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let mut budget = SemanticBudget::default();
        let cancellation = CancellationToken::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("app.rb"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedure = artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some("run"))
            .unwrap();
        let root = artifact.procedure_handle(procedure.id()).unwrap();
        let call = root
            .call_site_handle(root.semantics().call_sites()[0].id)
            .unwrap();
        let target = UnmaterializedExternalTarget::new_modeled(
            "Foo",
            "bar",
            SemanticLanguage::Standard(Language::Ruby),
            1,
            true,
        )
        .unwrap();
        let possible = SummaryCallBinding::new(
            target.locator(),
            ExternalSummaryCallShape {
                authority: ExternalSummaryShapeAuthority::PossibleRuntimeTarget,
                ..ExternalSummaryCallShape::default()
            },
        );
        let transfer = SummaryTransfer::try_new(
            SummaryPort::Parameter(0),
            SummaryExit::try_new(SummaryExitKind::Normal, SummaryPort::NormalReturn).unwrap(),
            SummaryEvidence::proven_complete(),
        )
        .unwrap();
        let universe = TaintUniverse::new(vec![
            brokk_bifrost_flow_lib::taint::SourceClassId::new("input").unwrap(),
        ])
        .unwrap();
        let model = call_model(
            &call,
            std::slice::from_ref(&transfer),
            &[],
            possible,
            false,
            None,
            &universe,
        );
        assert_eq!(
            model.transfers.len(),
            1,
            "the possible summary transfer was applied"
        );
        assert!(
            !model.transfers[0].proven,
            "a possible dispatch cannot create a proven hop"
        );
        let certain = call_model(
            &call,
            std::slice::from_ref(&transfer),
            &[],
            SummaryCallBinding::default(),
            true,
            None,
            &universe,
        );
        assert!(
            certain.transfers[0].proven,
            "the authored proof is retained for a certain binding"
        );

        let origin = ExternalSummaryOrigin::new(
            ExternalSummaryModelId::new("test.possible").unwrap(),
            ExternalSummaryContentHash::hash_bytes(b"possible"),
            1,
            true,
        )
        .unwrap();
        let formal = target.locator().clone();
        let internal =
            ExternalSummaryTarget::internal_summary_locator(&formal, origin.model().as_str())
                .unwrap();
        let root_key = root.artifact().key();
        let artifact_key = SemanticArtifactKey::new(
            internal.mount(),
            internal.path().clone(),
            internal.language(),
            root_key.revision(),
            root_key.adapter().clone(),
            root_key.ir_version(),
            root_key.configuration(),
            root_key.dependencies(),
        );
        let schema = SummarySchemaVersion::CURRENT;
        let semantics = SummarySemanticsVersion::hash_bytes(b"possible");
        let context = SummaryContextKey::hash_bytes(b"possible");
        let behavior = SummaryBehaviorKey::hash_bytes(b"possible");
        let identity = ProcedureSummaryIdentity::new(
            artifact_key,
            internal.declaration().clone(),
            schema,
            semantics,
            context,
            behavior,
            SummaryOrigin::External(origin.clone()),
        );
        let summary = SemanticProcedureSummary::try_new(
            ProcedureSummaryKey::try_new(identity, &[], None).unwrap(),
            vec![transfer],
            vec![],
            vec![],
            SummaryCompleteness::Complete,
        )
        .unwrap();
        let binding = brokk_bifrost_analysis::analyzer::semantic_model::UnmaterializedExternalSummaryCallShapeBinding {
            actual_locator: target.locator().clone(), formal_locator: formal, actual_to_formal: None,
            receiver_binds_first_formal: false, model_id: origin.model().as_str().into(),
            content: origin.content().digest(), contract_version: 1, covers_overrides: true,
            possible_runtime_target: true,
        };
        let compatibility = ExternalSummaryCompatibilityKey::new(
            schema,
            semantics,
            context,
            behavior,
            root_key.dependencies(),
            UnmodeledCallBehavior::RequireModel,
        );
        let summaries =
            ExternalSemanticSummarySet::try_new_with_call_authorized_unmaterialized_bindings(
                vec![],
                vec![summary],
                vec![brokk_bifrost_flow_api::dataflow::reusable_summary::CallAuthorizedUnmaterializedSummaryBinding::for_call(&call, brokk_bifrost_flow_api::dataflow::reusable_summary::ExternalSummaryCallSlot::Declared, binding)],
                compatibility,
            )
            .unwrap();
        let curated = CuratedCallModel::try_new(
            ExternalSummaryModelId::new("test.curated").unwrap(),
            ExternalSummaryContentHash::hash_bytes(b"curated"),
            vec![],
        )
        .unwrap();
        let models = CallModels {
            curated: Some(curated.clone()),
            summaries: Some(summaries),
            resolved_external: false,
            receiver_storage_available: true,
        };
        let control = CallModels {
            curated: Some(curated),
            summaries: None,
            resolved_external: false,
            receiver_storage_available: true,
        };
        let selected = covering_model(&models, &call, None, &universe, &[]).unwrap();
        let baseline = covering_model(&control, &call, None, &universe, &[]).unwrap();
        assert!(selected.transfers.is_empty());
        assert_eq!(
            selected.transfers, baseline.transfers,
            "curated result must match the summary-free control"
        );
    }

    #[test]
    fn exact_value_coverage_keeps_store_channels_and_operational_refusals() {
        assert!(permits_closed_call(false, &Completeness::Complete));
        assert!(permits_closed_call(
            false,
            &Completeness::content("unresolved target")
        ));
        assert!(!permits_closed_call(true, &Completeness::Complete));
        for cause in [OperationalCause::Cancelled, OperationalCause::Provider] {
            assert!(!permits_closed_call(
                false,
                &Completeness::Incomplete {
                    cause: IncompleteCause::Operational(cause),
                    reason: "refused".into(),
                }
            ));
        }
    }

    #[test]
    fn only_effect_complete_library_summary_can_replace_its_value_flow() {
        let anchor = source_anchor(0, 0, 0);
        let locator = SemanticLocator::new(
            unmaterialized_external_mount(),
            unmaterialized_external_path(),
            SemanticLanguage::Standard(Language::Python),
            DeclarationLocator::new(vec![
                DeclarationSegment::named(DeclarationSegmentKind::Method, "pop", anchor, 0)
                    .unwrap(),
            ])
            .unwrap(),
            SemanticRole::Procedure,
            anchor,
        );
        let artifact = SemanticArtifactKey::new(
            locator.mount(),
            locator.path().clone(),
            locator.language(),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"test"),
            },
            AdapterSemanticsVersion::hash_bytes("test", b"v1").unwrap(),
            SemanticIrVersion::current(),
            ConfigurationFingerprint::hash_bytes(b"test"),
            DependencyFingerprint::hash_bytes(b"test"),
        );
        let identity = ProcedureSummaryIdentity::new(
            artifact,
            locator.declaration().clone(),
            SummarySchemaVersion::CURRENT,
            SummarySemanticsVersion::hash_bytes(b"test"),
            SummaryContextKey::hash_bytes(b"test"),
            SummaryBehaviorKey::hash_bytes(b"test"),
            SummaryOrigin::Inferred,
        );
        let key = ProcedureSummaryKey::try_new(identity, &[], None).unwrap();
        let build = |reason: Option<SummaryIncompleteReason>, effect_complete: bool| {
            let completeness = reason
                .clone()
                .map_or(SummaryCompleteness::Complete, |reason| {
                    SummaryCompleteness::partial(vec![reason]).unwrap()
                });
            let value = reason.map_or(SummaryDimensionStatus::Complete, |reason| {
                SummaryDimensionStatus::incomplete(vec![reason]).unwrap()
            });
            let effects = if effect_complete {
                SummaryDimensionStatus::Complete
            } else {
                SummaryDimensionStatus::incomplete(vec![SummaryIncompleteReason::SemanticGap(
                    "unknown effects".into(),
                )])
                .unwrap()
            };
            SemanticProcedureSummary::try_new_with_coverage(
                key.clone(),
                vec![],
                vec![],
                vec![],
                completeness,
                vec![
                    SummaryDimensionClaim::new(SummaryDimension::ValueTransfer, value).unwrap(),
                    SummaryDimensionClaim::new(SummaryDimension::Effect, effects).unwrap(),
                ],
            )
            .unwrap()
        };
        let eligible =
            brokk_bifrost_flow_lib::semantic_summary::closed_call_may_replace_summary_flows;
        assert!(eligible(&build(None, true)));
        assert!(eligible(&build(
            Some(SummaryIncompleteReason::SemanticGap(
                "flow imprecise".into()
            )),
            true
        )));
        assert!(!eligible(&build(
            Some(SummaryIncompleteReason::SemanticGap(
                "flow imprecise".into()
            )),
            false
        )));
        assert!(!eligible(&build(
            Some(SummaryIncompleteReason::Cancelled),
            true
        )));
        assert!(!eligible(&build(
            Some(SummaryIncompleteReason::BudgetExceeded("limit".into())),
            true
        )));
        assert!(!eligible(&build(
            Some(SummaryIncompleteReason::DependencyIncomplete(
                SummaryDependencyFingerprint::from_dependencies(&[])
            )),
            true
        )));
        let path = vec![PatternProjectionStep::Named("field".into())].into_boxed_slice();
        let row = |input, output| {
            SummaryTransfer::try_new(
                input,
                SummaryExit::try_new(SummaryExitKind::Normal, output).unwrap(),
                SummaryEvidence::proven_complete(),
            )
            .unwrap()
        };
        let with_row = |transfer| {
            SemanticProcedureSummary::try_new_with_coverage(
                key.clone(),
                vec![transfer],
                vec![],
                vec![],
                SummaryCompleteness::Complete,
                vec![
                    SummaryDimensionClaim::new(
                        SummaryDimension::ValueTransfer,
                        SummaryDimensionStatus::Complete,
                    )
                    .unwrap(),
                    SummaryDimensionClaim::new(
                        SummaryDimension::Effect,
                        SummaryDimensionStatus::Complete,
                    )
                    .unwrap(),
                ],
            )
            .unwrap()
        };
        assert!(eligible(&with_row(row(
            SummaryPort::Receiver,
            SummaryPort::NormalReturn
        ))));
        assert!(!eligible(&with_row(row(
            SummaryPort::Receiver,
            SummaryPort::NormalReturn.projected(Some(&path)),
        ))));
        assert!(!eligible(&with_row(row(
            SummaryPort::Receiver.projected(Some(&path)),
            SummaryPort::NormalReturn,
        ))));
        assert!(!eligible(&with_row(
            row(SummaryPort::Receiver, SummaryPort::NormalReturn).with_preserved_member_contents(),
        )));
        for dimension in [
            SummaryDimension::AccessPath,
            SummaryDimension::Protocol,
            SummaryDimension::Callback,
        ] {
            let summary = SemanticProcedureSummary::try_new_with_coverage(
                key.clone(),
                vec![row(SummaryPort::Receiver, SummaryPort::NormalReturn)],
                vec![],
                vec![],
                SummaryCompleteness::Complete,
                vec![
                    SummaryDimensionClaim::new(
                        SummaryDimension::ValueTransfer,
                        SummaryDimensionStatus::Complete,
                    )
                    .unwrap(),
                    SummaryDimensionClaim::new(
                        SummaryDimension::Effect,
                        SummaryDimensionStatus::Complete,
                    )
                    .unwrap(),
                    SummaryDimensionClaim::new(
                        dimension,
                        SummaryDimensionStatus::incomplete(vec![
                            SummaryIncompleteReason::SemanticGap(
                                "uncovered independent behavior".into(),
                            ),
                        ])
                        .unwrap(),
                    )
                    .unwrap(),
                ],
            )
            .unwrap();
            assert!(
                !eligible(&summary),
                "incomplete {dimension:?} must remain ordinary"
            );
        }
        let modeled_sanitizer = SemanticProcedureSummary::try_new_with_coverage(
            key,
            vec![],
            vec![SummaryEffect::new(
                SummaryEffectKey::sanitize(
                    SummaryPort::Receiver,
                    SummaryPort::NormalReturn,
                    ["alpha"],
                ),
                SummaryEvidence::proven_complete(),
            )],
            vec![],
            SummaryCompleteness::Complete,
            vec![
                SummaryDimensionClaim::new(
                    SummaryDimension::ValueTransfer,
                    SummaryDimensionStatus::Complete,
                )
                .unwrap(),
                SummaryDimensionClaim::new(
                    SummaryDimension::Effect,
                    SummaryDimensionStatus::Complete,
                )
                .unwrap(),
            ],
        )
        .unwrap();
        assert!(
            !eligible(&modeled_sanitizer),
            "explicit model sanitizer must be retained"
        );
    }
}

impl brokk_bifrost_flow_lib::composition::CallModelSource for PolicyCompositionProvider<'_> {
    type Error = TaintPolicyCompileError;
    type Function = TaintEdgeFunction;

    fn boundary_member_rows(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<Arc<ProcedurePartialFlows>>, Self::Error> {
        Ok(Some(self.partial_flows(procedure, request)?))
    }

    fn returns_field_owner(
        &self,
        callee: &DurableProcedureKey,
        field: &brokk_bifrost_analysis::analyzer::semantic::SemanticLocator,
        request: &mut SemanticRequest<'_>,
    ) -> bool {
        <Self as CompositionProvider>::returns_field_owner(self, callee, field, request)
    }

    fn dispatch_model(
        &self,
        call: &CallSiteHandle,
        answer: &SemanticOutcome<DispatchResult>,
        absent_variants: &[PartialFlowPort],
    ) -> Result<brokk_bifrost_flow_lib::composition::CallModelDecision<Self::Function>, Self::Error>
    {
        if self.inputs.store_calls.contains(&call.exact_key()) {
            // A selected store end replaces this call's value transfer.
            return Ok(brokk_bifrost_flow_lib::composition::CallModelDecision {
                model: Some(CallModel {
                    absent_returned_variants: Box::default(),
                    endpoint_projections: false,
                    summary: None,
                    summary_target: None,
                    transfers: Vec::new(),
                    writeback: Box::default(),
                    receiver_reads: Box::default(),
                    proven: true,
                    completeness: Completeness::Complete,
                    retains_dispatch: false,
                    authored: None,
                }),
                continuation: HopQuality::CERTAIN,
            });
        }
        let pending = self.pending_call_models.borrow_mut().take();
        let models = match pending {
            Some((key, models)) if key == call.exact_key() => models,
            Some(_) => panic!("selected models must belong to the dispatched call"),
            None => self.call_models(call, answer)?,
        };
        // Use the ordinary summary-to-call-model application for each
        // adjustment, with its return bound to the original receiver port.
        // All admitted records are complete Identity summaries. Fold only the
        // resulting proven identity self-transfer; keeping it as a receiver
        // write would incorrectly manufacture a mutation for a read-only view.
        if let Some(summaries) = &models.summaries {
            for step in summaries.receiver_adjustments_for_call(call) {
                let summary = summaries
                    .summary_for(&step.summary_locator())
                    .ok_or_else(|| {
                        TaintPolicyCompileError::Model(
                            "receiver adjustment lost its bound summary".to_owned(),
                        )
                    })?;
                let projected = call_model(
                    call,
                    summary.transfers(),
                    summary.effects(),
                    SummaryCallBinding::receiver_adjustment(),
                    true,
                    None,
                    self.plan.universe(),
                );
                // Ordinary model rows retain authored (not derived) proof
                // status. The selected complete std contract authorizes this
                // adjustment; do not promote its transfer evidence to Proven.
                if !projected.completeness.is_complete()
                    || !matches!(projected.transfers.as_slice(), [transfer]
                        if transfer.actual == transfer.output
                            && transfer.function == taint_model_kill(self.plan.universe(), &[]))
                {
                    return Err(TaintPolicyCompileError::Model(
                        "receiver adjustment is not a complete identity self-transfer".to_owned(),
                    ));
                }
            }
        }
        let model = covering_model(
            &models,
            call,
            answer.available_value(),
            self.plan.universe(),
            absent_variants,
        );
        let continuation =
            continuation_quality(&models, model.as_ref(), call, answer.available_value());
        Ok(brokk_bifrost_flow_lib::composition::CallModelDecision {
            continuation,
            model,
        })
    }

    fn covers_caller_candidate(
        &self,
        call: &CallSiteHandle,
        answer: &SemanticOutcome<DispatchResult>,
    ) -> Result<bool, Self::Error> {
        let models = self.call_models(call, answer)?;
        Ok(covering_model(
            &models,
            call,
            answer.available_value(),
            self.plan.universe(),
            &[],
        )
        .is_some_and(|model| !model.retains_dispatch))
    }
}

impl brokk_bifrost_flow_lib::composition::LocalOpennessClient<PolicyDiscoveryProvider<'_, '_>>
    for PolicyCompositionProvider<'_>
{
    fn value_obligation_accounted(
        &self,
        handle: &ProcedureHandle,
        gap: brokk_bifrost_analysis::analyzer::semantic::GapKey,
    ) -> bool {
        self.inputs
            .value_obligation_accounting
            .borrow()
            .get(&handle.exact_identity())
            .is_some_and(|gaps| gaps.contains(&gap))
    }
    fn relations_head(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Arc<ProcedurePartialFlows>, TaintPolicyCompileError> {
        self.partial_flows(procedure, request)
    }

    fn openness_sweep(
        &self,
        handle: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ProcedureOpenness, TaintPolicyCompileError> {
        self.openness_sweep(handle, request)
    }

    fn dispatch_completeness(
        &self,
        call: &DurableCallSiteKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Completeness, TaintPolicyCompileError> {
        Ok(self.dispatch(call, request)?.0.completeness)
    }
}

impl CompositionProvider for PolicyCompositionProvider<'_> {
    fn semantic_provider_error(
        &self,
        error: &Self::Error,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError> {
        match error {
            TaintPolicyCompileError::SemanticOperational(error) => Some(error.clone()),
            _ => None,
        }
    }

    fn static_loads(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<brokk_bifrost_flow_lib::taint::compose::StaticLoadInventory, Self::Error> {
        let handle = self.procedure(procedure, request)?;
        brokk_bifrost_flow_lib::composition::static_load_inventory(
            &handle,
            &self.discovery,
            request,
        )
    }

    fn replay_static_loads(
        &self,
        procedure: &DurableProcedureKey,
        recorded: Option<&brokk_bifrost_analysis::analyzer::semantic::ExactProcedureIdentity>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<brokk_bifrost_flow_lib::taint::compose::StaticLoadInventory>, Self::Error>
    {
        let handle = self.procedure(procedure, request)?;
        if recorded == Some(&handle.exact_identity()) {
            return Ok(None);
        }
        brokk_bifrost_flow_lib::composition::static_load_inventory(
            &handle,
            &self.discovery,
            request,
        )
        .map(Some)
    }

    type Error = TaintPolicyCompileError;
    type Fact = TaintClassSet;
    type Function = TaintEdgeFunction;

    fn candidate_input_support(
        &self,
    ) -> brokk_bifrost_flow_lib::taint::compose::CompositionProviderInputSupport {
        brokk_bifrost_flow_lib::taint::compose::CompositionProviderInputSupport::PolicyInputs
    }

    fn endpoint_projections_enabled(&self) -> bool {
        self.inputs.endpoint_projections_enabled
    }

    fn certify_model_content_refusal(
        &self,
        request: &mut SemanticRequest<'_>,
    ) -> brokk_bifrost_flow_lib::taint::compose::IncompleteCause {
        use brokk_bifrost_flow_lib::taint::compose::{IncompleteCause, OperationalCause};
        if request.cancellation.is_cancelled() {
            return IncompleteCause::Operational(OperationalCause::Cancelled);
        }
        if request.stop_observed() {
            return IncompleteCause::Operational(OperationalCause::Budget(
                brokk_bifrost_flow_lib::taint::compose::BudgetLane::Semantic,
            ));
        }
        // Opening a local capture makes the certificate depend on an actual
        // recorded read even for an ephemeral query. capture_query_reads also
        // forwards it into the consuming Output receipt, on fills and memo hits.
        // Acquisition errors never construct a compiler: prepare_in_range
        // admits only Ok(snapshot), so absence here is an input fact.
        let (key, receipt) = brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(
            self.workspace.analyzer(),
            || self.binder.borrow().record_model_content_read(),
        );
        if receipt.keys().contains(&key) {
            IncompleteCause::Content
        } else {
            IncompleteCause::Operational(OperationalCause::Provider)
        }
    }

    fn acquisition_refusal(
        &self,
        error: &Self::Error,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::CandidateLocatorRefusal> {
        self.discovery.locator_refusal(error)
    }

    fn execution_discovery<E>(
        &self,
        budget: brokk_bifrost_flow_lib::taint::compose::CompositionBudget,
        request: &mut SemanticRequest<'_>,
        build: impl FnOnce(&mut SemanticRequest<'_>) -> Result<ExecutionDiscovery, E>,
    ) -> Result<ExecutionDiscovery, E> {
        let key = (
            self.policy.clone(),
            budget.max_procedures,
            budget.max_hops,
            budget.max_callers_per_procedure,
        );
        let request = RefCell::new(request);
        self.memo.execution_discovery(
            self.workspace.analyzer(),
            key,
            |f| f(request.borrow_mut().budget),
            || build(&mut request.borrow_mut()),
        )
    }

    fn admitted_execution_roots(
        &self,
        max_examined: usize,
        request: &mut SemanticRequest<'_>,
    ) -> Result<brokk_bifrost_flow_lib::taint::compose::ExecutionRootInventory, Self::Error> {
        let (roots, causes) =
            PolicyCompositionProvider::admitted_execution_roots(self, max_examined, request)?;
        Ok(
            brokk_bifrost_flow_lib::taint::compose::ExecutionRootInventory {
                roots,
                coverage: if causes.is_empty() {
                    Completeness::Complete
                } else {
                    Completeness::operational(
                        brokk_bifrost_flow_lib::taint::compose::OperationalCause::Provider,
                        brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                            format_args!("{}", causes.join("; ")),
                            format_args!("execution root inventory is incomplete"),
                            causes.iter(),
                        )
                        .into_string(),
                    )
                },
            },
        )
    }

    fn invocations(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Invocations, Self::Error> {
        let handle = self.procedure(procedure, request)?;
        let semantics = handle.semantics();
        let mut reasons = Vec::new();
        for capability in [SemanticCapability::Procedures, SemanticCapability::Calls] {
            if !handle.artifact().capabilities().is_available(capability) {
                reasons.push(format!("unavailable execution capability {capability:?}"));
            }
        }
        // A gap the lowering left because it ran out of budget is a budget
        // stop: a larger budget can lower the body fully.
        let mut budget_gap = false;
        let mut inert_drop = None;
        let mut allocation_lifetimes = None;
        let oracle = self.workspace.semantic_oracle_provider();
        for logical in semantics.logical_gaps() {
            let gap = logical.base;
            // Persisted cleanup gaps are obligations, not missing invocations.
            // Use the same Rust-only, per-value proof as the ICFG consumer.
            if brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::value_flow::logical_gap_is_discharged(
                &oracle, logical, &handle, request, &mut inert_drop,
            ).map_err(TaintPolicyCompileError::semantic_provider)? == brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::value_flow::GapDischargeVerdict::Discharged {
                continue;
            }
            if (gap.capability == SemanticCapability::Calls
                && !matches!(gap.subject, SemanticGapSubject::CallSite(_)))
                || gap.impacts.contains(SemanticGapImpact::CallEvaluation)
            {
                // An allocation lifetime gap the workspace resolver retires
                // (#11428) leaves no execution unrepresented either.
                if logical.member.is_none() {
                    let lifetime_verdict = brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::value_flow::RelationProjectionHost::allocation_lifetime_discharged(
                        &oracle, gap, &handle, request, &mut allocation_lifetimes,
                    ).map_err(TaintPolicyCompileError::semantic_provider)?;
                    if lifetime_verdict == brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::value_flow::GapDischargeVerdict::Discharged {
                        continue;
                    }
                    // A proof the request budget refused is a budget stop, not
                    // content incompleteness: a larger budget can discharge it.
                    budget_gap |= lifetime_verdict == brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::value_flow::GapDischargeVerdict::RefusedByRequestLimit;
                }
                budget_gap |= gap.kind == SemanticGapKind::ExceededBudget;
                reasons.push(format!(
                    "execution gap at point {:?}: capability {:?}, kind {:?}",
                    gap.point, gap.capability, gap.kind
                ));
            }
        }
        reasons.sort();
        // This is an inventory of body-owned calls, not lexical children.
        // The finite cap also bounds one provider answer before the search
        // applies its total hop budget.
        const MAX_INVOCATIONS: usize = 512;
        if semantics.call_sites().len() > MAX_INVOCATIONS {
            reasons.push("execution invocation inventory exceeded 512 calls".to_owned());
        }
        let sites = semantics
            .call_sites()
            .iter()
            .take(MAX_INVOCATIONS)
            .map(|call| InvocationSite {
                call: (handle.durable_key(), call.id),
                source_site: call.id,
                mode: call.invocation_mode,
            })
            .collect();
        Ok(Invocations {
            sites,
            coverage: if reasons.is_empty() {
                Completeness::Complete
            } else {
                if semantics.call_sites().len() > MAX_INVOCATIONS {
                    Completeness::operational(
                        brokk_bifrost_flow_lib::taint::compose::OperationalCause::Budget(
                            brokk_bifrost_flow_lib::taint::compose::BudgetLane::Hops,
                        ),
                        brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                            format_args!("{reasons:?}"),
                            format_args!("invocation inventory is incomplete"),
                            reasons.iter(),
                        )
                        .into_string(),
                    )
                } else if budget_gap {
                    Completeness::operational(
                        brokk_bifrost_flow_lib::taint::compose::OperationalCause::Budget(
                            brokk_bifrost_flow_lib::taint::compose::BudgetLane::Semantic,
                        ),
                        brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                            format_args!("{reasons:?}"),
                            format_args!("invocation inventory is incomplete"),
                            reasons.iter(),
                        )
                        .into_string(),
                    )
                } else {
                    Completeness::content(
                        brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                            format_args!("{reasons:?}"),
                            format_args!("invocation inventory is incomplete"),
                            reasons.iter(),
                        )
                        .into_string(),
                    )
                }
            },
        })
    }

    fn execution_dispatch(
        &self,
        call: &DurableCallSiteKey,
        incoming: Option<&brokk_bifrost_flow_lib::taint::compose::ExecutionArmContext>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ExecutionDispatch<Self::Function>, Self::Error> {
        let oracle = self.workspace.semantic_oracle_provider();
        let mut prior_calls = Vec::new();
        if let Some(incoming) = incoming {
            for step in incoming.certificate.steps().iter() {
                let owner = self.procedure(&step.call.0, request)?;
                prior_calls.push(
                    owner
                        .resolve_durable_call(&step.call)
                        .map_err(TaintPolicyCompileError::CandidateLocatorRefusal)?
                        .expect("an execution prefix names an existing call"),
                );
            }
        }
        let context = OracleCallContext::bounded(prior_calls, *oracle.limits());
        let (site, answer) = if incoming.is_some() {
            let handle = self.procedure(&call.0, request)?;
            let site = handle
                .resolve_durable_call(call)
                .map_err(TaintPolicyCompileError::CandidateLocatorRefusal)?
                .expect("an invocation row belongs to its procedure");
            let answer = oracle
                .resolve_call_in_context(&site, &context, request)
                .map_err(TaintPolicyCompileError::semantic_provider)?;
            (site, answer)
        } else {
            let raw = CallStructureProvider::dispatch(&self.discovery, call, request)?;
            (raw.handle, raw.answer)
        };
        let handle = site.procedure().clone();
        let row = handle
            .semantics()
            .call_site(call.1)
            .expect("an invocation row belongs to its procedure");
        let result = answer.available_value();
        let coverage = result.map_or(CandidateCoverage::Open, |result| result.coverage());
        // A singleton complete target set is a restriction of this
        // invocation certificate, not a claim about existential paths in
        // general. Unresolved and multiple-arm dispatches remain open.
        let candidate = result.and_then(|result| {
            if !answer.is_complete()
                || result.coverage() != CandidateCoverage::Exhaustive
                || !result.boundaries().is_empty()
            {
                return None;
            }
            let [candidate] = result.candidates() else {
                return None;
            };
            (candidate.proof() == &ProofStatus::Proven
                && candidate.completeness() == &EvidenceCompleteness::Complete)
                .then_some(candidate)
        });
        // A budget or cancellation stop while proving the callable instance
        // is operational too; without it the arm would look complete.
        let mut instance_stop = None;
        let instance = if let Some(candidate) = candidate
            && candidate.target().semantics().lexical_parent().is_some()
        {
            if let Some(returned) = result.and_then(DispatchResult::returned_callable)
                && returned.closure().durable_key() == candidate.target().durable_key()
            {
                Some(ExecutionCallableInstance {
                    producer: returned.producer_callee().durable_key(),
                    creation_point: returned.creation_point(),
                    creation_event_index: returned.creation_event_index(),
                    creation_value: returned.creation_value(),
                    capture_bindings: returned.capture_bindings().into(),
                    factory_call: Some(returned.producer().durable_key()),
                })
            } else {
                let local = self
                    .workspace
                    .semantic_oracle_provider()
                    .local_callable_target(&handle, row.callee, request)
                    .map_err(TaintPolicyCompileError::semantic_provider)?;
                match local {
                    SemanticOutcome::Complete {
                        value: Some(local), ..
                    } if local.closure.durable_key() == candidate.target().durable_key() => {
                        Some(ExecutionCallableInstance {
                            producer: handle.durable_key(),
                            creation_point: local.creation_point,
                            creation_event_index: local.creation_event_index,
                            creation_value: local.creation.id(),
                            capture_bindings: local.capture_bindings,
                            factory_call: None,
                        })
                    }
                    SemanticOutcome::ExceededBudget { exceeded, .. } => {
                        instance_stop = Some(ExecutionDispatchOutcome::Budget(
                            format!("{exceeded:?}").into(),
                        ));
                        None
                    }
                    SemanticOutcome::Cancelled { .. } => {
                        instance_stop = Some(ExecutionDispatchOutcome::Cancelled(
                            "callable instance lookup cancelled".into(),
                        ));
                        None
                    }
                    _ => None,
                }
            }
        } else {
            None
        };
        Ok(ExecutionDispatch {
            arms: candidate
                .map(|candidate| ExecutionArm {
                    target: ExecutionTarget::Procedure(Box::new(candidate.target().durable_key())),
                    function: TaintEdgeFunction::identity(self.plan.universe()),
                    quality: HopQuality::CERTAIN,
                    timing: row.execution_timing,
                    instance,
                    context: DurableCallContext::of(&context)
                        .expect("a resolved call context has a durable identity"),
                })
                .into_iter()
                .collect(),
            residuals: result
                .into_iter()
                .flat_map(|result| {
                    result
                        .boundaries()
                        .iter()
                        .map(|boundary| boundary.kind.clone())
                })
                .collect(),
            coverage,
            // A budget or cancellation stop in call resolution is operational,
            // even when it left no truncated candidate set behind.
            outcome: match &answer {
                SemanticOutcome::ExceededBudget { exceeded, .. } => {
                    ExecutionDispatchOutcome::Budget(format!("{exceeded:?}").into())
                }
                SemanticOutcome::Cancelled { .. } => {
                    ExecutionDispatchOutcome::Cancelled("call resolution cancelled".into())
                }
                _ => instance_stop.unwrap_or_else(|| {
                    if candidate.is_some() {
                        ExecutionDispatchOutcome::Complete
                    } else {
                        ExecutionDispatchOutcome::Unsupported(
                            "no exact singleton invocation".into(),
                        )
                    }
                }),
            },
        })
    }

    fn execution_endpoints(
        &self,
        _target: &ExecutionTarget,
        _incoming: Option<(&DurableCallSiteKey, usize)>,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<ExecutionEndpoints<Self::Fact>, Self::Error> {
        Ok(ExecutionEndpoints {
            sources: Vec::new(),
            status: ExecutionEndpointStatus::Absent,
            covers_overrides: false,
        })
    }

    fn store_writes(&self) -> Vec<StoreWriteObservation> {
        self.inputs.store_writes.clone()
    }

    fn store_links(
        &self,
        procedure: &DurableProcedureKey,
        output: &PartialFlowPort,
    ) -> StoreChannelLinks {
        let key = (
            self.served_procedure(procedure).exact_identity(),
            output.clone(),
        );
        if let Some(stores) = self.inputs.store_by_read.get(&key) {
            self.inputs
                .consulted_stores
                .borrow_mut()
                .extend(stores.iter().cloned());
        }
        self.inputs
            .store_links
            .get(&key)
            .cloned()
            .unwrap_or_default()
    }

    fn returns_field_owner(
        &self,
        callee: &DurableProcedureKey,
        field: &brokk_bifrost_analysis::analyzer::semantic::SemanticLocator,
        request: &mut SemanticRequest<'_>,
    ) -> bool {
        let brokk_bifrost_analysis::analyzer::semantic::SemanticLanguage::Standard(language) =
            field.language()
        else {
            return false;
        };
        let Ok(handle) = self.procedure(callee, request) else {
            return false;
        };
        let procedure = handle.semantics().locator();
        let Some(source) = file_for_locator(self.workspace, procedure)
            .and_then(|file| self.workspace.analyzer().project().read_source(&file).ok())
        else {
            return false;
        };
        language_support_for_hook(language, "returns_field_owner")
            .is_some_and(|support| support.returns_field_owner(&source, procedure, field))
    }

    fn has_value_type_barriers(&self) -> bool {
        !self.inputs.barriers.is_empty()
    }

    fn modeled_input_locations(
        &self,
        procedure: &ProcedureHandle,
        call: CallSiteId,
        actual: &PartialFlowPort,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<brokk_bifrost_flow_lib::value_flow::CallerContentLocations>, Self::Error>
    {
        use brokk_bifrost_flow_lib::value_flow::{
            CallerContentLocations, ValueFlowPlanLimits, caller_content_locations,
        };
        let outcome =
            self.discovery
                .procedure_snapshot(procedure, &OracleCallContext::empty(), request)?;
        self.discovery
            .require_outcome(&outcome, "modeled input content origins")?;
        let unavailable = || {
            Some(CallerContentLocations {
                locations: Vec::new(),
                complete: false,
                components: Vec::new(),
                components_complete: false,
            })
        };
        let Some(snapshot) = outcome.available_value() else {
            return Ok(unavailable());
        };
        let row = procedure
            .semantics()
            .call_site(call)
            .expect("a modeled input belongs to its procedure");
        let value =
            brokk_bifrost_analysis::analyzer::semantic::partial_flow::call_input_value(row, actual)
                .and_then(|value| procedure.value_handle(value));
        Ok(value.map_or_else(unavailable, |value| {
            Some(caller_content_locations(
                &value,
                snapshot,
                ValueFlowPlanLimits::default(),
            ))
        }))
    }

    fn may_share_call_storage(
        &self,
        procedure: &ProcedureHandle,
        call: CallSiteId,
        request: &mut SemanticRequest<'_>,
    ) -> Result<bool, Self::Error> {
        let call = procedure
            .semantics()
            .call_site(call)
            .expect("a call belongs to its procedure");
        // An addressable receiver may be passed by address even when its
        // value alone looks isolated. The selected callee binding decides
        // whether it is a reference or a copy after dispatch.
        if call
            .member_selection
            .as_ref()
            .is_some_and(|selection| selection.receiver_place.is_some())
        {
            return Ok(true);
        }
        // Without any actual there is no caller storage to pass to the call.
        // Every other negative requires the sharing oracle, even when no
        // memory location was lowered in this procedure.
        if call.receiver.is_none() && call.arguments.is_empty() {
            return Ok(false);
        }
        let outcome =
            self.discovery
                .procedure_snapshot(procedure, &OracleCallContext::empty(), request)?;
        if !outcome.is_complete() {
            return Ok(true);
        }
        let Some(snapshot) = outcome.available_value() else {
            return Ok(true);
        };
        let index = self.call_storage_index(procedure, snapshot, request)?;
        Ok(call
            .receiver
            .into_iter()
            .chain(call.arguments.iter().map(|argument| argument.value))
            .any(|value| {
                let actual = CallArgumentEndpoint::Value(
                    procedure.value_handle(value).expect("a call input is live"),
                );
                brokk_bifrost_analysis::analyzer::semantic::argument_shares_storage_with_formal(
                    &actual,
                    brokk_bifrost_analysis::analyzer::semantic::CallPassingMode::Value,
                    brokk_bifrost_analysis::analyzer::semantic::CallWrittenMember::MayTraverseReferent,
                    snapshot,
                    &index,
                ) != brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Isolated
            }))
    }

    fn may_have_modeled_storage_output(
        &self,
        procedure: &ProcedureHandle,
        call: CallSiteId,
    ) -> bool {
        use brokk_bifrost_analysis::analyzer::semantic::CallableTarget;

        // The fixture declares a possible output without selecting a model;
        // the actual call dispatch still proves and projects the writeback.
        #[cfg(test)]
        if self
            .test_call_inputs
            .get(&(procedure.durable_key(), call))
            .is_some_and(|input| input.possible_storage_output)
        {
            return true;
        }
        let row = procedure
            .semantics()
            .call_site(call)
            .expect("a sibling call belongs to its procedure");
        if self.external_models.iter().any(|model| {
            model.call.durable_key() == (procedure.durable_key(), call)
                && model.writes_call_storage()
        }) {
            return true;
        }
        let summaries = self.plan.value_flow().external_summaries();
        let writes_storage = |summary: &SemanticProcedureSummary| {
            summary.transfers().iter().any(|transfer| {
                matches!(
                    transfer.exit().port().root(),
                    SummaryPort::Receiver | SummaryPort::Parameter(_)
                )
            })
        };
        if row.declared_targets.candidates().iter().any(|target| {
            let locator = match target {
                CallableTarget::External(locator) | CallableTarget::Unmaterialized(locator) => {
                    locator
                }
                _ => return false,
            };
            procedure.call_site_handle(call).and_then(|call| summaries.summary_for_call_target(&call, brokk_bifrost_flow_api::dataflow::reusable_summary::ExternalSummaryCallSlot::Declared, locator)).is_some_and(|(summary, _)| writes_storage(summary))
        }) {
            return true;
        }
        row.member_selection.as_ref().is_some_and(|selection| {
            self.binder
                .borrow()
                .has_active_summary_member(&selection.member)
                || summaries.all_summaries().any(|summary| {
                    writes_storage(summary)
                        && summary
                            .key()
                            .declaration()
                            .segments()
                            .last()
                            .and_then(|segment| segment.name())
                            == Some(selection.member.as_ref())
                })
        })
    }

    fn call_input_storage_overlap(
        &self,
        procedure: &ProcedureHandle,
        value: brokk_bifrost_analysis::analyzer::semantic::ValueId,
        selectors: &[brokk_bifrost_analysis::analyzer::semantic::partial_flow::HeapSelector],
        tail: brokk_bifrost_analysis::analyzer::semantic::AccessPathTail,
        call: CallSiteId,
        request: &mut SemanticRequest<'_>,
    ) -> Result<brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing, Self::Error> {
        use brokk_bifrost_analysis::analyzer::semantic::partial_flow::heap_selectors;
        use brokk_bifrost_analysis::analyzer::semantic::partial_flow::ports::heap_ports_overlap;
        use brokk_bifrost_analysis::analyzer::semantic::{CallStorageSharing, FieldMatch};
        use brokk_bifrost_flow_lib::value_flow::{ValueFlowPlanLimits, caller_storage_locations};

        let row = procedure
            .semantics()
            .call_site(call)
            .expect("a sibling call belongs to its procedure");
        if row.receiver.is_none() && row.arguments.is_empty() {
            return Ok(CallStorageSharing::Isolated);
        }
        let outcome =
            self.discovery
                .procedure_snapshot(procedure, &OracleCallContext::empty(), request)?;
        let Some(snapshot) = outcome.available_value() else {
            return Ok(CallStorageSharing::Unknown);
        };
        let read = CallArgumentEndpoint::Value(
            procedure
                .value_handle(value)
                .expect("a reader value belongs to its procedure"),
        );
        let read_locations =
            caller_storage_locations(&read, snapshot, ValueFlowPlanLimits::default());
        let index = self.call_storage_index(procedure, snapshot, request)?;
        let mut complete = outcome.is_complete()
            && read_locations.complete
            && read_locations
                .locations
                .iter()
                .any(|location| location.proven_complete);
        let mut possible_input = false;
        for (ordinal, input) in row
            .receiver
            .into_iter()
            .chain(row.arguments.iter().map(|argument| argument.value))
            .enumerate()
        {
            let input = CallArgumentEndpoint::Value(
                procedure
                    .value_handle(input)
                    .expect("a call input belongs to its procedure"),
            );
            let auto_addressed_receiver = ordinal == 0
                && row.receiver.is_some()
                && row
                    .member_selection
                    .as_ref()
                    .is_some_and(|selection| selection.receiver_place.is_some());
            if !auto_addressed_receiver
                && brokk_bifrost_analysis::analyzer::semantic::argument_shares_storage_with_formal(
                    &input,
                    brokk_bifrost_analysis::analyzer::semantic::CallPassingMode::Value,
                    brokk_bifrost_analysis::analyzer::semantic::CallWrittenMember::MayTraverseReferent,
                    snapshot,
                    &index,
                ) == CallStorageSharing::Isolated
            {
                continue;
            }
            possible_input = true;
            let candidate =
                caller_storage_locations(&input, snapshot, ValueFlowPlanLimits::default());
            complete &= candidate.complete;
            for read in read_locations
                .locations
                .iter()
                .filter(|location| location.proven_complete)
            {
                for written in candidate
                    .locations
                    .iter()
                    .filter(|location| location.proven_complete)
                {
                    if read.location.path().root() != written.location.path().root() {
                        continue;
                    }
                    let mut read_selectors =
                        heap_selectors(read.location.path().selectors()).into_vec();
                    read_selectors.extend_from_slice(selectors);
                    let read_heap = PartialFlowPort::Heap {
                        root: Box::new(PartialFlowPort::Receiver),
                        selectors: read_selectors.into_boxed_slice(),
                        tail: if read.location.path().tail()
                            == brokk_bifrost_analysis::analyzer::semantic::AccessPathTail::Summary
                        {
                            read.location.path().tail()
                        } else {
                            tail
                        },
                    };
                    let written_heap = PartialFlowPort::Heap {
                        root: Box::new(PartialFlowPort::Receiver),
                        selectors: heap_selectors(written.location.path().selectors()),
                        tail: written.location.path().tail(),
                    };
                    match heap_ports_overlap(&read_heap, &written_heap) {
                        FieldMatch::Same => return Ok(CallStorageSharing::Shares),
                        FieldMatch::OwnerUnproven => complete = false,
                        FieldMatch::Different => {}
                    }
                }
            }
        }
        Ok(if !possible_input || complete {
            CallStorageSharing::Isolated
        } else {
            CallStorageSharing::Unknown
        })
    }

    fn filter_value_type_barriers(&self, chop: &HashSet<DurableProcedureKey>) {
        self.barrier_filter
            .replace(Box::new(LenientValueTypeBarriers));
        self.lenient_chop.replace(chop.clone());
        self.barrier_chop.replace(chop.clone());
        self.inputs.filtered_flows.borrow_mut().clear();
        self.inputs.conditional_partial.borrow_mut().clear();
    }

    fn strict_value_type_barriers(&self, chop: &HashSet<DurableProcedureKey>) {
        self.barrier_filter
            .replace(Box::new(StrictValueTypeBarriers));
        self.barrier_chop.replace(chop.clone());
        self.inputs.filtered_flows.borrow_mut().clear();
        self.inputs.conditional_partial.borrow_mut().clear();
    }

    fn permits_value_type_barrier(&self, decision: ValueTypeBarrierDecision) -> bool {
        self.barrier_filter.borrow().permits(decision)
    }

    fn value_type_barrier_checks(
        &self,
        observations: &[BarrierObservation],
        request: &mut SemanticRequest<'_>,
    ) -> Result<Vec<ValueTypeBarrierCheck>, Self::Error> {
        let mut checks = Vec::new();
        for observation in observations {
            for (id, predicate) in &self.inputs.barriers {
                let decision = if request.cancellation.is_cancelled() {
                    ValueTypeBarrierDecision::Undecided(ValueTypeBarrierReason::Cancelled)
                } else {
                    self.barrier_service
                        .classify(observation, *predicate, request)?
                };
                checks.push(ValueTypeBarrierCheck {
                    id: id.clone(),
                    observation: observation.clone(),
                    predicate: *predicate,
                    decision,
                });
                if decision == ValueTypeBarrierDecision::ProvenMatch {
                    break;
                }
            }
        }
        Ok(checks)
    }

    fn value_type_barrier_port_checks(
        &self,
        procedure: &DurableProcedureKey,
        port: &PartialFlowPort,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Vec<ValueTypeBarrierCheck>, Self::Error> {
        let handle = self.procedure(procedure, request)?;
        handle
            .validate_durable_locator(procedure)
            .map_err(TaintPolicyCompileError::CandidateLocatorRefusal)?;
        let semantics = handle.semantics();
        let mut observations = Vec::new();
        for call in semantics.call_sites() {
            for (candidate, value) in call_port_values(call) {
                if &candidate == port {
                    observations.push(BarrierObservation::new(
                        handle
                            .point_handle(call.point)
                            .expect("a call point is live"),
                        value,
                        if matches!(
                            candidate,
                            PartialFlowPort::CallResult { .. } | PartialFlowPort::CallThrown { .. }
                        ) {
                            ObservationPhase::AfterEffects
                        } else {
                            ObservationPhase::BeforeEffects
                        },
                    ));
                }
            }
        }
        for value in semantics.values() {
            let matches = match (port, &value.kind) {
                (
                    PartialFlowPort::Receiver,
                    brokk_bifrost_analysis::analyzer::semantic::SemanticValueKind::Receiver {
                        ..
                    },
                ) => true,
                (
                    PartialFlowPort::Parameter { ordinal },
                    brokk_bifrost_analysis::analyzer::semantic::SemanticValueKind::Parameter {
                        ordinal: candidate,
                        ..
                    },
                ) => ordinal == candidate,
                _ => false,
            };
            if matches {
                observations.push(BarrierObservation::new(
                    handle
                        .point_handle(semantics.entry_point())
                        .expect("an entry is live"),
                    value.id,
                    ObservationPhase::BeforeEffects,
                ));
            }
        }
        self.value_type_barrier_checks(&observations, request)
    }

    fn reset_value_type_witnesses(&self) {
        self.strict_witnesses.borrow_mut().clear();
    }

    fn retain_strict_value_type_witness(
        &self,
        source: &BoundSource,
        sink: brokk_bifrost_flow_lib::value_flow::ValueFlowSinkId,
    ) {
        self.strict_witnesses
            .borrow_mut()
            .insert((source.origin.clone(), sink));
    }

    fn prepare_value_type_witness(
        &self,
        source: &BoundSource,
        sink: brokk_bifrost_flow_lib::value_flow::ValueFlowSinkId,
    ) {
        let chop = self.lenient_chop.borrow().clone();
        if self
            .strict_witnesses
            .borrow()
            .contains(&(source.origin.clone(), sink))
        {
            self.strict_value_type_barriers(&chop);
        } else {
            self.filter_value_type_barriers(&chop);
        }
    }

    fn partial_flows(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Arc<ProcedurePartialFlows>, Self::Error> {
        self.checked_partial_flow_product(procedure, None, request)
            .map(|product| product.0)
            .map_err(SelectedFlowError::into_provider_error)
    }

    fn selected_empty_partial_flows(
        &self,
        procedure: &DurableProcedureKey,
        expected: ExactProcedureIdentity,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<(Arc<ProcedurePartialFlows>, ConditionalPartialFlows)>, Self::Error> {
        let mut pair = || -> Result<_, SelectedFlowError> {
            let (baseline, _, _) =
                self.checked_partial_flow_product(procedure, Some(expected), request)?;
            let partitions =
                self.checked_projected_partial_flows(procedure, Some(expected), request)?;
            Ok((baseline, partitions))
        };
        match pair() {
            Ok(products) => Ok(Some(products)),
            Err(SelectedFlowError::Changed) => Ok(None),
            Err(SelectedFlowError::Provider(error)) => Err(error),
        }
    }

    fn supports_call_frontier(&self) -> bool {
        true
    }

    fn reserve_call_frontier(&self, bytes: usize) -> Option<Box<dyn std::any::Any + Send + Sync>> {
        self.binder
            .borrow()
            .frontier_memory_budget()
            .try_reserve(bytes.saturating_add(
                brokk_bifrost_core::allocation_size::allocation_size(std::mem::size_of::<
                    brokk_bifrost_core::execution_memory_budget::MemoryReservation,
                >()),
            ))
            .ok()
            .map(|reservation| Box::new(reservation) as Box<dyn std::any::Any + Send + Sync>)
    }

    fn reserve_call_decision(
        &self,
        decision: &ClosedCallDecision<TaintEdgeFunction>,
        conversion_bytes: usize,
    ) -> Option<Box<dyn std::any::Any + Send + Sync>> {
        let mut heap = RetainedHeap::allocated();
        decision.retained_heap_with(&mut heap, TaintEdgeFunction::retained_heap);
        let bytes = heap
            .bytes()
            .saturating_add(std::mem::size_of::<ClosedCallDecision<TaintEdgeFunction>>())
            .saturating_add(conversion_bytes);
        self.binder
            .borrow()
            .frontier_memory_budget()
            .try_reserve(bytes.saturating_add(
                brokk_bifrost_core::allocation_size::allocation_size(std::mem::size_of::<
                    brokk_bifrost_core::execution_memory_budget::MemoryReservation,
                >()),
            ))
            .ok()
            .map(|reservation| Box::new(reservation) as Box<dyn std::any::Any + Send + Sync>)
    }

    fn closed_call_candidates(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ClosedCallCandidates, Self::Error> {
        #[cfg(test)]
        if self.test_force_ordinary || self.test_legacy_empty_inventory {
            return Ok(ClosedCallCandidates::Empty);
        }
        let handle = self.procedure(procedure, request)?;
        let candidates = handle.semantics().certified_calls();
        if candidates.is_empty() {
            return Ok(ClosedCallCandidates::SelectedEmpty(handle.exact_identity()));
        }
        Ok(ClosedCallCandidates::collect_exact(
            self,
            candidates.len(),
            candidates.iter().map(|row| row.call()),
        ))
    }

    fn projected_partial_flows_for_calls(
        &self,
        procedure: &DurableProcedureKey,
        masks: CallProjectionMasks<'_>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<FrontierProjections<TaintEdgeFunction>, Self::Error> {
        let served = self.procedure_entry(procedure, request)?;
        let handle = served.handle.clone();
        let all_exact = masks.ordinary.is_none_or(HashSet::is_empty);
        if all_exact
            && self.plan.value_flow().guard_projection_mode()
                == GuardProjectionMode::LegacyAutomatic
            && !self.barrier_chop.borrow().contains(procedure)
            && !self.binder.borrow().has_conditional_sanitizers()
            && !self.binder.borrow().has_guard_barriers()
        {
            let selected = self
                .discovery
                .selected_procedure_and_flows_handle(&handle, request)?;
            self.announce_refinement_calls(&selected.procedure, request)?;
            let origin = selected.origin;
            let head = Arc::new(selected.flows);
            let mut output = FrontierProjections::default();
            if !output.hold(self, &head) {
                return Ok(output);
            }
            output.baseline = Some(head.clone());
            let receipt = if selected.procedure.exact_identity() == served.handle.exact_identity() {
                self.retain_head_witness_selection(&served, origin, None, Some(masks))
            } else {
                brokk_bifrost_flow_lib::taint::compose::HeadReplayReceipt::UNAVAILABLE
            };
            output.partitions.push((None, head, origin, receipt));
            return Ok(output);
        }
        let digest = self.projection_identity(&handle, request)?;
        let mut staged = request.staged_with_execution_budget(&self.execution_budget);
        let bypass =
            brokk_bifrost_flow_lib::composition::LocalTransferDiscovery::bypasses_stored_flows(
                &self.discovery,
                &handle,
                &mut staged,
            )?;
        self.discovery
            .require_outcome(&bypass, "call frontier projection bypass")?;
        // An ordinary member projection uses the workspace snapshot; all of
        // its label partitions and witness products use the same call mask.
        let kind = if bypass.available_value().copied().unwrap_or(false) || !all_exact {
            PartitionSnapshotKind::WorkspaceProcedureSnapshot
        } else {
            PartitionSnapshotKind::FileLocalRelations
        };
        let origin = match kind {
            PartitionSnapshotKind::WorkspaceProcedureSnapshot => PartialFlowOrigin::Workspace,
            PartitionSnapshotKind::FileLocalRelations => PartialFlowOrigin::FileLocal,
        };
        let barrier_filter_active = !self.inputs.barriers.is_empty()
            && (self.barrier_chop.borrow().contains(procedure)
                || self.plan.value_flow().guard_projection_mode()
                    == GuardProjectionMode::PolicyProvedOnly);
        let skip_baseline_fixpoint = kind == PartitionSnapshotKind::FileLocalRelations
            && !barrier_filter_active
            && LocalTransferDiscovery::stored_producer_exceeded_budget(&self.discovery, &handle);
        let has_partitions = self.binder.borrow().has_conditional_sanitizers()
            || self.binder.borrow().has_guard_barriers();
        let mut output = FrontierProjections::default();
        if skip_baseline_fixpoint && !has_partitions {
            let head = Arc::new(ProcedurePartialFlows::without_flows(
                PartialFlowOutcome::ExceededBudget,
            ));
            if !output.hold(self, &head) {
                return Ok(output);
            }
            output.baseline = Some(head.clone());
            let receipt = self.retain_head_witness_selection(&served, origin, None, Some(masks));
            output.partitions.push((None, head, origin, receipt));
            return Ok(output);
        }
        let has_values_gap = handle
            .semantics()
            .logical_gaps()
            .any(|gap| gap.base.capability == SemanticCapability::Values);
        let mut outcome = if !skip_baseline_fixpoint || has_values_gap {
            Some(self.acquire_partition_snapshot(&handle, kind, &mut staged)?)
        } else {
            None
        };
        if let Some(value) = outcome.as_ref() {
            self.discovery
                .require_outcome(value, "call frontier partial flows")?;
        }
        let run = |snapshot: &brokk_bifrost_analysis::analyzer::semantic::ValueFlowSnapshot,
                   kills: &[GuardEdgeKill],
                   request: &mut SemanticRequest<'_>| {
            compute_partial_flows_in_mode_with_call_masks(
                &handle,
                snapshot,
                &[],
                &[],
                false,
                &[],
                kills,
                self.plan.value_flow().guard_projection_mode(),
                masks,
                &mut FrontierBarrierFilter {
                    filter: ProcedureBarrierFilter {
                        provider: self,
                        procedure: &handle,
                    },
                    enabled: !kills.is_empty()
                        || self.barrier_chop.borrow().contains(procedure)
                        || self.plan.value_flow().guard_projection_mode()
                            == GuardProjectionMode::PolicyProvedOnly,
                },
                request,
            )
            .map(|flows| Arc::new(flows.partial))
        };
        let baseline = if skip_baseline_fixpoint {
            Arc::new(ProcedurePartialFlows::without_flows(
                PartialFlowOutcome::ExceededBudget,
            ))
        } else {
            let value = outcome.as_ref().expect("snapshot was acquired");
            self.discovery
                .require_outcome(value, "call frontier partial flows")?;
            let snapshot = value.available_value().ok_or_else(|| {
                TaintPolicyCompileError::SemanticUnavailable(
                    "call frontier snapshot unavailable".into(),
                )
            })?;
            run(snapshot, &[], &mut staged)?
        };
        if !output.hold(self, &baseline) {
            return Ok(output);
        }
        output.baseline = Some(baseline.clone());
        if !has_partitions {
            let receipt = self.retain_head_witness_selection(&served, origin, None, Some(masks));
            output.partitions.push((None, baseline, origin, receipt));
            return Ok(output);
        }
        let partitions = self.conditional_partitions_with_snapshot(
            &handle,
            digest,
            kind,
            outcome.as_ref(),
            &mut staged,
        )?;
        if partitions.groups.is_empty() {
            let receipt = self.retain_head_witness_selection(&served, origin, None, Some(masks));
            output.partitions.push((None, baseline, origin, receipt));
            return Ok(output);
        }
        if outcome.is_none() {
            outcome = Some(self.acquire_partition_snapshot(&handle, kind, &mut staged)?);
        }
        let outcome = outcome.as_ref().expect("snapshot was acquired");
        self.discovery
            .require_outcome(outcome, "call frontier partial flows")?;
        let snapshot = outcome.available_value().ok_or_else(|| {
            TaintPolicyCompileError::SemanticUnavailable(
                "call frontier snapshot unavailable".into(),
            )
        })?;
        let partition_count = partitions
            .groups
            .len()
            .saturating_add(usize::from(partitions.baseline.is_some()));
        let reservation_count = output
            .reservations
            .len()
            .saturating_add(partitions.groups.len());
        if !output.reserve_metadata(self, partition_count, reservation_count) {
            return Ok(output);
        }
        let receipt =
            self.retain_head_witness_selection(&served, origin, Some(&partitions), Some(masks));
        if let Some(function) = partitions.baseline {
            output
                .partitions
                .push((Some(function), baseline, origin, receipt));
        }
        for (function, kills) in partitions.groups {
            let head = run(snapshot, &kills, &mut staged)?;
            if !output.hold(self, &head) {
                return Ok(output);
            }
            output
                .partitions
                .push((Some(function), head, origin, receipt));
        }
        Ok(output)
    }

    fn projected_partial_flows(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ConditionalPartialFlows, Self::Error> {
        self.checked_projected_partial_flows(procedure, None, request)
            .map_err(SelectedFlowError::into_provider_error)
    }

    fn interior_flows(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        request: &mut SemanticRequest<'_>,
    ) -> Result<InteriorFlows, Self::Error> {
        #[cfg(test)]
        if self.test_force_ordinary {
            let ordinary = self.test_ordinary_calls(procedure, request)?;
            return self
                .source_root_interiors(
                    procedure,
                    seeds,
                    observations,
                    witnesses,
                    CallProjectionMasks {
                        ordinary: Some(&ordinary),
                    },
                    request,
                )
                .map(brokk_bifrost_flow_lib::composition::merge_interior_source_products);
        }
        self.source_root_interiors(
            procedure,
            seeds,
            observations,
            witnesses,
            CallProjectionMasks::default(),
            request,
        )
        .map(brokk_bifrost_flow_lib::composition::merge_interior_source_products)
    }

    fn projected_interior_flows(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Vec<(Option<TaintEdgeFunction>, InteriorFlows)>, Self::Error> {
        #[cfg(test)]
        if self.test_force_ordinary {
            let ordinary = self.test_ordinary_calls(procedure, request)?;
            return self
                .projected_interior_flows_masked(
                    procedure,
                    seeds,
                    observations,
                    witnesses,
                    InteriorProjection {
                        masks: CallProjectionMasks {
                            ordinary: Some(&ordinary),
                        },
                        charge: false,
                    },
                    request,
                )
                .map(|products| products.partitions);
        }
        self.projected_interior_flows_masked(
            procedure,
            seeds,
            observations,
            witnesses,
            InteriorProjection {
                masks: CallProjectionMasks::default(),
                charge: false,
            },
            request,
        )
        .map(|result| result.partitions)
    }

    fn projected_interior_flows_for_calls(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        masks: CallProjectionMasks<'_>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<FrontierInteriors<TaintEdgeFunction>, Self::Error> {
        self.projected_interior_flows_masked(
            procedure,
            seeds,
            observations,
            witnesses,
            InteriorProjection {
                masks,
                charge: true,
            },
            request,
        )
    }

    fn stored_interior_flows(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        request: &mut SemanticRequest<'_>,
    ) -> Result<InteriorFlows, Self::Error> {
        #[cfg(test)]
        if self.test_force_ordinary {
            let ordinary = self.test_ordinary_calls(procedure, request)?;
            return self
                .stored_source_root_interiors(
                    procedure,
                    seeds,
                    observations,
                    witnesses,
                    CallProjectionMasks {
                        ordinary: Some(&ordinary),
                    },
                    request,
                )
                .map(brokk_bifrost_flow_lib::composition::merge_interior_source_products);
        }
        self.stored_source_root_interiors(
            procedure,
            seeds,
            observations,
            witnesses,
            CallProjectionMasks::default(),
            request,
        )
        .map(brokk_bifrost_flow_lib::composition::merge_interior_source_products)
    }

    fn projected_stored_interior_flows(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Vec<(Option<TaintEdgeFunction>, InteriorFlows)>, Self::Error> {
        #[cfg(test)]
        if self.test_force_ordinary {
            let ordinary = self.test_ordinary_calls(procedure, request)?;
            return self
                .projected_stored_interior_flows_masked(
                    procedure,
                    seeds,
                    observations,
                    witnesses,
                    InteriorProjection {
                        masks: CallProjectionMasks {
                            ordinary: Some(&ordinary),
                        },
                        charge: false,
                    },
                    request,
                )
                .map(|products| products.partitions);
        }
        self.projected_stored_interior_flows_masked(
            procedure,
            seeds,
            observations,
            witnesses,
            InteriorProjection {
                masks: CallProjectionMasks::default(),
                charge: false,
            },
            request,
        )
        .map(|result| result.partitions)
    }

    fn projected_stored_interior_flows_for_calls(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        masks: CallProjectionMasks<'_>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<FrontierInteriors<TaintEdgeFunction>, Self::Error> {
        self.projected_stored_interior_flows_masked(
            procedure,
            seeds,
            observations,
            witnesses,
            InteriorProjection {
                masks,
                charge: true,
            },
            request,
        )
    }

    fn projected_head_witness_flows(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        origin: PartialFlowOrigin,
        receipt: brokk_bifrost_flow_lib::taint::compose::HeadReplayReceipt,
        partition_ordinal: usize,
        partition_function: Option<&TaintEdgeFunction>,
        masks: Option<CallProjectionMasks<'_>>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<FrontierInteriors<TaintEdgeFunction>>, Self::Error> {
        use brokk_bifrost_flow_lib::taint::compose::HeadReplayFailure;
        if self.head_replay_failure(receipt) == Some(HeadReplayFailure::Budget) {
            return Ok(Some(FrontierInteriors {
                refused: true,
                ..FrontierInteriors::default()
            }));
        }
        let Some(index) = receipt.index() else {
            return Ok(None);
        };
        let Some(selection) = self.inputs.head_witness_selections.pin_receipt(index) else {
            return Ok(
                if self.head_replay_failure(receipt) == Some(HeadReplayFailure::Budget) {
                    Some(FrontierInteriors {
                        refused: true,
                        ..FrontierInteriors::default()
                    })
                } else {
                    None
                },
            );
        };
        if selection.origin != origin
            || selection.ordinary_mask.as_ref().map(|mask| mask.as_ref())
                != masks.map(|mask| mask.ordinary)
        {
            return Ok(None);
        }
        let served = self.procedure_entry(procedure, request)?;
        if served.handle.exact_identity() != selection.identity {
            return Ok(None);
        }

        let (function, kills): (Option<&TaintEdgeFunction>, &[GuardEdgeKill]) =
            match selection.recipe.as_deref() {
                None if partition_ordinal == 0 => (None, &[]),
                None => return Ok(None),
                Some(recipe) => {
                    let baseline = usize::from(recipe.baseline.is_some());
                    if partition_ordinal < baseline {
                        (recipe.baseline.as_ref(), &[])
                    } else {
                        let Some((function, kills)) =
                            recipe.groups.get(partition_ordinal - baseline)
                        else {
                            return Ok(None);
                        };
                        (Some(function), kills)
                    }
                }
            };
        if function != partition_function {
            return Ok(None);
        }
        let charge = masks.is_some();
        let masks = masks.unwrap_or_default();
        let handle = served.handle.clone();
        let local;
        let workspace;
        let outcome = match origin {
            PartialFlowOrigin::FileLocal => {
                local = self.local_witness_snapshot(&handle, request)?;
                &local.outcome
            }
            PartialFlowOrigin::Workspace => {
                workspace = self.discovery.procedure_snapshot(
                    &handle,
                    &OracleCallContext::empty(),
                    request,
                )?;
                &workspace
            }
        };
        let flows = if let Some(snapshot) = outcome.available_value() {
            brokk_bifrost_flow_lib::composition::interior_source_root_products(
                &PolicyMaskedInterior {
                    provider: self,
                    masks,
                },
                handle,
                snapshot,
                origin,
                seeds,
                observations,
                true,
                kills,
                &self.execution_budget,
                request,
            )?
        } else {
            vec![
                brokk_bifrost_flow_lib::composition::unavailable_snapshot_interior(
                    handle,
                    SemanticInputStatus::from_outcome(outcome),
                    "selected witness relations unavailable",
                ),
            ]
        };
        let mut output = FrontierInteriors::default();
        self.append_frontier_interiors(&mut output, function.cloned(), flows, charge);
        Ok(Some(output))
    }

    fn same_head_replay_receipt(
        &self,
        left: brokk_bifrost_flow_lib::taint::compose::HeadReplayReceipt,
        right: brokk_bifrost_flow_lib::taint::compose::HeadReplayReceipt,
    ) -> bool {
        self.inputs.same_head_receipt(left, &self.inputs, right)
    }

    fn head_replay_failure(
        &self,
        receipt: brokk_bifrost_flow_lib::taint::compose::HeadReplayReceipt,
    ) -> Option<brokk_bifrost_flow_lib::taint::compose::HeadReplayFailure> {
        #[cfg(test)]
        if receipt == brokk_bifrost_flow_lib::taint::compose::HeadReplayReceipt::BUDGET_REFUSED {
            self.test_refused_receipt_consults
                .set(self.test_refused_receipt_consults.get() + 1);
        }
        self.inputs.head_receipt_failure(receipt)
    }

    fn dispatch(
        &self,
        call: &DurableCallSiteKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(Dispatch, Option<CallModel>), Self::Error> {
        let decision = self.selected_call_decision(call, None, request)?;
        Ok((decision.dispatch, decision.model))
    }

    fn resolve_closed_call(
        &self,
        call: &DurableCallSiteKey,
        scalar_head: &ProcedurePartialFlows,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ClosedCallDecision<TaintEdgeFunction>, Self::Error> {
        #[cfg(test)]
        let first_decision = self
            .test_first_closed_decision_live_receipts
            .get()
            .is_none();
        #[cfg(test)]
        if first_decision {
            self.test_first_closed_decision_live_receipts
                .set(Some(self.inputs.head_witness_selections.live_count()));
        }
        let decision = self.selected_call_decision(call, Some(scalar_head), request)?;
        #[cfg(test)]
        if first_decision {
            self.test_first_closed_decision_exact.set(Some(matches!(
                &decision.transfer,
                ClosedCallTransfer::Exact(_)
            )));
        }
        Ok(decision)
    }

    fn callers(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Callers, Self::Error> {
        CallStructureProvider::callers(
            &self.discovery,
            |call, answer| {
                brokk_bifrost_flow_lib::composition::CallModelSource::covers_caller_candidate(
                    self, call, answer,
                )
            },
            procedure,
            self.max_callers_per_procedure,
            &self.execution_budget,
            &self.inputs.excluded_callers,
            request,
        )
    }

    fn lexical_parent(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<DurableProcedureKey>, Self::Error> {
        CallStructureProvider::lexical_parent(&self.discovery, procedure, request)
    }

    fn authored_models(&self) -> Vec<Box<[AuthoredArmClosure]>> {
        let models = self.inputs.models.borrow();
        let mut authored = models
            .iter()
            .filter_map(|(call, entry)| {
                Some((call, entry.value().model.as_ref()?.authored.clone()?))
            })
            .collect::<Vec<_>>();
        authored.sort_unstable_by_key(|(call, _)| *call);
        authored.into_iter().map(|(_, closures)| closures).collect()
    }

    fn unmodeled_call_behavior(&self) -> UnmodeledCallBehavior {
        self.plan.value_flow().unmodeled_call_behavior()
    }

    /// The call's receiver and arguments, and its singular result and thrown
    /// value: the values `build_call_fallback_profiles` gives the ICFG
    /// engine's fallback. A multi-value call's indexed results are not
    /// fallback outputs there either.
    fn fallback_ports(
        &self,
        call: &DurableCallSiteKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<FallbackPorts, Self::Error> {
        let handle = self.procedure(&call.0, request)?;
        handle
            .validate_durable_locator(&call.0)
            .map_err(TaintPolicyCompileError::CandidateLocatorRefusal)?;
        let row = handle.semantics().call_site(call.1).ok_or_else(|| {
            TaintPolicyCompileError::SemanticUnavailable(format!(
                "call {:?} is not in its procedure",
                call.1
            ))
        })?;
        Ok(brokk_bifrost_flow_lib::composition::fallback_ports(row))
    }

    fn openness_for_calls(
        &self,
        procedure: &DurableProcedureKey,
        reached: &HashSet<CallSiteId>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Openness, Self::Error> {
        #[cfg(test)]
        if self.test_force_ordinary {
            return self.decide_openness(procedure, None, request);
        }
        self.decide_openness(procedure, Some(reached), request)
    }

    fn missing_return_openness(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Openness, Self::Error> {
        brokk_bifrost_flow_lib::composition::missing_return_openness(
            &self.discovery,
            self,
            procedure,
            request,
        )
    }

    fn openness(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Openness, Self::Error> {
        let projection_key = self.payload_flow_key(procedure, request)?;
        let hits = Cell::new(0);
        let staged_stopped = Cell::new(false);
        let request = RefCell::new(request);
        let cached = read_shared_entry(
            self.workspace.analyzer(),
            "openness_memo",
            brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Unit,
            #[cfg(any(test, feature = "test-support"))]
            self.inputs.scope_owner.0,
            #[cfg(any(test, feature = "test-support"))]
            self.scope_reader,
            &self.inputs.openness_memo,
            &hits,
            projection_key,
            |f| f(request.borrow_mut().budget),
            || {
                let mut request_ref = request.borrow_mut();
                let request = &mut **request_ref;
                let openness = self.decide_openness(procedure, None, request)?;
                if request
                    .staged_with_execution_budget(&self.execution_budget)
                    .stop_observed()
                {
                    staged_stopped.set(true);
                }
                Ok(openness)
            },
            |entry| {
                !staged_stopped.get()
                    && !matches!(
                        entry.value(),
                        Openness::Open {
                            cause:
                                brokk_bifrost_flow_lib::taint::compose::IncompleteCause::Operational(
                                    _
                                ),
                            ..
                        }
                    )
            },
        )?;
        Ok(cached.clone())
    }

    fn endpoints(
        &self,
        procedure: &DurableProcedureKey,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<ProcedureEndpoints, Self::Error> {
        self.endpoints_with_causes(procedure, _request)
            .map(|answer| answer.endpoints)
    }

    fn endpoints_with_causes(
        &self,
        procedure: &DurableProcedureKey,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<ProcedureEndpointAnswer, Self::Error> {
        let selectors = self.binder.borrow().selectors();
        let mut endpoints = Vec::new();
        let mut gaps = Vec::new();
        for selector in selectors {
            let (matched, execution_dependent) = self.frontier_match(&procedure.0, selector)?;
            endpoints.extend(
                matched
                    .by_procedure
                    .get(procedure)
                    .into_iter()
                    .flatten()
                    .cloned(),
            );
            gaps.extend(matched.gaps_for(execution_dependent));
        }
        endpoints.extend(self.binder.borrow().entry_points_in(procedure));
        let (mut answer, sources, unjudged) =
            self.binder.borrow().procedure_endpoints(endpoints)?;
        #[cfg(test)]
        if let Some((call, location)) = &self.test_location_source
            && let Some(source) = answer.sources.iter_mut().find(|source| {
                source.point.procedure().exact_identity() == call.0
                    && source
                        .point
                        .procedure()
                        .semantics()
                        .call_site(call.1)
                        .is_some_and(|row| row.point == source.point.id())
            })
        {
            source.carrier = ValueFlowCarrier::Location(Box::new(location.clone()));
            source.phase =
                brokk_bifrost_flow_lib::value_flow::ValueFlowObservationPhase::BeforeEffects;
            source.selected_entry = None;
            source.evidence = brokk_bifrost_flow_lib::taint::compose::EndpointEvidence::Known(
                HopQuality::CERTAIN,
            );
        }
        self.inputs.frontier_sources.borrow_mut().extend(sources);
        self.inputs
            .unjudged
            .borrow_mut()
            .extend(unjudged.into_iter().map(|source| {
                (
                    source.origin.clone(),
                    SourceJudgment {
                        source,
                        answer: None,
                    },
                )
            }));
        let mut causes = match &answer.completeness {
            Completeness::Complete => Vec::new(),
            Completeness::Incomplete { cause, .. } => vec![*cause],
        };
        if !gaps.is_empty() {
            for gap in &gaps {
                for cause in gap.causes() {
                    if !causes.contains(&cause) {
                        causes.push(cause);
                    }
                }
            }
            gaps.sort_by(|a, b| a.message.cmp(&b.message));
            let message = format!(
                "the policy endpoints of this procedure may be incomplete: {:?}",
                gaps.iter().map(|gap| &gap.message).collect::<Vec<_>>()
            );
            let cause = causes
                .iter()
                .copied()
                .find(|cause| {
                    matches!(
                        cause,
                        brokk_bifrost_flow_lib::taint::compose::IncompleteCause::Operational(_)
                    )
                })
                .or_else(|| causes.first().copied())
                .expect("a frontier gap carries a typed cause or an uncertified Provider");
            answer.completeness = Completeness::Incomplete {
                cause,
                reason: message.into(),
            };
        }
        if causes.iter().any(|cause| {
            matches!(
                cause,
                brokk_bifrost_flow_lib::taint::compose::IncompleteCause::Operational(_)
            )
        }) {
            causes.retain(|cause| {
                *cause != brokk_bifrost_flow_lib::taint::compose::IncompleteCause::Content
            });
        }

        Ok(ProcedureEndpointAnswer {
            endpoints: answer,
            causes,
        })
    }

    fn source_evidence(
        &self,
        source: &BoundSource,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<HopQuality, Self::Error> {
        let unjudged = self.inputs.unjudged.borrow();
        let judged = unjudged
            .get(&source.origin)
            .expect("the search judges only sources this provider answered with unknown evidence");
        let selection = &judged.source.selection;
        let key = (
            self.policy.clone(),
            judged.source.identity.clone(),
            selection.file.clone(),
            selection.span.start,
            selection.span.end,
        );
        let quality = read_shared(
            self.workspace.analyzer(),
            "evidence",
            brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Run,
            #[cfg(any(test, feature = "test-support"))]
            self.memo.scope_owner.0,
            #[cfg(any(test, feature = "test-support"))]
            self.scope_reader,
            &self.memo.evidence,
            &self.memo.hits.evidence,
            key,
            |f| f(self.binder.borrow_mut().semantic_budget()),
            || {
                self.source_evidence_resolved
                    .set(self.source_evidence_resolved.get() + 1);
                let _timing = brokk_bifrost_analysis::profiling::scope("taint.compose.points_to");
                self.binder.borrow_mut().source_evidence(selection)
            },
            |_| true,
        )?;
        let answer = *quality;
        drop(unjudged);
        self.inputs
            .unjudged
            .borrow_mut()
            .get_mut(&source.origin)
            .expect("the judged source remains in this provider")
            .answer = Some(quality.0);
        Ok(answer)
    }
}

impl PolicyCompositionProvider<'_> {
    /// Only authored policy entries and Go runtime/harness entries can start
    /// an execution certificate. A bounded, incomplete survey never refutes
    /// a root already admitted by positive evidence.
    pub(crate) fn admitted_execution_roots(
        &self,
        max_examined: usize,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(Vec<DurableProcedureKey>, Vec<&'static str>), TaintPolicyCompileError> {
        let mut roots = self.binder.borrow().execution_entry_roots();
        let mut examined = 0usize;
        let mut causes = Vec::new();
        let mut note = |cause| {
            if !causes.contains(&cause) {
                causes.push(cause);
            }
        };
        let analyzer = self.workspace.analyzer();
        'files: for file in analyzer
            .analyzed_files()
            .into_iter()
            .filter(|file| file.language() == Language::Go)
        {
            let mut artifact = None;
            for declaration in analyzer.declarations(&file) {
                if request.cancellation.is_cancelled() {
                    note("execution-root survey cancelled");
                    break 'files;
                }
                if examined >= max_examined {
                    note("execution-root census limit reached");
                    break 'files;
                }
                examined += 1;
                let support = language_support_for_hook(Language::Go, "implicit_entry_point")
                    .expect("Go semantic files have registered language support");
                match support.implicit_entry_point(analyzer, &declaration) {
                    Some(true) => {}
                    Some(false) => continue,
                    None => {
                        note("Go entry-point evidence unknown");
                        continue;
                    }
                }
                if artifact.is_none() {
                    let outcome = match self.workspace.materialize_program_semantics(&file, request)
                    {
                        Err(error) if error.is_file_scoped() => {
                            note("Go entry file could not be lowered");
                            continue 'files;
                        }
                        outcome => outcome.map_err(TaintPolicyCompileError::semantic_provider)?,
                    };
                    if !outcome.is_complete() {
                        note("Go entry semantic artifact incomplete");
                    }
                    artifact = outcome.available_value().cloned();
                }
                let Some(artifact) = &artifact else {
                    note("Go entry semantic artifact unavailable");
                    continue;
                };
                let lookup = procedures_for_definition_with_limits(
                    analyzer,
                    &declaration,
                    artifact,
                    max_examined.saturating_sub(examined),
                    request.cancellation,
                );
                examined += lookup.examined;
                if lookup.status != ProcedureRangeLookupStatus::Complete {
                    note("Go entry procedure lookup incomplete");
                    continue;
                }
                if lookup.handles.len() != 1 {
                    note("Go entry procedure is not unique");
                    continue;
                }
                roots.push(
                    self.procedure(&lookup.handles[0].durable_key(), request)?
                        .durable_key(),
                );
            }
        }
        for root in &mut roots {
            *root = self.procedure(root, request)?.durable_key();
        }
        roots.sort_unstable();
        roots.dedup();
        Ok((roots, causes))
    }

    fn selected_call_decision(
        &self,
        call: &DurableCallSiteKey,
        scalar_head: Option<&ProcedurePartialFlows>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ClosedCallDecision<TaintEdgeFunction>, TaintPolicyCompileError> {
        let selected = self.procedure(&call.0, request)?;
        selected
            .validate_durable_locator(&call.0)
            .map_err(TaintPolicyCompileError::CandidateLocatorRefusal)?;
        let exact_call = (selected.exact_identity(), call.1);
        let key = (self.policy.clone(), exact_call);
        // The run memo outlives each batch's discovery materialization.
        // Admitted hits replay the fill's reads; rejected entries recompute
        // under the consuming request's ledger.
        let request = RefCell::new(request);
        let memoized = read_shared(
            self.workspace.analyzer(),
            "dispatches",
            brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Run,
            #[cfg(any(test, feature = "test-support"))]
            self.memo.scope_owner.0,
            #[cfg(any(test, feature = "test-support"))]
            self.scope_reader,
            &self.memo.dispatches,
            &self.memo.hits.dispatches,
            key,
            |f| f(request.borrow_mut().budget),
            || {
                #[cfg(test)]
                self.test_dispatch_builds
                    .set(self.test_dispatch_builds.get() + 1);
                #[allow(unused_mut)]
                let mut memoized = self.dispatch_uncached(call, &mut request.borrow_mut())?;
                #[cfg(test)]
                if self.test_dispatch_budget_stop.get() {
                    use brokk_bifrost_analysis::analyzer::semantic::SemanticBudgetDimension;
                    use brokk_bifrost_flow_lib::taint::compose::{
                        BudgetLane, IncompleteCause, OperationalCause,
                    };
                    request
                        .borrow_mut()
                        .budget
                        .note_external_stop(SemanticBudgetDimension::NestedEntries);
                    memoized.dispatch.completeness = Completeness::Incomplete {
                        cause: IncompleteCause::Operational(OperationalCause::Budget(
                            BudgetLane::Semantic,
                        )),
                        reason: "test semantic budget stop".into(),
                    };
                }
                self.dispatches_made.set(self.dispatches_made.get() + 1);
                Ok::<_, TaintPolicyCompileError>(memoized)
            },
            // Keep dispatches for later batches whose dependencies remain
            // resident, avoiding repeated work when admission succeeds (#9095).
            |_| true,
        )?;
        let (record, boundaries) = &memoized.record;
        self.record_dispatch(record, boundaries);
        let normal = brokk_bifrost_analysis::analyzer::semantic::closed_call_transfer(
            record.handle.procedure().semantics().certified_call(call.1),
            brokk_bifrost_analysis::analyzer::semantic::CallContinuationKind::Normal,
        );
        let exact = scalar_head.is_some_and(|flows| {
            flows.outcome == PartialFlowOutcome::Complete
                && memoized.exact_eligible
                && permits_closed_call(
                    self.inputs.store_calls.contains(&exact_call),
                    &memoized.dispatch.completeness,
                )
                && normal.as_ref().is_some_and(|transfer| {
                    brokk_bifrost_flow_lib::taint::compose::closed_call_ports_covered(
                        call.1,
                        transfer,
                        &flows.ports,
                    )
                })
        });
        let exceptional = if exact {
            brokk_bifrost_analysis::analyzer::semantic::closed_call_transfer(
                record.handle.procedure().semantics().certified_call(call.1),
                brokk_bifrost_analysis::analyzer::semantic::CallContinuationKind::Exceptional,
            )
        } else {
            None
        };
        let dispatch = memoized.dispatch.clone();
        let model = memoized.model.clone();
        let transfer = if exact {
            // Scalar exactness does not rely on the ordinary authored model.
            // The decision still carries that model for a member/writeback lane;
            // the shared search records its provenance when that lane uses it.
            self.inputs.models.borrow_mut().remove(&exact_call);
            ClosedCallTransfer::Exact(normal.expect("exact requires a normal certificate"))
        } else {
            self.inputs
                .models
                .borrow_mut()
                .insert(exact_call, memoized.0);
            ClosedCallTransfer::Ordinary
        };
        Ok(ClosedCallDecision {
            transfer,
            exceptional,
            dispatch,
            model,
        })
    }

    fn append_frontier_interiors(
        &self,
        output: &mut FrontierInteriors<TaintEdgeFunction>,
        function: Option<TaintEdgeFunction>,
        flows: Vec<InteriorFlows>,
        charge: bool,
    ) -> bool {
        if charge {
            let partition_count = output.partitions.len().saturating_add(flows.len());
            let reservation_count = output.reservations.len().saturating_add(flows.len());
            if !output.reserve_metadata(self, partition_count, reservation_count) {
                return false;
            }
        }
        for flow in flows {
            if charge && !output.hold(self, &flow) {
                return false;
            }
            output.partitions.push((function.clone(), flow));
        }
        true
    }

    fn projected_interior_flows_masked(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        projection: InteriorProjection<'_>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<FrontierInteriors<TaintEdgeFunction>, TaintPolicyCompileError> {
        let InteriorProjection { masks, charge } = projection;
        let mut output = FrontierInteriors::default();
        let handle = self.procedure(procedure, request)?;
        handle
            .validate_durable_locator(procedure)
            .map_err(TaintPolicyCompileError::CandidateLocatorRefusal)?;
        if !self.binder.borrow().has_conditional_sanitizers()
            && !self.binder.borrow().has_guard_barriers()
        {
            let flows = self.source_root_interiors(
                procedure,
                seeds,
                observations,
                witnesses,
                masks,
                request,
            )?;
            self.append_frontier_interiors(&mut output, None, flows, charge);
            return Ok(output);
        }
        let digest = self.projection_identity(&handle, request)?;
        let kind = PartitionSnapshotKind::WorkspaceProcedureSnapshot;
        let has_values_gap = handle
            .semantics()
            .logical_gaps()
            .any(|gap| gap.base.capability == SemanticCapability::Values);
        let pre_outcome = if has_values_gap {
            Some(self.acquire_partition_snapshot(&handle, kind, request)?)
        } else {
            None
        };
        let partitions = self.conditional_partitions_with_snapshot(
            &handle,
            digest,
            kind,
            pre_outcome.as_ref(),
            request,
        )?;
        if partitions.groups.is_empty() {
            let flows = self.source_root_interiors(
                procedure,
                seeds,
                observations,
                witnesses,
                masks,
                request,
            )?;
            self.append_frontier_interiors(&mut output, None, flows, charge);
            return Ok(output);
        }
        if let Some(function) = partitions.baseline {
            let flows = self.source_root_interiors(
                procedure,
                seeds,
                observations,
                witnesses,
                masks,
                request,
            )?;
            if !self.append_frontier_interiors(&mut output, Some(function), flows, charge) {
                return Ok(output);
            }
        }
        let outcome = match pre_outcome {
            Some(outcome) => outcome,
            None => self.acquire_partition_snapshot(&handle, kind, request)?,
        };
        for (function, kills) in partitions.groups {
            let flows = if let Some(snapshot) = outcome.available_value() {
                brokk_bifrost_flow_lib::composition::interior_source_root_products(
                    &PolicyMaskedInterior {
                        provider: self,
                        masks,
                    },
                    handle.clone(),
                    snapshot,
                    match kind {
                        PartitionSnapshotKind::WorkspaceProcedureSnapshot => {
                            PartialFlowOrigin::Workspace
                        }
                        PartitionSnapshotKind::FileLocalRelations => PartialFlowOrigin::FileLocal,
                    },
                    seeds,
                    observations,
                    witnesses,
                    &kills,
                    &self.execution_budget,
                    request,
                )?
            } else {
                vec![
                    brokk_bifrost_flow_lib::composition::unavailable_snapshot_interior(
                        handle.clone(),
                        SemanticInputStatus::from_outcome(&outcome),
                        "conditional sanitizer projection unavailable",
                    ),
                ]
            };
            if !self.append_frontier_interiors(&mut output, Some(function), flows, charge) {
                return Ok(output);
            }
        }
        Ok(output)
    }

    fn projected_stored_interior_flows_masked(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        projection: InteriorProjection<'_>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<FrontierInteriors<TaintEdgeFunction>, TaintPolicyCompileError> {
        let InteriorProjection { masks, charge } = projection;
        let mut output = FrontierInteriors::default();
        let handle = self.procedure(procedure, request)?;
        handle
            .validate_durable_locator(procedure)
            .map_err(TaintPolicyCompileError::CandidateLocatorRefusal)?;
        if !self.binder.borrow().has_conditional_sanitizers()
            && !self.binder.borrow().has_guard_barriers()
        {
            let flows = self.stored_source_root_interiors(
                procedure,
                seeds,
                observations,
                witnesses,
                masks,
                request,
            )?;
            self.append_frontier_interiors(&mut output, None, flows, charge);
            return Ok(output);
        }
        let digest = self.projection_identity(&handle, request)?;
        let bypass =
            brokk_bifrost_flow_lib::composition::LocalTransferDiscovery::bypasses_stored_flows(
                &self.discovery,
                &handle,
                request,
            )?;
        self.discovery
            .require_outcome(&bypass, "conditional stored interior projection")?;
        let bypass_value = bypass.available_value().copied().unwrap_or(false);
        debug_assert!(
            digest.is_some() || !bypass_value,
            "None projection digest must not bypass stored flows"
        );
        let masked = masks.ordinary.is_some_and(|calls| !calls.is_empty());
        let kind = if bypass_value || masked {
            PartitionSnapshotKind::WorkspaceProcedureSnapshot
        } else {
            PartitionSnapshotKind::FileLocalRelations
        };
        let has_values_gap = handle
            .semantics()
            .logical_gaps()
            .any(|gap| gap.base.capability == SemanticCapability::Values);
        let pre_outcome = if has_values_gap {
            Some(self.acquire_partition_snapshot(&handle, kind, request)?)
        } else {
            None
        };
        let partitions = self.conditional_partitions_with_snapshot(
            &handle,
            digest,
            kind,
            pre_outcome.as_ref(),
            request,
        )?;
        if partitions.groups.is_empty() {
            let flows = self.stored_source_root_interiors(
                procedure,
                seeds,
                observations,
                witnesses,
                masks,
                request,
            )?;
            self.append_frontier_interiors(&mut output, None, flows, charge);
            return Ok(output);
        }
        if let Some(function) = partitions.baseline {
            let flows = self.stored_source_root_interiors(
                procedure,
                seeds,
                observations,
                witnesses,
                masks,
                request,
            )?;
            if !self.append_frontier_interiors(&mut output, Some(function), flows, charge) {
                return Ok(output);
            }
        }
        let outcome = match pre_outcome {
            Some(outcome) => outcome,
            None => self.acquire_partition_snapshot(&handle, kind, request)?,
        };
        for (function, kills) in partitions.groups {
            let flows = if let Some(snapshot) = outcome.available_value() {
                brokk_bifrost_flow_lib::composition::interior_source_root_products(
                    &PolicyMaskedInterior {
                        provider: self,
                        masks,
                    },
                    handle.clone(),
                    snapshot,
                    match kind {
                        PartitionSnapshotKind::WorkspaceProcedureSnapshot => {
                            PartialFlowOrigin::Workspace
                        }
                        PartitionSnapshotKind::FileLocalRelations => PartialFlowOrigin::FileLocal,
                    },
                    seeds,
                    observations,
                    witnesses,
                    &kills,
                    &self.execution_budget,
                    request,
                )?
            } else {
                vec![
                    brokk_bifrost_flow_lib::composition::unavailable_snapshot_interior(
                        handle.clone(),
                        SemanticInputStatus::from_outcome(&outcome),
                        "conditional sanitizer witness projection unavailable",
                    ),
                ]
            };
            if !self.append_frontier_interiors(&mut output, Some(function), flows, charge) {
                return Ok(output);
            }
        }
        Ok(output)
    }

    /// Dispatch one call the run memo does not hold: resolve it, decide its
    /// models, and bind each candidate.
    fn dispatch_uncached(
        &self,
        call: &DurableCallSiteKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<MemoizedDispatch, TaintPolicyCompileError> {
        let _timing = brokk_bifrost_analysis::profiling::scope("taint.compose.dispatch");
        let raw = self.call_structure(call, request)?;
        let is_certified = brokk_bifrost_analysis::analyzer::semantic::closed_call_transfer(
            raw.handle.procedure().semantics().certified_call(call.1),
            brokk_bifrost_analysis::analyzer::semantic::CallContinuationKind::Normal,
        )
        .is_some();
        let exact_eligible =
            if is_certified && !self.inputs.store_calls.contains(&raw.handle.exact_key()) {
                // A stopped raw selection must be reported before any model lookup.
                self.discovery
                    .require_outcome(&raw.answer, "closed-call model selection")?;
                let models = self.call_models(&raw.handle, &raw.answer)?;
                let eligible = self.exact_call_eligible(&raw, &models, request)?;
                assert!(
                    self.pending_call_models
                        .borrow_mut()
                        .replace((raw.handle.exact_key(), models))
                        .is_none()
                );
                eligible
            } else {
                false
            };
        let local_result = brokk_bifrost_flow_lib::composition::dispatch_from_structure(
            &self.discovery,
            self,
            raw,
            request,
        );
        // A conversion failure can return before dispatch_model consumes it.
        self.pending_call_models.borrow_mut().take();
        let local = local_result?;
        Ok(MemoizedDispatch {
            exact_eligible,
            dispatch: local.dispatch,
            model: local.model,
            record: (
                RecordedDispatch {
                    handle: local.handle,
                    status: local.status,
                    coverage: local.coverage,
                },
                local.boundaries,
            ),
        })
    }

    /// The models of one call, from the policy's bound external models, the
    /// call's dispatch `answer` and its semantics, as the ICFG engine's plan
    /// holds the same answers for every call
    /// of a discovered region; these are the same rules applied to the one
    /// call. The bound external models and a proven format-result identity
    /// merge into one model; otherwise a proven Rust std builtin models the
    /// call.
    fn call_models(
        &self,
        call: &CallSiteHandle,
        answer: &SemanticOutcome<DispatchResult>,
    ) -> Result<CallModels, TaintPolicyCompileError> {
        let receiver_storage_available = self.plan.value_flow().receiver_storage_is_available(call);
        let key = call.exact_key();
        let group = self
            .external_models
            .iter()
            .filter(|model| model.call.exact_key() == key)
            .collect::<Vec<_>>();
        let format = intrinsic_format_result_identity(answer);
        let universe = self.plan.universe();
        let curated = if !group.is_empty() || format.is_some() {
            Some(ExternalCallSeams::new(call, &group, format, universe).model(universe)?)
        } else {
            self.std_builtin(call)?
                .map(|builtin| intrinsic_call_model(&builtin))
                .transpose()?
        };
        let Some(result) = answer.available_value() else {
            return Ok(CallModels {
                curated,
                summaries: None,
                resolved_external: false,
                receiver_storage_available,
            });
        };
        let mut targets = Vec::new();
        let mut unmaterialized = Vec::new();
        for boundary in result.boundaries() {
            if let Some(target) = boundary.exact_external_target()
                && !targets.contains(target)
            {
                targets.push(target.clone());
            }
            for (slot, target) in [
                (brokk_bifrost_flow_api::dataflow::reusable_summary::ExternalSummaryCallSlot::Declared, boundary.unmaterialized_external_target()),
                (brokk_bifrost_flow_api::dataflow::reusable_summary::ExternalSummaryCallSlot::Executed, boundary.executed_external_target()),
            ] {
                if let Some(target) = target {
                    unmaterialized.push(brokk_bifrost_flow_lib::semantic_summary::UnmaterializedExternalCallOccurrence::for_call(call, slot, target.clone()));
                }
            }
        }
        let _timing =
            brokk_bifrost_analysis::profiling::scope("taint.compose.call_models.summaries");
        #[cfg(test)]
        let injected = self
            .test_call_inputs
            .get(&call.durable_key())
            .and_then(|input| input.summaries.clone());
        #[cfg(not(test))]
        let injected: Option<ExternalSemanticSummarySet> = None;
        let summaries = match injected {
            Some(summaries) => Some(summaries),
            None => self.binder.borrow().external_summaries(
                &targets,
                &unmaterialized,
                call.procedure().artifact().key(),
                self.unmodeled_call_behavior(),
            )?,
        };
        // Target-set proof is independent of the language and of whether a
        // summary claims all overrides. One proven external target in an
        // exhaustive answer has no residual dynamic-dispatch arm. An open
        // receiver (including dyn Trait) cannot satisfy this proof.
        let resolved_external = answer.is_complete()
            && result.coverage() == CandidateCoverage::Exhaustive
            && result.candidates().is_empty()
            && matches!(result.boundaries(), [boundary]
                if boundary.proof == ProofStatus::Proven
                    && matches!(boundary.kind,
                        DispatchBoundaryKind::External(Some(_))
                            | DispatchBoundaryKind::Unmaterialized(_)));
        Ok(CallModels {
            curated,
            summaries,
            resolved_external,
            receiver_storage_available,
        })
    }

    /// The Rust std operation `call` invokes, classified once per run.
    fn std_builtin(
        &self,
        call: &CallSiteHandle,
    ) -> Result<Option<IntrinsicCall>, TaintPolicyCompileError> {
        #[cfg(any(test, feature = "test-support"))]
        assert_scope_owner(
            brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Run,
            self.memo.scope_owner.0,
            self.scope_reader,
        );
        let builtin = read_shared_unbudgeted(
            self.workspace.analyzer(),
            &self.memo.std_builtins,
            &self.memo.hits.std_builtins,
            call.exact_key(),
            || {
                let _timing = brokk_bifrost_analysis::profiling::scope(
                    "taint.compose.call_models.std_builtin",
                );
                language_intrinsic_call(self.workspace, call)
                    .map_err(|error| TaintPolicyCompileError::Plan(error.to_string()))
            },
            |_| true,
        )?;
        Ok(builtin.clone())
    }

    /// Keep the first record of a dispatched call and its boundaries.
    fn record_dispatch(&self, record: &RecordedDispatch, boundaries: &[DispatchBoundary]) {
        let call = record.handle.exact_key();
        let mut dispatched = self.inputs.dispatched.borrow_mut();
        if dispatched.contains_key(&call) {
            return;
        }
        dispatched.insert(call, record.clone());
        self.inputs
            .dispatch_boundaries
            .borrow_mut()
            .extend(boundaries.iter().cloned());
    }

    /// The workspace gap sweep of one procedure, with each relevant gap that
    /// a complete dispatch of its call answers taken out (the call-target
    /// refinement rule of the ICFG engine, #1952). A gap is answered when
    /// its call dispatches completely, including a call a model covers.
    fn decide_openness(
        &self,
        procedure: &DurableProcedureKey,
        reached: Option<&HashSet<CallSiteId>>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Openness, TaintPolicyCompileError> {
        use brokk_bifrost_flow_lib::taint::compose::{
            BudgetLane, IncompleteCause, OperationalCause,
        };
        let mut openness = brokk_bifrost_flow_lib::composition::decide_openness_for_calls(
            &self.discovery,
            self,
            procedure,
            reached,
            request,
        )?;
        let mode = self.plan.value_flow().guard_projection_mode();
        let check_sanitizers = self.binder.borrow().has_conditional_sanitizers();
        if mode == GuardProjectionMode::LegacyAutomatic && !check_sanitizers {
            return Ok(openness);
        }
        let handle = self.procedure(procedure, request)?;
        let digest = self.projection_identity(&handle, request)?;
        let bypass =
            brokk_bifrost_flow_lib::composition::LocalTransferDiscovery::bypasses_stored_flows(
                &self.discovery,
                &handle,
                request,
            )?;
        self.discovery
            .require_outcome(&bypass, "openness conditional partition bypass")?;
        let bypass_value = bypass.available_value().copied().unwrap_or(false);
        debug_assert!(
            digest.is_some() || !bypass_value,
            "None projection digest must not bypass stored flows"
        );
        // Union stops across every snapshot kind a consumer of `procedure` can
        // use (`WorkspaceProcedureSnapshot` for interior flows + the bypass-
        // selected kind for partial/stored-interior flows) so openness never
        // depends on call order (#12805).
        let kinds: &[PartitionSnapshotKind] = if bypass_value {
            &[PartitionSnapshotKind::WorkspaceProcedureSnapshot]
        } else {
            &[
                PartitionSnapshotKind::FileLocalRelations,
                PartitionSnapshotKind::WorkspaceProcedureSnapshot,
            ]
        };
        let derivation_to_incomplete = |cause: DerivationExecutionCause| {
            IncompleteCause::Operational(match cause {
                DerivationExecutionCause::Cancelled => OperationalCause::Cancelled,
                DerivationExecutionCause::Budget => OperationalCause::Budget(BudgetLane::Semantic),
                DerivationExecutionCause::Provider | DerivationExecutionCause::Snapshot => {
                    OperationalCause::Provider
                }
            })
        };
        let include_guard_declines = mode != GuardProjectionMode::LegacyAutomatic;
        let mut operational_cause: Option<IncompleteCause> = None;
        let mut snapshot_status: Option<SemanticInputStatus> = None;
        let mut has_content_decline = false;
        let mut reasons: Vec<String> = Vec::new();
        let push_reason = |reasons: &mut Vec<String>, text: String| {
            if !reasons.contains(&text) {
                reasons.push(text);
            }
        };
        for &kind in kinds {
            let partitions =
                self.conditional_partitions_with_snapshot(&handle, digest, kind, None, request)?;
            if include_guard_declines {
                for decline in &partitions.guard_declines {
                    has_content_decline = true;
                    if let Some(cause) = decline.reason.execution_cause() {
                        operational_cause.get_or_insert_with(|| derivation_to_incomplete(cause));
                    }
                    push_reason(
                        &mut reasons,
                        format!("guard `{}` is undecided: {:?}", decline.id, decline.reason),
                    );
                }
            }
            for (id, reason) in &partitions.sanitizer_operational_stops {
                if let Some(cause) = reason.execution_cause() {
                    operational_cause.get_or_insert_with(|| derivation_to_incomplete(cause));
                }
                push_reason(
                    &mut reasons,
                    format!("sanitizer `{id}` stopped operationally: {reason:?}"),
                );
            }
            for &cause in &partitions.procedure_operational_causes {
                operational_cause.get_or_insert_with(|| derivation_to_incomplete(cause));
                push_reason(
                    &mut reasons,
                    format!("conditional sanitizer selector stopped operationally: {cause:?}"),
                );
            }
            if let Some((status, cause)) = partitions.snapshot_incomplete {
                if matches!(cause, IncompleteCause::Operational(_)) {
                    snapshot_status.get_or_insert(status);
                    operational_cause.get_or_insert(cause);
                    push_reason(
                        &mut reasons,
                        format!("guard discharge snapshot incomplete: {status:?}"),
                    );
                } else if include_guard_declines && matches!(openness, Openness::Closed) {
                    has_content_decline = true;
                    snapshot_status.get_or_insert(status);
                    push_reason(
                        &mut reasons,
                        format!("guard discharge snapshot incomplete: {status:?}"),
                    );
                }
            }
        }
        if operational_cause.is_some() || has_content_decline {
            let cause = operational_cause.unwrap_or(IncompleteCause::Content);
            let status = snapshot_status.unwrap_or(SemanticInputStatus::Unproven);
            let guard_reason = reasons.join("; ");
            match &mut openness {
                Openness::Closed => {
                    openness = Openness::Open {
                        residual: Box::default(),
                        residual_causes: Box::default(),
                        relation_cause: Some(cause),
                        cause,
                        blocked: None,
                        status,
                        reason: guard_reason.into(),
                    }
                }
                Openness::Open {
                    reason,
                    relation_cause,
                    cause: existing,
                    ..
                } => {
                    *reason = format!("{reason}; {guard_reason}").into();
                    if !matches!(existing, IncompleteCause::Operational(_)) {
                        *existing = cause;
                    }
                    if !matches!(relation_cause, Some(IncompleteCause::Operational(_))) {
                        *relation_cause = Some(cause);
                    }
                }
            }
        }
        Ok(openness)
    }

    /// The gap sweep of one procedure: whether it is open and the gaps that
    /// keep it open, computed once per compile.
    fn openness_sweep(
        &self,
        handle: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ProcedureOpenness, TaintPolicyCompileError> {
        let key = (
            handle.exact_identity(),
            self.projection_identity(handle, request)?,
        );
        let hits = Cell::new(0);
        let request = RefCell::new(request);
        let cached = read_shared(
            self.workspace.analyzer(),
            "sweeps",
            brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Unit,
            #[cfg(any(test, feature = "test-support"))]
            self.inputs.scope_owner.0,
            #[cfg(any(test, feature = "test-support"))]
            self.scope_reader,
            &self.inputs.sweeps,
            &hits,
            key,
            |f| f(request.borrow_mut().budget),
            || {
                let mut request_ref = request.borrow_mut();
                let request = &mut **request_ref;
                let sweep = brokk_bifrost_flow_lib::composition::openness_sweep(
                    &self.discovery,
                    handle,
                    &self.execution_budget,
                    request,
                )?;
                Ok(sweep)
            },
            |_| true,
        )?;
        Ok(cached.clone())
    }

    /// Announce the calls the openness decision of `procedure` will dispatch
    /// (its refinement calls) to the dispatch pool, so they are resolved in
    /// the batch of the next dispatch in the procedure's file: the search's
    /// next call there or, failing that, the first refinement call.
    fn announce_refinement_calls(
        &self,
        handle: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(), TaintPolicyCompileError> {
        let sweep = self.openness_sweep(handle, request)?;
        let memo = self.memo.dispatches.borrow();
        let mut calls =
            brokk_bifrost_flow_lib::composition::refinement_calls(handle, &sweep, |call| {
                memo.contains_key(&(self.policy.clone(), (handle.exact_identity(), call)))
            });
        // A certified call is selected only when the query frontier reaches
        // it. Prefetching it with an unrelated dispatch can spend that
        // occurrence's budget before it is relevant to the query.
        calls.retain(|call| {
            brokk_bifrost_analysis::analyzer::semantic::closed_call_transfer(
                handle.semantics().certified_call(call.id()),
                brokk_bifrost_analysis::analyzer::semantic::CallContinuationKind::Normal,
            )
            .is_none()
        });
        self.discovery.expect_calls(&calls);
        Ok(())
    }
}

/// The best proof and the best completeness of a call's own continuation
/// edges, as the ICFG engine's summary solve projects them for taint, which
/// takes resolved call-to-return edges (`process_call` in the dataflow
/// summary solver, and the call-transfer projection beneath it):
///
/// - each dispatch boundary projects a continuation edge with its own proof
///   and completeness, and so does each candidate the projection turns into
///   a boundary (every candidate of a detached call, and a deferred callee:
///   async or generator), with the candidate's proof and a partial
///   completeness;
/// - a call with a candidate body the solver enters, or one a curated model
///   replaces when no boundary remains or the model is proven complete in
///   every transfer, also has the caller's own proven and complete edge;
/// - a curated model proven complete drops the boundary edges.
///
/// A value may take any of the edges, so each axis is the best over them. A
/// dispatch with no answer projects no edge there; the fixpoint keeps the
/// value across the call anyway, so that call is neither proven nor complete.
fn continuation_quality(
    models: &CallModels,
    model: Option<&CallModel>,
    call: &CallSiteHandle,
    result: Option<&DispatchResult>,
) -> HopQuality {
    let Some(result) = result else {
        return HopQuality::UNCERTAIN;
    };
    let row = call
        .procedure()
        .semantics()
        .call_site(call.id())
        .expect("a dispatched call is a call of its procedure");
    let curated_proven = models
        .curated
        .as_ref()
        .is_some_and(CuratedCallModel::is_proven_complete);
    // A transfer's quality does not certify the call's continuation. An
    // authored closure certifies a residual arm only when covering-model
    // selection proved every other arm. An exact external arm is certified by
    // a complete, effect-free authored summary with complete call evidence.
    // Exact dispatch selects one implementation, so it needs no
    // `covers_overrides` claim (`target_needs_override_claim`, #12846); pack
    // validation refuses that claim on a receiverless target, so requiring it
    // left every exact free-function summary unproven (#12568).
    let authored_closed = model.is_some_and(|model| {
        let residual = result
            .boundaries()
            .iter()
            .any(|boundary| matches!(boundary.kind, DispatchBoundaryKind::Unresolved));
        model.completeness.is_complete()
            && model
                .authored
                .as_ref()
                .is_some_and(|closures| !closures.is_empty())
            && result.boundaries().iter().all(|boundary| {
                matches!(boundary.kind, DispatchBoundaryKind::Unresolved)
                    || boundary.proof == ProofStatus::Proven
            })
            && (residual
                || (models.resolved_external
                    && brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::scoped_call_dispatch_gap(call.procedure().semantics(), row).is_none()
                    && [row.evidence, row.target_evidence].iter().all(|evidence| {
                        let evidence = call
                            .procedure()
                            .semantics()
                            .evidence_row(*evidence)
                            .expect("a call names live evidence");
                        evidence.proof == ProofStatus::Proven
                            && evidence.completeness == EvidenceCompleteness::Complete
                    })
                    && result.boundaries().iter().all(|boundary| {
                        models
                            .summary_for_boundary(call, &boundary.kind)
                            .is_some_and(|(summary, _)| summary.effects().is_empty())
                    })))
    });
    let replaced = models.curated.is_some() || authored_closed;
    let proven_model = curated_proven || authored_closed;
    let mut boundaries = result
        .boundaries()
        .iter()
        .map(|boundary| {
            HopQuality::new(
                boundary.proof == ProofStatus::Proven,
                boundary.completeness == EvidenceCompleteness::Complete,
            )
        })
        .collect::<Vec<_>>();
    let mut entered = false;
    for candidate in result.candidates() {
        let deferred = row.invocation_mode == CallInvocationMode::Detached
            || candidate
                .target()
                .semantics()
                .properties()
                .invocation
                .is_deferred();
        if deferred {
            boundaries.push(HopQuality::new(
                *candidate.proof() == ProofStatus::Proven,
                false,
            ));
        } else {
            entered = true;
        }
    }
    let mut best = HopQuality::UNCERTAIN;
    if entered || (replaced && (boundaries.is_empty() || proven_model)) {
        best = HopQuality::CERTAIN;
    }
    if !proven_model {
        for boundary in boundaries {
            best = best.join(boundary);
        }
    }
    best
}

// Only a call-replacing model can use the exclusive-constructor receipt.
fn attach_absent_variants(
    model: &mut CallModel,
    result: Option<&DispatchResult>,
    absent_variants: &[PartialFlowPort],
) {
    if !model.retains_dispatch
        && result.is_some_and(|dispatch| {
            !dispatch.coverage().is_truncated()
                && dispatch.candidates().is_empty()
                && dispatch
                    .boundaries()
                    .iter()
                    .all(|boundary| match &boundary.kind {
                        DispatchBoundaryKind::External(None) | DispatchBoundaryKind::Unresolved => {
                            true
                        }
                        DispatchBoundaryKind::External(Some(_))
                        | DispatchBoundaryKind::Unmaterialized(_)
                        | DispatchBoundaryKind::Deferred { .. }
                        | DispatchBoundaryKind::HierarchyUnenumerated
                        | DispatchBoundaryKind::Truncated => false,
                    })
        })
    {
        model.absent_returned_variants = absent_variants.into();
    }
    assert!(!model.retains_dispatch || model.absent_returned_variants.is_empty());
}

/// The selected model for a call, if any.
///
/// A curated model of the call replaces the call outright, as the ICFG
/// engine's `call_replaced_by_model` does. One selected partial summary yields
/// a retains-dispatch model: its declared transfers join the original dispatch,
/// candidate bodies and residual, and its completeness stays partial. Two
/// partial boundaries yield no model. A complete bound summary replaces only a
/// candidate-free call when it closes every open boundary with proven coverage.
fn covering_model(
    models: &CallModels,
    call: &CallSiteHandle,
    result: Option<&DispatchResult>,
    universe: &TaintUniverse,
    absent_variants: &[PartialFlowPort],
) -> Option<CallModel> {
    if let Some(curated) = &models.curated {
        // Only a curated model replacing the call may use the constructor's
        // absence proof; retained dispatch could include another return shape.
        let mut model = models.with_receiver_storage(call_model(
            call,
            curated.transfers(),
            curated.effects(),
            SummaryCallBinding::default(),
            curated.is_proven_complete(),
            None,
            universe,
        ));
        attach_absent_variants(&mut model, result, absent_variants);
        return Some(model);
    }
    let result = result?;
    // A partial summary states usable positive edges, but cannot cover the
    // boundary. Keep the original candidates, dispatch and unmodeled residual.
    let mut partial = None;
    for boundary in result.boundaries() {
        if let Some((summary, mapping)) = models.summary_for_boundary(call, &boundary.kind)
            && (!summary.completeness().is_complete() || mapping.is_possible_runtime_target())
            && partial
                .replace((summary, mapping, boundary.kind.clone()))
                .is_some()
        {
            return None;
        }
    }
    if let Some((summary, mapping, target)) = partial {
        let mut model = models.with_receiver_storage(call_model(
            call,
            summary.transfers(),
            summary.effects(),
            mapping,
            !mapping.is_possible_runtime_target()
                && summary
                    .transfers()
                    .iter()
                    .all(|transfer| transfer.evidence().is_proven()),
            Some(Box::default()),
            universe,
        ));
        model.completeness =
            Completeness::content("the selected procedure summary has unknown effects");
        model.retains_dispatch = true;
        model.summary = Some(summary.key().clone());
        model.summary_target = Some(target);
        return Some(model);
    }
    // Complete summaries are replacement models only for a candidate-free
    // call. A body candidate still owns its original dispatch path.
    if !result.candidates().is_empty() {
        return None;
    }
    let kinds = result
        .boundaries()
        .iter()
        .map(|boundary| &boundary.kind)
        .collect::<Vec<_>>();
    let has_residual = kinds
        .iter()
        .any(|kind| matches!(kind, DispatchBoundaryKind::Unresolved));
    let closures = if has_residual {
        authored_call_closures(
            call,
            &kinds,
            models.summaries.as_ref()?,
            models.resolved_external,
        )
    } else {
        Vec::new()
    };
    // One authored closure can discharge both the named external arm and its
    // residual implementation-family arm; the shared helper deduplicates it.
    if has_residual && closures.is_empty() {
        return None;
    }
    let mut covering = None;
    for boundary in result.boundaries() {
        if has_residual && matches!(boundary.kind, DispatchBoundaryKind::Unresolved) {
            // An authored summary of the sibling external member closes this
            // otherwise open implementation-family arm only when every arm
            // passed the shared closure guards above.
            continue;
        }
        if boundary.proof != ProofStatus::Proven {
            return None;
        }
        // The summary is looked up for every proven boundary, complete or
        // not: the resolver can close a boundary from the very summary that
        // carries the transfers.
        match models.summary_for_boundary(call, &boundary.kind) {
            Some((summary, mapping)) => {
                if covering.replace((summary, mapping)).is_some() {
                    return None;
                }
            }
            // A complete boundary no summary names closes only as a resolved
            // constructor, the same rule the ICFG engine applies.
            None if boundary.completeness == EvidenceCompleteness::Complete
                && models.resolved_external
                && closes_as_resolved_constructor(&boundary.kind) => {}
            None => return None,
        }
    }
    let (summary, mapping) = covering?;
    debug_assert!(summary.completeness().is_complete());
    // An authored summary is a claim, not a derived body (#1916); the
    // closures it gives the call's boundaries are what a finding through it
    // and a run resting on it name.
    let authored = matches!(
        summary.key().identity().origin(),
        SummaryOrigin::External(_)
    )
    .then(|| {
        let summaries = models
            .summaries
            .as_ref()
            .expect("a covering summary is one of the call's bound summaries");
        if has_residual {
            closures.into_boxed_slice()
        } else {
            authored_call_closures(call, &kinds, summaries, models.resolved_external)
                .into_boxed_slice()
        }
    });
    let mut model = models.with_receiver_storage(call_model(
        call,
        summary.transfers(),
        summary.effects(),
        mapping,
        true,
        authored,
        universe,
    ));
    model.summary = Some(summary.key().clone());
    if has_residual {
        // The override closure proves the member behavior, not which
        // implementation's receiver or argument storage the write reaches.
        // Keep the transfer for path discovery, then withhold only paths
        // whose accepted label actually depends on that output.
        for transfer in &mut model.transfers {
            transfer.unresolved_output_storage = matches!(
                transfer.output,
                PartialFlowPort::CallReceiver { .. } | PartialFlowPort::CallArgument { .. }
            );
        }
    }
    Some(model)
}

/// The models of one call (`PolicyCompositionProvider::call_models`).
struct CallModels {
    /// The curated model that replaces the call: its bound external models
    /// merged with a format-result identity, or a Rust std builtin.
    curated: Option<CuratedCallModel>,
    /// The authored summaries of the external targets the call's dispatch
    /// boundaries name.
    summaries: Option<ExternalSemanticSummarySet>,
    /// Whether dispatch proves one exhaustive external target, independently
    /// of an authored override-coverage claim or the language of the receiver.
    resolved_external: bool,
    receiver_storage_available: bool,
}

impl CallModels {
    fn with_receiver_storage(&self, mut model: CallModel) -> CallModel {
        let is_receiver = |port: &PartialFlowPort| {
            matches!(port, PartialFlowPort::CallReceiver { .. })
                || (model.endpoint_projections
                    && matches!(port, PartialFlowPort::Heap { root, .. }
                    if matches!(root.as_ref(), PartialFlowPort::CallReceiver { .. })))
        };
        if !self.receiver_storage_available
            && model
                .transfers
                .iter()
                .any(|transfer| is_receiver(&transfer.actual) || is_receiver(&transfer.output))
        {
            model.completeness = content_incomplete("the member receiver storage is not proven")
                .preserving_operational_cause(&model.completeness);
            model.transfers.retain(|transfer| {
                !is_receiver(&transfer.actual) && !is_receiver(&transfer.output)
            });
        }
        model
    }

    /// The authored summary that closes one of the call's dispatch
    /// boundaries, with its actual-to-formal mapping.
    fn summary_for_boundary(
        &self,
        call: &CallSiteHandle,
        boundary: &brokk_bifrost_analysis::analyzer::semantic::DispatchBoundaryKind,
    ) -> Option<(&SemanticProcedureSummary, SummaryCallBinding<'_>)> {
        let target = boundary.target_locator()?;
        self.summaries
            .as_ref()?
            .summary_for_call_boundary(call, boundary)
            .map(|(summary, shape)| (summary, SummaryCallBinding::new(target, shape)))
    }
}

/// The composition port of the call actual that binds one summary formal.
fn parameter_flow_port(
    call: &CallSiteHandle,
    row: &SemanticCallSite,
    actual_to_formal: SummaryCallBinding<'_>,
    formal: u32,
) -> Option<PartialFlowPort> {
    match actual_to_formal.parameter_actual(call, formal)? {
        SummaryCallActual::Receiver => row
            .receiver
            .is_some()
            .then_some(PartialFlowPort::CallReceiver { call: call.id() }),
        SummaryCallActual::Argument(index) => {
            (index < row.arguments.len()).then(|| PartialFlowPort::CallArgument {
                call: call.id(),
                ordinal: u32::try_from(index).expect("a call's argument count fits u32"),
            })
        }
    }
}

/// A model from one summary's transfers and effects, read at one call. A
/// transfer whose input or output the call does not bind is incomplete.
fn call_model(
    call: &CallSiteHandle,
    transfers: &[SummaryTransfer],
    effects: &[SummaryEffect],
    actual_to_formal: SummaryCallBinding<'_>,
    proven: bool,
    authored: Option<Box<[AuthoredArmClosure]>>,
    universe: &TaintUniverse,
) -> CallModel {
    let row = call.procedure().semantics().call_site(call.id());
    let mut model_transfers = Vec::new();
    let mut completeness = Completeness::Complete;
    for transfer in transfers {
        let exit = transfer.exit();
        let actual = match (row, transfer.input().root()) {
            (Some(row), SummaryPort::Receiver) => actual_to_formal
                .receiver_value(call)
                .or(row.receiver)
                .and_then(|receiver| {
                    if row.receiver == Some(receiver) {
                        Some(PartialFlowPort::CallReceiver { call: call.id() })
                    } else {
                        row.arguments
                            .iter()
                            .position(|argument| argument.value == receiver)
                            .map(|index| PartialFlowPort::CallArgument {
                                call: call.id(),
                                ordinal: u32::try_from(index).expect("argument index fits u32"),
                            })
                    }
                }),
            (Some(row), SummaryPort::Parameter(formal)) => {
                parameter_flow_port(call, row, actual_to_formal, *formal)
            }
            _ => None,
        };
        let input_carried = matches!(
            transfer.input().root(),
            SummaryPort::Receiver | SummaryPort::Parameter(_)
        );
        if exit.kind() != SummaryExitKind::Normal || !input_carried {
            completeness =
                content_incomplete("the model writes a port the composition does not carry");
            continue;
        }
        let output_port = if actual_to_formal.is_receiver_adjustment()
            && matches!(exit.port(), SummaryPort::NormalReturn)
        {
            &SummaryPort::Receiver
        } else {
            exit.port().root()
        };
        let output = match (row, output_port) {
            (Some(row), SummaryPort::NormalReturn) if row.result.is_some() => {
                Some(PartialFlowPort::CallResult {
                    call: call.id(),
                    ordinal: None,
                })
            }
            (Some(row), SummaryPort::IndexedNormalReturn(ordinal))
                if row.normal_result(*ordinal as usize).is_some() =>
            {
                Some(PartialFlowPort::CallResult {
                    call: call.id(),
                    ordinal: Some(*ordinal),
                })
            }
            (Some(row), SummaryPort::Receiver) => actual_to_formal
                .receiver_value(call)
                .or(row.receiver)
                .and_then(|receiver| {
                    if row.receiver == Some(receiver) {
                        Some(PartialFlowPort::CallReceiver { call: call.id() })
                    } else {
                        row.arguments
                            .iter()
                            .position(|argument| argument.value == receiver)
                            .map(|index| PartialFlowPort::CallArgument {
                                call: call.id(),
                                ordinal: u32::try_from(index).expect("argument index fits u32"),
                            })
                    }
                }),
            (Some(row), SummaryPort::Parameter(formal)) => {
                parameter_flow_port(call, row, actual_to_formal, *formal)
            }
            _ => None,
        };
        let output = output.and_then(|root| {
            brokk_bifrost_flow_lib::semantic_summary::project_summary_endpoint(
                call.procedure().semantics().locator(),
                root,
                exit.port().projection(),
            )
        });
        let actual = actual.and_then(|root| {
            brokk_bifrost_flow_lib::semantic_summary::project_summary_endpoint(
                call.procedure().semantics().locator(),
                root,
                transfer.input().projection(),
            )
        });
        let Some(output) = output else {
            completeness = content_incomplete("the model writes an output the call does not bind");
            continue;
        };
        let Some(actual) = actual else {
            completeness = content_incomplete("the model reads an input the call does not bind");
            continue;
        };
        let mut removed = BTreeSet::new();
        for effect in effects {
            if !actual_to_formal.admits_taint_effect(effect) {
                continue;
            }
            if let SummaryEffectKey::Sanitize {
                input,
                output,
                removed: labels,
            } = effect.key()
                && input == transfer.input()
                && output == exit.port()
            {
                removed.extend(labels.iter().cloned());
            }
        }
        model_transfers.push(ModelTransfer {
            actual,
            output,
            function: taint_model_kill(universe, &removed.into_iter().collect::<Vec<_>>()),
            proven: actual_to_formal.transfer_is_proven(transfer.evidence().is_proven()),
            unresolved_output_storage: false,
            preserves_member_contents: transfer.preserves_member_contents(),
        });
    }
    CallModel {
        absent_returned_variants: Box::default(),
        endpoint_projections: transfers.iter().any(|transfer| {
            transfer.input().projection().is_some() || transfer.exit().port().projection().is_some()
        }),
        summary: None,
        summary_target: None,
        transfers: model_transfers,
        writeback: Box::default(),
        receiver_reads: Box::default(),
        proven,
        completeness,
        authored,
        retains_dispatch: false,
    }
}

fn content_incomplete(reason: impl Into<Box<str>>) -> Completeness {
    Completeness::content(reason)
}

fn cached_partitions_valid_for_provided_snapshot(
    cached: &ConditionalPartitions,
    handle: &ProcedureHandle,
    provided: &SemanticOutcome<brokk_bifrost_analysis::analyzer::semantic::ValueFlowSnapshot>,
) -> bool {
    let status = SemanticInputStatus::from_outcome(provided);
    let provided_incomplete = brokk_bifrost_flow_lib::composition::snapshot_incomplete_cause(
        handle,
        status,
        provided.available_value(),
    )
    .map(|cause| (status, cause));
    if matches!(
        provided_incomplete,
        Some((
            _,
            brokk_bifrost_flow_lib::taint::compose::IncompleteCause::Operational(_)
        ))
    ) {
        return false;
    }
    if cached.snapshot_incomplete != provided_incomplete {
        return false;
    }
    let mut provided_discharged: Vec<_> =
        crate::taint_policy::guard_barriers::admit_complete_snapshot_value_gap_discharges(
            handle,
            provided.available_value(),
            status,
        )
        .discharged
        .into_iter()
        .collect();
    provided_discharged.sort();
    cached.discharged_value_gaps.as_ref() == provided_discharged.as_slice()
}

#[cfg(test)]
#[path = "taint_compose_provider/override_claim_tests.rs"]
mod override_claim_tests;

#[cfg(test)]
mod partition_memo_tests {
    use super::*;

    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::guard_bindings::GuardBindingReason;
    use brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause;
    use brokk_bifrost_flow_lib::taint::compose::{BudgetLane, IncompleteCause, OperationalCause};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21453: policy projections reran a stored producer budget stop"
    )]
    fn stored_producer_exceeded_budget_short_circuits_all_policy_query_paths_with_zero_visits() {
        use crate::inline_project::InlineTestProject;
        use crate::registry::test_registry_for_workspace;
        use crate::taint_policy::TaintPolicyCompiler;
        use brokk_bifrost_analysis::analyzer::AnalyzerConfig;
        use brokk_bifrost_analysis::analyzer::semantic::partial_flow::file_local_procedure_relations;
        use brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::with_fixpoint_test_metrics;
        use brokk_bifrost_analysis::analyzer::semantic::{CancellationToken, SemanticBudget};
        use brokk_bifrost_flow_lib::taint::compose::CompositionProvider;
        use brokk_bifrost_flow_lib::taint::{SourceClassId, TaintAnalysisPlan, TaintUniverse};
        use brokk_bifrost_flow_lib::value_flow::ValueFlowPlan;
        use brokk_bifrost_policy_api::PolicySourceIdentity;
        use brokk_bifrost_rql::CodeQueryExecutionLimits;

        let source = concat!(
            "fn source() -> i32 { 1 }\n",
            "fn is_safe(_x: i32) -> bool { true }\n",
            "fn sink(_x: i32) {}\n",
            "pub fn callee(_x: i32) -> i32 { let x: i32 = source(); if x == 0 { sink(x); } x }\n",
            "pub fn mixed(_x: i32) -> i32 { let x: i32 = source(); if x == 0 { sink(x); } x }\n",
            "pub fn caller() -> i32 { let v = source(); let r = callee(v); sink(r); r }\n",
        );
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname=\"stored-exceeded-policy\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let file = project.file("src/lib.rs");
        let cancellation = CancellationToken::default();

        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let _scope =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut SemanticBudget::default(), &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let find_proc = |name: &str| {
            artifact
                .procedures()
                .iter()
                .find(|p| {
                    p.locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|s| s.name())
                        == Some(name)
                })
                .and_then(|p| artifact.procedure_handle(p.id()))
                .unwrap()
        };
        let callee = find_proc("callee");
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        brokk_bifrost_analysis::analyzer::store::semantic_ir::mark_procedure_exceeded_partial_flow_for_test(store, u32::try_from(callee.id().index()).unwrap(), true).unwrap();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut SemanticBudget::default(), &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let callee = artifact.procedure_handle(callee.id()).unwrap();
        assert!(
            artifact
                .base_exceeded_partial_flow_procedure(u32::try_from(callee.id().index()).unwrap())
        );
        let callee_key = callee.durable_key();

        // Guard-barrier policy exercises PolicyProvedOnly AND conditional partitions.
        let guard_policy_text = r#"(policy :schema-version 1 :id "test.stored-exceeded-guard" :name "stored exceeded guard" :message "observed" :severity warning
          :analysis (analysis :type taint :mode may :call-modeling (call-modeling :unmodeled optimistic)
            :guard-barriers [(guard-barrier :id checked :predicate (comparison-guard :relation equality :operand either) :clean-when true :removes [untrusted])]
            :sources (endpoint-set :entries [(source :id input :display-name "input" :categories [input.test] :selector (rql :schema-version 1 (language rust (call :callee (name "source")))) :bind return-value :labels [untrusted other])])
            :sinks (endpoint-set :entries [(sink :id output :display-name "output" :categories [data.test] :selector (rql :schema-version 1 (language rust (call :callee (name "sink")))) :dangerous-operand (argument :index 0) :accepts [untrusted other])])))"#;
        let mut registry = test_registry_for_workspace(project.root());
        let policy = registry
            .register_policy_bytes(
                PolicySourceIdentity::new("test:stored-exceeded-guard.rqlp"),
                guard_policy_text.as_bytes(),
            )
            .unwrap();
        let spec = policy.resolved_taint().unwrap();
        let state = brokk_bifrost_flow::FlowWorkspaceState::default();
        let universe = TaintUniverse::new(vec![
            SourceClassId::new("untrusted").unwrap(),
            SourceClassId::new("other").unwrap(),
        ])
        .unwrap();
        let value_flow = ValueFlowPlan::try_new(
            callee.clone(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
        .with_guard_projection_mode(GuardProjectionMode::PolicyProvedOnly);
        let plan = TaintAnalysisPlan::new(
            value_flow,
            universe,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        assert_eq!(
            plan.value_flow().guard_projection_mode(),
            GuardProjectionMode::PolicyProvedOnly
        );

        let make_binder = || {
            crate::taint_policy::FrontierEndpointBinder::new(
                TaintPolicyCompiler::new(
                    &workspace,
                    &state,
                    None,
                    CodeQueryExecutionLimits::default(),
                    64,
                    &cancellation,
                ),
                policy,
                spec,
                plan.universe().clone(),
            )
        };
        let fresh_cache = DiscoveryMaterializationCache::default();
        let fresh_memo = CompositionMemo::default();
        let mut plain_registry = test_registry_for_workspace(project.root());
        let plain_text = guard_policy_text.replace(":guard-barriers [(guard-barrier :id checked :predicate (comparison-guard :relation equality :operand either) :clean-when true :removes [untrusted])]", "");
        let plain_policy = plain_registry
            .register_policy_bytes(
                PolicySourceIdentity::new("test:stored-exceeded-plain.rqlp"),
                plain_text.as_bytes(),
            )
            .unwrap();
        let plain_spec = plain_policy.resolved_taint().unwrap();
        let plain_cache = DiscoveryMaterializationCache::default();
        let plain_memo = CompositionMemo::default();
        let plain_binder = crate::taint_policy::FrontierEndpointBinder::new(
            TaintPolicyCompiler::new(
                &workspace,
                &state,
                None,
                CodeQueryExecutionLimits::default(),
                64,
                &cancellation,
            ),
            plain_policy,
            plain_spec,
            plan.universe().clone(),
        );
        let plain_provider = PolicyCompositionProvider::new(
            &workspace,
            SemanticExecutionBudget::new(usize::MAX),
            &plain_cache,
            &plan,
            &[],
            64,
            plain_binder,
            &plain_memo,
        );
        let cache = DiscoveryMaterializationCache::default();
        let memo = CompositionMemo::default();
        let mut provider = PolicyCompositionProvider::new(
            &workspace,
            SemanticExecutionBudget::new(usize::MAX),
            &cache,
            &plan,
            &[],
            64,
            make_binder(),
            &memo,
        );
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);

        // Path class 5 (PolicyProvedOnly): `checked_partial_flow_product`.
        let (proved_product, proved_metrics) = with_fixpoint_test_metrics(|| {
            provider
                .checked_partial_flow_product(&callee_key, None, &mut request)
                .ok()
                .expect("PolicyProvedOnly product")
        });
        assert_eq!(proved_product.0.outcome, PartialFlowOutcome::ExceededBudget);
        assert_eq!(proved_metrics.fact_visits, 0);

        // Killed guard partitions may complete even when the unfiltered producer stopped.
        let (partitions, part_metrics) = with_fixpoint_test_metrics(|| {
            provider
                .checked_projected_partial_flows(&callee_key, None, &mut request)
                .ok()
                .expect("conditional partitions")
        });
        assert!(
            partitions
                .iter()
                .any(|entry| entry.1.outcome == PartialFlowOutcome::ExceededBudget)
        );
        assert!(
            partitions
                .iter()
                .any(|entry| entry.1.outcome == PartialFlowOutcome::Complete)
        );
        assert!(part_metrics.fact_visits > 0);

        // A fresh barrier-chop provider must not depend on a primed baseline memo.
        let fresh_provider = PolicyCompositionProvider::new(
            &workspace,
            SemanticExecutionBudget::new(usize::MAX),
            &fresh_cache,
            &plan,
            &[],
            64,
            make_binder(),
            &fresh_memo,
        );
        assert!(fresh_provider.inputs.partial_flows.borrow().is_empty());
        fresh_provider
            .barrier_chop
            .borrow_mut()
            .insert(callee_key.clone());
        let (chop_product, chop_metrics) = with_fixpoint_test_metrics(|| {
            fresh_provider
                .checked_partial_flow_product(&callee_key, None, &mut request)
                .ok()
                .expect("fresh barrier-chop product")
        });
        assert_eq!(chop_product.0.outcome, PartialFlowOutcome::ExceededBudget);
        assert_eq!(chop_metrics.fact_visits, 0);

        // Path class 8 (interior fixpoint): `PolicyMaskedInterior::run_interior_fixpoint`.
        let callee_snapshot =
            file_local_procedure_relations(&callee, &OracleCallContext::empty(), &mut request)
                .unwrap()
                .available_value()
                .cloned()
                .unwrap();
        let masked_interior = PolicyMaskedInterior {
            provider: &provider,
            masks: CallProjectionMasks::default(),
        };
        let execution = SemanticExecutionBudget::new(usize::MAX);
        {
            let client = &masked_interior;
            let (interior, metrics) = with_fixpoint_test_metrics(|| {
                brokk_bifrost_flow_lib::composition::interior_from_snapshot(
                    client,
                    callee.clone(),
                    &callee_snapshot,
                    PartialFlowOrigin::FileLocal,
                    &[],
                    &[],
                    false,
                    &[],
                    &execution,
                    &mut request,
                )
                .unwrap()
            });
            assert!(matches!(
                interior.completeness,
                Completeness::Incomplete {
                    cause: brokk_bifrost_flow_lib::taint::compose::IncompleteCause::Operational(
                        brokk_bifrost_flow_lib::taint::compose::OperationalCause::Budget(_)
                    ),
                    ..
                }
            ));
            assert_eq!(metrics.fact_visits, 0);
        }
        let (interior, metrics) = with_fixpoint_test_metrics(|| {
            brokk_bifrost_flow_lib::composition::interior_from_snapshot(
                &provider,
                callee.clone(),
                &callee_snapshot,
                PartialFlowOrigin::FileLocal,
                &[],
                &[],
                false,
                &[],
                &execution,
                &mut request,
            )
            .unwrap()
        });
        assert!(matches!(
            interior.completeness,
            Completeness::Incomplete {
                cause: brokk_bifrost_flow_lib::taint::compose::IncompleteCause::Operational(
                    brokk_bifrost_flow_lib::taint::compose::OperationalCause::Budget(_)
                ),
                ..
            }
        ));
        assert_eq!(metrics.fact_visits, 0);

        let (_, workspace_metrics) = with_fixpoint_test_metrics(|| {
            brokk_bifrost_flow_lib::composition::interior_from_snapshot(
                &provider,
                callee.clone(),
                &callee_snapshot,
                PartialFlowOrigin::Workspace,
                &[],
                &[],
                false,
                &[],
                &execution,
                &mut request,
            )
            .unwrap()
        });
        assert!(workspace_metrics.fact_visits > 0);
        let kills =
            brokk_bifrost_analysis::analyzer::semantic::partial_flow::rules::guard_edge_kills(
                &callee,
            );
        assert!(!kills.is_empty(), "fixture must provide a real guard edge");
        let (_, kills_metrics) = with_fixpoint_test_metrics(|| {
            brokk_bifrost_flow_lib::composition::interior_from_snapshot(
                &provider,
                callee.clone(),
                &callee_snapshot,
                PartialFlowOrigin::FileLocal,
                &[],
                &[],
                false,
                &kills,
                &execution,
                &mut request,
            )
            .unwrap()
        });
        assert!(kills_metrics.fact_visits > 0);

        let ordinary_calls: HashSet<CallSiteId> = callee
            .semantics()
            .call_sites()
            .iter()
            .map(|c| c.id)
            .collect();
        assert!(!ordinary_calls.is_empty());
        let masked_interior = PolicyMaskedInterior {
            provider: &provider,
            masks: CallProjectionMasks {
                ordinary: Some(&ordinary_calls),
            },
        };
        let (_, masked_metrics) = with_fixpoint_test_metrics(|| {
            brokk_bifrost_flow_lib::composition::interior_from_snapshot(
                &masked_interior,
                callee.clone(),
                &callee_snapshot,
                PartialFlowOrigin::FileLocal,
                &[],
                &[],
                false,
                &[],
                &execution,
                &mut request,
            )
            .unwrap()
        });
        assert!(masked_metrics.fact_visits > 0);

        let (local, local_metrics) = with_fixpoint_test_metrics(|| {
            provider
                .projected_partial_flows_for_calls(
                    &callee_key,
                    CallProjectionMasks::default(),
                    &mut request,
                )
                .unwrap()
        });
        assert_eq!(
            local.baseline.as_ref().unwrap().outcome,
            PartialFlowOutcome::ExceededBudget
        );
        assert!(
            local
                .partitions
                .iter()
                .any(|entry| entry.1.outcome == PartialFlowOutcome::Complete)
        );
        assert!(local_metrics.fact_visits > 0);
        let (plain, plain_metrics) = with_fixpoint_test_metrics(|| {
            plain_provider
                .projected_partial_flows_for_calls(
                    &callee_key,
                    CallProjectionMasks::default(),
                    &mut request,
                )
                .unwrap()
        });
        assert_eq!(
            plain.baseline.as_ref().unwrap().outcome,
            PartialFlowOutcome::ExceededBudget
        );
        assert_eq!(plain_metrics.fact_visits, 0);
        let (masked, masked_metrics) = with_fixpoint_test_metrics(|| {
            provider
                .projected_partial_flows_for_calls(
                    &callee_key,
                    CallProjectionMasks {
                        ordinary: Some(&ordinary_calls),
                    },
                    &mut request,
                )
                .unwrap()
        });
        assert_eq!(
            masked.baseline.as_ref().unwrap().outcome,
            PartialFlowOutcome::Complete
        );
        assert!(masked_metrics.fact_visits > 0);

        provider
            .inputs
            .barriers
            .push(("test-bool".into(), ValueTypePredicate::IntrinsicBool));
        provider
            .barrier_chop
            .borrow_mut()
            .insert(callee_key.clone());
        let (barrier_product, barrier_metrics) = with_fixpoint_test_metrics(|| {
            provider
                .checked_partial_flow_product(&callee_key, None, &mut request)
                .ok()
                .expect("filtered barrier product")
        });
        assert!(barrier_metrics.fact_visits > 0);
        assert!(
            !barrier_product.0.flows.is_empty(),
            "filtered solve must retain at least one flow"
        );
        let filtered_interior = PolicyMaskedInterior {
            provider: &provider,
            masks: CallProjectionMasks::default(),
        };
        let (_, barrier_interior_metrics) = with_fixpoint_test_metrics(|| {
            brokk_bifrost_flow_lib::composition::interior_from_snapshot(
                &filtered_interior,
                callee.clone(),
                &callee_snapshot,
                PartialFlowOrigin::FileLocal,
                &[],
                &[],
                false,
                &[],
                &execution,
                &mut request,
            )
            .unwrap()
        });
        assert!(barrier_interior_metrics.fact_visits > 0);
    }

    #[test]
    fn curated_retained_dispatch_drops_absence_witness() {
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::AnalyzerConfig;
        use brokk_bifrost_analysis::analyzer::semantic::{
            CancellationToken, OracleLimits, SemanticBudget,
        };
        use brokk_bifrost_flow_api::dataflow::summary_key::{
            ExternalSummaryContentHash, ExternalSummaryModelId,
        };
        use brokk_bifrost_flow_lib::taint::SourceClassId;

        let project = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", "fn caller() { missing(); }")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let artifact = workspace
            .materialize_program_semantics(&project.file("src/lib.rs"), &mut request)
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let caller = artifact
            .procedure_handle(artifact.procedures()[0].id())
            .unwrap();
        let call = caller
            .call_site_handle(caller.semantics().call_sites()[0].id)
            .unwrap();
        let models = CallModels {
            curated: Some(
                CuratedCallModel::try_new(
                    ExternalSummaryModelId::new("test.curated").unwrap(),
                    ExternalSummaryContentHash::hash_bytes(b"test"),
                    Vec::new(),
                )
                .unwrap(),
            ),
            summaries: None,
            resolved_external: false,
            receiver_storage_available: true,
        };
        let universe = TaintUniverse::new(vec![SourceClassId::new("input").unwrap()]).unwrap();
        let absent = vec![PartialFlowPort::CallResult {
            call: call.id(),
            ordinal: None,
        }];
        let result = |kind, coverage| {
            let mut boundaries = vec![DispatchBoundary {
                kind,
                from_import_boundary: false,
                external_callee_identity: None,
                exact_external_target: None,
                unmaterialized_external_target: None,
                executed_external_target: None,
                proof: ProofStatus::Proven,
                completeness: EvidenceCompleteness::Partial("test".into()),
                partial_cause: None,
                provenance: Box::default(),
            }];
            brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::attach_dispatch_provenance(
                &call, &mut [], &mut boundaries, None, None, OracleLimits::default(),
            ).unwrap();
            DispatchResult::new(&call, vec![], boundaries, coverage, OracleLimits::default())
                .unwrap()
        };
        let open = result(
            DispatchBoundaryKind::External(None),
            CandidateCoverage::Open,
        );
        let admitted = covering_model(&models, &call, Some(&open), &universe, &absent).unwrap();
        assert_eq!(&*admitted.absent_returned_variants, absent.as_slice());
        let mut retained = covering_model(&models, &call, Some(&open), &universe, &[]).unwrap();
        retained.retains_dispatch = true;
        attach_absent_variants(&mut retained, Some(&open), &absent);
        assert!(retained.absent_returned_variants.is_empty());
        for conflict in [
            result(
                DispatchBoundaryKind::External(None),
                CandidateCoverage::Truncated,
            ),
            result(
                DispatchBoundaryKind::External(Some(caller.semantics().locator().clone())),
                CandidateCoverage::Open,
            ),
        ] {
            let rejected =
                covering_model(&models, &call, Some(&conflict), &universe, &absent).unwrap();
            assert!(rejected.absent_returned_variants.is_empty());
        }
    }

    #[test]
    #[should_panic(expected = "memo scope does not match")]
    fn unit_label_rejects_run_owned_container() {
        use brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope;
        let memo = CompositionMemo::default();
        assert_scope_owner(
            MemoRetentionScope::Unit,
            memo.scope_owner.0,
            ScopeReader {
                unit: ScopeOwner::Unit(next_scope_id()),
                run: memo.scope_owner.0,
            },
        );
    }

    #[test]
    fn shared_entry_rebuilds_budget_refusal_but_keeps_run_constant_cause() {
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::AnalyzerConfig;
        use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        let project = InlineTestProject::with_language(Language::Rust)
            .file("main.rs", "fn main() {}")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        for (cause, expected_builds) in [
            (ExecutionCause::BudgetRefusal, 2),
            (ExecutionCause::ConfiguredCap, 1),
        ] {
            let entries = RefCell::new(HashMap::new());
            let hits = Cell::new(0);
            let budget =
                RefCell::new(brokk_bifrost_analysis::analyzer::semantic::SemanticBudget::default());
            let builds = Cell::new(0);
            for _ in 0..2 {
                let result = read_shared_entry(
                    workspace.analyzer(),
                    "test",
                    brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Run,
                    #[cfg(any(test, feature = "test-support"))]
                    ScopeOwner::Run(1),
                    #[cfg(any(test, feature = "test-support"))]
                    ScopeReader {
                        unit: ScopeOwner::Unit(2),
                        run: ScopeOwner::Run(1),
                    },
                    &entries,
                    &hits,
                    0,
                    |f| f(&mut budget.borrow_mut()),
                    || {
                        builds.set(builds.get() + 1);
                        workspace
                            .analyzer()
                            .join_reuse_verdict(ReuseVerdict::ExecutionDependent(cause));
                        Ok::<_, ()>(17)
                    },
                    |_| true,
                )
                .unwrap();
                assert_eq!(*result, 17);
            }
            assert_eq!(builds.get(), expected_builds);
        }
    }

    #[test]
    fn conditional_partitions_operational_stop_distinguishes_content_from_operational() {
        let mut parts = ConditionalPartitions::default();
        assert!(!parts.has_operational_stop());

        // Structurally incomplete (Content) snapshot is NOT an operational stop.
        parts.snapshot_incomplete = Some((SemanticInputStatus::Unproven, IncompleteCause::Content));
        assert!(!parts.has_operational_stop());

        // Budget-limited or cancelled snapshot IS an operational stop.
        parts.snapshot_incomplete = Some((
            SemanticInputStatus::Complete,
            IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Semantic)),
        ));
        assert!(parts.has_operational_stop());

        parts.snapshot_incomplete = None;
        parts
            .procedure_operational_causes
            .push(DerivationExecutionCause::Provider);
        assert!(parts.has_operational_stop());

        parts.procedure_operational_causes.clear();
        parts
            .sanitizer_operational_stops
            .push(("san".into(), GuardBindingReason::Cancelled));
        assert!(parts.has_operational_stop());
    }

    #[test]
    fn has_same_nonkill_inputs_compares_conditional_operational_stops() {
        let left = ProviderInputBacking::default();
        let right = ProviderInputBacking::default();
        assert!(left.has_same_nonkill_inputs(&right));

        left.conditional_operational_stops
            .borrow_mut()
            .insert(DerivationExecutionCause::Budget);
        assert!(!left.has_same_nonkill_inputs(&right));

        right
            .conditional_operational_stops
            .borrow_mut()
            .insert(DerivationExecutionCause::Budget);
        assert!(left.has_same_nonkill_inputs(&right));
    }

    #[test]
    fn matching_receipt_numbers_require_matching_owned_semantic_recipe() {
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::semantic::{
            CancellationToken, GapKey, SemanticBudget, SemanticGapId,
        };
        use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language};
        use brokk_bifrost_flow_lib::taint::compose::HeadReplayReceipt;

        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "src/lib.rs",
                "fn id(x: usize) -> usize { if x < 3 { x } else if x < 7 { x } else { 0 } }",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let artifact = workspace
            .materialize_program_semantics(&project.file("src/lib.rs"), &mut request)
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let handle = artifact
            .procedure_handle(artifact.procedures()[0].id())
            .unwrap();
        let owner = brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited();
        let backing = |recipe| {
            let backing = ProviderInputBacking::default();
            let pin = HeadWitnessSelection {
                identity: handle.exact_identity(),
                origin: PartialFlowOrigin::FileLocal,
                recipe: Some(Arc::new(recipe)),
                ordinary_mask: None,
                _charge: owner.try_reserve_reclaimable_optional(0).unwrap(),
            };
            let mut registration = owner
                .try_register_reclaimable_owner(|| HeadWitnessOwner::new(0))
                .unwrap();
            let owner_pin = registration.pin().unwrap();
            owner_pin.state.lock().unwrap().selections = HeadWitnessSelections {
                entries: vec![Some(Arc::new(pin))].into_boxed_slice(),
                table_charge: None,
                len: 1,
                ..HeadWitnessSelections::default()
            };
            backing.head_witness_selections.next.set(1);
            *backing.head_witness_selections.captured.borrow_mut() =
                Some(owner_pin.detach(&mut registration).unwrap());
            backing
        };
        let left = backing(ConditionalPartitions::default());
        let same = backing(ConditionalPartitions::default());
        let different = backing(ConditionalPartitions {
            discharged_value_gaps: vec![GapKey::Gap(SemanticGapId::new(0))].into_boxed_slice(),
            ..ConditionalPartitions::default()
        });
        let receipt = HeadReplayReceipt::from_index(0).unwrap();
        assert!(left.same_head_receipt(receipt, &same, receipt));
        assert!(!left.same_head_receipt(receipt, &different, receipt));
        assert!(!left.same_head_receipt(
            HeadReplayReceipt::UNAVAILABLE,
            &same,
            HeadReplayReceipt::UNAVAILABLE
        ));

        let kills =
            brokk_bifrost_analysis::analyzer::semantic::partial_flow::rules::guard_edge_kills(
                &handle,
            );
        assert!(
            kills.len() >= 2,
            "the real procedure supplies two distinct guarded edges"
        );
        let universe = TaintUniverse::new(vec![
            brokk_bifrost_flow_lib::taint::SourceClassId::new("input").unwrap(),
        ])
        .unwrap();
        let function = TaintEdgeFunction::identity(&universe);
        let guarded = |kill| ConditionalPartitions {
            groups: vec![(function.clone(), vec![kill])],
            ..ConditionalPartitions::default()
        };
        let first_guard = backing(guarded(kills[0].clone()));
        let second_guard = backing(guarded(kills[1].clone()));
        assert!(
            !first_guard.same_head_receipt(receipt, &second_guard, receipt),
            "equal label functions do not identify different guarded-edge kills"
        );
    }

    #[test]
    fn local_witness_memo_does_not_retain_failed_or_execution_dependent_reads() {
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        use brokk_bifrost_analysis::analyzer::semantic::{
            CancellationToken, SemanticBudget, SemanticWork,
        };
        use brokk_bifrost_analysis::analyzer::store::StoreError;
        use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language};

        let project = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", "fn id(x: usize) -> usize { x }")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("src/lib.rs"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let handle = artifact
            .procedure_handle(artifact.procedures()[0].id())
            .unwrap();
        let outcome = file_local_procedure_relations(
            &handle,
            &OracleCallContext::empty(),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap();
        assert!(outcome.completed_replay().is_some());
        assert!(!outcome.available_value().unwrap().is_execution_dependent());
        let oracle = workspace.semantic_oracle_provider();
        for failed_read in [true, false] {
            let memo = FileLocalWitnessMemo::new(
                workspace.retention_budget(),
                brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited(),
            );
            let query_budget = RefCell::new(SemanticBudget::default());
            let builds = Cell::new(0);
            for _ in 0..2 {
                let result = read_admitted(
                    &memo,
                    FileLocalWitnessKey(handle.exact_identity()),
                    Some(&oracle),
                    |f| f(&mut query_budget.borrow_mut()),
                    || {
                        builds.set(builds.get() + 1);
                        let (_, receipt) =
                            QueryReadReceipt::capture_deferred(workspace.analyzer(), || {
                                if failed_read {
                                    workspace.analyzer().record_query_failure(StoreError::new(
                                        "injected witness read",
                                    ));
                                } else {
                                    let limited =
                                        SemanticBudget::new(SemanticWork::uniform(1)).unwrap();
                                    assert!(
                                        limited.check_admission(SemanticWork::uniform(2)).is_err()
                                    );
                                }
                            });
                        let value = FileLocalWitnessValue {
                            outcome: outcome.clone(),
                            receipt,
                        };
                        assert!(
                            !value.receipt.reads_allow_request_replay()
                                || !value.receipt.reusable_closed_component(),
                            "the captured failure must make this receipt unsuitable for memoization"
                        );
                        assert!(!local_witness_cacheable(false, &value));
                        Ok::<_, TaintPolicyCompileError>(value)
                    },
                    |value| local_witness_cacheable(false, value),
                    || {},
                )
                .unwrap();
                drop(result);
            }
            assert_eq!(
                builds.get(),
                2,
                "an operationally dependent result must rebuild"
            );
            assert_eq!(
                memo.region.stats().entries,
                0,
                "refused results are request-only"
            );
        }
    }

    #[test]
    fn cached_partitions_revalidate_against_provided_snapshot_discharges_and_stops() {
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::semantic::{
            CancellationToken, GapKey, OracleCallContext, SemanticBudget, SemanticBudgetDimension,
            SemanticBudgetExceeded, SemanticGapId, SemanticWork, ValueFlowOracle,
            WorkspaceSemanticOracle,
        };
        use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language};

        let project = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", "fn id(x: usize) -> usize { x }")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let artifact = workspace
            .materialize_program_semantics(&project.file("src/lib.rs"), &mut request)
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let proc = artifact
            .procedure_handle(artifact.procedures()[0].id())
            .unwrap();
        let oracle = WorkspaceSemanticOracle::new(&workspace);
        let complete = oracle
            .procedure_relations(&proc, &OracleCallContext::empty(), &mut request)
            .unwrap();
        let snapshot = complete
            .available_value()
            .cloned()
            .expect("complete snapshot");

        let matching = ConditionalPartitions::default();
        assert!(cached_partitions_valid_for_provided_snapshot(
            &matching, &proc, &complete,
        ));

        // Cached entry that depended on a Values-gap discharge must NOT be
        // reused for a snapshot that does not discharge that gap.
        let with_discharge = ConditionalPartitions {
            discharged_value_gaps: vec![GapKey::Gap(SemanticGapId::new(0))].into_boxed_slice(),
            ..ConditionalPartitions::default()
        };
        assert!(!cached_partitions_valid_for_provided_snapshot(
            &with_discharge,
            &proc,
            &complete,
        ));

        // A structurally open snapshot must NOT reuse a partition cached from a
        // Complete snapshot (which has `snapshot_incomplete == None`), even
        // when both snapshots have the same discharged Values gap set.
        let structurally_open = SemanticOutcome::Unknown {
            partial: Some(snapshot.clone()),
            work: SemanticWork::default(),
        };
        assert!(!cached_partitions_valid_for_provided_snapshot(
            &matching,
            &proc,
            &structurally_open,
        ));
        let open_cached = ConditionalPartitions {
            snapshot_incomplete: Some((SemanticInputStatus::Unknown, IncompleteCause::Content)),
            ..ConditionalPartitions::default()
        };
        assert!(cached_partitions_valid_for_provided_snapshot(
            &open_cached,
            &proc,
            &structurally_open,
        ));

        // A later operationally stopped snapshot carrying a partial value must
        // NEVER reuse any cached partition entry.
        let cancelled = SemanticOutcome::Cancelled {
            partial: Some(snapshot.clone()),
            work: SemanticWork::default(),
        };
        assert!(!cached_partitions_valid_for_provided_snapshot(
            &matching, &proc, &cancelled,
        ));
        let budget_stopped = SemanticOutcome::ExceededBudget {
            partial: Some(snapshot),
            exceeded: SemanticBudgetExceeded::new(SemanticBudgetDimension::Procedures, 1, 2),
            work: SemanticWork::default(),
        };
        assert!(!cached_partitions_valid_for_provided_snapshot(
            &matching,
            &proc,
            &budget_stopped,
        ));
    }
}

#[cfg(test)]
mod run_cold_capture_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::semantic::{SemanticBudget, SemanticWork};

    #[test]
    fn run_cold_capture_reuses_per_unit_lookup() {
        struct CountedStore {
            entries: RefCell<HashMap<u8, Arc<AdmittedMemoEntry<usize>>>>,
            lookups: Cell<usize>,
        }
        impl AdmittedMemoStore<u8, usize> for CountedStore {
            type Handle = Arc<AdmittedMemoEntry<usize>>;
            fn get(&self, key: &u8) -> Option<Self::Handle> {
                self.lookups.set(self.lookups.get() + 1);
                self.entries.get(key)
            }
            fn remove(&self, key: &u8) {
                self.entries.remove(key);
            }
            fn insert(&self, key: u8, entry: AdmittedMemoEntry<usize>, keep: bool) -> Self::Handle {
                self.entries.insert(key, entry, keep)
            }
        }
        let entries = CountedStore {
            entries: RefCell::new(HashMap::new()),
            lookups: Cell::new(0),
        };
        let budget = RefCell::new(SemanticBudget::default());
        let read = |key, prefetched| {
            read_admitted_with_cold(
                &entries,
                key,
                prefetched,
                None,
                |f| f(&mut budget.borrow_mut()),
                || Ok::<_, ()>(42),
                |_| true,
                || {},
                |_| false,
                |_, _| {},
            )
            .unwrap()
        };
        let _cold = read(1, None);
        assert_eq!(entries.lookups.get(), 1, "ordinary discovery probes once");
        let prefetched_hit = entries.get(&1);
        let _hit = read(1, Some(prefetched_hit));
        assert_eq!(entries.lookups.get(), 2, "a per-unit hit reuses the probe");
        let prefetched_miss = entries.get(&2);
        let _miss = read(2, Some(prefetched_miss));
        assert_eq!(entries.lookups.get(), 3, "a per-unit miss reuses the probe");
    }

    #[test]
    fn run_cold_capture_reuses_admission_snapshot_without_registry_copy() {
        let entries = RefCell::new(HashMap::<u8, Arc<AdmittedMemoEntry<usize>>>::new());
        let budget = RefCell::new(SemanticBudget::default());
        let owner = Arc::new(());
        let census = SemanticWork {
            evidence: 1,
            ..SemanticWork::default()
        };
        budget.borrow_mut().admit(census).unwrap();
        budget.borrow_mut().track_replay_holder(&owner, census);
        let calls = Cell::new(0);
        SemanticBudget::replay_snapshot_test_counts(true);
        let entry = read_admitted_with_cold(
            &entries,
            1,
            None,
            None,
            |f| f(&mut budget.borrow_mut()),
            || Ok::<_, ()>(42usize),
            |_| true,
            || panic!("cold fill cannot hit"),
            |_| true,
            |before, _| {
                let _ = budget.borrow().capture_memo_fill(before);
                calls.set(calls.get() + 1);
            },
        )
        .unwrap();
        assert_eq!(**entry, 42);
        assert_eq!(calls.get(), 1);
        assert_eq!(
            SemanticBudget::replay_snapshot_test_counts(true),
            (1, 0),
            "the run capture must not take a second snapshot or copy the resident map"
        );
        let _hit = read_admitted_with_cold(
            &entries,
            1,
            None,
            None,
            |f| f(&mut budget.borrow_mut()),
            || -> Result<usize, ()> { panic!("warm fill") },
            |_| true,
            || {},
            |_| panic!("eligibility on a hit"),
            |_, _| panic!("callback on a hit"),
        )
        .unwrap();
        assert_eq!(calls.get(), 1);
        let failed = read_admitted_with_cold(
            &entries,
            2,
            None,
            None,
            |f| f(&mut budget.borrow_mut()),
            || Err::<usize, _>(()),
            |_| true,
            || {},
            |_| panic!("eligibility after failure"),
            |_, _| panic!("callback after failure"),
        );
        assert!(failed.is_err());
    }
}
