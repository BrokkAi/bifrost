//! The questions the composition engine asks about procedures and calls, and
//! the values that answer them. A production provider reads partial-flow rows
//! and resolves calls through the workspace; tests use a hand-written fake
//! over small in-memory graphs.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};

use crate::dataflow::{SemanticInputStatus, UnmodeledCallBehavior};
use crate::taint::{SourceEventKey, TaintClassSet, TaintEdgeFunction};
use crate::value_flow::{
    AuthoredArmClosure, DurableCallSiteKey, DurableProcedureKey, ValueFlowCarrier,
    ValueFlowObservationPhase,
};
use brokk_bifrost_analysis::analyzer::reuse_verdict::{
    CarriesReuseVerdict, ExecutionCause, ReuseVerdict,
};
use brokk_bifrost_analysis::analyzer::semantic::partial_flow::ports::heap_ports_overlap;
use brokk_bifrost_analysis::analyzer::semantic::partial_flow::{
    CallProjectionMasks, CrossedCalls, HeapSelector, PartialFlowPort, ProcedurePartialFlows,
};
use brokk_bifrost_analysis::analyzer::semantic::{
    AbstractLocation, AccessPathTail, BarrierObservation, CallInvocationMode, CallSiteId,
    CandidateCoverage, CaptureBinding, DispatchBoundaryKind, DurableCallContext, ExecutionTiming,
    LogicalGapHandle, ObservationPhase, ProcedureHandle, ProgramPointHandle, ProgramPointId,
    SemanticCapability, SemanticLocator, SemanticRequest, ValueId, ValueTypeBarrierDecision,
    ValueTypePredicate,
};

use super::graph::{Endpoint, ExecutionTarget, HopQuality, ObjectAnchor};

/// Whether a provider can account for this call-owned transfer. An exact
/// transfer with no edges is a covered empty footprint, not an absence of
/// provider support.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClosedCallTransfer {
    Unsupported,
    Ordinary,
    Exact(brokk_bifrost_analysis::analyzer::semantic::ClosedCallExitTransfer),
}

/// One selected occurrence, including the ordinary interpretation needed if
/// the exact certificate cannot replace the selected model.
#[derive(Debug, Clone)]
pub struct ClosedCallDecision<Function> {
    pub transfer: ClosedCallTransfer,
    /// Exceptional footprint of the same admitted certificate, selected in
    /// the same operation as the normal footprint.
    pub exceptional: Option<brokk_bifrost_analysis::analyzer::semantic::ClosedCallExitTransfer>,
    pub dispatch: Dispatch,
    pub model: Option<CallModel<Function>>,
}

/// A query-local certificate inventory. Refusal is distinct from an
/// unavailable inventory and from a proven empty one.
pub enum ClosedCallCandidates {
    Unavailable,
    /// The provider's existing contract proves an empty selected inventory.
    Empty,
    /// Empty in this exact selected interpretation; pair the head and all
    /// label partitions with this identity before reusing the proof.
    SelectedEmpty(brokk_bifrost_analysis::analyzer::semantic::ExactProcedureIdentity),
    Available {
        calls: Box<[CallSiteId]>,
        reservation: Box<dyn std::any::Any + Send + Sync>,
    },
    Refused,
}

impl ClosedCallCandidates {
    /// Build the exact-size inventory only after its backing is funded.
    pub fn collect_exact<P: CompositionProvider>(
        provider: &P,
        count: usize,
        calls: impl Iterator<Item = CallSiteId>,
    ) -> Self {
        if count == 0 {
            debug_assert_eq!(calls.count(), 0);
            return Self::Empty;
        }
        let Some(bytes) = count.checked_mul(std::mem::size_of::<CallSiteId>()) else {
            return Self::Refused;
        };
        let bytes = brokk_bifrost_core::allocation_size::allocation_size(bytes);
        let Some(reservation) = provider.reserve_call_frontier(bytes) else {
            return Self::Refused;
        };
        let mut slots = Box::<[CallSiteId]>::new_uninit_slice(count);
        let mut seen = 0usize;
        for call in calls {
            assert!(seen < count, "candidate count changed during collection");
            slots[seen].write(call);
            seen += 1;
        }
        assert_eq!(seen, count, "candidate count changed during collection");
        // Every slot was initialized above, and CallSiteId has no drop glue.
        let calls = unsafe { slots.assume_init() };
        Self::Available { calls, reservation }
    }
}

/// Query-owned heads produced by one masked projection. The baseline is the
/// same call mask without label-specific kills; partitions are its labeled
/// variants. Leases remain live until all of these heads are dropped.
pub struct FrontierProjections<Function> {
    pub baseline: Option<Arc<ProcedurePartialFlows>>,
    pub partitions: ProjectedPartialFlows<Function>,
    pub reservations: Vec<Box<dyn std::any::Any + Send + Sync>>,
    pub refused: bool,
    #[doc(hidden)]
    pub metadata_reservation: Option<Box<dyn std::any::Any + Send + Sync>>,
}

impl<Function> Default for FrontierProjections<Function> {
    fn default() -> Self {
        Self {
            baseline: None,
            partitions: Vec::new(),
            reservations: Vec::new(),
            refused: false,
            metadata_reservation: None,
        }
    }
}

impl<Function: Clone + Eq + std::hash::Hash + std::fmt::Debug> FrontierProjections<Function> {
    pub fn reserve_metadata<P: CompositionProvider<Function = Function>>(
        &mut self,
        provider: &P,
        partitions: usize,
        reservations: usize,
    ) -> bool {
        if !reserve_frontier_metadata(
            provider,
            &mut self.partitions,
            &mut self.reservations,
            &mut self.metadata_reservation,
            partitions,
            reservations,
        ) {
            self.refused = true;
            return false;
        }
        true
    }

    /// Charge each distinct completed head before constructing another head.
    pub fn hold<P: CompositionProvider<Function = Function>>(
        &mut self,
        provider: &P,
        head: &Arc<ProcedurePartialFlows>,
    ) -> bool {
        if self
            .baseline
            .as_ref()
            .is_some_and(|existing| Arc::ptr_eq(existing, head))
            || self
                .partitions
                .iter()
                .any(|(_, existing, _, _)| Arc::ptr_eq(existing, head))
        {
            return true;
        }
        if !self.reserve_metadata(
            provider,
            self.partitions.len() + 1,
            self.reservations.len() + 1,
        ) {
            return false;
        }
        let Some(reservation) =
            provider.reserve_call_frontier(crate::composition::partial_flows_weight(head))
        else {
            self.refused = true;
            return false;
        };
        self.reservations.push(reservation);
        true
    }
}

/// Interior products and their query-local live memory reservations.
pub struct FrontierInteriors<Function> {
    pub partitions: ProjectedInteriorFlows<Function>,
    pub reservations: Vec<Box<dyn std::any::Any + Send + Sync>>,
    pub refused: bool,
    #[doc(hidden)]
    pub metadata_reservation: Option<Box<dyn std::any::Any + Send + Sync>>,
}

impl<Function> Default for FrontierInteriors<Function> {
    fn default() -> Self {
        Self {
            partitions: Vec::new(),
            reservations: Vec::new(),
            refused: false,
            metadata_reservation: None,
        }
    }
}

impl<Function: Clone + Eq + std::hash::Hash + std::fmt::Debug> FrontierInteriors<Function> {
    pub fn reserve_metadata<P: CompositionProvider<Function = Function>>(
        &mut self,
        provider: &P,
        partitions: usize,
        reservations: usize,
    ) -> bool {
        if !reserve_frontier_metadata(
            provider,
            &mut self.partitions,
            &mut self.reservations,
            &mut self.metadata_reservation,
            partitions,
            reservations,
        ) {
            self.refused = true;
            return false;
        }
        true
    }

    pub fn hold<P: CompositionProvider<Function = Function>>(
        &mut self,
        provider: &P,
        flows: &InteriorFlows,
    ) -> bool {
        if !self.reserve_metadata(
            provider,
            self.partitions.len() + 1,
            self.reservations.len() + 1,
        ) {
            return false;
        }
        let bytes = super::inputs::interior_clone_bytes_with(
            flows,
            brokk_bifrost_core::allocation_size::allocation_size,
        );
        let Some(reservation) = provider.reserve_call_frontier(bytes) else {
            self.refused = true;
            return false;
        };
        self.reservations.push(reservation);
        true
    }
}

fn reserve_frontier_metadata<P: CompositionProvider, T>(
    provider: &P,
    partitions: &mut Vec<T>,
    reservations: &mut Vec<Box<dyn std::any::Any + Send + Sync>>,
    owner: &mut Option<Box<dyn std::any::Any + Send + Sync>>,
    partition_count: usize,
    reservation_count: usize,
) -> bool {
    if partitions.capacity() >= partition_count && reservations.capacity() >= reservation_count {
        return true;
    }
    use brokk_bifrost_core::allocation_size::allocation_size;
    let parts = partition_count.max(partitions.capacity());
    let guards = reservation_count.max(reservations.capacity());
    let bytes = allocation_size(parts.saturating_mul(std::mem::size_of::<T>())).saturating_add(
        allocation_size(
            guards.saturating_mul(std::mem::size_of::<Box<dyn std::any::Any + Send + Sync>>()),
        ),
    );
    let Some(reservation) = provider.reserve_call_frontier(bytes) else {
        return false;
    };
    let mut new_parts = Vec::with_capacity(parts);
    let mut new_guards = Vec::with_capacity(guards);
    let actual = allocation_size(
        new_parts
            .capacity()
            .saturating_mul(std::mem::size_of::<T>()),
    )
    .saturating_add(allocation_size(
        new_guards
            .capacity()
            .saturating_mul(std::mem::size_of::<Box<dyn std::any::Any + Send + Sync>>()),
    ));
    if actual > bytes {
        return false;
    }
    new_parts.append(partitions);
    new_guards.append(reservations);
    *partitions = new_parts;
    *reservations = new_guards;
    *owner = Some(reservation);
    true
}

/// One query-local predecessor of a tracked object, with the state function
/// applied while moving forward from that predecessor to the observation.
#[derive(Debug, Clone)]
pub struct ObjectPredecessor<Function> {
    pub from: Endpoint,
    pub function: Function,
    pub quality: HopQuality,
}

#[derive(Debug, Clone)]
pub struct ObjectRelation<Fact, Function> {
    pub sources: Vec<ExecutionSource<Fact>>,
    pub predecessors: Vec<ObjectPredecessor<Function>>,
    pub complete: bool,
    /// Whether a tracked object can exist before a call result at this node.
    /// A result that creates the object ends the backward search here.
    pub cross_call: bool,
}

impl<Fact, Function> ObjectRelation<Fact, Function> {
    pub const fn none() -> Self {
        Self {
            sources: Vec::new(),
            predecessors: Vec::new(),
            complete: true,
            cross_call: true,
        }
    }
}

pub use brokk_bifrost_analysis::analyzer::semantic::partial_flow::ports::bound_return_selector_matches;

/// A member the callee publishes on one of its normal returns. Composition's
/// whole-result crossing opens these, and its boundary-member coverage check
/// counts them, so both sides share this one definition.
pub fn is_returned_member(port: &PartialFlowPort, returned: &PartialFlowPort) -> bool {
    matches!(
        returned,
        PartialFlowPort::NormalReturn | PartialFlowPort::IndexedNormalReturn { .. }
    ) && matches!(port, PartialFlowPort::Heap { root, .. } if root.as_ref() == returned)
}

/// Match one member demand after a return pairing proves object identity.
pub fn bound_return_member_matches(
    actual: &PartialFlowPort,
    returned: &PartialFlowPort,
    caller_root: &PartialFlowPort,
    callee_root: &PartialFlowPort,
    mut canonical_field: impl FnMut(&SemanticLocator) -> Option<SemanticLocator>,
) -> bool {
    let (
        PartialFlowPort::Heap {
            root: actual_root,
            selectors: actual_selectors,
            tail: actual_tail,
        },
        PartialFlowPort::Heap {
            root: returned_root,
            selectors: returned_selectors,
            tail: returned_tail,
        },
    ) = (actual, returned)
    else {
        return false;
    };
    actual_root.as_ref() == caller_root
        && returned_root.as_ref() == callee_root
        && actual_tail == returned_tail
        && actual_selectors.len() == returned_selectors.len()
        && actual_selectors
            .iter()
            .zip(returned_selectors)
            .all(|(actual, formal)| {
                bound_return_selector_matches(actual, formal, |field| canonical_field(field))
            })
}

/// Exact body-owned calls; lexical containment alone is not an invocation.
#[derive(Debug, Clone)]
pub struct Invocations {
    pub sites: Vec<InvocationSite>,
    pub coverage: Completeness,
}

/// Positively admitted roots and whether the bounded reader covered its inventory.
#[derive(Debug, Clone)]
pub struct ExecutionRootInventory {
    pub roots: Vec<DurableProcedureKey>,
    pub coverage: Completeness,
}

#[derive(Debug, Clone)]
pub struct InvocationSite {
    pub call: DurableCallSiteKey,
    pub source_site: CallSiteId,
    pub mode: CallInvocationMode,
}

/// The result's status is independent of its arm and residual counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionDispatchOutcome {
    Complete,
    Unsupported(Box<str>),
    Cancelled(Box<str>),
    Budget(Box<str>),
}

#[derive(Debug, Clone)]
pub struct ExecutionDispatch<Function> {
    pub arms: Vec<ExecutionArm<Function>>,
    pub residuals: Vec<DispatchBoundaryKind>,
    pub coverage: CandidateCoverage,
    pub outcome: ExecutionDispatchOutcome,
}

/// Per-arm proof is carried into the item key, including for shared external targets.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExecutionCallableInstance {
    pub producer: DurableProcedureKey,
    pub creation_point: ProgramPointId,
    pub creation_event_index: usize,
    pub creation_value: ValueId,
    pub capture_bindings: Box<[CaptureBinding]>,
    pub factory_call: Option<DurableCallSiteKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExecutionCertificateStep {
    pub call: DurableCallSiteKey,
    pub ordinal: usize,
    pub target: ExecutionTarget,
    pub instance: Option<ExecutionCallableInstance>,
    pub context: DurableCallContext,
}

/// One discovery owns the interned paths. Mutation is confined to discovery;
/// certificates already refer to the arena while it is being built, so the
/// builder uses a mutex. Sealing drops the lookup tables after discovery.
#[derive(Debug, Default)]
pub struct ExecutionCertificateArena {
    data: Mutex<CertificateData>,
}

#[derive(Debug, Default)]
struct CertificateData {
    nodes: Vec<CertificateNode>,
    roots: HashMap<DurableProcedureKey, usize>,
    children: HashMap<(usize, Arc<ExecutionCertificateStep>), usize>,
    sealed: bool,
}

#[derive(Debug)]
struct CertificateNode {
    root_id: usize,
    digest: u64,
    kind: CertificateNodeKind,
}

#[derive(Debug)]
enum CertificateNodeKind {
    Root(Box<DurableProcedureKey>),
    Step {
        parent: usize,
        step: Arc<ExecutionCertificateStep>,
    },
}

// The digest is process-local, not persisted. DefaultHasher::new uses fixed
// keys, unlike RandomState, so equal structures in different arenas agree.
fn certificate_digest(value: &impl Hash) -> u64 {
    let mut hasher = std::hash::DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

impl ExecutionCertificateArena {
    pub(super) fn root(self: &Arc<Self>, root: DurableProcedureKey) -> ExecutionCertificate {
        let mut data = self.data.lock().expect("certificate arena lock poisoned");
        assert!(!data.sealed, "cannot extend a sealed certificate arena");
        let id = if let Some(id) = data.roots.get(&root) {
            *id
        } else {
            let id = data.nodes.len();
            let digest = certificate_digest(&(0_u8, &root));
            data.nodes.push(CertificateNode {
                root_id: id,
                digest,
                kind: CertificateNodeKind::Root(Box::new(root.clone())),
            });
            data.roots.insert(root, id);
            id
        };
        let node = &data.nodes[id];
        ExecutionCertificate {
            arena: Arc::clone(self),
            id,
            root_id: node.root_id,
            digest: node.digest,
        }
    }

    pub(super) fn seal(&self) {
        let mut data = self.data.lock().expect("certificate arena lock poisoned");
        data.sealed = true;
        data.roots = HashMap::new();
        data.children = HashMap::new();
    }

    #[cfg(test)]
    pub(super) fn node_count(&self) -> usize {
        self.data
            .lock()
            .expect("certificate arena lock poisoned")
            .nodes
            .len()
    }
}

/// A rooted invocation prefix, interned within its discovery arena.
#[derive(Clone)]
pub struct ExecutionCertificate {
    arena: Arc<ExecutionCertificateArena>,
    id: usize,
    root_id: usize,
    digest: u64,
}

impl std::fmt::Debug for ExecutionCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecutionCertificate")
            .field("root", &self.root())
            .field("prefix", &self.steps())
            .finish()
    }
}

impl PartialEq for ExecutionCertificate {
    fn eq(&self, other: &Self) -> bool {
        if Arc::ptr_eq(&self.arena, &other.arena) {
            return self.id == other.id;
        }
        self.digest == other.digest && self.same_root(other) && self.steps() == other.steps()
    }
}
impl Eq for ExecutionCertificate {}
impl Hash for ExecutionCertificate {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.digest.hash(state);
    }
}

impl ExecutionCertificate {
    /// Look up an existing child without admitting a new certificate.
    pub(super) fn child(&self, step: &ExecutionCertificateStep) -> Option<Self> {
        let data = self
            .arena
            .data
            .lock()
            .expect("certificate arena lock poisoned");
        let id = *data.children.get(&(self.id, Arc::new(step.clone())))?;
        let node = &data.nodes[id];
        Some(Self {
            arena: Arc::clone(&self.arena),
            id,
            root_id: node.root_id,
            digest: node.digest,
        })
    }

    pub(super) fn extend(&self, step: ExecutionCertificateStep) -> Self {
        let mut data = self
            .arena
            .data
            .lock()
            .expect("certificate arena lock poisoned");
        assert!(!data.sealed, "cannot extend a sealed certificate arena");
        let key = (self.id, Arc::new(step));
        let id = if let Some(id) = data.children.get(&key) {
            *id
        } else {
            let id = data.nodes.len();
            let digest = certificate_digest(&(1_u8, self.digest, key.1.as_ref()));
            data.nodes.push(CertificateNode {
                root_id: self.root_id,
                digest,
                kind: CertificateNodeKind::Step {
                    parent: self.id,
                    step: Arc::clone(&key.1),
                },
            });
            data.children.insert(key, id);
            id
        };
        let node = &data.nodes[id];
        Self {
            arena: Arc::clone(&self.arena),
            id,
            root_id: node.root_id,
            digest: node.digest,
        }
    }

    pub(super) fn root(&self) -> DurableProcedureKey {
        let data = self
            .arena
            .data
            .lock()
            .expect("certificate arena lock poisoned");
        match &data.nodes[self.root_id].kind {
            CertificateNodeKind::Root(root) => root.as_ref().clone(),
            CertificateNodeKind::Step { .. } => unreachable!("root id names a root"),
        }
    }

    pub(super) fn same_root(&self, other: &Self) -> bool {
        if Arc::ptr_eq(&self.arena, &other.arena) {
            self.root_id == other.root_id
        } else {
            self.root() == other.root()
        }
    }

    pub(super) fn is_root(&self) -> bool {
        self.id == self.root_id
    }

    pub(super) fn last(&self) -> Option<Arc<ExecutionCertificateStep>> {
        let data = self
            .arena
            .data
            .lock()
            .expect("certificate arena lock poisoned");
        match &data.nodes[self.id].kind {
            CertificateNodeKind::Root(_) => None,
            CertificateNodeKind::Step { step, .. } => Some(Arc::clone(step)),
        }
    }

    /// Visit steps from the most recent call toward the root, stopping on Some.
    pub(super) fn find_map_reverse<T>(
        &self,
        mut f: impl FnMut(&ExecutionCertificateStep) -> Option<T>,
    ) -> Option<T> {
        let data = self
            .arena
            .data
            .lock()
            .expect("certificate arena lock poisoned");
        let mut id = self.id;
        loop {
            match &data.nodes[id].kind {
                CertificateNodeKind::Root(_) => return None,
                CertificateNodeKind::Step { parent, step } => {
                    if let Some(result) = f(step) {
                        return Some(result);
                    }
                    id = *parent;
                }
            }
        }
    }

    pub(super) fn any_reverse(&self, mut f: impl FnMut(&ExecutionCertificateStep) -> bool) -> bool {
        self.find_map_reverse(|step| f(step).then_some(()))
            .is_some()
    }

    /// Materialize the prefix in call order for consumers requiring forward order.
    pub fn steps(&self) -> Vec<Arc<ExecutionCertificateStep>> {
        let data = self
            .arena
            .data
            .lock()
            .expect("certificate arena lock poisoned");
        let mut steps = Vec::new();
        let mut id = self.id;
        loop {
            match &data.nodes[id].kind {
                CertificateNodeKind::Root(_) => break,
                CertificateNodeKind::Step { parent, step } => {
                    steps.push(Arc::clone(step));
                    id = *parent;
                }
            }
        }
        steps.reverse();
        steps
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExecutionArmContext {
    pub call: DurableCallSiteKey,
    pub ordinal: usize,
    pub quality: HopQuality,
    pub certificate: ExecutionCertificate,
}

#[derive(Debug, Clone)]
pub struct ExecutionArm<Function> {
    pub target: ExecutionTarget,
    pub function: Function,
    pub quality: HopQuality,
    pub timing: ExecutionTiming,
    pub instance: Option<ExecutionCallableInstance>,
    pub context: DurableCallContext,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionEndpointStatus {
    Complete,
    Partial(Box<str>),
    Conflict(Box<str>),
    Absent,
}

/// A declaration with no fabricated value carrier.
#[derive(Debug, Clone)]
pub struct ExecutionSource<Fact> {
    pub identity: Box<str>,
    pub fact: Fact,
    pub provenance: Box<str>,
    /// Bound origin for a source whose witness needs an explicit seed step.
    pub seed_point: Option<brokk_bifrost_analysis::analyzer::semantic::ProgramPointHandle>,
}

#[derive(Debug, Clone)]
pub struct ExecutionEndpoints<Fact> {
    pub sources: Vec<ExecutionSource<Fact>>,
    pub status: ExecutionEndpointStatus,
    pub covers_overrides: bool,
}

/// Answers the composition engine needs from outside the plan. `Fact` and
/// `Function` are the label types of the client's
/// [`ComposeLabels`](super::labels::ComposeLabels), which the provider's
/// bound endpoints carry.
/// Query-local witness recipe handle. Provider-owned values have no meaning
/// outside their originating provider; equality never proves input equivalence.
/// Search passes it only back to the provider that produced that hop. Captured
/// inputs crossing provider lifetimes must compare the owned semantic recipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct HeadReplayReceipt(u32);

impl HeadReplayReceipt {
    pub const LEGACY: Self = Self(0);
    pub const UNAVAILABLE: Self = Self(1);
    pub const BUDGET_REFUSED: Self = Self(u32::MAX);

    pub fn from_index(index: usize) -> Option<Self> {
        let value = u32::try_from(index).ok()?.checked_add(2)?;
        (value != Self::BUDGET_REFUSED.0).then_some(Self(value))
    }

    pub fn index(self) -> Option<usize> {
        (self != Self::BUDGET_REFUSED)
            .then(|| self.0.checked_sub(2))
            .flatten()
            .map(|index| index as usize)
    }
}

/// Why a query-local head replay recipe is unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadReplayFailure {
    Budget,
    Content,
}

impl HeadReplayFailure {
    pub(super) fn incompleteness(
        self,
        procedure: &DurableProcedureKey,
        reason: &'static str,
    ) -> super::search::Incompleteness {
        match self {
            Self::Budget => {
                super::search::Incompleteness::Budget(super::search::BudgetLane::Semantic)
            }
            Self::Content => super::search::Incompleteness::Interior {
                procedure: procedure.clone(),
                cause: IncompleteCause::Content,
                reason: reason.into(),
            },
        }
    }
}

pub type ProjectedPartialFlows<F> = Vec<(
    Option<F>,
    Arc<ProcedurePartialFlows>,
    brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin,
    HeadReplayReceipt,
)>;
pub type ProjectedInteriorFlows<F> = Vec<(Option<F>, InteriorFlows)>;

/// Whether the provider exposes the immutable policy input backing needed by
/// a candidate comparison. This is not a completeness or admission verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompositionProviderInputSupport {
    Unsupported,
    PolicyInputs,
}

/// Answers supplied to the shared composition algorithm. Candidate input
/// support is separate from the ordinary provider contract.
/// Static reads observed while checking a searched procedure's openness.
#[derive(Debug, Default)]
pub struct StaticLoadInventory {
    /// The selected executable body from which this inventory was derived.
    pub selected: Option<brokk_bifrost_analysis::analyzer::semantic::ExactProcedureIdentity>,
    pub locations: Vec<SemanticLocator>,
    pub status: SemanticInputStatus,
    pub cause: Option<IncompleteCause>,
}

pub trait CompositionProvider {
    fn static_loads(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<StaticLoadInventory, Self::Error>;

    /// Serve the selected procedure for a replayed gap. Return no inventory
    /// when its recorded executable identity still names the selected body.
    fn replay_static_loads(
        &self,
        procedure: &DurableProcedureKey,
        _recorded: Option<&brokk_bifrost_analysis::analyzer::semantic::ExactProcedureIdentity>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<StaticLoadInventory>, Self::Error> {
        self.static_loads(procedure, request).map(Some)
    }

    /// Pure capability metadata. PolicyInputs is valid only alongside the
    /// policy provider's owned typed backing/comparator for nonneutral hooks.
    /// A generic provider with unrepresented hooks keeps Unsupported.
    fn candidate_input_support(&self) -> CompositionProviderInputSupport {
        CompositionProviderInputSupport::Unsupported
    }

    type Error: std::fmt::Display;
    type Fact: Clone + Eq + std::hash::Hash + std::fmt::Debug;
    type Function: Clone + Eq + std::hash::Hash + std::fmt::Debug;

    /// Whether this composition admits endpoint projection content. This is
    /// fixed for the provider's lifetime and must not perform I/O or dispatch.
    /// The search captures it once; false preserves legacy whole-value reads.
    fn endpoint_projections_enabled(&self) -> bool {
        false
    }

    /// Certify the inputs of a refused returned-member model consult. A
    /// provider records the selected model-set read in this consult's receipt
    /// before returning Content, including when dispatch was memoized. Providers
    /// without that certificate stay operational. This does not certify the
    /// dispatch or the model's other incompleteness; the search joins those
    /// typed causes separately.
    fn certify_model_content_refusal(&self, _request: &mut SemanticRequest<'_>) -> IncompleteCause {
        IncompleteCause::Operational(OperationalCause::Provider)
    }

    /// Preserve a semantic provider failure through the generic composition boundary.
    fn semantic_provider_error(
        &self,
        _error: &Self::Error,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError> {
        None
    }

    /// Classify a refused acquisition separately from provider failures.
    fn acquisition_refusal(
        &self,
        _error: &Self::Error,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::CandidateLocatorRefusal> {
        None
    }

    /// A request-local execution discovery shared by selected sink searches.
    fn execution_discovery<E>(
        &self,
        _budget: super::CompositionBudget,
        request: &mut SemanticRequest<'_>,
        build: impl FnOnce(&mut SemanticRequest<'_>) -> Result<super::ExecutionDiscovery, E>,
    ) -> Result<super::ExecutionDiscovery, E> {
        build(request)
    }

    fn object_relation(
        &self,
        _procedure: &DurableProcedureKey,
        _at: &Endpoint,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<ObjectRelation<Self::Fact, Self::Function>, Self::Error> {
        Ok(ObjectRelation::none())
    }

    /// Positive entry evidence only. An incomplete inventory cannot refute
    /// a root already admitted by an authored or language entry fact.
    fn admitted_execution_roots(
        &self,
        _max_examined: usize,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<ExecutionRootInventory, Self::Error> {
        Ok(ExecutionRootInventory {
            roots: Vec::new(),
            coverage: Completeness::Complete,
        })
    }

    fn invocations(
        &self,
        _procedure: &DurableProcedureKey,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<Invocations, Self::Error> {
        unimplemented!("this client has no execution relation")
    }

    fn execution_dispatch(
        &self,
        _call: &DurableCallSiteKey,
        _incoming: Option<&ExecutionArmContext>,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<ExecutionDispatch<Self::Function>, Self::Error> {
        unimplemented!("this client has no execution relation")
    }

    fn execution_endpoints(
        &self,
        _target: &ExecutionTarget,
        _incoming: Option<(&DurableCallSiteKey, usize)>,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<ExecutionEndpoints<Self::Fact>, Self::Error> {
        unimplemented!("this client has no execution relation")
    }

    /// Only an exact named arm or the guarded single-residual rule may close
    /// a residual. The search never treats an empty residual list as proof.
    fn discharge_execution_residual(
        &self,
        _call: &DurableCallSiteKey,
        _dispatch: &ExecutionDispatch<Self::Function>,
    ) -> bool {
        false
    }

    /// Write observations in this query's selected store inventory.
    fn store_writes(&self) -> Vec<StoreWriteObservation> {
        Vec::new()
    }

    /// May-alias writes for a selected read output. Incomplete coverage never
    /// proves an empty channel; the search keeps the dependent answer open.
    fn store_links(
        &self,
        _procedure: &DurableProcedureKey,
        _output: &PartialFlowPort,
    ) -> StoreChannelLinks {
        StoreChannelLinks::default()
    }

    /// A declared field and a canonical field may name one slot only after
    /// this call's returned object has been paired with its caller result.
    fn canonical_returned_field(
        &self,
        _callee: &DurableProcedureKey,
        _caller: &DurableProcedureKey,
        _declared: &SemanticLocator,
        _request: &mut SemanticRequest<'_>,
    ) -> Option<SemanticLocator> {
        None
    }

    /// Whether this policy declares value-type barriers. False preserves the
    /// stored-summary path and performs no barrier type lookup.
    fn has_value_type_barriers(&self) -> bool {
        false
    }

    /// Lazily requested only after a schema-35 component producer is known.
    /// None means not provided and preserves legacy consumption; Some includes
    /// answered empty sets and reports incomplete origin searches explicitly.
    fn modeled_input_locations(
        &self,
        _procedure: &ProcedureHandle,
        _call: CallSiteId,
        _actual: &PartialFlowPort,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<Option<crate::value_flow::CallerContentLocations>, Self::Error> {
        Ok(None)
    }

    /// Cheap pre-dispatch check for a call that may share caller storage.
    /// Production providers can use snapshot origins for local references.
    fn may_share_call_storage(
        &self,
        procedure: &ProcedureHandle,
        call: CallSiteId,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<bool, Self::Error> {
        let call = procedure
            .semantics()
            .call_site(call)
            .expect("a call belongs to its procedure");
        if call
            .member_selection
            .as_ref()
            .is_some_and(|selection| selection.receiver_place.is_some())
        {
            return Ok(true);
        }
        Ok(call
            .receiver
            .into_iter()
            .chain(call.arguments.iter().map(|argument| argument.value))
            .any(|value| {
                procedure.semantics().value(value).is_some_and(|value| {
                    value.kind == brokk_bifrost_analysis::analyzer::semantic::SemanticValueKind::Address
                })
            }))
    }

    /// Whether a sibling call's inputs can name the exact caller storage
    /// read by `value`. This is asked before dispatching that sibling.
    fn call_input_storage_overlap(
        &self,
        _procedure: &ProcedureHandle,
        _value: ValueId,
        _selectors: &[HeapSelector],
        _tail: AccessPathTail,
        _call: CallSiteId,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing, Self::Error> {
        Ok(brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Unknown)
    }

    /// Whether an activated model could write receiver or argument storage
    /// at this call. This prefilter must not dispatch an ordinary sibling.
    fn may_have_modeled_storage_output(
        &self,
        _procedure: &ProcedureHandle,
        _call: CallSiteId,
    ) -> bool {
        false
    }

    /// Install the lenient observation filter for this query's candidate
    /// source-to-sink chop. Procedures outside it retain stored summaries.
    fn filter_value_type_barriers(&self, _chop: &std::collections::HashSet<DurableProcedureKey>) {}

    /// Install the separate strict filter for one concrete source/sink pair's recorded chop.
    fn strict_value_type_barriers(&self, _chop: &std::collections::HashSet<DurableProcedureKey>) {}

    fn permits_value_type_barrier(&self, decision: ValueTypeBarrierDecision) -> bool {
        !matches!(decision, ValueTypeBarrierDecision::ProvenMatch)
    }

    /// Classify exact observations on a selected witness, never another path.
    fn value_type_barrier_checks(
        &self,
        _observations: &[BarrierObservation],
        _request: &mut SemanticRequest<'_>,
    ) -> Result<Vec<ValueTypeBarrierCheck>, Self::Error> {
        Ok(Vec::new())
    }

    /// Values on either side of a call/model/capture boundary.
    fn value_type_barrier_port_checks(
        &self,
        _procedure: &DurableProcedureKey,
        _port: &PartialFlowPort,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<Vec<ValueTypeBarrierCheck>, Self::Error> {
        Ok(Vec::new())
    }

    /// Clear request-local witness choices before producing lenient evidence.
    fn reset_value_type_witnesses(&self) {}

    fn retain_strict_value_type_witness(
        &self,
        _source: &BoundSource<Self::Fact>,
        _sink: crate::value_flow::ValueFlowSinkId,
    ) {
    }

    fn prepare_value_type_witness(
        &self,
        _source: &BoundSource<Self::Fact>,
        _sink: crate::value_flow::ValueFlowSinkId,
    ) {
    }

    /// A client's query-local label for a local port hop. The default keeps
    /// existing taint flows as identity. A stateful client may derive a finite
    /// relation from ordered procedure events, including alternative paths.
    fn local_function(
        &self,
        _procedure: &DurableProcedureKey,
        _from: &super::graph::Endpoint,
        _to: &super::graph::Endpoint,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<Option<(Self::Function, HopQuality)>, Self::Error> {
        Ok(None)
    }

    /// Caller/callee object transport for one port boundary. The client
    /// supplies evidence quality with the relation; no proof means an open
    /// boundary. The default keeps existing taint labels unchanged.
    fn call_boundary_function(
        &self,
        _call: &DurableCallSiteKey,
        _callee: &DurableProcedureKey,
        _from: &super::graph::Endpoint,
        _to: &super::graph::Endpoint,
    ) -> Option<(Self::Function, HopQuality)> {
        None
    }

    /// Caller inputs that retain an object-local normal continuation when
    /// dispatch or argument conversion has an unresolved effect. The client must establish exact subject
    /// identity and retain the unresolved effect in its label and quality.
    fn unproven_object_continuations(
        &self,
        _call: &DurableCallSiteKey,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<Vec<ObjectPredecessor<Self::Function>>, Self::Error> {
        Ok(Vec::new())
    }

    /// State carried by the same object from a call input to one caller
    /// continuation. A stateful client supplies a callee entry-to-exit
    /// relation for each selected binding. Value-flow clients have no such
    /// relation, so their existing call and writeback paths are unchanged.
    fn call_handoffs(
        &self,
        _call: &DurableCallSiteKey,
        _candidate: &DispatchCandidate,
        _exit: CallHandoffExit,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<CallHandoffInventory<Self::Function>, Self::Error> {
        Ok(CallHandoffInventory {
            handoffs: Vec::new(),
            complete: false,
        })
    }

    /// Stored or recomputed port-to-port flows of one procedure.
    fn partial_flows(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Arc<ProcedurePartialFlows>, Self::Error>;

    /// Exact-call candidates from the procedure already selected for its flow
    /// head. `None` means the provider cannot supply that inventory; callers
    /// must then ask about each occurrence as before.
    fn closed_call_candidates(
        &self,
        _procedure: &DurableProcedureKey,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<ClosedCallCandidates, Self::Error> {
        Ok(ClosedCallCandidates::Unavailable)
    }

    /// Acquire the baseline and its label partitions for an exact selected
    /// empty inventory. A provider returns `None` when it cannot establish
    /// the pairing; it must not reselect solely to synthesize an identity.
    #[allow(clippy::type_complexity)] // The baseline head and its label partitions are returned as a pair.
    fn selected_empty_partial_flows(
        &self,
        _procedure: &DurableProcedureKey,
        _expected: brokk_bifrost_analysis::analyzer::semantic::ExactProcedureIdentity,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<
        Option<(
            Arc<ProcedurePartialFlows>,
            ProjectedPartialFlows<Self::Function>,
        )>,
        Self::Error,
    > {
        Ok(None)
    }

    /// Query-local label partitions of one procedure's port relation. `None`
    /// is the identity label function. A partition may contain the stored
    /// rows or a policy-local projection; the union is the procedure answer.
    /// A partition without extra edge kills must reuse the `Arc` returned by
    /// `partial_flows` so the search can retain its path-sensitive openness
    /// refinement. A fresh projection with extra kills has to certify its
    /// entire relation before any removed path can count as absent.
    fn projected_partial_flows(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ProjectedPartialFlows<Self::Function>, Self::Error> {
        Ok(vec![(
            None,
            self.partial_flows(procedure, request)?,
            Default::default(),
            HeadReplayReceipt::LEGACY,
        )])
    }

    /// Whether this provider can project a query-local call frontier.
    fn supports_call_frontier(&self) -> bool {
        false
    }

    /// Reserve live query-local frontier memory. The returned owner releases
    /// the reservation when the search drops it; refusal is terminal for the
    /// provisional search.
    fn reserve_call_frontier(&self, _bytes: usize) -> Option<Box<dyn std::any::Any + Send + Sync>> {
        None
    }

    /// Reserve the selected decision's live owned data and the conversion
    /// scratch needed to turn it into shared search inputs. Providers know
    /// their function type and must census its owned data; an unknown type
    /// cannot safely default to an empty charge.
    fn reserve_call_decision(
        &self,
        _decision: &ClosedCallDecision<Self::Function>,
        _conversion_bytes: usize,
    ) -> Option<Box<dyn std::any::Any + Send + Sync>> {
        None
    }

    /// Project a head under the caller's query-local call decisions. Probe
    /// ports are for discovery only and must never be published as answers.
    fn projected_partial_flows_for_calls(
        &self,
        procedure: &DurableProcedureKey,
        _masks: CallProjectionMasks<'_>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<FrontierProjections<Self::Function>, Self::Error> {
        Ok(FrontierProjections {
            baseline: Some(self.partial_flows(procedure, request)?),
            partitions: self.projected_partial_flows(procedure, request)?,
            ..FrontierProjections::default()
        })
    }

    /// The M2 fixpoint on one procedure with extra seeds (bound source
    /// carriers) and extra observations (sink carriers, caller-side
    /// locations), with optional witness recording. Every output port of the
    /// procedure is observed as the stored fixpoint observes it.
    fn interior_flows(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        request: &mut SemanticRequest<'_>,
    ) -> Result<InteriorFlows, Self::Error>;

    /// Interior runs use the same label partitions as port relations.
    fn projected_interior_flows(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ProjectedInteriorFlows<Self::Function>, Self::Error> {
        Ok(vec![(
            None,
            self.interior_flows(procedure, seeds, observations, witnesses, request)?,
        )])
    }

    fn projected_interior_flows_for_calls(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        _masks: CallProjectionMasks<'_>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<FrontierInteriors<Self::Function>, Self::Error> {
        Ok(FrontierInteriors {
            partitions: self.projected_interior_flows(
                procedure,
                seeds,
                observations,
                witnesses,
                request,
            )?,
            ..FrontierInteriors::default()
        })
    }

    /// A stored edge's witness uses the same file-local relations as its
    /// producer; it must not silently acquire workspace refinements.
    fn stored_interior_flows(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        request: &mut SemanticRequest<'_>,
    ) -> Result<InteriorFlows, Self::Error> {
        self.interior_flows(procedure, seeds, observations, witnesses, request)
    }

    fn projected_stored_interior_flows(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ProjectedInteriorFlows<Self::Function>, Self::Error> {
        Ok(vec![(
            None,
            self.stored_interior_flows(procedure, seeds, observations, witnesses, request)?,
        )])
    }

    fn projected_stored_interior_flows_for_calls(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        _masks: CallProjectionMasks<'_>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<FrontierInteriors<Self::Function>, Self::Error> {
        Ok(FrontierInteriors {
            partitions: self.projected_stored_interior_flows(
                procedure,
                seeds,
                observations,
                witnesses,
                request,
            )?,
            ..FrontierInteriors::default()
        })
    }

    /// Classify a missing head recipe before replay or comparison. Providers
    /// that evict receipts must also identify their previously issued IDs.
    fn head_replay_failure(&self, receipt: HeadReplayReceipt) -> Option<HeadReplayFailure> {
        match receipt {
            HeadReplayReceipt::UNAVAILABLE => Some(HeadReplayFailure::Content),
            HeadReplayReceipt::BUDGET_REFUSED => Some(HeadReplayFailure::Budget),
            _ => None,
        }
    }

    /// Compare receipts within this provider only. Captured inputs from
    /// different queries must compare semantic backing instead.
    fn same_head_replay_receipt(&self, left: HeadReplayReceipt, right: HeadReplayReceipt) -> bool {
        left == right && self.head_replay_failure(left).is_none()
    }

    /// Reconstruct exactly the selected head partition for witness recording.
    /// `None` means the recorded recipe could not be matched; it is not proof
    /// that the recorded semantic edge was absent.
    #[allow(clippy::too_many_arguments)] // The witness recipe carries seed, observation, partition and mask inputs.
    fn projected_head_witness_flows(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        origin: brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin,
        replay_receipt: HeadReplayReceipt,
        partition_ordinal: usize,
        partition_function: Option<&Self::Function>,
        masks: Option<CallProjectionMasks<'_>>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<FrontierInteriors<Self::Function>>, Self::Error> {
        use brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin;
        if replay_receipt != HeadReplayReceipt::LEGACY {
            return Ok(None);
        }
        let mut products = match (origin, masks) {
            (PartialFlowOrigin::FileLocal, Some(masks)) => self
                .projected_stored_interior_flows_for_calls(
                    procedure,
                    seeds,
                    observations,
                    true,
                    masks,
                    request,
                )?,
            (PartialFlowOrigin::Workspace, Some(masks)) => self
                .projected_interior_flows_for_calls(
                    procedure,
                    seeds,
                    observations,
                    true,
                    masks,
                    request,
                )?,
            (PartialFlowOrigin::FileLocal, None) => FrontierInteriors {
                partitions: self.projected_stored_interior_flows(
                    procedure,
                    seeds,
                    observations,
                    true,
                    request,
                )?,
                ..FrontierInteriors::default()
            },
            (PartialFlowOrigin::Workspace, None) => FrontierInteriors {
                partitions: self.projected_interior_flows(
                    procedure,
                    seeds,
                    observations,
                    true,
                    request,
                )?,
                ..FrontierInteriors::default()
            },
        };
        if products.refused {
            return Ok(Some(products));
        }
        if products
            .partitions
            .get(partition_ordinal)
            .map(|(f, _)| f.as_ref())
            != Some(partition_function)
        {
            return Ok(None);
        }
        let selected = products.partitions.swap_remove(partition_ordinal);
        products.partitions.clear();
        products.partitions.push(selected);
        Ok(Some(products))
    }

    /// Dispatch candidates of one call with their bindings and the
    /// boundary's completeness, and the model that replaces the call, if any.
    /// A model wins over every candidate body, and a call it covers is not a
    /// boundary: its dispatch answer is complete. The model comes back with
    /// its dispatch so that no provider has to retain one for a later lookup.
    fn dispatch(
        &self,
        call: &DurableCallSiteKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<DispatchWithModel<Self::Function>, Self::Error>;

    /// Incoming calls to one procedure, with completeness.
    fn callers(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Callers, Self::Error>;

    /// The procedure whose body creates the closure `procedure`, read from
    /// the IR (`lexical_parent`). `None` for a procedure that is not a
    /// closure. A `Capture` port has exactly this one predecessor procedure.
    fn lexical_parent(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<DurableProcedureKey>, Self::Error>;

    /// Certify only the selected normal-result origin of this object root.
    /// This does not replace the call's dispatch or model other subjects.
    fn certified_object_origin(
        &self,
        _root: &ObjectAnchor,
        _call: &DurableCallSiteKey,
        _port: &PartialFlowPort,
        _gap: &ExternalBodyUnavailableGap,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<Option<()>, Self::Error> {
        Ok(None)
    }

    /// What the policy does at a call that no model covers and whose
    /// dispatch has no candidate or leaves a boundary beside its candidates:
    /// the plan's `unmodeled_call_behavior`, which the ICFG engine applies at
    /// the same calls.
    fn unmodeled_call_behavior(&self) -> UnmodeledCallBehavior;

    /// The ports the unmodeled-call fallback links at one call, as the ICFG
    /// engine's fallback profile lists them.
    fn fallback_ports(
        &self,
        call: &DurableCallSiteKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<FallbackPorts, Self::Error>;

    /// Exact local value transfer for this occurrence and exit, if certified.
    /// Providers that cannot account for call-owned transfers say so explicitly.
    fn closed_call_transfer(
        &self,
        _call: &DurableCallSiteKey,
        _exit: brokk_bifrost_analysis::analyzer::semantic::CallContinuationKind,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<ClosedCallTransfer, Self::Error> {
        Ok(ClosedCallTransfer::Unsupported)
    }

    /// Select one reached occurrence once, retaining its ordinary dispatch
    /// and model alongside the transfer decision.
    fn resolve_closed_call(
        &self,
        call: &DurableCallSiteKey,
        _probe_flows: &ProcedurePartialFlows,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ClosedCallDecision<Self::Function>, Self::Error> {
        let transfer = self.closed_call_transfer(
            call,
            brokk_bifrost_analysis::analyzer::semantic::CallContinuationKind::Normal,
            request,
        )?;
        let (dispatch, model) = self.dispatch(call, request)?;
        Ok(ClosedCallDecision {
            transfer,
            exceptional: None,
            dispatch,
            model,
        })
    }

    fn openness_for_calls(
        &self,
        procedure: &DurableProcedureKey,
        _reached: &std::collections::HashSet<CallSiteId>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Openness, Self::Error> {
        self.openness(procedure, request)
    }

    /// Openness relevant to a demanded normal result with no return binding.
    fn missing_return_openness(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Openness, Self::Error>;

    /// The authored closures of every call this provider dispatched, for
    /// the openness sweep included, whose model is an authored external
    /// summary: one entry per such call, possibly empty. A composition that
    /// is otherwise complete is proven only by authored summaries exactly
    /// when this is not empty, as the ICFG engine's run is when an authored
    /// summary closes one of its boundaries.
    fn authored_models(&self) -> Vec<Box<[AuthoredArmClosure]>>;

    /// Whether the procedure is open (gap discharges recomputed with the
    /// workspace host).
    fn openness(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Openness, Self::Error>;

    /// The policy sources, sanitizers and transforms that lie in one
    /// procedure, matched when the search first enters it. They
    /// add to the plan's own bound endpoints; a provider never answers an
    /// endpoint the plan already binds.
    fn endpoints(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ProcedureEndpoints<Self::Fact, Self::Function>, Self::Error>;

    /// Couple an endpoint consult to every typed cause it consumed. Providers
    /// with a richer inventory override this method; legacy producers retain
    /// their already typed completeness cause through the default.
    fn endpoints_with_causes(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ProcedureEndpointAnswer<Self::Fact, Self::Function>, Self::Error> {
        self.endpoints(procedure, request)
            .map(ProcedureEndpointAnswer::from)
    }

    /// The selector evidence of a source whose `evidence` is
    /// [`EndpointEvidence::Unknown`], judged the way the ICFG engine judges
    /// every source it binds. Asked once per source, and only for a source on
    /// a path the composition reports (stage 3), so the cost of judging it
    /// (a points-to question for a matched value) is paid only where a
    /// finding depends on it.
    fn source_evidence(
        &self,
        source: &BoundSource<Self::Fact>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<HopQuality, Self::Error>;
}

/// An internal observation of a selected store-write input.
#[derive(Debug, Clone)]
pub struct StoreWriteObservation {
    pub procedure: DurableProcedureKey,
    pub owner: ProcedureHandle,
    pub point: ProgramPointId,
    pub phase: ValueFlowObservationPhase,
    pub carrier: ValueFlowCarrier,
}

/// A selected read output's may-alias write observations.
#[derive(Debug, Clone, Default)]
pub struct StoreChannelLinks {
    pub writes: Vec<StoreChannelLink>,
    pub incomplete: Option<Box<str>>,
}

#[derive(Debug, Clone)]
pub struct StoreChannelLink {
    pub write: usize,
    pub write_call: DurableCallSiteKey,
    pub read_call: DurableCallSiteKey,
    pub write_site: SemanticLocator,
    pub read_site: SemanticLocator,
    pub read_origin: crate::taint::SourceEventKey,
    pub read_phase: ValueFlowObservationPhase,
    pub read_carrier: ValueFlowCarrier,
    pub uncertain: bool,
}

/// Query-local proof for a named policy barrier and exact value observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueTypeBarrierCheck {
    pub id: Box<str>,
    pub observation: BarrierObservation,
    pub predicate: ValueTypePredicate,
    pub decision: ValueTypeBarrierDecision,
}

/// Undecided observations of the actual retained lenient witnesses. Strict
/// survivors have no entry. The omission count is an explicit lower bound.
#[derive(Debug, Clone)]
pub struct ValueTypeBarrierFindingNotes {
    pub source: SourceEventKey,
    pub sink: crate::value_flow::ValueFlowEventKey,
    pub checks: Vec<ValueTypeBarrierCheck>,
    pub omitted_lower_bound: u64,
}

/// The policy endpoints matched in one procedure. `completeness` is
/// incomplete when the match may have missed an endpoint there: a selector
/// row the binding refused, or a selector evaluation that did not finish.
#[derive(Debug, Clone)]
pub struct ProcedureEndpoints<Fact = TaintClassSet, Function = TaintEdgeFunction> {
    pub sources: Vec<BoundSource<Fact>>,
    pub sanitizers: Vec<BoundSanitizer<Function>>,
    pub transforms: Vec<BoundTransform<Function>>,
    pub completeness: Completeness,
}

impl<Fact, Function> ProcedureEndpoints<Fact, Function> {
    /// No endpoint, and nothing missed.
    pub const fn none() -> Self {
        Self {
            sources: Vec::new(),
            sanitizers: Vec::new(),
            transforms: Vec::new(),
            completeness: Completeness::Complete,
        }
    }
}

/// An ephemeral endpoint answer and the finite causes observed at its consult.
/// This wrapper is never serialized or stored as a cell value.
pub struct ProcedureEndpointAnswer<Fact = TaintClassSet, Function = TaintEdgeFunction> {
    pub endpoints: ProcedureEndpoints<Fact, Function>,
    pub causes: Vec<IncompleteCause>,
}

impl<Fact, Function> From<ProcedureEndpoints<Fact, Function>>
    for ProcedureEndpointAnswer<Fact, Function>
{
    fn from(endpoints: ProcedureEndpoints<Fact, Function>) -> Self {
        let causes = match &endpoints.completeness {
            Completeness::Complete => Vec::new(),
            Completeness::Incomplete { cause, .. } => vec![*cause],
        };
        Self { endpoints, causes }
    }
}

/// The proof and completeness of an endpoint's selector evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointEvidence {
    /// Judged: the provider knows the evidence's quality.
    Known(HopQuality),
    /// Not judged. The provider binds the endpoint without the question that
    /// judges it, because that question is expensive and most endpoints the
    /// search reaches lie on no finding. The composition asks
    /// [`CompositionProvider::source_evidence`] when a finding depends on it.
    Unknown,
}

/// A policy source: the carrier at a point and phase that generates the
/// labels `classes`. `origin` is the source event a finding names. `evidence` is the
/// proof and completeness of its selector evidence: a source without proven
/// and complete evidence leaves the run incomplete and enters every path that
/// starts at it, as the ICFG engine's plan treats it. The search treats an
/// `Unknown` evidence as neutral; the report stage judges it for the sources
/// that reach a sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundSource<Fact = TaintClassSet> {
    pub selected_entry: Option<Arc<crate::value_flow::SelectedSourceEntryView>>,
    pub point: ProgramPointHandle,
    pub phase: ValueFlowObservationPhase,
    pub carrier: ValueFlowCarrier,
    pub classes: Fact,
    pub origin: SourceEventKey,
    pub evidence: EndpointEvidence,
}

/// A policy sanitizer bound to one call at `point`: the call input carrier
/// it reads and the call output carrier it produces, or one carrier for an
/// in-place sanitizer. Only a proven sanitizer removes `removed`; one that is
/// not resolved makes the run incomplete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundSanitizer<Function = TaintEdgeFunction> {
    pub point: ProgramPointHandle,
    pub input: ValueFlowCarrier,
    pub output: ValueFlowCarrier,
    pub function: Function,
    pub proven: bool,
    pub resolved: bool,
}

/// A policy transform bound to one call at `point`: a flow from the call
/// input carrier `input` to the call output carrier `output` that applies
/// `function`, beside the call's other edges, as the ICFG engine's
/// policy-local relation is. `uncertain` when its binding is not proven and
/// complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundTransform<Function = TaintEdgeFunction> {
    pub point: ProgramPointHandle,
    pub input: ValueFlowCarrier,
    pub output: ValueFlowCarrier,
    pub function: Function,
    pub uncertain: bool,
}

/// Whether an answer covers everything it should, and if not, why.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Completeness {
    Complete,
    Incomplete {
        cause: IncompleteCause,
        reason: Box<str>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum IncompleteCause {
    Content,
    Operational(OperationalCause),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum OperationalCause {
    Budget(super::search::BudgetLane),
    Cancelled,
    Provider,
}

impl IncompleteCause {
    /// The product's operational cause, without its optional budget-lane payload.
    pub const fn execution_cause(
        self,
    ) -> Option<brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause> {
        use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;
        match self {
            Self::Content => None,
            Self::Operational(OperationalCause::Budget(_)) => {
                Some(DerivationExecutionCause::Budget)
            }
            Self::Operational(OperationalCause::Cancelled) => {
                Some(DerivationExecutionCause::Cancelled)
            }
            Self::Operational(OperationalCause::Provider) => {
                Some(DerivationExecutionCause::Provider)
            }
        }
    }
}

impl Completeness {
    pub fn content(reason: impl Into<Box<str>>) -> Self {
        Self::Incomplete {
            cause: IncompleteCause::Content,
            reason: reason.into(),
        }
    }

    pub fn operational(cause: OperationalCause, reason: impl Into<Box<str>>) -> Self {
        Self::Incomplete {
            cause: IncompleteCause::Operational(cause),
            reason: reason.into(),
        }
    }

    /// Keep the latest diagnostic text while retaining an earlier operational stop.
    pub fn preserving_operational_cause(self, previous: &Self) -> Self {
        match (previous, self) {
            (
                Self::Incomplete {
                    cause: IncompleteCause::Operational(cause),
                    ..
                },
                Self::Incomplete {
                    cause: IncompleteCause::Content,
                    reason,
                },
            ) => Self::operational(*cause, reason),
            (
                Self::Incomplete {
                    cause: IncompleteCause::Operational(cause),
                    ..
                },
                Self::Incomplete {
                    cause: IncompleteCause::Operational(OperationalCause::Provider),
                    reason,
                },
            ) if *cause != OperationalCause::Provider => Self::operational(*cause, reason),
            (_, next) => next,
        }
    }

    pub const fn is_complete(&self) -> bool {
        matches!(self, Self::Complete)
    }
}

impl CarriesReuseVerdict for Completeness {
    fn reuse_verdict(&self) -> ReuseVerdict {
        match self {
            Self::Complete => ReuseVerdict::Content,
            Self::Incomplete { cause, .. } => cause.reuse_verdict(),
        }
    }
}

impl CarriesReuseVerdict for IncompleteCause {
    /// An operational stop reaches the ambient channel as a non-budget
    /// dependence, a semantic budget stop included, so each one is `Other`.
    fn reuse_verdict(&self) -> ReuseVerdict {
        if self.execution_cause().is_some() {
            ReuseVerdict::ExecutionDependent(ExecutionCause::Other)
        } else {
            ReuseVerdict::Content
        }
    }
}

/// A location in the caller that a callee's `Heap` input port reads: the
/// access path `selectors` with `tail`, rooted at the caller-side value bound
/// to the call input port `actual` (`CallReceiver` or `CallArgument` of
/// `call`), observed at the call's invocation, before the call's effects.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CallerLocation {
    pub call: CallSiteId,
    pub actual: PartialFlowPort,
    pub selectors: Box<[HeapSelector]>,
    pub tail: AccessPathTail,
}

/// Where a value enters one interior run.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum InteriorSeed {
    /// A bound policy source: the carrier at a point and phase.
    Source {
        point: ProgramPointId,
        phase: ValueFlowObservationPhase,
        carrier: ValueFlowCarrier,
        selected_entry: Option<Arc<crate::value_flow::SelectedSourceEntryView>>,
    },
    /// An input port of the procedure (receiver, parameter, capture slot,
    /// heap input, call result or thrown value).
    Port(PartialFlowPort),
    /// A callee heap output written into shared caller storage on normal return.
    Writeback {
        call: CallSiteId,
        storage: Box<AbstractLocation>,
        selectors: Box<[HeapSelector]>,
        tail: AccessPathTail,
    },
}

/// What one interior run observes besides the procedure's output ports.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum InteriorObservation {
    /// A bound sink carrier at a point and phase.
    Sink {
        point: ProgramPointId,
        phase: ValueFlowObservationPhase,
        carrier: ValueFlowCarrier,
    },
    /// A caller-side location a callee reads through a heap input port.
    Location(CallerLocation),
}

/// Where one interior flow arrives.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum InteriorTarget {
    /// The observation with this index in the request's `observations`.
    Observation(usize),
    /// An output port of the procedure.
    Port(PartialFlowPort),
}

/// One step of an interior witness: a program point and the ordinal of the
/// event at that point that moved the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InteriorWitnessStep {
    pub point: ProgramPointId,
    pub event: u32,
    pub source: Option<ValueId>,
    pub target: Option<ValueId>,
    pub phase: ObservationPhase,
}

/// One flow of an interior run, from the seed with index `seed` in the
/// request's `seeds`. `crossed` are the calls its paths crossed, as a stored
/// flow records them. `witness` is `Some` exactly when witnesses were
/// requested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InteriorFlow {
    pub seed: usize,
    pub target: InteriorTarget,
    pub uncertain: bool,
    pub crossed: CrossedCalls,
    pub witness: Option<Box<[InteriorWitnessStep]>>,
}

/// The result of one interior run. `procedure` is the live handle the run
/// used; witness steps name points of it.
#[derive(Debug, Clone)]
pub struct InteriorFlows {
    pub procedure: ProcedureHandle,
    pub flows: Vec<InteriorFlow>,
    pub completeness: Completeness,
}

/// One dispatch candidate of a call.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DispatchCandidate {
    pub procedure: DurableProcedureKey,
    /// Ports whose retained mappings do not close the call boundary.
    pub binding_cause: IncompleteCause,
    pub incomplete_ports: Box<
        [(
            PartialFlowPort,
            brokk_bifrost_analysis::analyzer::semantic::CallBindingPortIncomplete,
        )],
    >,
    /// Callee heap ports backed by a real member store. None means the
    /// callee's store inventory is incomplete, so writeback remains open.
    pub written_heap_ports: Option<Box<[PartialFlowPort]>>,
    /// Caller-side actual port (`CallReceiver`, `CallArgument`) to callee
    /// formal port (`Receiver`, `Parameter`), implicit arguments included.
    pub arguments: Box<[(PartialFlowPort, PartialFlowPort)]>,
    /// Whether the `CallReceiver` actual in `arguments` binds a value the
    /// call does not spell as its receiver operand: the caller's own dispatch
    /// receiver for a bare member call, a type qualifier, or a constructor's
    /// result. No caller-side location roots at such an actual.
    pub implicit_receiver: bool,
    /// Storage shared by a bound actual and formal, with the binding evidence
    /// needed before a callee heap output may be written back to the caller.
    pub writeback: Box<[WritebackBinding]>,
    /// Callee return port (`NormalReturn`, `IndexedNormalReturn`,
    /// `ExceptionalReturn`) to caller-side result port (`CallResult`,
    /// `CallThrown`).
    pub returns: Box<[(PartialFlowPort, PartialFlowPort)]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallObjectContinuity {
    Reference,
    Move,
    Copy,
    Unknown,
}

impl CallObjectContinuity {
    pub const fn is_exact(self) -> bool {
        matches!(self, Self::Reference | Self::Move)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallHandoffExit {
    Normal,
    Exceptional,
}

/// A candidate-specific object handoff. `argument_index` names the shared
/// actual/formal binding; `quality` proves that binding independently of the
/// dispatch's target coverage. The client still checks the tracked subject's
/// object evidence before applying its callee entry-to-exit label function.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CallHandoffBinding {
    pub argument_index: usize,
    pub exit: CallHandoffExit,
    pub continuity: CallObjectContinuity,
    pub quality: HopQuality,
}

/// A selected candidate's object binding and its ordered callee summary.
/// The binding indexes `DispatchCandidate::arguments`; target coverage is
/// checked by the search independently of this binding's proof axes.
#[derive(Debug, Clone)]
pub struct CallHandoff<Function> {
    pub binding: CallHandoffBinding,
    pub function: Function,
}

/// Completeness of one candidate's handoff exit, including an absent exit.
pub struct CallHandoffInventory<Function> {
    pub handoffs: Vec<CallHandoff<Function>>,
    pub complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WritebackBinding {
    pub actual: PartialFlowPort,
    pub formal: PartialFlowPort,
    pub shares_storage: brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing,
    pub direct_field_sharing: brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing,
    /// Callee fields whose every matching store is proven to target this
    /// formal's own cell rather than a promoted or dereferenced referent.
    pub direct_fields: Box<[brokk_bifrost_analysis::analyzer::semantic::SemanticLocator]>,
    pub conversion_preserves_identity: bool,
    pub proven: bool,
    pub complete: bool,
    pub storage: Box<[AbstractLocation]>,
}

/// The dispatch of one call. An open, unproven or exceeded dispatch is
/// `Incomplete` with the dispatch reason.
///
/// `continuation` is the best proof and the best completeness of the call's
/// own continuation edges: the edges the ICFG engine gives a value that is
/// live across the call without entering a callee. Each dispatch boundary
/// projects one such edge with its own proof and completeness, and a call
/// with a candidate body or a model replacing it also has the caller's own
/// proven and complete edge. A value may take any of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalBodyUnavailableGap {
    pub target:
        brokk_bifrost_analysis::analyzer::store::active_models::UnmaterializedExternalTarget,
    pub raw_coverage: CandidateCoverage,
}

impl ExternalBodyUnavailableGap {
    /// A selected Fresh origin discharges only the same exhaustive raw target.
    pub fn matches_origin_target(
        &self,
        target: &brokk_bifrost_analysis::analyzer::store::active_models::UnmaterializedExternalTarget,
    ) -> bool {
        self.raw_coverage == CandidateCoverage::Exhaustive && &self.target == target
    }
}

/// One call's dispatch with the model that replaces the call, if any.
pub type DispatchWithModel<Function> = (Dispatch, Option<CallModel<Function>>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dispatch {
    pub candidates: Vec<DispatchCandidate>,
    pub completeness: Completeness,
    pub continuation: HopQuality,
    /// The one typed raw external-body gap, when it is the sole dispatch loss.
    pub external_body_unavailable: Option<ExternalBodyUnavailableGap>,
}

/// Incoming calls to one procedure. A truncated enumeration is `Incomplete`
/// with the truncation reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Callers {
    pub calls: Vec<DurableCallSiteKey>,
    pub completeness: Completeness,
}

/// One model transfer from a caller-side input port of the call (its
/// `CallReceiver` or a `CallArgument`) to a caller-side output. Labels are
/// stable policy label names. `moved` is the set of labels the transfer
/// carries, `None` for every label; `removed` are the labels a sanitize effect
/// of the model removes on this transfer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ModelTransfer<Function = TaintEdgeFunction> {
    pub actual: PartialFlowPort,
    pub output: PartialFlowPort,
    pub function: Function,
    /// Proof of this transfer, independent of the model's coverage claim.
    pub proven: bool,
    /// An override-family closure covers the member, but does not prove
    /// which concrete receiver or argument storage receives this output.
    /// Only a source/sink path through this transfer is left incomplete.
    pub unresolved_output_storage: bool,
    /// Member paths are identical across this transfer. False means no proof,
    /// not proof of changed contents: component demands remain incomplete.
    pub preserves_member_contents: bool,
}

impl<Function> ModelTransfer<Function> {
    pub fn preserves_member_contents(&self) -> bool {
        self.preserves_member_contents
    }
}

/// A model that replaces one call to one candidate.
///
/// `authored` is present for a model from an authored external summary: the
/// closures that summary gives the call's dispatch boundaries, possibly none
/// when the closure guards refuse it. Such a model is an authored claim, not
/// derived proof (#1916): a composition that rests on one is proven only by
/// authored summaries, and a path through it is certain only when the
/// closure guards admitted at least one closure, as the ICFG engine's
/// `certain_witness_closures` requires. A curated or inferred model is
/// `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallModel<Function = TaintEdgeFunction> {
    /// Proven absent returned variants. A model retaining dispatch never carries this witness.
    pub absent_returned_variants: Box<[PartialFlowPort]>,
    pub transfers: Vec<ModelTransfer<Function>>,
    /// The selected schema-35 model carries typed endpoint paths. Its exact
    /// component transfers can answer returned-member demands.
    pub endpoint_projections: bool,
    /// Identity of the selected procedure summary, retained as provenance.
    pub summary: Option<crate::dataflow::ProcedureSummaryKey>,
    /// Exact dispatch boundary whose selected summary contributed transfers.
    pub summary_target: Option<brokk_bifrost_analysis::analyzer::semantic::DispatchBoundaryKind>,
    /// Declared transfers supplement the original dispatch and its residual.
    /// The call's ordinary continuation and obligations remain live.
    pub retains_dispatch: bool,
    /// Caller storage reached by modeled receiver or argument outputs.
    pub writeback: Box<[WritebackBinding]>,
    /// Caller storage read through modeled receiver inputs.
    pub receiver_reads: Box<[WritebackBinding]>,
    pub proven: bool,
    pub completeness: Completeness,
    pub authored: Option<Box<[AuthoredArmClosure]>>,
}

impl<Function> CallModel<Function> {
    pub(crate) fn describes_returned_member(
        &self,
        demand: &PartialFlowPort,
        endpoint_projections: bool,
    ) -> bool {
        matches!(demand, PartialFlowPort::Heap { root, .. }
            if matches!(root.as_ref(), PartialFlowPort::CallResult { .. }))
            && endpoint_projections
            && self
                .transfers
                .iter()
                .any(|transfer| matches!(projected_model_actual(transfer, demand), Ok(Some(_))))
    }

    /// #11818/#12846: only the demanded output's transfer can describe its
    /// contents. Relative members additionally require preservation proof.
    /// Scan every overlapping transfer so a describing transfer cannot hide
    /// a refusal from another alternative; preserve the first specific reason.
    pub(crate) fn returned_member_refusal(
        &self,
        demand: &PartialFlowPort,
        endpoint_projections: bool,
    ) -> Option<ModelOutputRefusal> {
        if !matches!(demand, PartialFlowPort::Heap { root, .. }
            if matches!(root.as_ref(), PartialFlowPort::CallResult { .. }))
        {
            return None;
        }
        let mut refusal = ModelOutputRefusal::ReturnedMemberNotDescribed;
        let mut described = false;
        if endpoint_projections {
            for transfer in &self.transfers {
                match projected_model_actual(transfer, demand) {
                    Ok(Some(_)) => described = true,
                    Err(reason) if refusal == ModelOutputRefusal::ReturnedMemberNotDescribed => {
                        refusal = reason;
                    }
                    Ok(None) | Err(_) => {}
                }
            }
        }
        if refusal == ModelOutputRefusal::ReturnedMemberNotDescribed {
            if described {
                return None;
            }
            if endpoint_projections
                && let PartialFlowPort::Heap { root, selectors, .. } = demand
                && let Some(head) = selectors.first()
                && self.absent_returned_variants.iter().any(|absent| {
                    matches!(absent, PartialFlowPort::Heap { root: absent_root, selectors: absent_selectors, .. }
                        if absent_root == root && absent_selectors.first() == Some(head))
                })
            {
                return None;
            }
        }
        Some(refusal)
    }

    /// The quality of a path through the model. A curated or inferred model
    /// is proven and complete or neither. An authored model's transfers are
    /// unproven unless the closure guards admitted at least one closure, and
    /// complete when the model is.
    pub fn quality(&self) -> HopQuality {
        let complete = self.completeness.is_complete();
        if self.retains_dispatch {
            return HopQuality::new(self.proven, false);
        }
        match &self.authored {
            None => HopQuality::from_uncertain(!self.proven || !complete),
            Some(closures) => HopQuality::new(self.proven && !closures.is_empty(), complete),
        }
    }
}

/// The call ports the paranoid unmodeled-call fallback links: every input
/// (`CallReceiver` and each `CallArgument`) reaches every output (the
/// singular `CallResult` and `CallThrown`). Heap locations and globals the
/// ICFG engine's fallback also links are not ports here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackPorts {
    pub inputs: Box<[PartialFlowPort]>,
    pub outputs: Box<[PartialFlowPort]>,
}

/// Whether the selected partial-flow head can carry every edge and strong
/// update of an exact normal call transfer.
pub fn closed_call_ports_covered(
    call: CallSiteId,
    transfer: &brokk_bifrost_analysis::analyzer::semantic::ClosedCallExitTransfer,
    ports: &[PartialFlowPort],
) -> bool {
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::CallSlotPhase;
    use brokk_bifrost_analysis::analyzer::semantic::{ClosedCallInput, ClosedCallOutput};
    let slot = |slot, phase| PartialFlowPort::CallReceiverSlot { call, slot, phase };
    transfer.edges.iter().all(|edge| {
        let from = match edge.from {
            ClosedCallInput::Argument(ordinal) => PartialFlowPort::CallArgument { call, ordinal },
            ClosedCallInput::ReceiverSlot(index) => slot(index, CallSlotPhase::Before),
        };
        let to = match edge.to {
            ClosedCallOutput::ReceiverSlot(index) => slot(index, CallSlotPhase::After),
            ClosedCallOutput::Result => PartialFlowPort::CallResult {
                call,
                ordinal: None,
            },
        };
        ports.contains(&from) && ports.contains(&to)
    }) && transfer.overwritten_slots.iter().all(|&index| {
        ports.contains(&slot(index, CallSlotPhase::Before))
            && ports.contains(&slot(index, CallSlotPhase::After))
    })
}

#[cfg(test)]
mod closed_call_coverage_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::CallSlotPhase;
    use brokk_bifrost_analysis::analyzer::semantic::{
        ClosedCallEdge, ClosedCallExitTransfer, ClosedCallInput, ClosedCallOutput, ClosedCallResult,
    };

    #[test]
    fn exact_coverage_requires_each_edge_and_killed_slot_at_the_same_call() {
        let call = CallSiteId::new(3);
        let slot = |call, slot, phase| PartialFlowPort::CallReceiverSlot { call, slot, phase };
        let transfer = ClosedCallExitTransfer {
            edges: vec![
                ClosedCallEdge {
                    from: ClosedCallInput::ReceiverSlot(0),
                    to: ClosedCallOutput::Result,
                },
                ClosedCallEdge {
                    from: ClosedCallInput::ReceiverSlot(1),
                    to: ClosedCallOutput::ReceiverSlot(0),
                },
            ],
            overwritten_slots: vec![0, 1],
            result: ClosedCallResult::FromEdge,
        };
        let mut ports = vec![
            slot(call, 0, CallSlotPhase::Before),
            slot(call, 1, CallSlotPhase::Before),
            slot(call, 0, CallSlotPhase::After),
            slot(call, 1, CallSlotPhase::After),
            PartialFlowPort::CallResult {
                call,
                ordinal: None,
            },
        ];
        assert!(closed_call_ports_covered(call, &transfer, &ports));
        ports[3] = slot(CallSiteId::new(4), 1, CallSlotPhase::After);
        assert!(!closed_call_ports_covered(call, &transfer, &ports));
        ports[3] = slot(call, 1, CallSlotPhase::After);
        ports.remove(1);
        assert!(!closed_call_ports_covered(call, &transfer, &ports));
    }
}

/// Whether a procedure keeps a value-flow gap the workspace cannot
/// discharge. `residual` names the calls whose incomplete dispatch keeps it
/// open. `blocked` is the first gap that no call dispatch answers; a
/// procedure open with neither keeps a gap that the value-flow capabilities
/// leave open. `status` is the procedure's snapshot input status, which the
/// ICFG engine's first cause prints for a blocked gap and for a residual
/// call alike.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Openness {
    Closed,
    Open {
        residual: Box<[DurableCallSiteKey]>,
        /// Cause aligned with each residual call.
        residual_causes: Box<[IncompleteCause]>,
        /// An independently unproven local relation, even when calls refine.
        relation_cause: Option<IncompleteCause>,
        cause: IncompleteCause,
        blocked: Option<BlockedGap>,
        status: SemanticInputStatus,
        reason: Box<str>,
    },
}

/// A gap of one procedure that keeps it open and that no dispatch answers.
/// The handle and capability are what the ICFG engine's first cause carries
/// for the same gap.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BlockedGap {
    pub gap: LogicalGapHandle,
    pub capability: SemanticCapability,
}

/// Typed refusals keep model application and bypassed member crossings in
/// agreement, including the existing diagnostic wording (#12846).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ModelOutputRefusal {
    SummarizedOutput,
    MissingMemberPreservation,
    ReturnedMemberNotDescribed,
}

impl ModelOutputRefusal {
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::SummarizedOutput => {
                "a summarized modeled output cannot close a distinct component demand"
            }
            Self::MissingMemberPreservation => {
                "a modeled transfer has no member-path preservation proof for this component demand"
            }
            Self::ReturnedMemberNotDescribed => "a call model does not describe a returned member",
        }
    }
}

/// Substitute an exact modeled endpoint prefix while retaining the demanded
/// component suffix. This keeps a tainted tuple member distinct from its sibling
/// through a summary that moves the tuple as a whole.
pub(crate) fn projected_model_actual<Function>(
    transfer: &super::ModelTransfer<Function>,
    demanded_output: &PartialFlowPort,
) -> Result<Option<PartialFlowPort>, ModelOutputRefusal> {
    let actual = &transfer.actual;
    let modeled_output = &transfer.output;
    // Identical summarized endpoints use the authored transfer as an uncertain
    // hop. They do not justify substituting any relative member suffix.
    if modeled_output == demanded_output {
        return Ok(Some(actual.clone()));
    }
    fn parts(port: &PartialFlowPort) -> (&PartialFlowPort, &[HeapSelector], AccessPathTail) {
        match port {
            PartialFlowPort::Heap {
                root,
                selectors,
                tail,
            } => (root, selectors, *tail),
            root => (root, &[], AccessPathTail::Exact),
        }
    }
    let (modeled_root, prefix, modeled_tail) = parts(modeled_output);
    let (demanded_root, selectors, demanded_tail) = parts(demanded_output);
    if modeled_tail == AccessPathTail::Summary && modeled_root == demanded_root {
        let demanded = PartialFlowPort::Heap {
            root: Box::new(demanded_root.clone()),
            selectors: selectors.into(),
            tail: demanded_tail,
        };
        if heap_ports_overlap(&demanded, modeled_output) {
            return Err(ModelOutputRefusal::SummarizedOutput);
        }
    }
    if modeled_tail != AccessPathTail::Exact
        || modeled_root != demanded_root
        || !selectors.starts_with(prefix)
    {
        return Ok(None);
    }
    let suffix = &selectors[prefix.len()..];
    if suffix.is_empty() && demanded_tail == AccessPathTail::Exact {
        return Ok(Some(actual.clone()));
    }
    if !transfer.preserves_member_contents() {
        return Err(ModelOutputRefusal::MissingMemberPreservation);
    }
    let (actual_root, actual_selectors, actual_tail) = parts(actual);
    if actual_tail != AccessPathTail::Exact {
        return Ok(None);
    }
    Ok(Some(PartialFlowPort::Heap {
        root: Box::new(actual_root.clone()),
        selectors: crate::semantic_summary::substitute_projection_prefix(
            selectors,
            prefix,
            actual_selectors,
        )
        .expect("matching exact modeled prefixes admit substitution")
        .into_boxed_slice(),
        tail: demanded_tail,
    }))
}
