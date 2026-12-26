//! Stage 1 of the composition: a backward search from every bound sink over
//! the port graph, finding the bound sources that can reach it.
//!
//! The search is a tabulation over path items. A path item says that a value
//! at `node` of `procedure` reaches `root`, where the root is either a bound
//! sink or an output port of the item's procedure. A callee is entered from a
//! call result by opening a root at the callee's return port; what reaches
//! that root (the callee's formals and sources) is mapped back through the
//! one call that opened it, so a value passed in by one caller never returns
//! to another. Only sink roots and capture-binding roots leave a procedure
//! through its callers.
//!
//! Items are keyed by their root, node and the label function of the path
//! from the node to the root, so that two paths with different sanitizers,
//! transforms or models are both retained; labels themselves are evaluated
//! in stage 2. A sanitizer never deletes a hop here.
//!
//! Each item and reach keeps the best proof and the best completeness of its
//! paths, axis by axis. The work list is explicit and every derivation names
//! items that existed before it, or, for the derivation that first gave an
//! axis, items that had that axis before it, so reconstruction of a path is
//! iterative and terminates.

mod refinement;

use super::inputs::{adopt_interior_clone, interior_clone_bytes_with};
use brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap;
use std::sync::{Arc, Mutex, OnceLock};

use crate::dataflow::{SemanticInputStatus, UnmodeledCallBehavior};
use crate::value_flow::{
    DurableCallSiteKey, DurableProcedureKey, ValueFlowCarrier, ValueFlowObservationPhase,
    ValueFlowPlan, ValueFlowSinkId,
};
use brokk_bifrost_analysis::analyzer::semantic::FieldMatch;
use brokk_bifrost_analysis::analyzer::semantic::cfg_algorithms::{
    CfgAlgorithmBudget, CfgAlgorithmError, CfgAlgorithmRequest, Reachability, reverse_reachability,
};
use brokk_bifrost_analysis::analyzer::semantic::icfg::invoked_call_at;
use brokk_bifrost_analysis::analyzer::semantic::partial_flow::ports::heap_ports_overlap;
use brokk_bifrost_analysis::analyzer::semantic::partial_flow::{
    CallProjectionMasks, CrossedCalls, HeapSelector, PartialFlowOutcome, PartialFlowPort,
    ProcedurePartialFlows, call_input_value, heap_selectors,
};
use brokk_bifrost_analysis::analyzer::semantic::{
    AbstractLocation, AccessPathRoot, AccessPathTail, BindingOriginIndex, CallSiteId,
    CallStorageSharing, ControlContinuation, EvidenceCompleteness, ProcedureHandle,
    ProgramPointHandle, ProgramPointId, ProofStatus, SemanticCallSite, SemanticRequest, ValueId,
};
use brokk_bifrost_core::hash::{HashMap, HashSet};

use super::graph::{ComposedSourceId, Endpoint, ExecutionTarget, Hop, HopQuality, ObjectAnchor};
use super::labels::{ComposeLabels, LabelFunctionId, LabelFunctions};
use super::provider::{
    BlockedGap, BoundSanitizer, BoundSource, BoundTransform, CallModel, CallerLocation,
    Completeness, CompositionProvider, DispatchCandidate, EndpointEvidence, ExecutionArmContext,
    ExecutionCertificate, ExecutionCertificateArena, ExecutionCertificateStep,
    ExecutionEndpointStatus, ExecutionSource, InteriorObservation, InteriorSeed, InteriorTarget,
    Openness, StoreChannelLink, StoreWriteObservation,
};
use super::provider::{ModelOutputRefusal, bound_return_member_match, projected_model_actual};
use super::{ComposeError, CompositionBudget};

// Keep the CFG algorithm's typed stop when its ordering proof is unavailable.
// The same cause controls reporting and whether the answer can be reused.
fn reader_ordering_failure<Node>(
    error: CfgAlgorithmError<Node>,
) -> (super::IncompleteCause, &'static str) {
    use super::{IncompleteCause, OperationalCause};
    let (cause, reason) = match error {
        CfgAlgorithmError::InvalidNode(_) => (
            OperationalCause::Provider,
            "reader ordering cannot be proven: invalid node",
        ),
        CfgAlgorithmError::Cancelled { .. } => (
            OperationalCause::Cancelled,
            "reader ordering cannot be proven: cancelled",
        ),
        CfgAlgorithmError::ExceededBudget(_) => (
            OperationalCause::Budget(BudgetLane::Semantic),
            "reader ordering cannot be proven: budget exceeded",
        ),
    };
    (IncompleteCause::Operational(cause), reason)
}

/// A source that reaches a sink, with one path per distinct label function.
/// Each path comes with the best quality of the paths that share its label
/// function; the path itself is one of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceSinkPair {
    pub source: ComposedSourceId,
    pub sink: ValueFlowSinkId,
    pub certificate: Option<ExecutionCertificate>,
    pub paths: Vec<(Vec<Hop>, HopQuality)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionReach {
    pub root: DurableProcedureKey,
    pub target: ExecutionReachTarget,
    pub function: LabelFunctionId,
    pub quality: HopQuality,
    hops: ExecutionHopPath,
    pub incoming: Option<ExecutionArmContext>,
    pub certificate: ExecutionCertificate,
}

/// Immutable execution-hop nodes shared by the reach snapshots of one search.
#[derive(Debug, Default)]
pub struct ExecutionHopArena {
    data: Mutex<ExecutionHopData>,
}

#[derive(Debug, Default)]
struct ExecutionHopData {
    nodes: Vec<ExecutionHopNode>,
    sealed: bool,
}

#[derive(Debug)]
struct ExecutionHopNode {
    parent: Option<usize>,
    hop: Hop,
    depth: usize,
}

impl ExecutionHopArena {
    fn prepend(&self, parent: Option<usize>, hop: Hop) -> usize {
        let mut data = self.data.lock().expect("execution hop arena lock poisoned");
        assert!(!data.sealed, "cannot extend a sealed execution hop arena");
        let depth = parent.map_or(1, |id| data.nodes[id].depth + 1);
        let id = data.nodes.len();
        data.nodes.push(ExecutionHopNode { parent, hop, depth });
        id
    }

    fn materialize(&self, mut id: Option<usize>) -> Vec<Hop> {
        let data = self.data.lock().expect("execution hop arena lock poisoned");
        let nodes = &data.nodes;
        let mut hops = Vec::with_capacity(id.map_or(0, |id| nodes[id].depth));
        while let Some(current) = id {
            let node = &nodes[current];
            hops.push(node.hop.clone());
            id = node.parent;
        }
        hops
    }

    fn depth(&self, id: Option<usize>) -> usize {
        let data = self.data.lock().expect("execution hop arena lock poisoned");
        id.map_or(0, |id| data.nodes[id].depth)
    }

    fn seal(&self) {
        self.data
            .lock()
            .expect("execution hop arena lock poisoned")
            .sealed = true;
    }
}

#[derive(Clone)]
struct ExecutionHopPath {
    arena: Arc<ExecutionHopArena>,
    head: Option<usize>,
}

impl std::fmt::Debug for ExecutionHopPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.arena.materialize(self.head).fmt(f)
    }
}
impl PartialEq for ExecutionHopPath {
    fn eq(&self, other: &Self) -> bool {
        self.arena.materialize(self.head) == other.arena.materialize(other.head)
    }
}
impl Eq for ExecutionHopPath {}

impl ExecutionReach {
    /// Reconstruct the selected execution witness in its original order.
    pub fn hops(&self) -> Vec<Hop> {
        self.hops.arena.materialize(self.hops.head)
    }

    pub fn hop_count(&self) -> usize {
        self.hops.arena.depth(self.hops.head)
    }
}

/// Execution evidence and the gaps observed while discovering it.
#[derive(Debug, Clone, Default)]
pub struct ExecutionDiscovery {
    pub hop_arena: Arc<ExecutionHopArena>,
    pub arena: Arc<ExecutionCertificateArena>,
    pub procedure_reaches: Vec<ExecutionReach>,
    pub incomplete: Vec<Incompleteness>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ExecutionReachTarget {
    Source(usize),
    Procedure(Box<DurableProcedureKey>),
}

#[derive(Debug, Clone)]
pub struct ExecutionOutcome<L: ComposeLabels> {
    pub hop_arena: Arc<ExecutionHopArena>,
    pub arena: Arc<ExecutionCertificateArena>,
    pub sources: Vec<ExecutionSource<L::Fact>>,
    pub reaches: Vec<ExecutionReach>,
    pub procedure_reaches: Vec<ExecutionReach>,
    pub functions: LabelFunctions<L>,
    pub incomplete: Vec<Incompleteness>,
    pub stats: SearchStats,
}

#[derive(Debug, Clone)]
pub struct ObjectReach<Fact> {
    pub root: ObjectAnchor,
    pub source: ExecutionSource<Fact>,
    pub function: LabelFunctionId,
    pub quality: HopQuality,
    pub hops: Vec<Hop>,
}

/// A budget lane of [`CompositionBudget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum BudgetLane {
    Procedures,
    Hops,
    CallersPerProcedure,
    Semantic,
}

/// Why the composed result may miss a flow.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Incompleteness {
    ExecutionRoots {
        reason: Box<str>,
        cause: super::IncompleteCause,
    },
    Execution {
        procedure: DurableProcedureKey,
        reason: Box<str>,
        cause: super::IncompleteCause,
    },
    /// A dispatch on the frontier was open, unproven or exceeded.
    Dispatch {
        call: DurableCallSiteKey,
        reason: Box<str>,
        cause: super::IncompleteCause,
    },
    /// A reached call boundary has incomplete binding evidence.
    Binding {
        call: DurableCallSiteKey,
        reason: brokk_bifrost_analysis::analyzer::semantic::CallBindingPortIncomplete,
        cause: super::IncompleteCause,
    },
    /// A model's override closure covers a call, but an accepted path uses
    /// receiver or argument storage whose concrete implementation is unknown.
    ModelOutputStorage {
        call: DurableCallSiteKey,
        source_call: Option<DurableCallSiteKey>,
    },
    /// An incoming-call enumeration was truncated or incomplete.
    Callers {
        procedure: DurableProcedureKey,
        reason: Box<str>,
        cause: super::IncompleteCause,
    },
    /// A model replaced a call but is not complete.
    Model {
        call: DurableCallSiteKey,
        reason: Box<str>,
        cause: super::IncompleteCause,
    },
    /// A selected partial summary contributes its stated edges while all
    /// unspecified effects of this exact call remain unknown.
    UnknownSummaryEffects {
        call: DurableCallSiteKey,
        summary: Box<crate::dataflow::ProcedureSummaryKey>,
        target: brokk_bifrost_analysis::analyzer::semantic::DispatchBoundaryKind,
    },
    /// An interior run was not complete.
    Interior {
        procedure: DurableProcedureKey,
        reason: Box<str>,
        cause: super::IncompleteCause,
    },
    /// A procedure's partial flows were not projected completely.
    PartialFlows {
        procedure: DurableProcedureKey,
        outcome: PartialFlowOutcome,
    },
    /// A visited procedure keeps a gap the workspace cannot discharge.
    /// `residual` lists the calls whose incomplete dispatch keeps it open;
    /// `blocked` is the first gap no dispatch answers; `status` is the
    /// procedure's snapshot input status.
    Open {
        procedure: DurableProcedureKey,
        residual: Box<[DurableCallSiteKey]>,
        static_identity: Option<brokk_bifrost_analysis::analyzer::semantic::ExactProcedureIdentity>,
        static_locations: Box<[brokk_bifrost_analysis::analyzer::semantic::SemanticLocator]>,
        residual_causes: Box<[super::IncompleteCause]>,
        relation_cause: Option<super::IncompleteCause>,
        cause: super::IncompleteCause,
        blocked: Option<BlockedGap>,
        status: SemanticInputStatus,
        reason: Box<str>,
    },
    /// A capture slot whose closure has no lexical parent with a matching
    /// capture binding.
    MissingCaptureBinding {
        procedure: DurableProcedureKey,
        slot: PartialFlowPort,
    },
    /// A sanitizer or transform whose carriers are not ports of one call.
    UnplacedTransfer {
        procedure: DurableProcedureKey,
        carrier: ValueFlowCarrier,
    },
    /// The provider's match of policy endpoints in a procedure may have
    /// missed one.
    Endpoints {
        procedure: DurableProcedureKey,
        reason: Box<str>,
        cause: super::IncompleteCause,
    },
    /// The selected write inventory for a demanded store read was incomplete.
    StoreInventory {
        procedure: DurableProcedureKey,
        reason: Box<str>,
        cause: super::IncompleteCause,
    },
    /// A source, of the plan or matched on the frontier, at `point` whose
    /// selector evidence is not proven and complete, as the ICFG engine's
    /// plan reports it.
    SourceEvidence {
        point: ProgramPointHandle,
        cause: super::IncompleteCause,
    },
    /// A bound sink of the plan at `point` whose selector evidence is not
    /// proven and complete.
    SinkEvidence {
        point: ProgramPointHandle,
        cause: super::IncompleteCause,
    },
    /// A budget lane was exhausted.
    Budget(BudgetLane),
    /// The request was cancelled.
    Cancelled,
    Object {
        anchor: Box<ObjectAnchor>,
        reason: Box<str>,
        cause: super::IncompleteCause,
    },
}

impl Incompleteness {
    pub fn cause(&self) -> super::IncompleteCause {
        use super::{IncompleteCause as Cause, OperationalCause as Operational};
        match self {
            Self::Dispatch { cause, .. }
            | Self::Open { cause, .. }
            | Self::ExecutionRoots { cause, .. }
            | Self::Execution { cause, .. }
            | Self::Callers { cause, .. }
            | Self::Model { cause, .. }
            | Self::Interior { cause, .. }
            | Self::Endpoints { cause, .. }
            | Self::StoreInventory { cause, .. }
            | Self::SourceEvidence { cause, .. }
            | Self::SinkEvidence { cause, .. }
            | Self::Object { cause, .. } => *cause,
            Self::Budget(lane) => Cause::Operational(Operational::Budget(*lane)),
            Self::Cancelled => Cause::Operational(Operational::Cancelled),
            Self::PartialFlows { outcome, .. } => match outcome {
                PartialFlowOutcome::ExceededBudget | PartialFlowOutcome::Truncated => {
                    Cause::Operational(Operational::Budget(BudgetLane::Semantic))
                }
                PartialFlowOutcome::Error => Cause::Operational(Operational::Provider),
                PartialFlowOutcome::Complete => {
                    unreachable!("complete partial flows do not emit incompleteness")
                }
            },
            // The selected summary's authored content leaves these effects
            // unknown; no budget or provider stop produced them.
            Self::Binding { cause, .. } => *cause,
            Self::ModelOutputStorage { .. }
            | Self::UnknownSummaryEffects { .. }
            | Self::MissingCaptureBinding { .. }
            | Self::UnplacedTransfer { .. } => Cause::Content,
        }
    }
}

/// The result of stage 1.
#[derive(Debug, Clone)]
pub struct SearchOutcome<L: ComposeLabels> {
    pub hop_arena: Arc<ExecutionHopArena>,
    pub arena: Arc<ExecutionCertificateArena>,
    pub effective_budget: CompositionBudget,
    pub object_reaches: Vec<ObjectReach<L::Fact>>,
    pub execution_sources: Vec<ExecutionSource<L::Fact>>,
    pub execution_reaches: Vec<ExecutionReach>,
    pub execution_procedure_reaches: Vec<ExecutionReach>,
    pub pairs: Vec<SourceSinkPair>,
    pub strict_pairs: Vec<SourceSinkPair>,
    /// The source table the pairs index: the plan's sources, then those the
    /// provider matched on the frontier.
    pub sources: Vec<BoundSource<L::Fact>>,
    /// The label functions the pairs' hops name.
    pub functions: LabelFunctions<L>,
    /// Whether every sanitizer of the plan and every sanitizer the provider
    /// matched on the frontier is resolved.
    pub sanitizers_resolved: bool,
    /// Distinct reasons, in the order they were found.
    pub incomplete: Vec<Incompleteness>,
    /// A satisfied pair demand limits any post-loop census to procedures of
    /// non-certain witnesses. In that case `incomplete` records explored gaps
    /// and witness-census gaps, not the unexplored search space. Always false
    /// for exhaustive searches, including when the outcome is refused.
    pub demand_satisfied: bool,
    /// Distinct calls a require-model policy abstained at, in the order they
    /// were found.
    pub abstained: Vec<DurableCallSiteKey>,
    pub stats: SearchStats,
    pub barrier_notes: Vec<super::ValueTypeBarrierFindingNotes>,
    /// The model each dispatched call returned, for the report's reads of
    /// the calls on reported paths.
    pub call_models: HashMap<DurableCallSiteKey, Option<Arc<CallModel<L::Function>>>>,
    /// Query-local ordinary-call mask used again for witness reconstruction.
    pub(super) call_ordinary: Option<Arc<CandidateMapOwner>>,
    // The models above may outlive the search and share these reservations
    // with captured dispatch inputs and witness reconstruction.
    pub(super) decision_receipts: Option<Arc<DecisionMapOwner<L::Function>>>,
}

/// What stage 1 did, for the run's timing notes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SearchStats {
    /// Procedures whose flows the search read.
    pub procedures: usize,
    /// Path items and reaches the search created.
    pub hops: usize,
    /// Call dispatches the frontier resolved.
    pub dispatches: usize,
    /// Incoming calls enumerated, summed over the procedures asked.
    pub callers: usize,
    pub recorded_supports: usize,
    pub recorded_edges: usize,
    pub chop_procedures: usize,
    pub extra_proof_lookups: usize,
    pub changed_edge_qualities: usize,
    pub baseline_candidate_pairs: usize,
    pub strict_replays: usize,
}

/// Scope of a composition search. Candidate maps follow plan source and sink order.
#[derive(Debug, Clone)]
pub enum SearchDemand {
    Exhaustive,
    /// Require a proven witness for every combination of distinct candidate
    /// IDs. Maps are indexed by plan source and sink ID and cover each one.
    PairWitnesses {
        source_candidates: Vec<usize>,
        sink_candidates: Vec<usize>,
    },
}

/// Progress of a [`SearchDemand::PairWitnesses`] demand. It holds only the
/// candidate pairs found proven so far, never the demanded product, so a large
/// sparse demand costs memory in what the search finds.
#[derive(Debug, Default)]
struct PairDemand {
    found: HashSet<(usize, usize)>,
    /// Distinct source candidates times distinct sink candidates; `None` when
    /// either side is empty or the product overflows, which never satisfies.
    required: Option<usize>,
}

impl PairDemand {
    fn new(source_candidates: &[usize], sink_candidates: &[usize]) -> Self {
        let distinct = |candidates: &[usize]| candidates.iter().collect::<HashSet<_>>().len();
        Self {
            found: HashSet::default(),
            required: required_pairs(distinct(source_candidates), distinct(sink_candidates)),
        }
    }

    /// Record a proven pair; both candidates come from the demand's own maps.
    fn record(&mut self, source: usize, sink: usize) {
        self.found.insert((source, sink));
    }

    fn is_satisfied(&self) -> bool {
        self.required
            .is_some_and(|required| self.found.len() == required)
    }
}

fn required_pairs(sources: usize, sinks: usize) -> Option<usize> {
    sources.checked_mul(sinks).filter(|&required| required > 0)
}

/// What one composition asks, in the client's labels: the value-flow plan
/// whose points and carriers the endpoints name, the bound sinks in order
/// with what each accepts, and the client's own sources, sanitizers and
/// in-place transforms. The provider adds the endpoints it matches on the
/// frontier.
pub(super) struct ComposeQuery<'a, L: ComposeLabels> {
    pub(super) execution_roots: Vec<DurableProcedureKey>,
    pub(super) object_roots: Vec<ObjectAnchor>,
    pub(super) certified_procedure_reaches: Option<Vec<ExecutionReach>>,
    pub(super) certificate_arena: Option<Arc<ExecutionCertificateArena>>,
    pub(super) execution_hop_arena: Option<Arc<ExecutionHopArena>>,
    pub(super) value_flow: Option<&'a ValueFlowPlan>,
    pub(super) labels: L,
    pub(super) sinks: Vec<(ValueFlowSinkId, L::Fact)>,
    pub(super) sources: Vec<BoundSource<L::Fact>>,
    pub(super) sanitizers: Vec<BoundSanitizer<L::Function>>,
    pub(super) transforms: Vec<InPlaceTransform<L::Function>>,
}

/// A transform applied in place on the paths through its call, as opposed to
/// a matched [`BoundTransform`], which is a flow of its own.
#[derive(Clone)]
pub struct InPlaceTransform<Function> {
    pub point: ProgramPointHandle,
    pub carrier: ValueFlowCarrier,
    pub function: Function,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Root {
    Execution(Box<DurableProcedureKey>),
    Object(Box<ObjectAnchor>),
    Sink(ValueFlowSinkId, Option<ExecutionCertificate>),
    Port(
        Box<(DurableProcedureKey, PartialFlowPort)>,
        Option<ExecutionCertificate>,
    ),
    StoreWrite(usize),
    /// A projected member demand follows ordinary storage semantics without
    /// joining the scalar certificate's exact paths.
    Member(Box<Root>),
}

impl Root {
    fn base(&self) -> &Root {
        match self {
            Self::Member(root) => root.base(),
            root => root,
        }
    }

    fn is_member(&self) -> bool {
        matches!(self, Self::Member(_))
    }

    fn in_lane(self, member: bool) -> Self {
        if member && !self.is_member() {
            Self::Member(Box::new(self))
        } else {
            self
        }
    }

    /// A root whose demand is not tied to one call: reaching a formal leaves
    /// the procedure through every caller.
    fn unbalanced(&self) -> bool {
        match self.base() {
            Self::Execution(_) => false,
            Self::Object(_) => false,
            Self::Sink(..) => true,
            Self::Port(port, _) => matches!(port.1, PartialFlowPort::CaptureOut { .. }),
            Self::StoreWrite(_) => true,
            Self::Member(_) => unreachable!("base removes the member wrapper"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ItemKey {
    procedure: DurableProcedureKey,
    root: Root,
    node: Endpoint,
    /// Projection required by this demand, independent of the entry root
    /// that identifies its caller, capture, or store waiters.
    member: bool,
    /// Label function of the path from `node` to `root`.
    function: LabelFunctionId,
    execution_arm: Option<ExecutionArmContext>,
    certificate: Option<ExecutionCertificate>,
}

impl ItemKey {
    fn object_root(&self) -> Option<&ObjectAnchor> {
        if self.member {
            return None;
        }
        match &self.root {
            Root::Object(root) => Some(root),
            _ => None,
        }
    }
}

/// How an item was derived. Every index names an item or reach that existed
/// before this derivation.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Derivation {
    /// The root's own node.
    Root,
    /// `hops`, then the path of item `next`.
    Step { hops: Vec<Hop>, next: usize },
    /// A callee summary applied at a call.
    Summary(Box<SummaryStep>),
}

/// Into a callee through `caller`, the callee path of item `inner`, out
/// through `callee` and `annotations`, then the path of item `next`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SummaryStep {
    caller: Hop,
    inner: usize,
    callee: Hop,
    annotations: Vec<Hop>,
    next: usize,
}

/// One path item. `quality` is the best, axis by axis, over the paths from
/// the node to the root found so far.
#[derive(Debug)]
struct Item {
    key: ItemKey,
    quality: HopQuality,
    derivations: Derivations<Derivation>,
    execution_paths: Option<Box<Derivations<Option<usize>>>>,
    alternatives: Vec<Derivation>,
    active: bool,
    root_quality: HopQuality,
}

/// The derivations an item or reach keeps: its first, and the first that gave
/// it each quality axis. The items an axis's derivation names had that axis
/// before it, so following one axis's derivations never returns to where it
/// started, and the path they rebuild has that axis.
#[derive(Debug)]
struct Derivations<D> {
    first: D,
    proven: Option<D>,
    complete: Option<D>,
    certain: Option<D>,
}

/// Which derivations a path reconstruction follows.
#[derive(Debug, Clone, Copy)]
enum Chain {
    First,
    Proven,
    Complete,
    Certain,
}

impl<D: Clone> Derivations<D> {
    fn new(quality: HopQuality, derivation: D) -> Self {
        Self {
            proven: quality.proven.then(|| derivation.clone()),
            complete: quality.complete.then(|| derivation.clone()),
            certain: quality.is_certain().then(|| derivation.clone()),
            first: derivation,
        }
    }

    /// Record a derivation of `quality` for a holder whose quality is `held`.
    /// Returns whether it gave the holder an axis it lacked.
    fn improve(&mut self, held: HopQuality, quality: HopQuality, derivation: D) -> bool {
        let proven = quality.proven && !held.proven;
        let complete = quality.complete && !held.complete;
        let certain = quality.is_certain() && !held.is_certain();
        if proven {
            self.proven = Some(derivation.clone());
        }
        if complete {
            self.complete = Some(derivation.clone());
        }
        if certain {
            self.certain = Some(derivation);
        }
        proven || complete || certain
    }

    fn get(&self, chain: Chain) -> &D {
        match chain {
            Chain::First => &self.first,
            Chain::Certain => self
                .certain
                .as_ref()
                .expect("a certain path's items are certain"),
            Chain::Proven => self
                .proven
                .as_ref()
                .expect("a proven path's items are proven"),
            Chain::Complete => self
                .complete
                .as_ref()
                .expect("a complete path's items are complete"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ReachKey {
    root: Root,
    source: ComposedSourceId,
    store_origin: Option<crate::taint::SourceEventKey>,
    /// Label function of the path from the source to the root.
    function: LabelFunctionId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ReachDerivation {
    /// `hops` from the source, then the path of item `next`.
    Direct { hops: Vec<Hop>, next: usize },
    /// The path of reach `inner`, then `hops`, then the path of item `next`.
    Through {
        inner: usize,
        hops: Vec<Hop>,
        next: usize,
    },
}

#[derive(Debug)]
struct Reach {
    key: ReachKey,
    quality: HopQuality,
    derivations: Derivations<ReachDerivation>,
    alternatives: Vec<ReachDerivation>,
    active: bool,
}

/// A caller-side item waiting on a callee root opened from a call.
#[derive(Debug, Clone)]
struct CallWaiter {
    item: usize,
    call: DurableCallSiteKey,
    candidate: Arc<DispatchCandidate>,
    callee_port: PartialFlowPort,
    uncertain: bool,
}

/// A closure-side item waiting on its parent's capture-binding root.
#[derive(Debug, Clone)]
struct CaptureWaiter {
    item: usize,
    hop: Hop,
}

#[derive(Debug, Clone)]
struct StoreWaiter {
    item: usize,
    link: StoreChannelLink,
}

/// One flow into a position of a procedure: where it starts, whether its
/// relations are uncertain, and the calls its path classes crossed.
#[derive(Debug, Clone)]
pub struct Inflow<From> {
    pub from: From,
    pub origin: brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin,
    pub partition_ordinal: u32,
    pub replay_receipt: super::HeadReplayReceipt,
    pub partition_restricted: bool,
    pub function: LabelFunctionId,
    pub uncertain: bool,
    pub crossed: CrossedCalls,
}

#[derive(Debug, Clone)]
pub struct ProjectedProcedureInput {
    pub replay_receipt: super::HeadReplayReceipt,
    pub partition_restricted: bool,
    pub origin: brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin,
    pub function: LabelFunctionId,
    pub flows: Arc<ProcedurePartialFlows>,
}

#[derive(Debug)]
pub struct ProcedureEndpointInputs<Function> {
    pub sources: std::ops::Range<usize>,
    pub sanitizers: Vec<BoundSanitizer<Function>>,
    pub transforms: Vec<BoundTransform<Function>>,
    pub completeness: Completeness,
    pub causes: Vec<super::IncompleteCause>,
}

#[derive(Debug)]
pub struct ProcedureData<Function> {
    pub flows: Arc<ProcedurePartialFlows>,
    pub projections: Option<Box<[Option<ProjectedProcedureInput>]>>,
    pub endpoints: OnceLock<Arc<ProcedureEndpointInputs<Function>>>,
    /// The selected body was inventoried and has no certified calls.
    /// Absence from the sparse candidate table alone does not establish this.
    pub(super) certified_calls_empty: bool,
    into: HashMap<PartialFlowPort, Vec<Inflow<PartialFlowPort>>>,
}

#[derive(Debug, Clone)]
pub struct InteriorPartitionInput {
    pub function: LabelFunctionId,
    pub flows: super::provider::InteriorFlows,
}

#[derive(Debug)]
pub enum InteriorObservations {
    Many(Vec<InteriorObservation>),
    One([InteriorObservation; 1]),
    Empty,
}
impl InteriorObservations {
    pub fn as_slice(&self) -> &[InteriorObservation] {
        match self {
            Self::Many(rows) => rows,
            Self::One(row) => row,
            Self::Empty => &[],
        }
    }
}

#[derive(Debug)]
pub struct InteriorInput {
    pub seeds: Vec<InteriorSeed>,
    pub seed_ends: Vec<Endpoint>,
    pub observations: InteriorObservations,
    pub partitions: Box<[Option<InteriorPartitionInput>]>,
}

type InteriorRun = (
    Vec<(LabelFunctionId, super::provider::InteriorFlow)>,
    Option<InteriorInput>,
);

#[derive(Debug)]
pub struct CallerInput {
    pub answer: super::provider::Callers,
    pub retained_len: usize,
    pub clipped: bool,
}

impl std::ops::Deref for CallerInput {
    type Target = [DurableCallSiteKey];
    fn deref(&self) -> &Self::Target {
        &self.answer.calls[..self.retained_len]
    }
}

type Reaching = Arc<[Inflow<Endpoint>]>;

#[derive(Debug, Default)]
pub struct InteriorIndex {
    pub input: Option<InteriorInput>,
    into: HashMap<Endpoint, Vec<Inflow<Endpoint>>>,
}

#[derive(Debug)]
pub struct LocationInteriorInput {
    pub input: Option<InteriorInput>,
    reaching: Option<Reaching>,
}

#[derive(Debug)]
pub struct DispatchAnswer {
    pub candidates: Vec<Arc<DispatchCandidate>>,
    pub uncertain: bool,
    pub incomplete_reason: Option<Box<str>>,
    pub incomplete_cause: Option<super::IncompleteCause>,
    pub external_body_unavailable: Option<super::provider::ExternalBodyUnavailableGap>,
    /// The best quality of the call's own continuation edges.
    pub continuation: HopQuality,
}

#[derive(Debug)]
pub(super) struct ResolvedCall<Function> {
    pub(super) transfer: super::ClosedCallTransfer,
    pub(super) exceptional:
        Option<brokk_bifrost_analysis::analyzer::semantic::ClosedCallExitTransfer>,
    pub(super) dispatch: Arc<DispatchAnswer>,
    pub(super) exact_dispatch: Option<Arc<DispatchAnswer>>,
    pub(super) model: Option<Arc<CallModel<Function>>>,
    pub(super) member_model_used: bool,
    reservation: Arc<QueryReservation>,
}

/// Peak conversion includes both the producer's candidate Vec and the new
/// Arc-backed answer. The producer's census accounts for the former.
fn decision_conversion_bytes<Function>(decision: &super::ClosedCallDecision<Function>) -> usize {
    use brokk_bifrost_core::allocation_size::allocation_size;
    fn arc_bytes<T>() -> usize {
        let (layout, _) = std::alloc::Layout::new::<[usize; 2]>()
            .extend(std::alloc::Layout::new::<T>())
            .expect("valid Arc layout");
        allocation_size(layout.pad_to_align().size())
    }
    let count = decision.dispatch.candidates.len();
    allocation_size(count.saturating_mul(std::mem::size_of::<Arc<DispatchCandidate>>()))
        .saturating_add(count.saturating_mul(arc_bytes::<DispatchCandidate>()))
        .saturating_add(arc_bytes::<DispatchAnswer>())
        .saturating_add(
            if matches!(&decision.transfer, super::ClosedCallTransfer::Exact(_)) {
                arc_bytes::<DispatchAnswer>()
            } else {
                0
            },
        )
        .saturating_add(if decision.model.is_some() {
            arc_bytes::<CallModel<Function>>()
        } else {
            0
        })
        .saturating_add(arc_bytes::<QueryReservation>())
}

fn selected_dispatch_answer(dispatch: super::provider::Dispatch) -> Arc<DispatchAnswer> {
    let (incomplete_cause, incomplete_reason) = match dispatch.completeness {
        Completeness::Complete => (None, None),
        Completeness::Incomplete { cause, reason } => (Some(cause), Some(reason)),
    };
    Arc::new(DispatchAnswer {
        candidates: dispatch.candidates.into_iter().map(Arc::new).collect(),
        uncertain: incomplete_reason.is_some(),
        incomplete_reason,
        incomplete_cause,
        external_body_unavailable: dispatch.external_body_unavailable,
        continuation: dispatch.continuation,
    })
}

/// A sanitizer or transform placed on the ports of one call. `None` matches
/// any input or output.
#[derive(Debug, Clone)]
pub struct Annotation {
    pub input: Option<PartialFlowPort>,
    pub output: Option<PartialFlowPort>,
    pub hop: Hop,
}

/// A matched transform: its own flow from a call input to a call output.
#[derive(Debug, Clone)]
pub struct Link {
    pub input: PartialFlowPort,
    pub output: PartialFlowPort,
    pub hop: Hop,
}

#[derive(Debug, Clone, Copy)]
enum Work {
    Item(usize),
    Reach(usize),
}

fn capture_completeness(
    heap: &mut RetainedHeap,
    completeness: &Completeness,
) -> Option<Completeness> {
    match completeness {
        Completeness::Complete => (!heap.is_refused()).then_some(Completeness::Complete),
        Completeness::Incomplete { cause, reason } => {
            let funded = heap.allocation_bytes(reason.len());
            if !heap.reserve_scratch(funded) {
                return None;
            }
            let copied = reason.clone();
            if !copied.is_empty() {
                heap.adopt_allocation(copied.as_ptr() as usize, copied.len(), funded);
            }
            if heap.is_refused() {
                let bytes = funded;
                drop(copied);
                heap.release_scratch(bytes);
                None
            } else {
                Some(Completeness::Incomplete {
                    cause: *cause,
                    reason: copied,
                })
            }
        }
    }
}

fn capture_slots<T: Clone>(
    heap: &mut RetainedHeap,
    len: usize,
    nested_bytes: usize,
) -> Option<(Box<[Option<T>]>, usize)> {
    let Some(bytes) = len
        .checked_mul(std::mem::size_of::<Option<T>>())
        .map(|bytes| heap.allocation_bytes(bytes))
        .and_then(|bytes| bytes.checked_add(nested_bytes))
    else {
        heap.refuse();
        return None;
    };
    if !heap.reserve_scratch(bytes) {
        return None;
    }
    // Exact one-shot storage: no growth or replacement while a registered owner lives.
    let mut slots = Box::<[Option<T>]>::new_uninit_slice(len);
    for slot in &mut slots {
        slot.write(None);
    }
    // SAFETY: every slot was initialized to None above.
    let slots = unsafe { slots.assume_init() };
    Some((slots, bytes))
}

fn finish_capture<T>(
    heap: &mut RetainedHeap,
    slots: Box<[Option<T>]>,
    bytes: usize,
) -> Option<Box<[Option<T>]>> {
    if bytes == 0 {
        return Some(slots);
    }
    let root_bytes = std::mem::size_of_val(slots.as_ref());
    if !heap.is_refused() {
        // Nested clones have already transferred each actual allocation. Any
        // unused Vec-capacity allowance belongs to this grant and is refunded.
        heap.adopt_allocation(slots.as_ptr() as usize, root_bytes, bytes);
    }
    if heap.is_refused() {
        drop(slots);
        heap.release_scratch(bytes);
        None
    } else {
        Some(slots)
    }
}

struct QueryReservation {
    _guard: Box<dyn std::any::Any + Send + Sync>,
}

pub(super) struct DecisionMapOwner<Function> {
    pub(super) calls: HashMap<DurableCallSiteKey, ResolvedCall<Function>>,
    _table: Option<QueryReservation>,
    _storage: QueryReservation,
}

/// Decisions and their leases are shared by report provenance and optional
/// retained inputs. The Arc is admitted before the first decision, then is
/// uniquely mutable until the completed search hands it to those consumers.
struct DecisionTable<Function> {
    empty: HashMap<DurableCallSiteKey, ResolvedCall<Function>>,
    shared: Option<Arc<DecisionMapOwner<Function>>>,
}

impl<Function> Default for DecisionTable<Function> {
    fn default() -> Self {
        Self {
            empty: HashMap::default(),
            shared: None,
        }
    }
}

impl<Function> std::ops::Deref for DecisionTable<Function> {
    type Target = HashMap<DurableCallSiteKey, ResolvedCall<Function>>;
    fn deref(&self) -> &Self::Target {
        self.shared
            .as_ref()
            .map_or(&self.empty, |owner| &owner.calls)
    }
}

impl<Function> std::ops::DerefMut for DecisionTable<Function> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match &mut self.shared {
            Some(owner) => {
                &mut Arc::get_mut(owner)
                    .expect("search uniquely owns decisions")
                    .calls
            }
            None => &mut self.empty,
        }
    }
}

impl<Function> DecisionTable<Function> {
    fn admit<P: CompositionProvider>(&mut self, provider: &P) -> bool {
        if self.shared.is_some() {
            return true;
        }
        let (layout, _) = std::alloc::Layout::new::<[usize; 2]>()
            .extend(std::alloc::Layout::new::<DecisionMapOwner<Function>>())
            .expect("valid Arc layout");
        let bytes =
            brokk_bifrost_core::allocation_size::allocation_size(layout.pad_to_align().size());
        let Some(storage) = provider.reserve_call_frontier(bytes) else {
            return false;
        };
        debug_assert!(self.empty.is_empty());
        self.shared = Some(Arc::new(DecisionMapOwner {
            calls: std::mem::take(&mut self.empty),
            _table: None,
            _storage: QueryReservation { _guard: storage },
        }));
        true
    }

    fn grow<P: CompositionProvider>(&mut self, provider: &P) -> bool {
        let owner = Arc::get_mut(self.shared.as_mut().expect("decision owner admitted"))
            .expect("search uniquely owns decisions");
        let mut guard = owner._table.take().map(|reservation| reservation._guard);
        let result = grow_frontier_map(provider, &mut owner.calls, &mut guard);
        owner._table = guard.map(|guard| QueryReservation { _guard: guard });
        result
    }
}

#[cfg(test)]
pub(super) fn test_decision_map(
    call: DurableCallSiteKey,
    transfer: super::ClosedCallTransfer,
    exceptional: Option<brokk_bifrost_analysis::analyzer::semantic::ClosedCallExitTransfer>,
    member_model_used: bool,
) -> Arc<DecisionMapOwner<crate::taint::TaintEdgeFunction>> {
    let dispatch = Arc::new(DispatchAnswer {
        candidates: Vec::new(),
        uncertain: false,
        incomplete_reason: None,
        incomplete_cause: None,
        external_body_unavailable: None,
        continuation: HopQuality::CERTAIN,
    });
    let decision = ResolvedCall {
        transfer,
        exceptional,
        dispatch,
        exact_dispatch: None,
        model: None,
        member_model_used,
        reservation: Arc::new(QueryReservation {
            _guard: Box::new(()),
        }),
    };
    Arc::new(DecisionMapOwner {
        calls: HashMap::from_iter([(call, decision)]),
        _table: None,
        _storage: QueryReservation {
            _guard: Box::new(()),
        },
    })
}

impl<Function> std::fmt::Debug for DecisionMapOwner<Function> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DecisionMapOwner(..)")
    }
}

impl<Function> DecisionMapOwner<Function> {
    pub(super) fn retained_guard_storage(&self, heap: &mut RetainedHeap) {
        fn guard(value: &QueryReservation, heap: &mut RetainedHeap) {
            let raw = std::mem::size_of_val(value._guard.as_ref());
            if raw != 0 {
                let identity = value._guard.as_ref() as *const _ as *const () as usize;
                heap.allocation(identity, raw);
            }
        }
        guard(&self._storage, heap);
        if let Some(table) = &self._table {
            guard(table, heap);
        }
        for decision in self.calls.values() {
            heap.arc(&decision.reservation, |reservation, heap| {
                guard(reservation, heap)
            });
        }
    }
}

struct CandidateInventory {
    calls: std::collections::HashSet<CallSiteId>,
    _reservation: Option<Box<dyn std::any::Any + Send + Sync>>,
}

#[doc(hidden)]
pub type FrontierGuard = Box<dyn std::any::Any + Send + Sync>;
type CallMasks = Option<(
    std::collections::HashSet<CallSiteId>,
    Option<FrontierGuard>,
    Option<brokk_bifrost_analysis::analyzer::semantic::ExactProcedureIdentity>,
)>;
type CfgFrontiers =
    HashMap<(DurableProcedureKey, ProgramPointId), (Reachability<ProgramPointId>, FrontierGuard)>;

/// The live candidate table becomes the report's witness mask. Fields drop
/// in declaration order: entries and their leases precede the table and Arc
/// allocation leases. Outcome clones share this owner and every lease.
pub(super) struct CandidateMapOwner {
    calls: HashMap<DurableProcedureKey, Option<CandidateInventory>>,
    table: Option<FrontierGuard>,
    _storage: FrontierGuard,
}

impl std::fmt::Debug for CandidateMapOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CandidateMapOwner(..)")
    }
}

impl CandidateMapOwner {
    pub(super) fn get_nonempty(
        &self,
        procedure: &DurableProcedureKey,
    ) -> Option<&std::collections::HashSet<CallSiteId>> {
        self.calls
            .get(procedure)
            .and_then(Option::as_ref)
            .map(|inventory| &inventory.calls)
            .filter(|calls| !calls.is_empty())
    }
}

/// Empty and legacy-only inventories remain local and allocate no shared
/// owner. A frontier table becomes shared before its first nonempty entry and
/// remains uniquely mutable until it is handed to the outcome.
#[derive(Default)]
struct CandidateTable {
    local: HashMap<DurableProcedureKey, Option<CandidateInventory>>,
    local_table: Option<FrontierGuard>,
    shared: Option<Arc<CandidateMapOwner>>,
}

impl std::ops::Deref for CandidateTable {
    type Target = HashMap<DurableProcedureKey, Option<CandidateInventory>>;
    fn deref(&self) -> &Self::Target {
        self.shared
            .as_ref()
            .map_or(&self.local, |owner| &owner.calls)
    }
}

impl std::ops::DerefMut for CandidateTable {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match &mut self.shared {
            Some(owner) => {
                &mut Arc::get_mut(owner)
                    .expect("search uniquely owns candidates")
                    .calls
            }
            None => &mut self.local,
        }
    }
}

impl CandidateTable {
    fn share<P: CompositionProvider>(&mut self, provider: &P) -> bool {
        if self.shared.is_some() {
            return true;
        }
        let (layout, _) = std::alloc::Layout::new::<[usize; 2]>()
            .extend(std::alloc::Layout::new::<CandidateMapOwner>())
            .expect("valid Arc layout");
        let bytes =
            brokk_bifrost_core::allocation_size::allocation_size(layout.pad_to_align().size());
        let Some(storage) = provider.reserve_call_frontier(bytes) else {
            return false;
        };
        self.shared = Some(Arc::new(CandidateMapOwner {
            calls: std::mem::take(&mut self.local),
            table: self.local_table.take(),
            _storage: storage,
        }));
        true
    }

    fn grow<P: CompositionProvider>(&mut self, provider: &P) -> bool {
        match &mut self.shared {
            Some(owner) => {
                let owner = Arc::get_mut(owner).expect("search uniquely owns candidates");
                grow_frontier_map(provider, &mut owner.calls, &mut owner.table)
            }
            None => grow_frontier_map(provider, &mut self.local, &mut self.local_table),
        }
    }
}

/// Fund the replacement table while the old table is still live.
fn grow_frontier_map<P, K, V>(
    provider: &P,
    map: &mut HashMap<K, V>,
    owner: &mut Option<FrontierGuard>,
) -> bool
where
    P: CompositionProvider,
    K: Eq + std::hash::Hash,
{
    grow_frontier_map_with(map, owner, |bytes| provider.reserve_call_frontier(bytes))
}

/// Grow a disposable query-local index under the caller's reservation policy.
/// On allocator over-capacity refusal this clears the map and releases its
/// owner, so durable receipts and their leases must live in a separate owner.
#[doc(hidden)]
pub fn grow_frontier_map_with<K, V, S>(
    map: &mut std::collections::HashMap<K, V, S>,
    owner: &mut Option<FrontierGuard>,
    reserve: impl FnOnce(usize) -> Option<FrontierGuard>,
) -> bool
where
    K: Eq + std::hash::Hash,
    S: std::hash::BuildHasher + Default,
{
    if map.len() < map.capacity() {
        return true;
    }
    let desired = if map.capacity() == 0 {
        3
    } else {
        let Some(desired) = map.capacity().checked_mul(2) else {
            return false;
        };
        desired
    };
    // Same table layout as retained_hash_table_bytes, but reject arithmetic
    // overflow before reserving or asking the allocator for a larger table.
    let table = |capacity: usize| -> Option<usize> {
        if capacity == 0 {
            return Some(0);
        }
        let buckets = capacity
            .checked_mul(8)?
            .div_ceil(7)
            .checked_next_power_of_two()?;
        let raw = buckets
            .checked_mul(std::mem::size_of::<(K, V)>().checked_add(1)?)?
            .checked_add(16)?;
        let bytes = brokk_bifrost_core::allocation_size::allocation_size(raw);
        (bytes != usize::MAX).then_some(bytes)
    };
    let Some(bytes) = table(desired) else {
        return false;
    };
    let Some(reservation) = reserve(bytes) else {
        return false;
    };
    if map.try_reserve(desired.saturating_sub(map.len())).is_err() {
        return false;
    }
    if table(map.capacity()).is_none_or(|actual| actual > bytes) {
        *map = std::collections::HashMap::with_hasher(S::default());
        *owner = None;
        return false;
    }
    *owner = Some(reservation);
    true
}

fn call_id_table_bytes(count: usize) -> usize {
    let capacity = if count == 0 { 0 } else { count.max(3) };
    brokk_bifrost_core::allocation_size::allocation_size(
        brokk_bifrost_analysis::analyzer::semantic::service::retained_hash_table_bytes::<CallSiteId>(
            capacity,
        ),
    )
}

impl std::ops::Deref for CandidateInventory {
    type Target = std::collections::HashSet<CallSiteId>;

    fn deref(&self) -> &Self::Target {
        &self.calls
    }
}

impl std::fmt::Debug for QueryReservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("QueryReservation(..)")
    }
}

#[derive(Debug)]
pub struct SearchInputs<Fact, Function> {
    pub execution_roots: Vec<DurableProcedureKey>,
    pub object_roots: Vec<ObjectAnchor>,
    pub endpoint_projections: bool,
    pub accepted: HashMap<ValueFlowSinkId, Fact>,
    pub sources: Vec<BoundSource<Fact>>,
    pub sources_in: HashMap<DurableProcedureKey, Vec<ComposedSourceId>>,
    pub sinks_in: HashMap<DurableProcedureKey, Vec<ValueFlowSinkId>>,
    pub annotations: HashMap<DurableCallSiteKey, Vec<Annotation>>,
    pub links: HashMap<DurableCallSiteKey, Vec<Link>>,
    pub sanitizers_resolved: bool,
    pub procedures: HashMap<DurableProcedureKey, Option<Arc<ProcedureData<Function>>>>,
    pub interiors: HashMap<DurableProcedureKey, Option<Arc<InteriorIndex>>>,
    /// Qualified member facts have ordinary projections and never share
    /// indexes with scalar exact-certificate facts.
    pub member_procedures: HashMap<DurableProcedureKey, Option<Arc<ProcedureData<Function>>>>,
    pub member_interiors: HashMap<DurableProcedureKey, Option<Arc<InteriorIndex>>>,
    pub(super) decision_receipts: Option<Arc<DecisionMapOwner<Function>>>,
    pub location_interiors: HashMap<(DurableProcedureKey, CallerLocation), LocationInteriorInput>,
    pub modeled_reader_origins:
        HashMap<(DurableProcedureKey, CallerLocation), Vec<AbstractLocation>>,
    pub handles: HashMap<DurableProcedureKey, ProcedureHandleInput>,
    pub dispatches: HashMap<DurableCallSiteKey, Arc<DispatchAnswer>>,
    pub dispatched_models: HashMap<DurableCallSiteKey, Option<Arc<CallModel<Function>>>>,
    pub models: HashMap<DurableCallSiteKey, Option<Arc<CallModel<Function>>>>,
    pub callers: HashMap<DurableProcedureKey, Arc<CallerInput>>,
    pub parents: HashMap<DurableProcedureKey, Option<DurableProcedureKey>>,
    pub store_writes: Vec<StoreWriteObservation>,
    pub store_writes_in: HashMap<DurableProcedureKey, Vec<usize>>,
    // Declared last: indexed projection owners drop before their leases.
    frontier_reservations: Vec<QueryReservation>,
    frontier_reservation_storage: Option<QueryReservation>,
}

#[derive(Debug)]
pub struct ProcedureHandleInput {
    pub procedure: ProcedureHandle,
    /// The original empty request used solely to acquire a live handle.
    pub acquisition: Option<InteriorInput>,
}

struct Search<'a, 'capture, Provider, L>
where
    Provider: CompositionProvider,
    L: ComposeLabels<Fact = Provider::Fact, Function = Provider::Function>,
{
    inputs: SearchInputs<L::Fact, L::Function>,
    capture: Option<&'capture mut RetainedHeap>,

    object_reaches: Vec<ObjectReach<L::Fact>>,
    certified_procedure_reaches: Option<Vec<ExecutionReach>>,
    certificate_arena: Arc<ExecutionCertificateArena>,
    execution_hop_arena: Arc<ExecutionHopArena>,
    value_flow: Option<&'a ValueFlowPlan>,
    provider: &'a Provider,
    budget: CompositionBudget,
    active_member: bool,
    original_budget: CompositionBudget,
    // The procedure lane counts distinct procedures across discarded passes.
    /// Query-local candidate inventory and admitted transfer answers. These
    /// never cross a policy query or its input/epoch checks.
    closed_candidates: CandidateTable,
    closed_transfers: HashMap<
        (
            DurableCallSiteKey,
            brokk_bifrost_analysis::analyzer::semantic::CallContinuationKind,
        ),
        super::ClosedCallTransfer,
    >,
    /// Stable per-occurrence selections are reused throughout this search.
    call_decisions: DecisionTable<L::Function>,
    /// A provisional head exposes unresolved ports without their strong kills.
    cfg_frontiers: CfgFrontiers,
    cfg_frontiers_storage: Option<FrontierGuard>,
    sinks: Vec<ValueFlowSinkId>,
    /// The label functions of every path key and hop of this search.
    functions: LabelFunctions<L>,
    /// Every source the search can reach: the query's, then those matched on
    /// the frontier.
    execution_sources: Vec<ExecutionSource<L::Fact>>,
    execution_source_ids: HashMap<(ExecutionTarget, Box<str>, Option<ExecutionArmContext>), usize>,
    execution_reaches: Vec<ExecutionReach>,
    execution_procedure_reaches: Vec<ExecutionReach>,
    execution_procedure_reach_ids: HashMap<(ExecutionCertificate, DurableProcedureKey), usize>,
    execution_reach_ids: HashMap<
        (
            DurableProcedureKey,
            usize,
            LabelFunctionId,
            Option<ExecutionArmContext>,
        ),
        usize,
    >,
    execution_visited: HashSet<DurableProcedureKey>,
    /// Procedures in the order their flows were read.
    visited: Vec<DurableProcedureKey>,
    /// Execution/object procedures whose work was actually processed.
    processed_special: Vec<DurableProcedureKey>,
    processed_special_set: HashSet<DurableProcedureKey>,
    /// Proven origins already read for component consumption. Reuse them for
    /// modeled-writer checks instead of asking for a second storage binding.
    modeled_reader_origin_count: usize,
    items: Vec<Item>,
    item_ids: HashMap<ItemKey, usize>,
    reaches: Vec<Reach>,
    reach_ids: HashMap<ReachKey, usize>,
    reaches_by_root: HashMap<Root, Vec<usize>>,
    /// Items at a formal of their root's own procedure, by root.
    summaries: HashMap<Root, Vec<usize>>,
    summary_items: HashSet<usize>,
    call_waiters: HashMap<Root, Vec<CallWaiter>>,
    registered_call_waiters: HashSet<(usize, Root)>,
    capture_waiters: HashMap<Root, Vec<CaptureWaiter>>,
    registered_capture_waiters: HashSet<(usize, Root)>,
    store_waiters: HashMap<Root, Vec<StoreWaiter>>,
    registered_store_waiters: HashSet<(usize, Root)>,
    work: Vec<Work>,
    incomplete: Vec<Incompleteness>,
    incomplete_seen: HashSet<Incompleteness>,
    abstained: Vec<DurableCallSiteKey>,
    abstained_seen: HashSet<DurableCallSiteKey>,
    stopped: bool,
    demand: SearchDemand,
    demand_satisfied: bool,
    demand_pairs: PairDemand,
    demand_changed_reaches: Vec<usize>,
    refined_pairs: Option<Vec<SourceSinkPair>>,
    strict_pairs: Vec<SourceSinkPair>,
    barrier_notes: Vec<super::ValueTypeBarrierFindingNotes>,
    recorded_supports: usize,
    recorded_edges: usize,
    chop_procedures: usize,
    refinement_chop: std::collections::HashSet<DurableProcedureKey>,
    extra_proof_lookups: usize,
    changed_edge_qualities: usize,
    baseline_candidate_pairs: usize,
    strict_replays: usize,
    changed_edges: HashSet<Hop>,
}

/// Run stage 1 over every bound sink of the query.
pub(super) fn search_pairs<'a, Provider, L>(
    query: ComposeQuery<'a, L>,
    provider: &'a Provider,
    budget: CompositionBudget,
    request: &mut SemanticRequest<'_>,
) -> Result<SearchOutcome<L>, ComposeError>
where
    Provider: CompositionProvider,
    L: ComposeLabels<Fact = Provider::Fact, Function = Provider::Function>,
{
    let (search, stats, refused) = run_search(
        query,
        provider,
        budget,
        request,
        None,
        SearchDemand::Exhaustive,
    )?;
    Ok(finish_search(search, stats, refused).0)
}

pub(super) fn search_pairs_with_demand<'a, Provider, L>(
    query: ComposeQuery<'a, L>,
    demand: SearchDemand,
    provider: &'a Provider,
    budget: CompositionBudget,
    request: &mut SemanticRequest<'_>,
) -> Result<SearchOutcome<L>, ComposeError>
where
    Provider: CompositionProvider,
    L: ComposeLabels<Fact = Provider::Fact, Function = Provider::Function>,
{
    if let SearchDemand::PairWitnesses {
        source_candidates,
        sink_candidates,
    } = &demand
    {
        assert!(!provider.has_value_type_barriers());
        assert!(query.sanitizers.is_empty());
        assert!(query.transforms.is_empty());
        assert!(query.certified_procedure_reaches.is_none());
        assert_eq!(source_candidates.len(), query.sources.len());
        assert_eq!(sink_candidates.len(), query.sinks.len());
    }
    let (search, stats, refused) = run_search(query, provider, budget, request, None, demand)?;
    Ok(finish_search(search, stats, refused).0)
}

pub(super) struct RetainedSearch<L: ComposeLabels> {
    pub outcome: SearchOutcome<L>,
    pub inputs: SearchInputs<L::Fact, L::Function>,
}

pub(super) fn search_pairs_retaining<'a, Provider, L>(
    query: ComposeQuery<'a, L>,
    provider: &'a Provider,
    budget: CompositionBudget,
    request: &mut SemanticRequest<'_>,
    capture: &mut RetainedHeap,
) -> Result<RetainedSearch<L>, ComposeError>
where
    Provider: CompositionProvider,
    L: ComposeLabels<Fact = Provider::Fact, Function = Provider::Function>,
{
    let (search, stats, refused) = run_search(
        query,
        provider,
        budget,
        request,
        Some(capture),
        SearchDemand::Exhaustive,
    )?;
    let (outcome, inputs) = finish_search(search, stats, refused);
    Ok(RetainedSearch { outcome, inputs })
}

fn run_search<'a, 'capture, Provider, L>(
    query: ComposeQuery<'a, L>,
    provider: &'a Provider,
    budget: CompositionBudget,
    request: &mut SemanticRequest<'_>,
    capture: Option<&'capture mut RetainedHeap>,
    demand: SearchDemand,
) -> Result<(Search<'a, 'capture, Provider, L>, SearchStats, bool), ComposeError>
where
    Provider: CompositionProvider,
    L: ComposeLabels<Fact = Provider::Fact, Function = Provider::Function>,
{
    let mut search = Search::new(query, provider, budget, capture);
    if let SearchDemand::PairWitnesses {
        source_candidates,
        sink_candidates,
    } = &demand
    {
        search.demand_pairs = PairDemand::new(source_candidates, sink_candidates);
    }
    search.demand = demand;
    let (stats, refused) = run_search_pass(&mut search, request)?;
    search.activate_lane(false);
    let refused = if refused
        || search.stopped
        || request.stop_observed()
        || request.cancellation.is_cancelled()
        || !search.publication_allowed(request)
    {
        if let Some(heap) = search.capture.as_deref_mut() {
            heap.refuse();
        }
        true
    } else {
        false
    };
    Ok((search, stats, refused))
}

fn run_search_pass<Provider, L>(
    search: &mut Search<'_, '_, Provider, L>,
    request: &mut SemanticRequest<'_>,
) -> Result<(SearchStats, bool), ComposeError>
where
    Provider: CompositionProvider,
    L: ComposeLabels<Fact = Provider::Fact, Function = Provider::Function>,
{
    let value_flow = search.value_flow;
    let provider = search.provider;
    let budget = search.budget;
    let acquisition = (|| -> Result<(), ComposeError> {
        for anchor in search.inputs.object_roots.clone() {
            search.add_item(
                anchor.procedure.clone(),
                Root::Object(Box::new(anchor.clone())),
                Endpoint::Object(Box::new(anchor)),
                LabelFunctionId::IDENTITY,
                HopQuality::CERTAIN,
                Derivation::Root,
            );
        }
        for procedure in search.inputs.execution_roots.clone() {
            search.add_item(
                procedure.clone(),
                Root::Execution(Box::new(procedure.clone())),
                Endpoint::Execution(Box::new(ExecutionTarget::Procedure(Box::new(procedure)))),
                LabelFunctionId::IDENTITY,
                HopQuality::CERTAIN,
                Derivation::Root,
            );
        }
        // Every bound endpoint must carry proven and complete selector evidence,
        // as the ICFG engine's plan requires of its endpoints, whether or not a
        // path reaches them. The plan's sources are noted as `Search::new` adds
        // them, and a source matched on the frontier as the search enters its
        // procedure.
        for index in 0..search.sinks.len() {
            let sink = search.sinks[index];
            let spec = value_flow
                .expect("a value sink has a value plan")
                .sink(sink)
                .expect("a selected sink names a bound sink of the plan");
            if !evidence_quality(spec.proof(), spec.completeness()).is_certain() {
                search.note(Incompleteness::SinkEvidence {
                    cause: super::IncompleteCause::Operational(super::OperationalCause::Provider),
                    point: spec.point().clone(),
                });
            }
        }
        for index in 0..search.sinks.len() {
            let sink = search.sinks[index];
            let spec = value_flow
                .expect("a value sink has a value plan")
                .sink(sink)
                .expect("a bound sink names a sink of its plan");
            let procedure = spec.point().procedure().durable_key();
            // The ICFG engine materializes a meeting on the edges that leave the
            // sink's point. At a call's point those are the call's own edges, and
            // their best quality is the call's continuation quality: a call with
            // an entered body or a replacing model also has the caller's proven
            // and complete continuation edge, which no call edge can improve on.
            let quality = match invoked_call_at(spec.point()).map_err(provider_error)? {
                Some(call) => {
                    search
                        .dispatch(&(procedure.clone(), call), request)?
                        .continuation
                }
                None => HopQuality::CERTAIN,
            }
            .conjoin(evidence_quality(spec.proof(), spec.completeness()));
            if spec
                .point()
                .procedure()
                .semantics()
                .lexical_parent()
                .is_some()
                && let Some(reaches) = &search.certified_procedure_reaches
            {
                let matching = reaches
                .iter()
                .filter(|reach| {
                    matches!(&reach.target, ExecutionReachTarget::Procedure(target) if target.as_ref() == &procedure)
                })
                .cloned()
                .collect::<Vec<_>>();
                if matching.is_empty() {
                    search.note(Incompleteness::Execution {
                        cause: super::IncompleteCause::Operational(
                            super::OperationalCause::Provider,
                        ),
                        procedure: procedure.clone(),
                        reason: "nested sink has no admitted invoked instance".into(),
                    });
                    search.add_item(
                        procedure,
                        Root::Sink(sink, None),
                        Endpoint::Sink(sink),
                        LabelFunctionId::IDENTITY,
                        quality.conjoin(HopQuality::UNCERTAIN),
                        Derivation::Root,
                    );
                } else {
                    // One invoked returned instance does not certify other calls
                    // of the same factory. Keep an open seed for each unmatched
                    // creation prefix so its source path cannot disappear.
                    let unmatched_factory = matching.iter().any(|invoked| {
                    let Some(step) = invoked.certificate.last() else {
                        return false;
                    };
                    let Some(instance) = step.instance.as_ref() else {
                        return false;
                    };
                    reaches.iter().any(|producer| {
                        matches!(&producer.target, ExecutionReachTarget::Procedure(target) if target.as_ref() == &instance.producer)
                            && producer.certificate.same_root(&invoked.certificate)
                            && producer.certificate.last().is_some_and(|step| {
                                Some(&step.call) != instance.factory_call.as_ref()
                            })
                    })
                });
                    if unmatched_factory {
                        search.note(Incompleteness::Execution {
                            cause: super::IncompleteCause::Operational(
                                super::OperationalCause::Provider,
                            ),
                            procedure: procedure.clone(),
                            reason:
                                "factory has a creation prefix without this callable invocation"
                                    .into(),
                        });
                        search.add_item(
                            procedure.clone(),
                            Root::Sink(sink, None),
                            Endpoint::Sink(sink),
                            LabelFunctionId::IDENTITY,
                            quality.conjoin(HopQuality::UNCERTAIN),
                            Derivation::Root,
                        );
                    }
                    for reach in matching {
                        let certified = reach.certificate.last().is_some_and(|step| {
                            step.target == ExecutionTarget::Procedure(Box::new(procedure.clone()))
                                && step.instance.is_some()
                        }) || (reach.certificate.is_root()
                            && reach.certificate.root() == procedure);
                        if !certified {
                            search.note(Incompleteness::Execution {
                                cause: super::IncompleteCause::Operational(
                                    super::OperationalCause::Provider,
                                ),
                                procedure: procedure.clone(),
                                reason: "nested sink instance has no exact creation certificate"
                                    .into(),
                            });
                        }
                        search.add_item(
                            procedure.clone(),
                            Root::Sink(sink, Some(reach.certificate)),
                            Endpoint::Sink(sink),
                            LabelFunctionId::IDENTITY,
                            quality.conjoin(if certified {
                                reach.quality
                            } else {
                                HopQuality::UNCERTAIN
                            }),
                            Derivation::Root,
                        );
                    }
                }
            } else {
                search.add_item(
                    procedure,
                    Root::Sink(sink, None),
                    Endpoint::Sink(sink),
                    LabelFunctionId::IDENTITY,
                    quality,
                    Derivation::Root,
                );
            }
        }
        let trace_search = std::env::var_os("BIFROST_TIMING").is_some();
        let mut traced_items = 0usize;
        let search_start = std::time::Instant::now();
        while let Some(work) = search.work.pop() {
            traced_items += 1;
            if trace_search && (traced_items == 1 || traced_items.is_multiple_of(100)) {
                brokk_bifrost_core::profiling::emit_line(format!(
                    "[bifrost-timing] NOTE composition.search items={traced_items} queued={} retained={} elapsed={:?}",
                    search.work.len(),
                    search.items.len(),
                    search_start.elapsed()
                ));
            }
            if search.stopped || search.demand_satisfied {
                break;
            }
            if request.cancellation.is_cancelled() {
                search.note(Incompleteness::Cancelled);
                break;
            }
            if request.stop_observed() {
                search.note(Incompleteness::Budget(BudgetLane::Semantic));
                break;
            }
            match work {
                Work::Item(item) => search.process_item(item, request)?,
                Work::Reach(reach) => search.process_reach(reach),
            }
            if request.cancellation.is_cancelled() {
                search.note(Incompleteness::Cancelled);
                break;
            }
            if request.stop_observed() {
                search.note(Incompleteness::Budget(BudgetLane::Semantic));
                break;
            }
            if !search.demand_changed_reaches.is_empty() {
                search.demand_satisfied = search.demand_is_satisfied();
            }
            if search.demand_satisfied {
                break;
            }
            if trace_search && traced_items == 1 {
                brokk_bifrost_core::profiling::emit_line(format!(
                    "[bifrost-timing] NOTE composition.search first_item_done elapsed={:?}",
                    search_start.elapsed()
                ));
            }
        }
        if trace_search {
            brokk_bifrost_core::profiling::emit_line(format!(
                "[bifrost-timing] NOTE composition.search complete items={traced_items} limits={budget:?} elapsed={:?}",
                search_start.elapsed()
            ));
        }
        if !request.stop_observed() {
            let mut checked = search.visited.clone();
            let mut value_visited = checked.iter().cloned().collect::<HashSet<_>>();
            let mut checked_set = value_visited.clone();
            for procedure in &search.processed_special {
                if checked_set.insert(procedure.clone()) {
                    checked.push(procedure.clone());
                }
            }
            let witness_procedures = search.demand_satisfied.then(|| search.witness_procedures());
            if let Some(procedures) = &witness_procedures {
                let mut missing: Vec<_> = procedures
                    .iter()
                    .filter(|procedure| !checked_set.contains(*procedure))
                    .cloned()
                    .collect();
                missing.sort();
                for procedure in missing {
                    checked_set.insert(procedure.clone());
                    checked.push(procedure);
                }
                value_visited.extend(procedures.iter().cloned());
            }
            for procedure in checked {
                if witness_procedures
                    .as_ref()
                    .is_some_and(|procedures| !procedures.contains(&procedure))
                {
                    continue;
                }
                let result = provider.static_loads(&procedure, request);
                if request.cancellation.is_cancelled() {
                    search.note(Incompleteness::Cancelled);
                    break;
                }
                if request.stop_observed() {
                    search.note(Incompleteness::Budget(BudgetLane::Semantic));
                    break;
                }
                let static_loads =
                    match result.map_err(|error| classified_provider_error(provider, error)) {
                        Ok(inventory) => inventory,
                        Err(ComposeError::AcquisitionRefused(refusal)) => {
                            search.note(Incompleteness::Execution {
                                procedure,
                                reason: refusal.to_string().into_boxed_str(),
                                cause: super::IncompleteCause::Content,
                            });
                            continue;
                        }
                        Err(error) => return Err(error),
                    };
                // Execution and object traversal can visit a procedure
                // without opening its value-flow frontier. Check its static
                // loads, but do not ask for ordinary value openness there.
                let openness = if !value_visited.contains(&procedure) {
                    None
                } else if let Openness::Open {
                    residual,
                    residual_causes,
                    relation_cause,
                    cause,
                    blocked,
                    status,
                    reason,
                } = if provider.supports_call_frontier() {
                    let reached = search
                        .call_decisions
                        .keys()
                        .filter_map(|(owner, call)| (owner == &procedure).then_some(*call))
                        .collect::<std::collections::HashSet<_>>();
                    provider.openness_for_calls(&procedure, &reached, request)
                } else {
                    provider.openness(&procedure, request)
                }
                .map_err(|error| classified_provider_error(provider, error))?
                {
                    Some((
                        residual,
                        residual_causes,
                        relation_cause,
                        cause,
                        blocked,
                        status,
                        reason,
                    ))
                } else {
                    None
                };
                if request.cancellation.is_cancelled() {
                    search.note(Incompleteness::Cancelled);
                    break;
                }
                if request.stop_observed() {
                    search.note(Incompleteness::Budget(BudgetLane::Semantic));
                    break;
                }
                if let Some((
                    residual,
                    residual_causes,
                    relation_cause,
                    cause,
                    blocked,
                    status,
                    reason,
                )) = openness
                {
                    search.note(Incompleteness::Open {
                        procedure,
                        static_identity: static_loads.selected,
                        static_locations: static_loads.locations.into_boxed_slice(),
                        residual,
                        residual_causes,
                        relation_cause,
                        cause: match (cause, static_loads.cause) {
                            (
                                super::IncompleteCause::Content,
                                Some(operational @ super::IncompleteCause::Operational(_)),
                            ) => operational,
                            (existing, _) => existing,
                        },
                        blocked,
                        status: status.merge(static_loads.status),
                        reason,
                    });
                } else if static_loads.cause.is_some()
                    || !static_loads.status.is_complete()
                    || !static_loads.locations.is_empty()
                {
                    search.note(Incompleteness::Open {
                        procedure,
                        static_identity: static_loads.selected,
                        static_locations: static_loads.locations.into_boxed_slice(),
                        residual: Box::default(),
                        residual_causes: Box::default(),
                        relation_cause: None,
                        cause: static_loads
                            .cause
                            .unwrap_or(super::IncompleteCause::Content),
                        blocked: None,
                        status: static_loads.status,
                        reason: "static state is not transported by composition".into(),
                    });
                }
            }
        }
        // Refinement uses recorded derivations only. It cannot spend a fresh
        // topology budget or discover another source, edge or procedure.
        if !request.stop_observed() && provider.has_value_type_barriers() {
            search.refine(request)?;
        }
        if trace_search {
            brokk_bifrost_core::profiling::emit_line(format!(
                "[bifrost-timing] NOTE composition.search reasons={:?} limits={budget:?}",
                search
                    .incomplete
                    .iter()
                    .map(|reason| (reason.cause(), reason))
                    .collect::<Vec<_>>()
            ));
        }
        Ok(())
    })();
    let refused = match acquisition {
        Ok(()) => false,
        Err(_) if request.cancellation.is_cancelled() => {
            search.note(Incompleteness::Cancelled);
            true
        }
        Err(_) if request.stop_observed() => {
            search.note(Incompleteness::Budget(BudgetLane::Semantic));
            true
        }
        Err(_) if search.stopped => true,
        Err(ComposeError::AcquisitionRefused(refusal)) => {
            search.note(Incompleteness::ExecutionRoots {
                reason: refusal.to_string().into_boxed_str(),
                cause: super::IncompleteCause::Content,
            });
            true
        }
        Err(error) => {
            // Adopted cache owners drop on this error path; terminal refusal
            // prevents address reuse in another candidate's shared census.
            if let Some(heap) = search.capture.as_deref_mut() {
                heap.refuse();
            }
            return Err(error);
        }
    };
    let stats = SearchStats {
        recorded_supports: search.recorded_supports,
        recorded_edges: search.recorded_edges,
        chop_procedures: search.chop_procedures,
        extra_proof_lookups: search.extra_proof_lookups,
        changed_edge_qualities: search.changed_edge_qualities,
        baseline_candidate_pairs: search.baseline_candidate_pairs,
        strict_replays: search.strict_replays,
        procedures: search.visited.len() + search.execution_visited.len(),
        hops: search.items.len()
            + search.reaches.len()
            + search.execution_reaches.len()
            + search.object_reaches.len()
            + search.execution_procedure_reaches.len(),
        dispatches: search.inputs.dispatches.len(),
        callers: search
            .inputs
            .callers
            .values()
            .map(|calls| calls.len())
            .sum(),
    };
    Ok((stats, refused))
}

fn finish_search<Provider, L>(
    mut search: Search<'_, '_, Provider, L>,
    stats: SearchStats,
    refused: bool,
) -> (SearchOutcome<L>, SearchInputs<L::Fact, L::Function>)
where
    Provider: CompositionProvider,
    L: ComposeLabels<Fact = Provider::Fact, Function = Provider::Function>,
{
    let pairs = if refused { Vec::new() } else { search.pairs() };
    if refused && search.call_decisions.shared.is_none() {
        search.inputs.dispatches.clear();
        search.inputs.dispatched_models.clear();
        search.inputs.models.clear();
    }
    search.inputs.decision_receipts = search.call_decisions.shared.clone();
    search.certificate_arena.seal();
    search.execution_hop_arena.seal();
    let mut outcome = SearchOutcome {
        arena: search.certificate_arena,
        hop_arena: search.execution_hop_arena,
        effective_budget: search.original_budget,
        object_reaches: search.object_reaches,
        execution_sources: search.execution_sources,
        execution_reaches: search.execution_reaches,
        execution_procedure_reaches: search.execution_procedure_reaches,
        pairs,
        strict_pairs: search.strict_pairs,
        sources: std::mem::take(&mut search.inputs.sources),
        functions: search.functions,
        sanitizers_resolved: search.inputs.sanitizers_resolved,
        incomplete: search.incomplete,
        demand_satisfied: search.demand_satisfied,
        abstained: search.abstained,
        stats,
        barrier_notes: search.barrier_notes,
        call_models: std::mem::take(&mut search.inputs.dispatched_models),
        call_ordinary: search.closed_candidates.shared,
        decision_receipts: search.call_decisions.shared,
    };
    if refused {
        outcome.object_reaches.clear();
        outcome.execution_reaches.clear();
        outcome.execution_procedure_reaches.clear();
        outcome.strict_pairs.clear();
        outcome.sanitizers_resolved = false;
    }
    (outcome, search.inputs)
}

pub(super) fn classified_provider_error<P: CompositionProvider>(
    provider: &P,
    error: P::Error,
) -> ComposeError {
    match provider.acquisition_refusal(&error) {
        Some(refusal) => ComposeError::AcquisitionRefused(refusal),
        None => match provider.semantic_provider_error(&error) {
            Some(error) => ComposeError::SemanticProvider(error),
            None => provider_error(error),
        },
    }
}

pub(super) fn provider_error(error: impl std::fmt::Display) -> ComposeError {
    ComposeError::Provider(error.to_string().into_boxed_str())
}

impl<'a, 'capture, Provider, L> Search<'a, 'capture, Provider, L>
where
    Provider: CompositionProvider,
    L: ComposeLabels<Fact = Provider::Fact, Function = Provider::Function>,
{
    fn activate_lane(&mut self, member: bool) {
        if self.active_member != member {
            std::mem::swap(
                &mut self.inputs.procedures,
                &mut self.inputs.member_procedures,
            );
            std::mem::swap(
                &mut self.inputs.interiors,
                &mut self.inputs.member_interiors,
            );
            self.active_member = member;
        }
    }

    /// Recheck operational stops before publishing the finished search.
    fn publication_allowed(&mut self, request: &SemanticRequest<'_>) -> bool {
        if request.cancellation.is_cancelled() {
            self.note(Incompleteness::Cancelled);
            return false;
        }
        if request.stop_observed() {
            self.exhaust(BudgetLane::Semantic);
            return false;
        }
        true
    }

    fn new(
        query: ComposeQuery<'a, L>,
        provider: &'a Provider,
        budget: CompositionBudget,
        capture: Option<&'capture mut RetainedHeap>,
    ) -> Self {
        let ComposeQuery {
            execution_roots,
            object_roots,
            certified_procedure_reaches,
            certificate_arena,
            execution_hop_arena,
            value_flow,
            labels,
            sinks,
            sources,
            sanitizers,
            transforms,
        } = query;
        let endpoint_projections = super::endpoint_projections_enabled(value_flow, provider);
        let sink_order = sinks.iter().map(|(sink, _)| *sink).collect();
        let store_writes = provider.store_writes();
        let mut store_writes_in: HashMap<DurableProcedureKey, Vec<usize>> = HashMap::default();
        for (index, write) in store_writes.iter().enumerate() {
            store_writes_in
                .entry(write.procedure.clone())
                .or_default()
                .push(index);
        }
        let mut sinks_in: HashMap<DurableProcedureKey, Vec<ValueFlowSinkId>> = HashMap::default();
        for (sink, _) in &sinks {
            let spec = value_flow
                .expect("a value sink has a value plan")
                .sink(*sink)
                .expect("a bound sink names a sink of its plan");
            sinks_in
                .entry(spec.point().procedure().durable_key())
                .or_default()
                .push(*sink);
        }
        let mut search = Self {
            capture,
            inputs: SearchInputs {
                execution_roots,
                object_roots,
                endpoint_projections,
                accepted: sinks.into_iter().collect(),
                sources: Vec::new(),
                sources_in: HashMap::default(),
                sinks_in,
                annotations: HashMap::default(),
                links: HashMap::default(),
                sanitizers_resolved: true,
                procedures: HashMap::default(),
                interiors: HashMap::default(),
                member_procedures: HashMap::default(),
                member_interiors: HashMap::default(),
                decision_receipts: None,
                location_interiors: HashMap::default(),
                modeled_reader_origins: HashMap::default(),
                handles: HashMap::default(),
                dispatches: HashMap::default(),
                dispatched_models: HashMap::default(),
                models: HashMap::default(),
                callers: HashMap::default(),
                parents: HashMap::default(),
                store_writes,
                store_writes_in,
                frontier_reservations: Vec::new(),
                frontier_reservation_storage: None,
            },
            object_reaches: Vec::new(),
            certified_procedure_reaches,
            certificate_arena: certificate_arena.unwrap_or_default(),
            execution_hop_arena: execution_hop_arena.unwrap_or_default(),
            value_flow,
            provider,
            budget,
            active_member: false,
            original_budget: budget,
            closed_candidates: CandidateTable::default(),
            closed_transfers: HashMap::default(),
            call_decisions: DecisionTable::default(),
            cfg_frontiers: HashMap::default(),
            cfg_frontiers_storage: None,
            sinks: sink_order,
            functions: LabelFunctions::new(labels),
            execution_sources: Vec::new(),
            execution_source_ids: HashMap::default(),
            execution_reaches: Vec::new(),
            execution_procedure_reaches: Vec::new(),
            execution_procedure_reach_ids: HashMap::default(),
            execution_reach_ids: HashMap::default(),
            execution_visited: HashSet::default(),
            visited: Vec::new(),
            processed_special: Vec::new(),
            processed_special_set: HashSet::default(),
            modeled_reader_origin_count: 0,
            items: Vec::new(),
            item_ids: HashMap::default(),
            reaches: Vec::new(),
            reach_ids: HashMap::default(),
            reaches_by_root: HashMap::default(),
            summaries: HashMap::default(),
            summary_items: HashSet::default(),
            call_waiters: HashMap::default(),
            registered_call_waiters: HashSet::default(),
            capture_waiters: HashMap::default(),
            registered_capture_waiters: HashSet::default(),
            store_waiters: HashMap::default(),
            registered_store_waiters: HashSet::default(),
            work: Vec::new(),
            incomplete: Vec::new(),
            incomplete_seen: HashSet::default(),
            abstained: Vec::new(),
            abstained_seen: HashSet::default(),
            stopped: false,
            demand: SearchDemand::Exhaustive,
            demand_satisfied: false,
            demand_pairs: PairDemand::default(),
            demand_changed_reaches: Vec::new(),
            refined_pairs: None,
            strict_pairs: Vec::new(),
            barrier_notes: Vec::new(),
            recorded_supports: 0,
            recorded_edges: 0,
            chop_procedures: 0,
            refinement_chop: Default::default(),
            extra_proof_lookups: 0,
            changed_edge_qualities: 0,
            baseline_candidate_pairs: 0,
            strict_replays: 0,
            changed_edges: HashSet::default(),
        };
        for source in sources {
            search.add_source(source);
        }
        for sanitizer in &sanitizers {
            search.place_sanitizer(sanitizer);
        }
        for transform in transforms {
            search.place_in_place_transform(transform);
        }
        search
    }

    fn demand_is_satisfied(&mut self) -> bool {
        let SearchDemand::PairWitnesses {
            source_candidates,
            sink_candidates,
        } = &self.demand
        else {
            return false;
        };
        for id in self.demand_changed_reaches.drain(..) {
            let reach = &self.reaches[id];
            if !reach.active || !reach.quality.proven {
                continue;
            }
            let Root::Sink(sink, _) = reach.key.root.base() else {
                continue;
            };
            if let Some((&source, &sink)) = source_candidates
                .get(reach.key.source.index())
                .zip(sink_candidates.get(sink.get() as usize))
            {
                self.demand_pairs.record(source, sink);
            }
        }
        self.demand_pairs.is_satisfied()
    }

    fn witness_procedures(&self) -> HashSet<DurableProcedureKey> {
        let SearchDemand::PairWitnesses {
            source_candidates,
            sink_candidates,
            ..
        } = &self.demand
        else {
            unreachable!("only a satisfied pair demand scopes the census");
        };
        // Match flow_query's by_pair: certain over proven; ties follow plan
        // (sink, source) order and insertion order within a carrier.
        let mut reaches: Vec<_> = self
            .reaches
            .iter()
            .enumerate()
            .filter_map(|(id, reach)| {
                if !reach.active || !reach.quality.proven {
                    return None;
                }
                let Root::Sink(sink, _) = reach.key.root.base() else {
                    return None;
                };
                Some((*sink, reach.key.source, id))
            })
            .collect();
        reaches.sort_by_key(|&(sink, source, _)| (sink, source));
        let mut selected = HashMap::default();
        for (sink, source, id) in reaches {
            let Some((&from, &to)) = source_candidates
                .get(source.index())
                .zip(sink_candidates.get(sink.get() as usize))
            else {
                continue;
            };
            let rank = self.reaches[id].quality.is_certain();
            selected
                .entry((from, to))
                .and_modify(|previous: &mut usize| {
                    if rank && !self.reaches[*previous].quality.is_certain() {
                        *previous = id;
                    }
                })
                .or_insert(id);
        }
        let mut procedures = HashSet::default();
        for id in selected.into_values() {
            let reach = &self.reaches[id];
            if reach.quality.is_certain() {
                continue;
            }
            let Root::Sink(sink, _) = reach.key.root.base() else {
                unreachable!()
            };
            if let Some(spec) = self.value_flow.and_then(|plan| plan.sink(*sink)) {
                procedures.insert(spec.point().procedure().durable_key());
            }
            if let Some(source) = self.inputs.sources.get(reach.key.source.index()) {
                procedures.insert(source.point.procedure().durable_key());
            }
            for hop in self.reach_path(id) {
                procedures.extend(hop.procedures().into_iter().cloned());
            }
        }
        procedures
    }

    fn add_source(&mut self, source: BoundSource<L::Fact>) {
        if matches!(source.evidence, EndpointEvidence::Known(quality) if !quality.is_certain()) {
            self.note(Incompleteness::SourceEvidence {
                cause: super::IncompleteCause::Operational(super::OperationalCause::Provider),
                point: source.point.clone(),
            });
        }
        let id = ComposedSourceId(
            u32::try_from(self.inputs.sources.len()).expect("a composition's sources fit u32"),
        );
        self.inputs
            .sources_in
            .entry(source.point.procedure().durable_key())
            .or_default()
            .push(id);
        self.inputs.sources.push(source);
    }

    /// Ask the provider for the endpoints of a procedure the search enters
    /// for the first time: sources become seeds of its interior runs,
    /// sanitizers annotate the hops through their calls, and transforms
    /// become flows of their own at their calls.
    fn enter(
        &mut self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<ProcedureEndpointInputs<L::Function>>, ComposeError> {
        let answer = self
            .provider
            .endpoints_with_causes(procedure, request)
            .map_err(|error| classified_provider_error(self.provider, error))?;
        let mut endpoints = answer.endpoints;
        // Keep the actual consulted inventory, not only its projected primary cause.
        let causes = answer.causes;
        let completeness = self.capture.as_deref_mut().and_then(|heap| {
            heap.allocation(
                causes.as_ptr() as usize,
                causes
                    .capacity()
                    .saturating_mul(std::mem::size_of::<super::IncompleteCause>()),
            );
            capture_completeness(heap, &endpoints.completeness)
        });
        if !causes.is_empty() || !endpoints.completeness.is_complete() {
            let aggregate_cause = match &endpoints.completeness {
                Completeness::Incomplete { cause, .. } => Some(*cause),
                Completeness::Complete => None,
            };
            let operational = causes
                .iter()
                .chain(aggregate_cause.iter())
                .any(|cause| matches!(cause, super::IncompleteCause::Operational(_)));
            let reason =
                match std::mem::replace(&mut endpoints.completeness, Completeness::Complete) {
                    Completeness::Incomplete { reason, .. } => reason,
                    Completeness::Complete => {
                        "the policy endpoints of this procedure may be incomplete".into()
                    }
                };
            for (index, cause) in causes.iter().copied().chain(aggregate_cause).enumerate() {
                if (operational && cause == super::IncompleteCause::Content)
                    || causes[..index.min(causes.len())].contains(&cause)
                {
                    continue;
                }
                self.note(Incompleteness::Endpoints {
                    cause,
                    procedure: procedure.clone(),
                    reason: reason.clone(),
                });
            }
        }
        let first_source = self.inputs.sources.len();
        for source in endpoints.sources {
            assert_eq!(
                &source.point.procedure().durable_key(),
                procedure,
                "a provider answers the endpoints of the procedure it was asked about"
            );
            self.add_source(source);
        }
        for sanitizer in &endpoints.sanitizers {
            self.place_sanitizer(sanitizer);
        }
        for transform in &endpoints.transforms {
            self.place_link(transform);
        }
        Ok(completeness.map(|completeness| ProcedureEndpointInputs {
            sources: first_source..self.inputs.sources.len(),
            sanitizers: endpoints.sanitizers,
            transforms: endpoints.transforms,
            completeness,
            causes,
        }))
    }

    fn note(&mut self, reason: Incompleteness) {
        if self.incomplete_seen.insert(reason.clone()) {
            self.incomplete.push(reason);
        }
    }

    /// Place one in-place transform on the ports of the call whose carrier
    /// it binds.
    fn place_in_place_transform(&mut self, transform: InPlaceTransform<L::Function>) {
        let function = self.functions.intern(transform.function);
        let hop_for = |call: DurableCallSiteKey| Hop::Transform {
            call,
            function,
            uncertain: false,
        };
        let placed = place_transfer(
            &transform.point,
            &transform.carrier,
            &transform.carrier,
            hop_for,
        );
        self.annotate_many(placed, &transform.point, &transform.carrier);
    }

    /// Place one sanitizer on the ports of the call whose input or output
    /// carrier it binds. A sanitizer that is not resolved leaves the run
    /// incomplete.
    fn place_sanitizer(&mut self, sanitizer: &BoundSanitizer<L::Function>) {
        self.inputs.sanitizers_resolved &= sanitizer.resolved;
        let function = if sanitizer.proven {
            self.functions.intern(sanitizer.function.clone())
        } else {
            LabelFunctionId::IDENTITY
        };
        let hop_for = |call: DurableCallSiteKey| Hop::Sanitizer {
            call,
            function,
            proven: sanitizer.proven,
            uncertain: !sanitizer.resolved,
        };
        let placed = place_transfer(
            &sanitizer.point,
            &sanitizer.input,
            &sanitizer.output,
            hop_for,
        );
        self.annotate_many(placed, &sanitizer.point, &sanitizer.input);
    }

    /// Place one matched transform as a flow of its own from the call input
    /// it reads to the call output it produces.
    fn place_link(&mut self, transform: &BoundTransform<L::Function>) {
        let function = self.functions.intern(transform.function.clone());
        let hop_for = |call: DurableCallSiteKey| Hop::Transform {
            call,
            function,
            uncertain: transform.uncertain,
        };
        let placed = place_transfer(
            &transform.point,
            &transform.input,
            &transform.output,
            hop_for,
        );
        let mut links = 0;
        for (
            call,
            Annotation {
                input, output, hop, ..
            },
        ) in placed
        {
            if let (Some(input), Some(output)) = (input, output) {
                self.inputs
                    .links
                    .entry(call)
                    .or_default()
                    .push(Link { input, output, hop });
                links += 1;
            }
        }
        if links == 0 {
            self.note(Incompleteness::UnplacedTransfer {
                procedure: transform.point.procedure().durable_key(),
                carrier: transform.input.clone(),
            });
        }
    }

    fn annotate_many(
        &mut self,
        placed: Vec<(DurableCallSiteKey, Annotation)>,
        point: &ProgramPointHandle,
        carrier: &ValueFlowCarrier,
    ) {
        if placed.is_empty() {
            self.note(Incompleteness::UnplacedTransfer {
                procedure: point.procedure().durable_key(),
                carrier: carrier.clone(),
            });
            return;
        }
        for (call, annotation) in placed {
            self.inputs
                .annotations
                .entry(call)
                .or_default()
                .push(annotation);
        }
    }

    /// Annotations of `call` on a path from `input` (if the path enters the
    /// call through an input port) to the result port `output`.
    fn annotations_for(
        &self,
        call: &DurableCallSiteKey,
        input: Option<&PartialFlowPort>,
        output: &Endpoint,
    ) -> Vec<Hop> {
        let Endpoint::Port(output) = output else {
            return Vec::new();
        };
        self.inputs
            .annotations
            .get(call)
            .into_iter()
            .flatten()
            .filter(|annotation| {
                annotation
                    .input
                    .as_ref()
                    .is_none_or(|wanted| input == Some(wanted))
                    && annotation
                        .output
                        .as_ref()
                        .is_none_or(|wanted| wanted == output)
            })
            .map(|annotation| annotation.hop.clone())
            .collect()
    }

    /// Annotations on the input port where a matched-value sink is rooted.
    /// The path ends at this port, so it does not cross the call result and
    /// cannot pick up the annotation through `annotations_for`.
    fn sink_annotations(&self, sink: ValueFlowSinkId) -> Vec<Hop> {
        let spec = self
            .value_flow
            .expect("value observation has a value plan")
            .sink(sink)
            .expect("a sink item names a sink of its plan");
        let ValueFlowCarrier::Value(value) = spec.carrier() else {
            return Vec::new();
        };
        let point = spec.point();
        let procedure = point.procedure().durable_key();
        let semantics = point.procedure().semantics();
        let mut placed = Vec::new();
        for call in semantics
            .call_sites()
            .iter()
            .filter(|call| call.point == point.id())
        {
            let Some(input) = call_input_port(call, value.id()) else {
                continue;
            };
            let Some(annotations) = self.inputs.annotations.get(&(procedure.clone(), call.id))
            else {
                continue;
            };
            placed.extend(
                annotations
                    .iter()
                    .filter(|annotation| {
                        annotation.input.as_ref() == Some(&input) && annotation.output.is_none()
                    })
                    .map(|annotation| annotation.hop.clone()),
            );
        }
        placed
    }

    fn exhaust(&mut self, lane: BudgetLane) {
        self.note(Incompleteness::Budget(lane));
    }

    /// Add the item, or improve an existing item's quality. An improvement
    /// records the new derivation for the axes it gave and processes the item
    /// again, so every item derived from it is improved in turn.
    fn add_item(
        &mut self,
        procedure: DurableProcedureKey,
        root: Root,
        node: Endpoint,
        function: LabelFunctionId,
        quality: HopQuality,
        derivation: Derivation,
    ) {
        let member = match &derivation {
            Derivation::Root => root.is_member(),
            Derivation::Step { next, .. } => self.items[*next].key.member,
            Derivation::Summary(summary) => self.items[summary.inner].key.member,
        };
        self.add_item_in_lane(procedure, root, node, function, quality, derivation, member);
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the projection lane is part of a demand"
    )]
    fn add_item_in_lane(
        &mut self,
        procedure: DurableProcedureKey,
        root: Root,
        node: Endpoint,
        function: LabelFunctionId,
        quality: HopQuality,
        derivation: Derivation,
        member: bool,
    ) {
        let certificate = match &derivation {
            Derivation::Root => match root.base() {
                Root::Sink(_, certificate) | Root::Port(_, certificate) => certificate.clone(),
                // Object roots, like execution and store roots, do not carry
                // a value-root invocation certificate. They use typed
                // handoffs and cannot enter the capture-hop path.
                Root::Execution(_) | Root::Object(_) | Root::StoreWrite(_) => None,
                Root::Member(_) => unreachable!("base removes member wrapper"),
            },
            Derivation::Step { next, .. } => self.items[*next].key.certificate.clone(),
            Derivation::Summary(summary) => self.items[summary.next].key.certificate.clone(),
        };
        self.add_item_with_arm(
            ItemKey {
                procedure,
                root,
                node,
                member,
                function,
                execution_arm: None,
                certificate,
            },
            quality,
            derivation,
        );
    }

    // Execution paths snapshot each selected quality axis when its derivation is
    // admitted. Ancestor selections for an axis are assigned only once, so
    // these immutable chains match reconstruction at the later reach event.
    fn execution_derivation_paths(
        &self,
        derivation: &Derivation,
        quality: HopQuality,
        held: Option<HopQuality>,
    ) -> Derivations<Option<usize>> {
        let mut built: Vec<(Option<usize>, Option<usize>)> = Vec::new();
        let mut snapshot = |chain| {
            let (parent, hops) = match derivation {
                Derivation::Root => (None, &[][..]),
                Derivation::Step { hops, next } => (
                    *self.items[*next]
                        .execution_paths
                        .as_ref()
                        .expect("execution predecessor has paths")
                        .get(chain),
                    hops.as_slice(),
                ),
                Derivation::Summary(_) => unreachable!("execution has no value summary"),
            };
            if let Some((_, result)) = built.iter().find(|(old, _)| *old == parent) {
                return *result;
            }
            let mut result = parent;
            for hop in hops.iter().rev() {
                result = Some(self.execution_hop_arena.prepend(result, hop.clone()));
            }
            built.push((parent, result));
            result
        };
        let first = if held.is_none() {
            snapshot(Chain::First)
        } else {
            None
        };
        let proven =
            (quality.proven && held.is_none_or(|q| !q.proven)).then(|| snapshot(Chain::Proven));
        let complete = (quality.complete && held.is_none_or(|q| !q.complete))
            .then(|| snapshot(Chain::Complete));
        let certain = (quality.is_certain() && held.is_none_or(|q| !q.is_certain()))
            .then(|| snapshot(Chain::Certain));
        Derivations {
            first,
            proven,
            complete,
            certain,
        }
    }

    fn execution_hop_path(&self, id: usize, quality: HopQuality) -> ExecutionHopPath {
        let chain = if quality.is_certain() {
            Chain::Certain
        } else if quality.proven {
            Chain::Proven
        } else if quality.complete {
            Chain::Complete
        } else {
            Chain::First
        };
        let head = *self.items[id]
            .execution_paths
            .as_ref()
            .expect("execution item has paths")
            .get(chain);
        ExecutionHopPath {
            arena: Arc::clone(&self.execution_hop_arena),
            head,
        }
    }

    fn item_budget_exhausted(&self) -> bool {
        self.items.len()
            + self.reaches.len()
            + self.execution_reaches.len()
            + self.execution_procedure_reaches.len()
            + self.modeled_reader_origin_count
            >= self.budget.max_hops
    }

    fn add_item_with_arm(&mut self, key: ItemKey, quality: HopQuality, derivation: Derivation) {
        if let Some(&id) = self.item_ids.get(&key) {
            if self.provider.has_value_type_barriers()
                && !self.items[id].alternatives.contains(&derivation)
            {
                if !self.reserve_support(refinement::item_edges(&derivation)) {
                    return;
                }
                self.items[id].alternatives.push(derivation.clone());
            }
            let held = self.items[id].quality;
            let paths = if self.items[id].execution_paths.is_some() && !held.dominates(quality) {
                Some(self.execution_derivation_paths(&derivation, quality, Some(held)))
            } else {
                None
            };
            let item = &mut self.items[id];
            if item.derivations.improve(item.quality, quality, derivation) {
                if let Some(paths) = paths {
                    let existing = item
                        .execution_paths
                        .as_mut()
                        .expect("execution item has paths");
                    if paths.proven.is_some() {
                        existing.proven = paths.proven;
                    }
                    if paths.complete.is_some() {
                        existing.complete = paths.complete;
                    }
                    if paths.certain.is_some() {
                        existing.certain = paths.certain;
                    }
                }
                item.quality = item.quality.join(quality);
                self.work.push(Work::Item(id));
            }
            return;
        }
        if self.item_budget_exhausted() {
            self.exhaust(BudgetLane::Hops);
            self.stopped = true;
            return;
        }
        if self.provider.has_value_type_barriers()
            && !self.reserve_support(refinement::item_edges(&derivation))
        {
            return;
        }
        let execution_paths = matches!(key.root.base(), Root::Execution(_))
            .then(|| Box::new(self.execution_derivation_paths(&derivation, quality, None)));
        let id = self.items.len();
        self.item_ids.insert(key.clone(), id);
        self.items.push(Item {
            execution_paths,
            alternatives: if self.provider.has_value_type_barriers() {
                vec![derivation.clone()]
            } else {
                Vec::new()
            },
            active: true,
            root_quality: quality,
            key,
            quality,
            derivations: Derivations::new(quality, derivation),
        });
        self.work.push(Work::Item(id));
    }

    fn add_reach(
        &mut self,
        root: Root,
        source: ComposedSourceId,
        function: LabelFunctionId,
        quality: HopQuality,
        derivation: ReachDerivation,
    ) {
        let store_origin = match &derivation {
            ReachDerivation::Direct { .. } => None,
            ReachDerivation::Through { inner, hops, .. } => hops
                .iter()
                .find_map(|hop| match hop {
                    Hop::Store { read_origin, .. } => Some(read_origin.clone()),
                    _ => None,
                })
                .or_else(|| self.reaches[*inner].key.store_origin.clone()),
        };
        let key = ReachKey {
            root,
            source,
            store_origin,
            function,
        };
        if let Some(&id) = self.reach_ids.get(&key) {
            if self.provider.has_value_type_barriers()
                && !self.reaches[id].alternatives.contains(&derivation)
            {
                if !self.reserve_support(refinement::reach_edges(&derivation)) {
                    return;
                }
                self.reaches[id].alternatives.push(derivation.clone());
            }
            let reach = &mut self.reaches[id];
            if reach
                .derivations
                .improve(reach.quality, quality, derivation)
            {
                let improved = reach.quality.join(quality);
                if improved != reach.quality
                    && matches!(self.demand, SearchDemand::PairWitnesses { .. })
                {
                    self.demand_changed_reaches.push(id);
                }
                reach.quality = improved;
                self.work.push(Work::Reach(id));
            }
            return;
        }
        if self.items.len() + self.reaches.len() + self.modeled_reader_origin_count
            >= self.budget.max_hops
        {
            self.exhaust(BudgetLane::Hops);
            self.stopped = true;
            return;
        }
        if self.provider.has_value_type_barriers()
            && !self.reserve_support(refinement::reach_edges(&derivation))
        {
            return;
        }
        let id = self.reaches.len();
        self.reach_ids.insert(key.clone(), id);
        self.reaches_by_root
            .entry(key.root.clone())
            .or_default()
            .push(id);
        self.reaches.push(Reach {
            alternatives: if self.provider.has_value_type_barriers() {
                vec![derivation.clone()]
            } else {
                Vec::new()
            },
            active: true,
            key,
            quality,
            derivations: Derivations::new(quality, derivation),
        });
        // Refinement can also change active/quality, but it runs after the
        // work loop and pair demands forbid its value-type barriers.
        if matches!(self.demand, SearchDemand::PairWitnesses { .. }) {
            self.demand_changed_reaches.push(id);
        }
        self.work.push(Work::Reach(id));
    }

    /// The flows of one procedure, read once. `None` when the procedure
    /// budget refuses a new procedure.
    fn call_masks(
        &mut self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<CallMasks, ComposeError> {
        if !self.provider.supports_call_frontier() {
            return Ok(None);
        }
        if !self.closed_candidates.contains_key(procedure) {
            if self
                .inputs
                .procedures
                .get(procedure)
                .and_then(Option::as_ref)
                .or_else(|| {
                    self.inputs
                        .member_procedures
                        .get(procedure)
                        .and_then(Option::as_ref)
                })
                .is_some_and(|data| data.certified_calls_empty)
            {
                return Ok(Some((std::collections::HashSet::new(), None, None)));
            }
            let candidates = self
                .provider
                .closed_call_candidates(procedure, request)
                .map_err(|error| classified_provider_error(self.provider, error))?;
            let (calls, _inventory_reservation) = match candidates {
                super::ClosedCallCandidates::Unavailable => {
                    self.note(Incompleteness::ExecutionRoots {
                        reason: "frontier provider could not inventory certified calls".into(),
                        cause: super::IncompleteCause::Operational(
                            super::OperationalCause::Provider,
                        ),
                    });
                    self.stopped = true;
                    return Ok(None);
                }
                super::ClosedCallCandidates::Refused => {
                    self.exhaust(BudgetLane::Semantic);
                    self.stopped = true;
                    return Ok(None);
                }
                super::ClosedCallCandidates::Empty => {
                    return Ok(Some((std::collections::HashSet::new(), None, None)));
                }
                super::ClosedCallCandidates::SelectedEmpty(identity) => {
                    return Ok(Some((
                        std::collections::HashSet::new(),
                        None,
                        Some(identity),
                    )));
                }
                super::ClosedCallCandidates::Available { calls, reservation } => {
                    (calls, Some(reservation))
                }
            };
            if calls.is_empty() {
                return Ok(Some((std::collections::HashSet::new(), None, None)));
            }
            if !self.closed_candidates.share(self.provider)
                || !self.closed_candidates.grow(self.provider)
            {
                self.exhaust(BudgetLane::Semantic);
                self.stopped = true;
                return Ok(None);
            }
            let path: &str = procedure.0.path().as_ref();
            let bytes = call_id_table_bytes(calls.len()).saturating_add(
                brokk_bifrost_core::allocation_size::allocation_size(path.len()),
            );
            let Some(reservation) = self.provider.reserve_call_frontier(bytes) else {
                self.exhaust(BudgetLane::Semantic);
                self.stopped = true;
                return Ok(None);
            };
            let candidates = CandidateInventory {
                calls: calls.iter().copied().collect(),
                _reservation: Some(reservation),
            };
            self.closed_candidates
                .insert(procedure.clone(), Some(candidates));
        }
        let Some(candidates) = self.closed_candidates[procedure].as_ref() else {
            // A frontier provider must inventory every certificate before a
            // head can safely expose ordinary or exact call projections.
            self.note(Incompleteness::ExecutionRoots {
                reason: "frontier provider could not inventory certified calls".into(),
                cause: super::IncompleteCause::Operational(super::OperationalCause::Provider),
            });
            self.stopped = true;
            return Ok(None);
        };
        // Scalar projections use the exact call boundary; qualified member
        // projections preserve ordinary behavior for every candidate.
        let count = if self.active_member {
            candidates.len()
        } else {
            0
        };
        let bytes = call_id_table_bytes(count);
        let reservation = if bytes == 0 {
            None
        } else {
            let Some(reservation) = self.provider.reserve_call_frontier(bytes) else {
                self.exhaust(BudgetLane::Semantic);
                self.stopped = true;
                return Ok(None);
            };
            Some(reservation)
        };
        let mut ordinary = std::collections::HashSet::with_capacity(count);
        if self.active_member {
            ordinary.extend(candidates.iter().copied());
        }
        Ok(Some((ordinary, reservation, None)))
    }

    fn absorb_frontier_reservations(&mut self, incoming: Vec<FrontierGuard>) -> bool {
        let needed = self
            .inputs
            .frontier_reservations
            .len()
            .saturating_add(incoming.len());
        if needed > self.inputs.frontier_reservations.capacity() {
            let bytes = brokk_bifrost_core::allocation_size::allocation_size(
                needed.saturating_mul(std::mem::size_of::<QueryReservation>()),
            );
            let Some(reservation) = self.provider.reserve_call_frontier(bytes) else {
                return false;
            };
            let mut next = Vec::with_capacity(needed);
            if brokk_bifrost_core::allocation_size::allocation_size(
                next.capacity()
                    .saturating_mul(std::mem::size_of::<QueryReservation>()),
            ) > bytes
            {
                return false;
            }
            next.append(&mut self.inputs.frontier_reservations);
            self.inputs.frontier_reservations = next;
            self.inputs.frontier_reservation_storage = Some(QueryReservation {
                _guard: reservation,
            });
        }
        self.inputs.frontier_reservations.extend(
            incoming
                .into_iter()
                .map(|guard| QueryReservation { _guard: guard }),
        );
        true
    }

    fn procedure(
        &mut self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<Arc<ProcedureData<L::Function>>>, ComposeError> {
        if let Some(data) = self.inputs.procedures.get(procedure) {
            return Ok(data.clone());
        }
        // With an authoritative empty inventory both projections are the
        // same product. Keep the current item's lane and root unchanged.
        if let Some(Some(data)) = self.inputs.member_procedures.get(procedure)
            && data.certified_calls_empty
        {
            let data = Arc::clone(data);
            self.inputs
                .procedures
                .insert(procedure.clone(), Some(Arc::clone(&data)));
            return Ok(Some(data));
        }
        // The active lane is in `procedures`; the other map is always the
        // opposite lane. A shared procedure is charged and entered once.
        let already_visited = self.inputs.member_procedures.contains_key(procedure);
        if !already_visited && self.visited.len() >= self.budget.max_procedures {
            self.exhaust(BudgetLane::Procedures);
            self.inputs.procedures.insert(procedure.clone(), None);
            return Ok(None);
        }
        let masks = self.call_masks(procedure, request)?;
        if self.stopped {
            return Ok(None);
        }
        let certified_calls_empty = self.provider.supports_call_frontier()
            && !self.closed_candidates.contains_key(procedure);
        let mut _projection_metadata = None;
        let selected_empty = masks.as_ref().and_then(|(_, _, identity)| *identity);
        let (flows, projections) = if let Some(identity) = selected_empty {
            let products = self
                .provider
                .selected_empty_partial_flows(procedure, identity, request)
                .map_err(|error| classified_provider_error(self.provider, error))?;
            let Some(products) = products else {
                self.note(Incompleteness::ExecutionRoots {
                    reason:
                        "selected empty call inventory could not be paired with its flow products"
                            .into(),
                    cause: super::IncompleteCause::Operational(super::OperationalCause::Provider),
                });
                self.stopped = true;
                return Ok(None);
            };
            products
        } else if let Some((ordinary, _, _)) = masks.as_ref().filter(|_| {
            self.active_member
                && self
                    .closed_candidates
                    .get(procedure)
                    .and_then(Option::as_ref)
                    .is_some_and(|calls| !calls.is_empty())
        }) {
            let mut products = self
                .provider
                .projected_partial_flows_for_calls(
                    procedure,
                    CallProjectionMasks {
                        ordinary: Some(ordinary),
                    },
                    request,
                )
                .map_err(|error| classified_provider_error(self.provider, error))?;
            if products.refused || products.baseline.is_none() {
                self.exhaust(BudgetLane::Semantic);
                self.stopped = true;
                return Ok(None);
            }
            let baseline = products.baseline.take().expect("checked frontier baseline");
            let projections = std::mem::take(&mut products.partitions);
            _projection_metadata = products.metadata_reservation.take();
            if !self.absorb_frontier_reservations(std::mem::take(&mut products.reservations)) {
                self.exhaust(BudgetLane::Semantic);
                self.stopped = true;
                return Ok(None);
            }
            (baseline, projections)
        } else {
            let baseline = self
                .provider
                .partial_flows(procedure, request)
                .map_err(|error| classified_provider_error(self.provider, error))?;
            let projections = self
                .provider
                .projected_partial_flows(procedure, request)
                .map_err(|error| classified_provider_error(self.provider, error))?;
            (baseline, projections)
        };
        assert!(
            !projections.is_empty(),
            "a procedure has at least one label partition"
        );
        let capture_count = projections.len();
        let mut into: HashMap<PartialFlowPort, Vec<Inflow<PartialFlowPort>>> = HashMap::default();
        let mut captured = self
            .capture
            .as_deref_mut()
            .and_then(|heap| capture_slots::<ProjectedProcedureInput>(heap, capture_count, 0));
        for (ordinal, (function, projection, origin, replay_receipt)) in
            projections.into_iter().enumerate()
        {
            let Ok(partition_ordinal) = u32::try_from(ordinal) else {
                self.exhaust(BudgetLane::Semantic);
                self.stopped = true;
                return Ok(None);
            };
            if projection.outcome != PartialFlowOutcome::Complete {
                self.note(Incompleteness::PartialFlows {
                    procedure: procedure.clone(),
                    outcome: projection.outcome,
                });
            }
            // The stored (or ordinary fresh) rows retain the usual path-sensitive
            // openness refinement. An extra-kill projection may remove a path
            // before it reaches that worklist, so its relation proof and any
            // *new* openness must be checked here. Openness already present in
            // the baseline is still handled by the dispatch/gap sweep. A fresh
            // snapshot may discharge fewer gaps than the stored one, so verify
            // that it did not lose a baseline discharge certificate.
            if !Arc::ptr_eq(&projection, &flows)
                && (!projection.relations_proven()
                    || (projection.has_undischarged_gap() && !flows.has_undischarged_gap())
                    || flows
                        .discharged_gaps
                        .iter()
                        .any(|gap| !projection.discharged_gaps.contains(gap)))
            {
                self.note(Incompleteness::Interior {
                    cause: super::IncompleteCause::Operational(super::OperationalCause::Provider),
                    procedure: procedure.clone(),
                    reason: "a label-group projection has open relations".into(),
                });
            }
            let partition_restricted = function.is_some();
            let function = function.map_or(LabelFunctionId::IDENTITY, |function| {
                self.functions.intern(function)
            });
            if let Some((slots, _)) = &mut captured {
                slots[ordinal] = Some(ProjectedProcedureInput {
                    replay_receipt,
                    partition_restricted,
                    origin,
                    function,
                    flows: Arc::clone(&projection),
                });
            }
            for flow in &projection.flows {
                into.entry(projection.ports[flow.to.index()].clone())
                    .or_default()
                    .push(Inflow {
                        from: projection.ports[flow.from.index()].clone(),
                        origin,
                        replay_receipt,
                        partition_ordinal,
                        partition_restricted,
                        function,
                        uncertain: flow.uncertain,
                        crossed: flow.crossed.clone(),
                    });
            }
        }
        let projections = captured.and_then(|(slots, bytes)| {
            finish_capture(
                self.capture.as_deref_mut().expect("capture has funding"),
                slots,
                bytes,
            )
        });
        let data = Arc::new(ProcedureData {
            flows,
            into,
            projections,
            endpoints: OnceLock::new(),
            certified_calls_empty,
        });
        let first_entry = !already_visited;
        if first_entry {
            self.visited.push(procedure.clone());
        }
        self.inputs
            .procedures
            .insert(procedure.clone(), Some(Arc::clone(&data)));
        if first_entry && let Some(endpoints) = self.enter(procedure, request)? {
            data.endpoints
                .set(Arc::new(endpoints))
                .expect("procedure endpoints are entered once");
        } else if !first_entry
            && let Some(endpoints) = self
                .inputs
                .member_procedures
                .get(procedure)
                .and_then(Option::as_ref)
                .and_then(|other| other.endpoints.get())
                .cloned()
        {
            data.endpoints
                .set(endpoints)
                .expect("new lane has no endpoints");
        }
        Ok(Some(data))
    }

    /// Resolve a certified occurrence only after a demand reaches it. Each
    /// decision is retained for subsequent demands in this search.
    fn resolve_reached_call(
        &mut self,
        call: &DurableCallSiteKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<bool, ComposeError> {
        if !self.provider.supports_call_frontier() {
            return Ok(false);
        }
        if !self.closed_candidates.contains_key(&call.0) {
            self.call_masks(&call.0, request)?;
        }
        if self.stopped {
            return Ok(true);
        }
        if !self
            .closed_candidates
            .get(&call.0)
            .and_then(Option::as_ref)
            .is_some_and(|calls| calls.contains(&call.1))
        {
            return Ok(false);
        }
        if !self.call_decisions.contains_key(call) {
            // Admission is always judged against the scalar certificate
            // head, even when a qualified demand first reaches the call.
            let member = self.active_member;
            if member {
                self.activate_lane(false);
            }
            let data = self.procedure(&call.0, request);
            if member {
                self.activate_lane(true);
            }
            let Some(data) = data? else {
                return Ok(true);
            };
            if !self.call_decisions.admit(self.provider) || !self.call_decisions.grow(self.provider)
            {
                self.exhaust(BudgetLane::Semantic);
                self.stopped = true;
                return Ok(true);
            }
            let answer = self
                .provider
                .resolve_closed_call(call, &data.flows, request)
                .map_err(|error| classified_provider_error(self.provider, error))?;
            if request.stop_observed() || request.cancellation.is_cancelled() {
                return Ok(true);
            }
            let path: &str = call.0.0.path().as_ref();
            let conversion_bytes = decision_conversion_bytes(&answer).saturating_add(
                brokk_bifrost_core::allocation_size::allocation_size(path.len()),
            );
            let Some(reservation) = self
                .provider
                .reserve_call_decision(&answer, conversion_bytes)
            else {
                self.exhaust(BudgetLane::Semantic);
                self.stopped = true;
                return Ok(true);
            };
            let exact_dispatch = matches!(&answer.transfer, super::ClosedCallTransfer::Exact(_))
                .then(|| {
                    Arc::new(DispatchAnswer {
                        candidates: Vec::new(),
                        uncertain: false,
                        incomplete_reason: None,
                        incomplete_cause: None,
                        external_body_unavailable: None,
                        continuation: HopQuality::CERTAIN,
                    })
                });
            self.call_decisions.insert(
                call.clone(),
                ResolvedCall {
                    transfer: answer.transfer,
                    exceptional: answer.exceptional,
                    dispatch: selected_dispatch_answer(answer.dispatch),
                    exact_dispatch,
                    model: answer.model.map(Arc::new),
                    member_model_used: false,
                    reservation: Arc::new(QueryReservation {
                        _guard: reservation,
                    }),
                },
            );
        }
        Ok(true)
    }

    fn dispatch(
        &mut self,
        call: &DurableCallSiteKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Arc<DispatchAnswer>, ComposeError> {
        let certified = self.resolve_reached_call(call, request)?;
        let (answer, model) = if certified {
            let Some(decision) = self.call_decisions.get(call) else {
                // The semantic request stopped while selecting this site.
                return Err(provider_error("certified call selection stopped"));
            };
            if !self.active_member
                && let Some(exact) = &decision.exact_dispatch
            {
                (Arc::clone(exact), None)
            } else {
                (Arc::clone(&decision.dispatch), decision.model.clone())
            }
        } else {
            if let Some(answer) = self.inputs.dispatches.get(call) {
                return Ok(Arc::clone(answer));
            }
            let (dispatch, model) = self
                .provider
                .dispatch(call, request)
                .map_err(|error| classified_provider_error(self.provider, error))?;
            (selected_dispatch_answer(dispatch), model.map(Arc::new))
        };
        if certified && !self.active_member && model.is_none() {
            self.inputs
                .dispatched_models
                .entry(call.clone())
                .or_insert(None);
            self.inputs
                .dispatches
                .entry(call.clone())
                .or_insert_with(|| Arc::clone(&answer));
        } else {
            self.inputs.dispatched_models.insert(call.clone(), model);
            self.inputs
                .dispatches
                .insert(call.clone(), Arc::clone(&answer));
        }
        if certified {
            self.note_dispatch_incomplete(call, &answer);
            if self.call_decisions.get(call).is_some_and(|decision| {
                matches!(decision.transfer, super::ClosedCallTransfer::Unsupported)
            }) {
                self.note(Incompleteness::Model {
                    cause: super::IncompleteCause::Operational(super::OperationalCause::Provider),
                    call: call.clone(),
                    reason: "reached certified call selection was unsupported".into(),
                });
            }
        }
        Ok(answer)
    }

    fn note_dispatch_incomplete(&mut self, call: &DurableCallSiteKey, answer: &DispatchAnswer) {
        if let Some(reason) = &answer.incomplete_reason {
            self.note(Incompleteness::Dispatch {
                call: call.clone(),
                reason: reason.clone(),
                cause: answer
                    .incomplete_cause
                    .expect("incomplete dispatch has a cause"),
            });
        }
    }

    fn binding_port_step<T>(
        &mut self,
        call: &DurableCallSiteKey,
        candidate: &DispatchCandidate,
        port: &PartialFlowPort,
        mappings: Vec<T>,
    ) -> Vec<T> {
        let port = match port {
            PartialFlowPort::Heap { root, .. } => root.as_ref(),
            port => port,
        };
        let incomplete = candidate
            .incomplete_ports
            .iter()
            .find_map(|(candidate_port, reason)| (candidate_port == port).then_some(*reason));
        if let Some(reason) = incomplete {
            self.note(Incompleteness::Binding {
                call: call.clone(),
                reason,
                cause: candidate.binding_cause,
            });
        }
        mappings
    }

    fn dispatch_noted(
        &mut self,
        call: &DurableCallSiteKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Arc<DispatchAnswer>, ComposeError> {
        let answer = self.dispatch(call, request)?;
        self.note_dispatch_incomplete(call, &answer);
        Ok(answer)
    }

    /// The current procedure's selected head has an authoritative empty
    /// inventory. Its ordinary dispatch needs no candidate-table lookup.
    fn dispatch_noted_ordinary(
        &mut self,
        call: &DurableCallSiteKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Arc<DispatchAnswer>, ComposeError> {
        let answer = if let Some(answer) = self.inputs.dispatches.get(call) {
            Arc::clone(answer)
        } else {
            let (dispatch, model) = self
                .provider
                .dispatch(call, request)
                .map_err(|error| classified_provider_error(self.provider, error))?;
            let answer = selected_dispatch_answer(dispatch);
            self.inputs
                .dispatched_models
                .insert(call.clone(), model.map(Arc::new));
            self.inputs
                .dispatches
                .insert(call.clone(), Arc::clone(&answer));
            answer
        };
        self.note_dispatch_incomplete(call, &answer);
        Ok(answer)
    }

    /// The quality of a stored or interior flow of `procedure`: uncertain
    /// when its relations are, and otherwise the best, over its path classes,
    /// of the conjoined continuation qualities of the calls the class
    /// crossed, as the ICFG engine degrades every fact on a call's
    /// continuation edge. Every crossed call is dispatched, so the calls a
    /// composition dispatches do not depend on the order it finds paths in.
    ///
    /// Also returns one path class for the hop to name: the first whose
    /// quality is best, preferring a certain class and otherwise counting
    /// proof and completeness alike. A witness names the calls of one path,
    /// and a certain flow must retain a class that supplies both axes.
    fn flow_quality(
        &mut self,
        procedure: &DurableProcedureKey,
        ordinary_inventory: bool,
        uncertain: bool,
        crossed: &[Box<[CallSiteId]>],
        target: &Endpoint,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(HopQuality, Box<[CallSiteId]>), ComposeError> {
        assert!(!crossed.is_empty(), "a flow has at least one path class");
        let score = |quality: HopQuality| {
            u8::from(quality.proven) + u8::from(quality.complete) + u8::from(quality.is_certain())
        };
        let mut best = HopQuality::UNCERTAIN;
        let mut named: Option<(HopQuality, &Box<[CallSiteId]>)> = None;
        for class in crossed {
            let mut quality = HopQuality::CERTAIN;
            for &call in class.iter() {
                let call_key = (procedure.clone(), call);
                let dispatch = if ordinary_inventory {
                    self.dispatch_noted_ordinary(&call_key, request)?
                } else {
                    self.dispatch_noted(&call_key, request)?
                };
                if request.stop_observed() {
                    return Ok((HopQuality::UNCERTAIN, class.clone()));
                }
                quality = quality.conjoin(dispatch.continuation);
                if let Some(members) = self.crossed_returned_members(procedure, call, target)
                    && !members.is_empty()
                    && let Some(model) = self.model(&(procedure.clone(), call), request)?
                {
                    for member in members {
                        if let Some(reason) =
                            model.returned_member_refusal(&member, self.inputs.endpoint_projections)
                        {
                            self.note_model_content_refusal(
                                &(procedure.clone(), call),
                                &model,
                                &dispatch,
                                reason,
                                request,
                            );
                            quality = quality.conjoin(HopQuality::new(true, false));
                        }
                    }
                }
            }
            best = best.join(quality);
            if named.is_none_or(|(held, _)| score(quality) > score(held)) {
                named = Some((quality, class));
            }
        }
        let (_, class) = named.expect("a flow has at least one path class");
        let quality = if uncertain {
            HopQuality::UNCERTAIN
        } else {
            best
        };
        Ok((quality, class.clone()))
    }

    /// The model that replaces `call`, which returns with the call's dispatch.
    /// A call this search has not dispatched yet is dispatched here.
    fn model(
        &mut self,
        call: &DurableCallSiteKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<Arc<CallModel<L::Function>>>, ComposeError> {
        if !self.active_member
            && !self.call_decisions.is_empty()
            && self.call_decisions.get(call).is_some_and(|decision| {
                matches!(decision.transfer, super::ClosedCallTransfer::Exact(_))
            })
        {
            return Ok(None);
        }
        if let Some(model) = self.inputs.models.get(call) {
            let model = model.clone();
            if self.active_member
                && !self.call_decisions.is_empty()
                && model.is_some()
                && let Some(decision) = self.call_decisions.get_mut(call)
            {
                decision.member_model_used = true;
            }
            return Ok(model);
        }
        let model = self.model_for_discovery(call, request)?;
        if !self.active_member
            && !self.call_decisions.is_empty()
            && self.call_decisions.get(call).is_some_and(|decision| {
                matches!(decision.transfer, super::ClosedCallTransfer::Exact(_))
            })
        {
            return Ok(None);
        }
        if self.active_member
            && model.is_some()
            && let Some(decision) = self.call_decisions.get_mut(call)
        {
            decision.member_model_used = true;
        }
        if let Some(model) = &model
            && model.retains_dispatch
        {
            self.note(Incompleteness::UnknownSummaryEffects {
                call: call.clone(),
                summary: model
                    .summary
                    .clone()
                    .map(Box::new)
                    .expect("an open authored model names its summary"),
                target: model
                    .summary_target
                    .clone()
                    .expect("an open authored model names its target"),
            });
        }
        if let Some(model) = &model
            && let Completeness::Incomplete { reason, cause } = &model.completeness
        {
            self.note(Incompleteness::Model {
                cause: *cause,
                call: call.clone(),
                reason: reason.clone(),
            });
        }
        self.inputs.models.insert(call.clone(), model.clone());
        Ok(model)
    }

    /// Inspect candidate component producers without consuming their quality.
    /// The same cached dispatch supplies `model` when a discovered frontier
    /// actually contributes; only that use records model incompleteness.
    fn model_for_discovery(
        &mut self,
        call: &DurableCallSiteKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<Arc<CallModel<L::Function>>>, ComposeError> {
        self.dispatch(call, request)?;
        if let Some(decision) = self.call_decisions.get(call) {
            if !self.active_member
                && matches!(decision.transfer, super::ClosedCallTransfer::Exact(_))
            {
                return Ok(None);
            }
            return Ok(decision.model.clone());
        }
        Ok(self
            .inputs
            .dispatched_models
            .get(call)
            .expect("dispatch records the call's model")
            .clone())
    }

    fn callers(
        &mut self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Arc<CallerInput>, ComposeError> {
        if let Some(callers) = self.inputs.callers.get(procedure) {
            return Ok(Arc::clone(callers));
        }
        let mut answer = self
            .provider
            .callers(procedure, request)
            .map_err(|error| classified_provider_error(self.provider, error))?;
        let completeness = self
            .capture
            .as_deref_mut()
            .and_then(|heap| capture_completeness(heap, &answer.completeness));
        if let Completeness::Incomplete { reason, cause } =
            std::mem::replace(&mut answer.completeness, Completeness::Complete)
        {
            self.note(Incompleteness::Callers {
                cause,
                procedure: procedure.clone(),
                reason,
            });
        }
        let clipped = answer.calls.len() > self.budget.max_callers_per_procedure;
        let retained_len = answer
            .calls
            .len()
            .min(self.budget.max_callers_per_procedure);
        if clipped {
            if self.capture.is_none() {
                answer.calls.truncate(retained_len);
            }
            self.exhaust(BudgetLane::CallersPerProcedure);
        }
        if let Some(completeness) = completeness {
            answer.completeness = completeness;
        }
        let callers = Arc::new(CallerInput {
            answer,
            retained_len,
            clipped,
        });
        self.inputs
            .callers
            .insert(procedure.clone(), Arc::clone(&callers));
        Ok(callers)
    }

    /// The seeds of an interior run of `procedure`: its bound sources and,
    /// when `with_ports`, its input ports.
    fn interior_seeds(
        &self,
        procedure: &DurableProcedureKey,
        data: &ProcedureData<L::Function>,
        with_ports: bool,
    ) -> (Vec<InteriorSeed>, Vec<Endpoint>) {
        let mut seeds = Vec::new();
        let mut ends = Vec::new();
        for &id in self.inputs.sources_in.get(procedure).into_iter().flatten() {
            let source = &self.inputs.sources[id.index()];
            seeds.push(InteriorSeed::Source {
                selected_entry: source.selected_entry.clone(),
                point: source.point.id(),
                phase: source.phase,
                carrier: source.carrier.clone(),
            });
            ends.push(Endpoint::Source(id));
        }
        if with_ports {
            for port in data.flows.ports.iter().filter(|port| is_input_port(port)) {
                seeds.push(InteriorSeed::Port(port.clone()));
                ends.push(Endpoint::Port(port.clone()));
            }
        }
        (seeds, ends)
    }

    fn assign_capture_seed_ends(
        &self,
        _procedure: &DurableProcedureKey,
        input: &mut InteriorInput,
        ends: Vec<Endpoint>,
    ) {
        assert_eq!(
            input.seeds.len(),
            ends.len(),
            "captured seed endpoints remain aligned"
        );
        input.seed_ends = ends;
    }

    /// Seed only callee heap outputs that can write shared caller storage.
    /// The provider places these at the normal-return continuation, before
    /// that point's events, so earlier reads never see the write.
    fn writeback_seeds(
        &mut self,
        handle: &ProcedureHandle,
        data: &ProcedureData<L::Function>,
        seeds: &mut Vec<InteriorSeed>,
        ends: &mut Vec<Endpoint>,
        observations: &[InteriorObservation],
        request: &mut SemanticRequest<'_>,
    ) -> Result<(), ComposeError> {
        let endpoint_projections = self.inputs.endpoint_projections;
        let caller = handle.durable_key();
        for call in handle.semantics().call_sites() {
            let certified = !data.certified_calls_empty
                && self.provider.supports_call_frontier()
                && self
                    .closed_candidates
                    .get(&caller)
                    .and_then(Option::as_ref)
                    .is_some_and(|calls| calls.contains(&call.id));
            if certified
                && !self.certified_writeback_may_reach(handle, call, observations, request)?
            {
                continue;
            }
            // A certified builtin has a bound receiver even when its lowered
            // scaffold has no member_selection or Address value. The ordinary
            // fallback can still select a model that mutates that storage.
            if !certified
                && !self
                    .provider
                    .may_share_call_storage(handle, call.id, request)
                    .map_err(|error| classified_provider_error(self.provider, error))?
            {
                continue;
            }
            let call_key = (caller.clone(), call.id);
            let dispatch = self.dispatch_noted(&call_key, request)?;
            if request.stop_observed() {
                return Ok(());
            }
            if let Some(model) = self.model_for_discovery(&call_key, request)? {
                for binding in model.writeback.iter() {
                    let whole_storage = PartialFlowPort::Heap {
                        root: Box::new(binding.actual.clone()),
                        selectors: Box::default(),
                        tail: AccessPathTail::Exact,
                    };
                    for heap in std::iter::once(&whole_storage).chain(data.flows.ports.iter().filter(|port| {
                        matches!(port, PartialFlowPort::Heap { root, .. } if root.as_ref() == &binding.actual)
                    })).chain(model.transfers.iter().filter_map(|transfer| {
                        (endpoint_projections && model.endpoint_projections && matches!(&transfer.output, PartialFlowPort::Heap { root, .. }
                            if root.as_ref() == &binding.actual)).then_some(&transfer.output)
                    })) {
                        let PartialFlowPort::Heap { selectors, tail, .. } = heap else { unreachable!() };
                        match heap_sharing(binding, selectors, *tail) {
                            brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Isolated => continue,
                            brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Unknown => {
                                self.note(Incompleteness::Model {
                    cause: super::IncompleteCause::Operational(super::OperationalCause::Provider),
                                    call: call_key.clone(),
                                    reason: "a model writeback has unknown storage sharing".into(),
                                });
                                continue;
                            }
                            brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Shares => {}
                        }
                        if !binding.complete {
                            self.note(Incompleteness::Model {
                    cause: super::IncompleteCause::Operational(super::OperationalCause::Provider),
                                call: call_key.clone(),
                                reason: "a model writeback has incomplete caller storage".into(),
                            });
                        }
                        if !binding.proven || !binding.conversion_preserves_identity || binding.storage.is_empty() {
                            self.note(Incompleteness::Model {
                    cause: super::IncompleteCause::Operational(super::OperationalCause::Provider),
                                call: call_key.clone(),
                                reason: "a model writeback has unproven shared storage".into(),
                            });
                            continue;
                        }
                        for storage in &binding.storage {
                            if formal_writeback(handle, storage) {
                                self.note(Incompleteness::Model {
                                    cause: super::IncompleteCause::Operational(super::OperationalCause::Provider),
                                    call: call_key.clone(),
                                    reason: "coverage of reads through the written formal is unproven".into(),
                                });
                            }
                            seeds.push(InteriorSeed::Writeback {
                                call: call.id,
                                storage: Box::new(storage.clone()),
                                selectors: selectors.clone(),
                                tail: *tail,
                            });
                            ends.push(Endpoint::Port(heap.clone()));
                        }
                    }
                }
                continue;
            }
            for candidate in &dispatch.candidates {
                let Some(data) = self.procedure(&candidate.procedure, request)? else {
                    continue;
                };
                for heap in data.into.keys() {
                    let PartialFlowPort::Heap {
                        root,
                        selectors,
                        tail,
                    } = heap
                    else {
                        continue;
                    };
                    if candidate
                        .written_heap_ports
                        .as_ref()
                        .is_some_and(|written| {
                            written
                                .iter()
                                .all(|port| heap_ports_overlap(heap, port) == FieldMatch::Different)
                        })
                    {
                        continue;
                    }
                    for binding in candidate
                        .writeback
                        .iter()
                        .filter(|binding| &binding.formal == root.as_ref())
                    {
                        match heap_sharing(binding, selectors, *tail) {
                            brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Isolated => continue,
                            brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Unknown => {
                                self.note(Incompleteness::Dispatch {
                                    cause: super::IncompleteCause::Content,
                                    call: call_key.clone(),
                                    reason: "a call writeback has unknown storage sharing".into(),
                                });
                                continue;
                            }
                            brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Shares => {}
                        }
                        if !binding.proven
                            || !binding.complete
                            || !binding.conversion_preserves_identity
                        {
                            self.note(Incompleteness::Dispatch {
                                cause: super::IncompleteCause::Content,
                                call: call_key.clone(),
                                reason: "a call writeback has unproven shared storage".into(),
                            });
                            continue;
                        }
                        for storage in &binding.storage {
                            if formal_writeback(handle, storage) {
                                self.note(Incompleteness::Dispatch {
                                    cause: super::IncompleteCause::Content,
                                    call: call_key.clone(),
                                    reason:
                                        "coverage of reads through the written formal is unproven"
                                            .into(),
                                });
                            }
                            seeds.push(InteriorSeed::Writeback {
                                call: call.id,
                                storage: Box::new(storage.clone()),
                                selectors: selectors.clone(),
                                tail: *tail,
                            });
                            ends.push(Endpoint::Writeback {
                                call: call.id,
                                candidate: Box::new((**candidate).clone()),
                                heap: heap.clone(),
                                storage: Box::new(storage.clone()),
                                uncertain: dispatch.uncertain,
                            });
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Exclude a certified writer only when no normal continuation can reach
    /// any demanded observation. A scalar observation alone cannot prove
    /// storage disjointness: an intervening load can feed that scalar. Cache
    /// the bounded reverse CFG walk per procedure and observation point.
    fn certified_writeback_may_reach(
        &mut self,
        handle: &ProcedureHandle,
        call: &SemanticCallSite,
        observations: &[InteriorObservation],
        request: &mut SemanticRequest<'_>,
    ) -> Result<bool, ComposeError> {
        let next = match call.normal_continuation {
            ControlContinuation::Absent => return Ok(false),
            ControlContinuation::Target(point) => point,
            _ => return Ok(true),
        };
        for observation in observations {
            let point = match observation {
                InteriorObservation::Sink { point, .. } => *point,
                InteriorObservation::Location(location) => {
                    let Some(reader) = handle.semantics().call_site(location.call) else {
                        return Ok(true);
                    };
                    reader.point
                }
            };
            let key = (handle.durable_key(), point);
            if !self.cfg_frontiers.contains_key(&key) {
                if !grow_frontier_map(
                    self.provider,
                    &mut self.cfg_frontiers,
                    &mut self.cfg_frontiers_storage,
                ) {
                    self.exhaust(BudgetLane::Semantic);
                    self.stopped = true;
                    return Ok(false);
                }
                let count = handle.semantics().points().len();
                if !request.charge_execution_traversal(
                    count.saturating_add(handle.semantics().control_edges().len()),
                ) {
                    self.exhaust(BudgetLane::Semantic);
                    self.stopped = true;
                    return Ok(false);
                }
                // The CFG algorithm owns one boolean per point. Reserve its
                // membership and retained header before the traversal starts.
                let path: &str = key.0.0.path().as_ref();
                let bytes = brokk_bifrost_core::allocation_size::allocation_size(count)
                    .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                        path.len(),
                    ))
                    .saturating_add(std::mem::size_of::<Reachability<ProgramPointId>>());
                let Some(reservation) = self.provider.reserve_call_frontier(bytes) else {
                    self.exhaust(BudgetLane::Semantic);
                    self.stopped = true;
                    return Ok(false);
                };
                // The walk's worklist holds each point at most once and is
                // freed when the walk ends, so reserve it only for the walk.
                let Some(worklist) = self.provider.reserve_call_frontier(
                    brokk_bifrost_core::allocation_size::allocation_size(
                        count.saturating_mul(std::mem::size_of::<ProgramPointId>()),
                    ),
                ) else {
                    self.exhaust(BudgetLane::Semantic);
                    self.stopped = true;
                    return Ok(false);
                };
                let mut budget = CfgAlgorithmBudget::default();
                let mut reach_request = CfgAlgorithmRequest::new(&mut budget, request.cancellation);
                let walked = reverse_reachability(handle.semantics(), point, &mut reach_request);
                drop(worklist);
                let reachable = match walked {
                    Ok(reachable) => reachable,
                    Err(error) => {
                        let (cause, reason) = reader_ordering_failure(error);
                        self.note(Incompleteness::Interior {
                            cause,
                            procedure: handle.durable_key(),
                            reason: reason.into(),
                        });
                        self.stopped = true;
                        return Ok(false);
                    }
                };
                self.cfg_frontiers
                    .insert(key.clone(), (reachable, reservation));
            }
            if self.cfg_frontiers[&key]
                .0
                .contains(handle.semantics(), next)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Run one interior run and note its incompleteness.
    fn run_interior(
        &mut self,
        procedure: &DurableProcedureKey,
        seeds: Vec<InteriorSeed>,
        observations: InteriorObservations,
        request: &mut SemanticRequest<'_>,
    ) -> Result<InteriorRun, ComposeError> {
        let masks = self.call_masks(procedure, request)?;
        if self.stopped {
            return Ok((Vec::new(), None));
        }
        let mut _projection_metadata = None;
        let projections = if let Some((ordinary, _, _)) = masks.as_ref().filter(|_| {
            self.active_member
                && self
                    .closed_candidates
                    .get(procedure)
                    .and_then(Option::as_ref)
                    .is_some_and(|ids| !ids.is_empty())
        }) {
            let mut products = self
                .provider
                .projected_interior_flows_for_calls(
                    procedure,
                    &seeds,
                    observations.as_slice(),
                    false,
                    CallProjectionMasks {
                        ordinary: Some(ordinary),
                    },
                    request,
                )
                .map_err(|error| classified_provider_error(self.provider, error))?;
            if products.refused {
                self.exhaust(BudgetLane::Semantic);
                self.stopped = true;
                return Ok((Vec::new(), None));
            }
            _projection_metadata = products.metadata_reservation.take();
            if !self.absorb_frontier_reservations(std::mem::take(&mut products.reservations)) {
                self.exhaust(BudgetLane::Semantic);
                self.stopped = true;
                return Ok((Vec::new(), None));
            }
            std::mem::take(&mut products.partitions)
        } else {
            self.provider
                .projected_interior_flows(
                    procedure,
                    &seeds,
                    observations.as_slice(),
                    false,
                    request,
                )
                .map_err(|error| classified_provider_error(self.provider, error))?
        };
        let mut captured = self.capture.as_deref_mut().and_then(|heap| {
            let nested = projections.iter().fold(0usize, |bytes, (_, flows)| {
                bytes.saturating_add(interior_clone_bytes_with(flows, |raw| {
                    heap.allocation_bytes(raw)
                }))
            });
            capture_slots::<InteriorPartitionInput>(heap, projections.len(), nested)
        });
        let mut answer = Vec::new();
        for (ordinal, (function, mut flows)) in projections.into_iter().enumerate() {
            let original = if let Some((_, remaining)) = captured.as_mut()
                && !self
                    .capture
                    .as_deref()
                    .expect("capture funding")
                    .is_refused()
            {
                let original = flows.clone();
                adopt_interior_clone(
                    &original,
                    self.capture.as_deref_mut().expect("capture funding"),
                    remaining,
                );
                Some(original)
            } else {
                None
            };
            if let Completeness::Incomplete { reason, cause } =
                std::mem::replace(&mut flows.completeness, Completeness::Complete)
            {
                self.note(Incompleteness::Interior {
                    cause,
                    procedure: procedure.clone(),
                    reason,
                });
            }
            self.inputs
                .handles
                .entry(procedure.clone())
                .and_modify(|input| input.procedure = flows.procedure.clone())
                .or_insert(ProcedureHandleInput {
                    procedure: flows.procedure,
                    acquisition: None,
                });
            let function = function.map_or(LabelFunctionId::IDENTITY, |function| {
                self.functions.intern(function)
            });
            if let Some(original) = original {
                captured.as_mut().expect("funded partitions").0[ordinal] =
                    Some(InteriorPartitionInput {
                        function,
                        flows: original,
                    });
            }
            answer.extend(flows.flows.into_iter().map(|flow| (function, flow)));
        }
        let input = captured.and_then(|(slots, bytes)| {
            finish_capture(
                self.capture.as_deref_mut().expect("capture has funding"),
                slots,
                bytes,
            )
            .map(|partitions| InteriorInput {
                seeds,
                seed_ends: Vec::new(),
                observations,
                partitions,
            })
        });
        Ok((answer, input))
    }

    /// The interior flows of one procedure, run once with its sources and,
    /// when it holds a sink, its input ports as seeds. `None` when the
    /// procedure has neither sources nor sinks.
    fn interior(
        &mut self,
        procedure: &DurableProcedureKey,
        data: &ProcedureData<L::Function>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<Arc<InteriorIndex>>, ComposeError> {
        if let Some(interior) = self.inputs.interiors.get(procedure) {
            return Ok(interior.clone());
        }
        if data.certified_calls_empty
            && let Some(interior) = self.inputs.member_interiors.get(procedure).cloned()
        {
            self.inputs
                .interiors
                .insert(procedure.clone(), interior.clone());
            return Ok(interior);
        }
        let sinks = self
            .inputs
            .sinks_in
            .get(procedure)
            .cloned()
            .unwrap_or_default();
        let writes = self
            .inputs
            .store_writes_in
            .get(procedure)
            .cloned()
            .unwrap_or_default();
        if sinks.is_empty() && writes.is_empty() && !self.inputs.sources_in.contains_key(procedure)
        {
            self.inputs.interiors.insert(procedure.clone(), None);
            return Ok(None);
        }
        let (mut seeds, mut seed_ends) =
            self.interior_seeds(procedure, data, !sinks.is_empty() || !writes.is_empty());
        let value_flow = self.value_flow.expect("an interior run has a value plan");
        let mut observations = sinks
            .iter()
            .map(|&sink| {
                let spec = value_flow
                    .sink(sink)
                    .expect("a sink binding names a sink of its plan");
                InteriorObservation::Sink {
                    point: spec.point().id(),
                    phase: spec.phase(),
                    carrier: spec.carrier().clone(),
                }
            })
            .collect::<Vec<_>>();
        observations.extend(writes.iter().map(|&write| {
            let write = &self.inputs.store_writes[write];
            InteriorObservation::Sink {
                point: write.point,
                phase: write.phase,
                carrier: write.carrier.clone(),
            }
        }));
        if !sinks.is_empty() || !writes.is_empty() {
            let handle = if let Some(&sink) = sinks.first() {
                value_flow
                    .sink(sink)
                    .expect("a bound sink exists")
                    .point()
                    .procedure()
                    .clone()
            } else {
                self.inputs.store_writes[writes[0]].owner.clone()
            };
            self.writeback_seeds(
                &handle,
                data,
                &mut seeds,
                &mut seed_ends,
                &observations,
                request,
            )?;
        }
        let (flows, input) = self.run_interior(
            procedure,
            seeds,
            InteriorObservations::Many(observations),
            request,
        )?;
        let mut index = InteriorIndex {
            input,
            into: HashMap::default(),
        };
        for (function, flow) in flows {
            let seed = seed_ends[flow.seed].clone();
            let target = match flow.target {
                InteriorTarget::Observation(observation) if observation < sinks.len() => {
                    Endpoint::Sink(sinks[observation])
                }
                InteriorTarget::Observation(observation) => {
                    Endpoint::StoreWrite(writes[observation - sinks.len()])
                }
                // Port-to-port flows are the stored flows.
                InteriorTarget::Port(_) if matches!(seed, Endpoint::Port(_)) => continue,
                InteriorTarget::Port(port) => Endpoint::Port(port),
            };
            index.into.entry(target).or_default().push(Inflow {
                from: seed,
                origin: Default::default(),
                partition_ordinal: 0,
                replay_receipt: super::HeadReplayReceipt::LEGACY,
                partition_restricted: false,
                function,
                uncertain: flow.uncertain,
                crossed: flow.crossed,
            });
        }
        if let Some(input) = &mut index.input {
            self.assign_capture_seed_ends(procedure, input, seed_ends);
        }
        let index = Arc::new(index);
        self.inputs
            .interiors
            .insert(procedure.clone(), Some(Arc::clone(&index)));
        Ok(Some(index))
    }

    /// What reaches one caller-side location of `procedure`: an interior run
    /// seeded at its sources, input ports, and earlier call writebacks,
    /// observing that location. Run once per location. The writeback seeds
    /// let local member copies carry a callee write to a later call's input.
    /// The live handle of `procedure`, acquired by running its interior when
    /// no earlier step did. `None` when the procedure has no live handle.
    fn live_handle(
        &mut self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<ProcedureHandle>, ComposeError> {
        if !self.inputs.handles.contains_key(procedure) {
            let (_, acquisition) =
                self.run_interior(procedure, Vec::new(), InteriorObservations::Empty, request)?;
            if let Some(handle) = self.inputs.handles.get_mut(procedure) {
                handle.acquisition = acquisition;
            }
        }
        Ok(self
            .inputs
            .handles
            .get(procedure)
            .map(|input| input.procedure.clone()))
    }

    fn location_interior(
        &mut self,
        procedure: &DurableProcedureKey,
        data: &ProcedureData<L::Function>,
        location: &CallerLocation,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Reaching, ComposeError> {
        let key = (procedure.clone(), location.clone());
        if let Some(reaching) = self.inputs.location_interiors.get(&key) {
            return Ok(Arc::clone(
                reaching.reaching.as_ref().expect("live search index"),
            ));
        }
        let (mut seeds, mut seed_ends) = self.interior_seeds(procedure, data, true);
        let Some(handle) = self.live_handle(procedure, request)? else {
            self.note(Incompleteness::Interior {
                cause: super::IncompleteCause::Content,
                procedure: procedure.clone(),
                reason: "component observation has no live procedure handle".into(),
            });
            return Ok(Arc::from([]));
        };
        if self.inputs.endpoint_projections {
            // Retain explicit component productions and demanded whole-return
            // frontiers. A frontier reaches the model before any component flow
            // can be established; it never asserts positional identity.
            for row in handle.semantics().call_sites() {
                if !data.certified_calls_empty
                    && self.provider.supports_call_frontier()
                    && self
                        .closed_candidates
                        .get(procedure)
                        .and_then(Option::as_ref)
                        .is_some_and(|calls| calls.contains(&row.id))
                    && !self.certified_writeback_may_reach(
                        &handle,
                        row,
                        &[InteriorObservation::Location(location.clone())],
                        request,
                    )?
                {
                    continue;
                }
                let call = (procedure.clone(), row.id);
                let model = self.model_for_discovery(&call, request)?;
                if request.stop_observed() {
                    return Ok(Arc::from([]));
                }
                if model.as_ref().is_none_or(|model| model.retains_dispatch) {
                    let dispatch = self.dispatch(&call, request)?;
                    for candidate in &dispatch.candidates {
                        let Some(callee) = self.procedure(&candidate.procedure, request)? else {
                            continue;
                        };
                        for port in &callee.flows.ports {
                            let PartialFlowPort::Heap {
                                root,
                                selectors,
                                tail,
                            } = port
                            else {
                                continue;
                            };
                            if !matches!(root.as_ref(), PartialFlowPort::NormalReturn) {
                                continue;
                            }
                            for (formal, actual) in &candidate.returns {
                                if formal != root.as_ref()
                                    || !matches!(actual, PartialFlowPort::CallResult { .. })
                                {
                                    continue;
                                }
                                let output = PartialFlowPort::Heap {
                                    root: Box::new(actual.clone()),
                                    selectors: selectors.clone(),
                                    tail: *tail,
                                };
                                let endpoint = Endpoint::Port(output.clone());
                                // This is a search frontier, not a taint fact. The
                                // return pairing and callee flow still have to prove it.
                                if !seed_ends.contains(&endpoint)
                                    && let Some(seed) =
                                        crate::composition::projected_return_seed(&handle, &output)
                                {
                                    seeds.push(seed);
                                    seed_ends.push(endpoint);
                                }
                            }
                        }
                    }
                }
                let Some(model) = model else {
                    continue;
                };
                if !location.selectors.is_empty() {
                    // A whole-return frontier is not evidence that the returned
                    // aggregate is tainted. Letting it cover a child read before
                    // visiting the model would bypass the preservation check.
                    let is_return = |endpoint: &Endpoint| match endpoint {
                        Endpoint::Port(PartialFlowPort::CallResult { call, .. }) => *call == row.id,
                        Endpoint::Port(PartialFlowPort::Heap { root, .. }) => {
                            matches!(root.as_ref(), PartialFlowPort::CallResult { call, .. } if *call == row.id)
                        }
                        _ => false,
                    };
                    let mut index = 0;
                    seeds.retain(|_| {
                        let retain = !is_return(&seed_ends[index]);
                        index += 1;
                        retain
                    });
                    seed_ends.retain(|endpoint| !is_return(endpoint));
                }
                let outputs = if !location.selectors.is_empty() {
                    // Native field reads may have already selected a prefix of a
                    // returned aggregate before the final modeled read. Extend
                    // only structured ports of this procedure; the interior run
                    // must still prove the connection to this observation.
                    let mut outputs = Vec::new();
                    for root in row
                        .result
                        .into_iter()
                        .map(|_| PartialFlowPort::CallResult {
                            call: row.id,
                            ordinal: None,
                        })
                        .chain(row.normal_results.iter().enumerate().map(|(ordinal, _)| {
                            PartialFlowPort::CallResult {
                                call: row.id,
                                ordinal: Some(
                                    u32::try_from(ordinal).expect("result count fits u32"),
                                ),
                            }
                        }))
                    {
                        let mut prefixes = vec![&[][..]];
                        for (index, port) in data.flows.ports.iter().enumerate() {
                            let PartialFlowPort::Heap {
                                root: native_root,
                                selectors,
                                tail,
                            } = port
                            else {
                                continue;
                            };
                            if native_root.as_ref() != &root || selectors.is_empty() {
                                continue;
                            }
                            let exact = *tail == AccessPathTail::Exact
                                && !selectors
                                    .iter()
                                    .any(|selector| matches!(selector, HeapSelector::AnyIndex))
                                && data.flows.relations_proven()
                                && !data.flows.flows.iter().any(|flow| {
                                    flow.uncertain
                                        && (flow.from.index() == index || flow.to.index() == index)
                                });
                            if !exact {
                                self.note(Incompleteness::Model {
                                    cause: super::IncompleteCause::Content,
                                    call: (procedure.clone(), row.id),
                                    reason: "a native modeled-return frontier is not proven exact"
                                        .into(),
                                });
                                continue;
                            }
                            // A renamed local copy can connect this exact native
                            // path directly, independently of the consumer's name.
                            if !outputs.contains(port) {
                                outputs.push(port.clone());
                            }
                            prefixes.push(selectors.as_ref());
                        }
                        for prefix in prefixes {
                            let mut selectors = prefix.to_vec();
                            selectors.extend_from_slice(&location.selectors);
                            let output = PartialFlowPort::Heap {
                                root: Box::new(root.clone()),
                                selectors: selectors.into_boxed_slice(),
                                tail: location.tail,
                            };
                            if !outputs.contains(&output) {
                                outputs.push(output);
                            }
                        }
                    }
                    outputs
                } else if model.endpoint_projections {
                    model
                        .transfers
                        .iter()
                        .map(|transfer| transfer.output.clone())
                        .collect()
                } else {
                    Vec::new()
                };
                for output in outputs {
                    let endpoint = Endpoint::Port(output.clone());
                    if !seed_ends.contains(&endpoint)
                        && let Some(seed) =
                            crate::composition::projected_return_seed(&handle, &output)
                    {
                        seeds.push(seed);
                        seed_ends.push(endpoint);
                    }
                }
            }
        }
        // #12777: a whole call-result seed that reaches this member
        // observation would lose the observed path, and a suffix-free whole
        // demand opens every returned member. Seed the result's candidate
        // member paths too, so the interior itself proves which member the
        // observation reads; such a whole flow is then dropped below.
        let mut added_ends = Vec::new();
        if !location.selectors.is_empty() {
            for (seed, end) in
                returned_member_location_seeds(&handle, &data.flows.ports, &seed_ends, location)
            {
                seeds.push(seed);
                added_ends.push(end.clone());
                seed_ends.push(end);
            }
        }
        let observations =
            InteriorObservations::One([InteriorObservation::Location(location.clone())]);
        self.writeback_seeds(
            &handle,
            data,
            &mut seeds,
            &mut seed_ends,
            observations.as_slice(),
            request,
        )?;
        let (flows, mut input) = self.run_interior(procedure, seeds, observations, request)?;
        let reaching: Vec<Inflow<Endpoint>> = flows
            .into_iter()
            .filter(|(_, flow)| flow.target == InteriorTarget::Observation(0))
            .map(|(function, flow)| Inflow {
                origin: Default::default(),
                partition_ordinal: 0,
                replay_receipt: super::HeadReplayReceipt::LEGACY,
                partition_restricted: false,
                from: seed_ends[flow.seed].clone(),
                function,
                uncertain: flow.uncertain,
                crossed: flow.crossed,
            })
            .collect();
        let reaching: Reaching =
            carry_member_suffixes(reaching, &location.selectors, &added_ends).into();
        if let Some(input) = &mut input {
            self.assign_capture_seed_ends(procedure, input, seed_ends);
        }
        self.inputs.location_interiors.insert(
            key,
            LocationInteriorInput {
                input,
                reaching: Some(Arc::clone(&reaching)),
            },
        );
        Ok(reaching)
    }

    fn process_execution_item(
        &mut self,
        id: usize,
        target: ExecutionTarget,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(), ComposeError> {
        let key = self.items[id].key.clone();
        let Root::Execution(root) = &key.root else {
            unreachable!("execution items have execution roots");
        };
        let root = root.as_ref().clone();
        let certificate = key
            .certificate
            .clone()
            .unwrap_or_else(|| self.certificate_arena.root(root.clone()));
        let quality = self.items[id].quality;
        let endpoints = self
            .provider
            .execution_endpoints(
                &target,
                key.execution_arm
                    .as_ref()
                    .map(|arm| (&arm.call, arm.ordinal)),
                request,
            )
            .map_err(|error| classified_provider_error(self.provider, error))?;
        // An authored external summary can close a body-incomplete dispatch arm;
        // its raw arm quality remains on the invocation hop and reach.
        let closed = matches!(endpoints.status, ExecutionEndpointStatus::Complete)
            && match &target {
                ExecutionTarget::External(identity) => {
                    matches!(
                        identity.as_ref(),
                        super::graph::ExternalTargetIdentity::Exact { .. }
                    ) || endpoints.covers_overrides
                }
                ExecutionTarget::Procedure(_) => key
                    .execution_arm
                    .as_ref()
                    .is_none_or(|arm| arm.quality.complete),
            };
        if !closed
            && (matches!(target, ExecutionTarget::External(_))
                || !matches!(endpoints.status, ExecutionEndpointStatus::Absent))
        {
            self.note(Incompleteness::Execution {
                cause: super::IncompleteCause::Operational(super::OperationalCause::Provider),
                procedure: key.procedure.clone(),
                reason: format!(
                    "execution endpoints are open: {}",
                    match endpoints.status {
                        ExecutionEndpointStatus::Complete => "complete",
                        ExecutionEndpointStatus::Partial(_) => "partial",
                        ExecutionEndpointStatus::Conflict(_) => "conflict",
                        ExecutionEndpointStatus::Absent => "absent",
                    }
                )
                .into(),
            });
        }
        for source in endpoints.sources {
            let source_key = (
                target.clone(),
                source.identity.clone(),
                key.execution_arm.clone(),
            );
            let source_id = if let Some(&source_id) = self.execution_source_ids.get(&source_key) {
                source_id
            } else {
                let source_id = self.execution_sources.len();
                self.execution_sources.push(source);
                self.execution_source_ids.insert(source_key, source_id);
                source_id
            };
            let reach_key = (
                root.clone(),
                source_id,
                key.function,
                key.execution_arm.clone(),
            );
            let reach_quality = quality.conjoin(HopQuality::new(true, closed));
            if let Some(&reach_id) = self.execution_reach_ids.get(&reach_key) {
                if !self.execution_reaches[reach_id]
                    .quality
                    .dominates(reach_quality)
                {
                    let hops = self.execution_hop_path(id, reach_quality);
                    let reach = &mut self.execution_reaches[reach_id];
                    reach.quality = reach.quality.join(reach_quality);
                    reach.hops = hops;
                }
                continue;
            }
            if self.items.len()
                + self.reaches.len()
                + self.execution_reaches.len()
                + self.execution_procedure_reaches.len()
                + self.modeled_reader_origin_count
                >= self.budget.max_hops
            {
                self.exhaust(BudgetLane::Hops);
                self.stopped = true;
                return Ok(());
            }
            self.execution_reach_ids
                .insert(reach_key, self.execution_reaches.len());
            self.execution_reaches.push(ExecutionReach {
                root: root.clone(),
                target: ExecutionReachTarget::Source(source_id),
                function: key.function,
                quality: reach_quality,
                hops: self.execution_hop_path(id, reach_quality),
                incoming: key.execution_arm.clone(),
                certificate: certificate.clone(),
            });
        }
        let ExecutionTarget::Procedure(procedure) = target else {
            return Ok(());
        };
        let procedure = *procedure;
        let procedure_key = (certificate.clone(), procedure.clone());
        if let Some(&reach_id) = self.execution_procedure_reach_ids.get(&procedure_key) {
            if !self.execution_procedure_reaches[reach_id]
                .quality
                .dominates(quality)
            {
                let hops = self.execution_hop_path(id, quality);
                let reach = &mut self.execution_procedure_reaches[reach_id];
                reach.quality = reach.quality.join(quality);
                reach.hops = hops;
            }
        } else {
            if self.items.len()
                + self.reaches.len()
                + self.execution_reaches.len()
                + self.execution_procedure_reaches.len()
                + self.modeled_reader_origin_count
                >= self.budget.max_hops
            {
                self.exhaust(BudgetLane::Hops);
                self.stopped = true;
                return Ok(());
            }
            self.execution_procedure_reach_ids
                .insert(procedure_key, self.execution_procedure_reaches.len());
            self.execution_procedure_reaches.push(ExecutionReach {
                root: root.clone(),
                target: ExecutionReachTarget::Procedure(Box::new(procedure.clone())),
                function: key.function,
                quality,
                hops: self.execution_hop_path(id, quality),
                incoming: key.execution_arm.clone(),
                certificate: certificate.clone(),
            });
        }
        if self.execution_visited.insert(procedure.clone())
            && self.execution_visited.len() > self.budget.max_procedures
        {
            self.exhaust(BudgetLane::Procedures);
            self.stopped = true;
            return Ok(());
        }
        let inventory = self
            .provider
            .invocations(&procedure, request)
            .map_err(|error| classified_provider_error(self.provider, error))?;
        if let Completeness::Incomplete { reason, cause } = inventory.coverage {
            self.note(Incompleteness::Execution {
                cause,
                procedure: procedure.clone(),
                reason,
            });
        }
        for site in inventory.sites {
            let dispatch = self
                .provider
                .execution_dispatch(&site.call, key.execution_arm.as_ref(), request)
                .map_err(|error| classified_provider_error(self.provider, error))?;
            let residual_discharged = !dispatch.arms.is_empty()
                && dispatch.coverage
                    != brokk_bifrost_analysis::analyzer::semantic::CandidateCoverage::Truncated
                && matches!(
                    dispatch.residuals.as_slice(),
                    [brokk_bifrost_analysis::analyzer::semantic::DispatchBoundaryKind::Unresolved]
                )
                && self
                    .provider
                    .discharge_execution_residual(&site.call, &dispatch);
            let dispatch_closed = dispatch.outcome
                == super::provider::ExecutionDispatchOutcome::Complete
                && !dispatch.arms.is_empty()
                && ((dispatch.coverage.is_exhaustive() && dispatch.residuals.is_empty())
                    || residual_discharged);
            if !dispatch_closed {
                self.note(Incompleteness::Execution {
                    cause: match &dispatch.outcome {
                        super::provider::ExecutionDispatchOutcome::Budget(_) => {
                            super::IncompleteCause::Operational(super::OperationalCause::Budget(
                                BudgetLane::Semantic,
                            ))
                        }
                        super::provider::ExecutionDispatchOutcome::Cancelled(_) => {
                            super::IncompleteCause::Operational(super::OperationalCause::Cancelled)
                        }
                        // Candidates cut off at a finite bound are a budget
                        // stop even when the dispatch itself completed.
                        super::provider::ExecutionDispatchOutcome::Complete
                        | super::provider::ExecutionDispatchOutcome::Unsupported(_)
                            if dispatch.coverage
                                == brokk_bifrost_analysis::analyzer::semantic::CandidateCoverage::Truncated =>
                        {
                            super::IncompleteCause::Operational(super::OperationalCause::Budget(
                                BudgetLane::Semantic,
                            ))
                        }
                        super::provider::ExecutionDispatchOutcome::Complete
                        | super::provider::ExecutionDispatchOutcome::Unsupported(_) => {
                            super::IncompleteCause::Content
                        }
                    },
                    procedure: procedure.clone(),
                    reason: {
                        let mut residuals = dispatch
                            .residuals
                            .iter()
                            .map(|residual| residual.label())
                            .collect::<Vec<_>>();
                        residuals.sort_unstable();
                        format!(
                            "execution dispatch {} is open: outcome={} coverage={:?} residuals={residuals:?}",
                            call_site_text(&site.call),
                            match dispatch.outcome {
                                super::provider::ExecutionDispatchOutcome::Complete => "complete",
                                super::provider::ExecutionDispatchOutcome::Unsupported(_) => "unsupported",
                                super::provider::ExecutionDispatchOutcome::Cancelled(_) => "cancelled",
                                super::provider::ExecutionDispatchOutcome::Budget(_) => "budget",
                            },
                            dispatch.coverage
                        )
                        .into()
                    },
                });
            }
            for (ordinal, arm) in dispatch.arms.into_iter().enumerate() {
                let step = ExecutionCertificateStep {
                    call: site.call.clone(),
                    ordinal,
                    target: arm.target.clone(),
                    instance: arm.instance.clone(),
                    context: arm.context.clone(),
                };
                // A named recursive call revisits the same procedure inventory;
                // it does not create another callable instance to certify.
                if step.instance.is_none()
                    && certificate.any_reverse(|old| {
                        old.instance.is_none()
                            && old.target == step.target
                            && old.context == step.context
                    })
                {
                    continue;
                }
                if certificate.any_reverse(|old| {
                    old.context == step.context
                        && match (&old.instance, &step.instance) {
                            (Some(old), Some(new)) => old == new,
                            _ => false,
                        }
                }) {
                    self.note(Incompleteness::Execution {
                        cause: super::IncompleteCause::Operational(
                            super::OperationalCause::Provider,
                        ),
                        procedure: procedure.clone(),
                        reason: format!(
                            "repeated instance and context on execution path at {}",
                            call_site_text(&step.call)
                        )
                        .into(),
                    });
                    continue;
                }
                let item_refused = self.item_budget_exhausted();
                let support_refused = !item_refused
                    && (self.recorded_supports >= self.budget.max_hops
                        || self.recorded_edges.saturating_add(2) > self.budget.max_hops)
                    && self.provider.has_value_type_barriers();
                let next_certificate = if item_refused || support_refused {
                    certificate.child(&step)
                } else {
                    Some(certificate.extend(step))
                };
                let function = self.functions.intern(arm.function);
                let composed = self.functions.then(function, key.function);
                let Some(next_certificate) = next_certificate else {
                    // A missing child cannot already name an item. Mirror the
                    // new-item refusal, and still visit later arms and sites.
                    if item_refused {
                        self.exhaust(BudgetLane::Hops);
                        self.stopped = true;
                    } else {
                        // An invocation derivation has one hop and one edge.
                        assert!(!self.reserve_support(2));
                    }
                    continue;
                };
                let hop = Hop::Invocation {
                    call: site.call.clone(),
                    ordinal,
                    target: Box::new(arm.target.clone()),
                    function,
                    quality: arm.quality,
                    certificate: next_certificate.clone(),
                };
                let owner = match &arm.target {
                    ExecutionTarget::Procedure(procedure) => procedure.as_ref().clone(),
                    ExecutionTarget::External(_) => procedure.clone(),
                };
                self.add_item_with_arm(
                    ItemKey {
                        procedure: owner,
                        root: key.root.clone(),
                        node: Endpoint::Execution(Box::new(arm.target)),
                        member: key.member,
                        function: composed,
                        execution_arm: Some(ExecutionArmContext {
                            call: site.call.clone(),
                            ordinal,
                            quality: arm.quality,
                            certificate: next_certificate.clone(),
                        }),
                        certificate: Some(next_certificate),
                    },
                    quality.conjoin(arm.quality),
                    Derivation::Step {
                        hops: vec![hop],
                        next: id,
                    },
                );
            }
        }
        Ok(())
    }

    fn execution_item_path(&self, id: usize, quality: HopQuality) -> Vec<Hop> {
        let mut path = Vec::new();
        let mut next = id;
        let chain = if quality.is_certain() {
            Chain::Certain
        } else if quality.proven {
            Chain::Proven
        } else if quality.complete {
            Chain::Complete
        } else {
            Chain::First
        };
        loop {
            match self.items[next].derivations.get(chain) {
                Derivation::Root => return path,
                Derivation::Step { hops, next: outer } => {
                    path.extend(hops.iter().cloned());
                    next = *outer;
                }
                Derivation::Summary(_) => unreachable!("execution has no value summary"),
            }
        }
    }

    fn call_boundary_label(
        &mut self,
        call: &DurableCallSiteKey,
        callee: &DurableProcedureKey,
        from: &Endpoint,
        to: &Endpoint,
    ) -> (LabelFunctionId, HopQuality) {
        self.provider
            .call_boundary_function(call, callee, from, to)
            .map_or(
                (LabelFunctionId::IDENTITY, HopQuality::CERTAIN),
                |(function, quality)| (self.functions.intern(function), quality),
            )
    }

    fn process_object_item(
        &mut self,
        id: usize,
        root: &ObjectAnchor,
        request: &mut SemanticRequest<'_>,
    ) -> Result<bool, ComposeError> {
        let key = self.items[id].key.clone();
        let relation = self
            .provider
            .object_relation(&key.procedure, &key.node, request)
            .map_err(|error| classified_provider_error(self.provider, error))?;
        if !relation.complete {
            self.note(Incompleteness::Object {
                cause: super::IncompleteCause::Operational(super::OperationalCause::Provider),
                anchor: Box::new(root.clone()),
                reason: format!("object relation at {:?} is incomplete", key.node).into(),
            });
        }
        let quality = self.items[id]
            .quality
            .conjoin(HopQuality::from_uncertain(!relation.complete));
        for source in relation.sources {
            if self.items.len()
                + self.reaches.len()
                + self.execution_reaches.len()
                + self.object_reaches.len()
                + self.modeled_reader_origin_count
                >= self.budget.max_hops
            {
                self.exhaust(BudgetLane::Hops);
                self.stopped = true;
                return Ok(relation.cross_call);
            }
            self.object_reaches.push(ObjectReach {
                root: root.clone(),
                source,
                function: key.function,
                quality,
                hops: self.execution_item_path(id, quality),
            });
        }
        for predecessor in relation.predecessors {
            let function = self.functions.intern(predecessor.function);
            let hop = Hop::Interior {
                procedure: key.procedure.clone(),
                from: predecessor.from.clone(),
                to: key.node.clone(),
                quality: predecessor.quality,
                function,
                crossed: Box::new([]),
                ordinary: key.member,
            };
            let next_function = self.functions.then(function, key.function);
            self.add_item(
                key.procedure.clone(),
                key.root.clone(),
                predecessor.from,
                next_function,
                quality.conjoin(predecessor.quality),
                Derivation::Step {
                    hops: vec![hop],
                    next: id,
                },
            );
        }
        Ok(relation.cross_call)
    }

    fn process_call_handoff(&mut self, id: usize, key: &ItemKey, quality: HopQuality) {
        let Endpoint::CallHandoff {
            call,
            candidate,
            binding,
            function,
            quality: handoff_quality,
        } = &key.node
        else {
            unreachable!("only a typed handoff enters this method")
        };
        let (actual, formal) = candidate
            .arguments
            .get(binding.argument_index)
            .expect("a client handoff indexes its selected candidate");
        let hop = Hop::CallHandoff {
            call: (key.procedure.clone(), *call),
            callee: candidate.procedure.clone(),
            actual: actual.clone(),
            formal: formal.clone(),
            exit: binding.exit,
            continuity: binding.continuity,
            function: *function,
            quality: *handoff_quality,
        };
        let function = self.functions.then(*function, key.function);
        self.add_item(
            key.procedure.clone(),
            key.root.clone(),
            Endpoint::Port(actual.clone()),
            function,
            quality.conjoin(*handoff_quality),
            Derivation::Step {
                hops: vec![hop],
                next: id,
            },
        );
    }

    fn process_item(
        &mut self,
        id: usize,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(), ComposeError> {
        let key = self.items[id].key.clone();
        let quality = self.items[id].quality;
        let member_demand = match &key.node {
            Endpoint::Location(_) => true,
            Endpoint::Port(PartialFlowPort::Heap { .. }) => true,
            Endpoint::Sink(sink) => self.value_flow.is_some_and(|plan| {
                plan.sink(*sink)
                    .is_some_and(|spec| matches!(spec.carrier(), ValueFlowCarrier::Location(_)))
            }),
            _ => false,
        };
        if self.provider.supports_call_frontier() && member_demand && !key.member {
            self.add_item_in_lane(
                key.procedure,
                key.root,
                key.node,
                key.function,
                quality,
                Derivation::Step {
                    hops: Vec::new(),
                    next: id,
                },
                true,
            );
            return Ok(());
        }
        self.activate_lane(key.member);
        if (matches!(key.node, Endpoint::Execution(_)) || key.object_root().is_some())
            && self.processed_special_set.insert(key.procedure.clone())
        {
            self.processed_special.push(key.procedure.clone());
        }
        if let Some(root) = key.object_root() {
            let cross_call = self.process_object_item(id, root, request)?;
            match &key.node {
                Endpoint::Port(
                    PartialFlowPort::CallResult { call, .. } | PartialFlowPort::CallThrown { call },
                ) => {
                    return if cross_call {
                        self.descend(id, *call, request)
                    } else {
                        Ok(())
                    };
                }
                Endpoint::Object(_) | Endpoint::Port(_) => return Ok(()),
                Endpoint::CallHandoff { .. } => {
                    self.process_call_handoff(id, &key, quality);
                    return Ok(());
                }
                _ => {}
            }
        }
        if let Endpoint::Execution(target) = &key.node {
            self.process_execution_item(id, target.as_ref().clone(), request)?;
            return Ok(());
        }
        let Some(data) = self.procedure(&key.procedure, request)? else {
            return Ok(());
        };
        if matches!(key.node, Endpoint::CallHandoff { .. }) {
            self.process_call_handoff(id, &key, quality);
            return Ok(());
        }
        if let Endpoint::Port(port @ PartialFlowPort::CallResult { .. }) = &key.node {
            self.open_store_read(id, port);
        }
        if let Endpoint::Port(port) = &key.node {
            if key.object_root().is_none() {
                self.closed_call_edges(id, port, request)?;
            }
            let stored = match carried_return_member(port, &data.flows.ports) {
                None => data.into.get(port).cloned().unwrap_or_default(),
                Some((root, selectors, tail)) => {
                    let mut carried = Vec::new();
                    for flow in data.into.get(&root).into_iter().flatten() {
                        match carry_return_suffix(&flow.from, &flow.crossed, selectors, tail) {
                            Some(from) => carried.push(Inflow {
                                from,
                                ..flow.clone()
                            }),
                            None => self.note_uncarried_member(&key.procedure),
                        }
                    }
                    carried
                }
            };
            for flow in stored {
                let (flow_quality, crossed) = self.flow_quality(
                    &key.procedure,
                    data.certified_calls_empty,
                    flow.uncertain,
                    &flow.crossed,
                    &key.node,
                    request,
                )?;
                let local = self
                    .provider
                    .local_function(
                        &key.procedure,
                        &Endpoint::Port(flow.from.clone()),
                        &Endpoint::Port(port.clone()),
                        request,
                    )
                    .map_err(|error| classified_provider_error(self.provider, error))?;
                let (local, local_quality) = local.map_or(
                    (LabelFunctionId::IDENTITY, HopQuality::CERTAIN),
                    |(function, quality)| (self.functions.intern(function), quality),
                );
                let flow_quality = flow_quality.conjoin(local_quality);
                let along = self.functions.then(flow.function, local);
                let hop = Hop::Stored {
                    origin: flow.origin,
                    partition_ordinal: flow.partition_ordinal,
                    replay_receipt: flow.replay_receipt,
                    partition_function: flow.function,
                    partition_restricted: flow.partition_restricted,
                    procedure: key.procedure.clone(),
                    from: flow.from.clone(),
                    to: port.clone(),
                    function: along,
                    quality: flow_quality,
                    crossed,
                    ordinary: key.member,
                };
                let along = self.functions.hops(std::slice::from_ref(&hop));
                let function = self.functions.then(along, key.function);
                let member = key.member && matches!(&flow.from, PartialFlowPort::Heap { .. });
                self.add_item_in_lane(
                    key.procedure.clone(),
                    key.root.clone(),
                    Endpoint::Port(flow.from),
                    function,
                    flow_quality.conjoin(quality),
                    Derivation::Step {
                        hops: vec![hop],
                        next: id,
                    },
                    member,
                );
            }
        }
        let carried = match &key.node {
            Endpoint::Port(port) => carried_return_member(port, &data.flows.ports),
            _ => None,
        };
        let reaching = match (&key.node, carried) {
            (Endpoint::Location(location), _) => self
                .location_interior(&key.procedure, &data, location, request)?
                .to_vec(),
            (_, Some((root, selectors, tail))) => {
                let whole = self
                    .interior(&key.procedure, &data, request)?
                    .and_then(|interior| interior.into.get(&Endpoint::Port(root)).cloned())
                    .unwrap_or_default();
                let mut carried = Vec::new();
                for flow in whole.iter() {
                    let from = match &flow.from {
                        // A source taints the whole value, members included.
                        Endpoint::Source(_) => Some(flow.from.clone()),
                        Endpoint::Port(from) => {
                            carry_return_suffix(from, &flow.crossed, selectors, tail)
                                .map(Endpoint::Port)
                        }
                        _ => None,
                    };
                    match from {
                        Some(from) => carried.push(Inflow {
                            from,
                            ..flow.clone()
                        }),
                        None => self.note_uncarried_member(&key.procedure),
                    }
                }
                carried
            }
            (_, None) => self
                .interior(&key.procedure, &data, request)?
                .and_then(|interior| interior.into.get(&key.node).cloned())
                .unwrap_or_default()
                .to_vec(),
        };
        let sink_annotations = match &key.node {
            Endpoint::Sink(sink) => self.sink_annotations(*sink),
            _ => Vec::new(),
        };
        {
            for flow in reaching {
                let (flow_quality, crossed) = self.flow_quality(
                    &key.procedure,
                    data.certified_calls_empty,
                    flow.uncertain,
                    &flow.crossed,
                    &key.node,
                    request,
                )?;
                let seed = flow.from;
                let local = self
                    .provider
                    .local_function(&key.procedure, &seed, &key.node, request)
                    .map_err(|error| classified_provider_error(self.provider, error))?;
                let (local, local_quality) = local.map_or(
                    (LabelFunctionId::IDENTITY, HopQuality::CERTAIN),
                    |(function, quality)| (self.functions.intern(function), quality),
                );
                let flow_quality = flow_quality.conjoin(local_quality);
                let along = self.functions.then(flow.function, local);
                let mut hops = vec![Hop::Interior {
                    procedure: key.procedure.clone(),
                    from: seed.clone(),
                    to: key.node.clone(),
                    function: along,
                    quality: flow_quality,
                    crossed,
                    ordinary: key.member,
                }];
                hops.extend(sink_annotations.iter().cloned());
                let path_quality = Hop::path_quality(&hops).conjoin(quality);
                let along = self.functions.hops(&hops);
                let function = self.functions.then(along, key.function);
                match seed {
                    Endpoint::Source(source) => self.add_reach(
                        key.root.clone(),
                        source,
                        function,
                        path_quality.conjoin(match self.inputs.sources[source.index()].evidence {
                            EndpointEvidence::Known(quality) => quality,
                            // Judged at stage 3, for the sources that
                            // reach a sink.
                            EndpointEvidence::Unknown => HopQuality::CERTAIN,
                        }),
                        ReachDerivation::Direct { hops, next: id },
                    ),
                    Endpoint::Port(_) | Endpoint::Writeback { .. } => {
                        // A bare port is the value consumed by this local
                        // relation. A heap port or writeback retains its
                        // member suffix and stays in the ordinary lane.
                        let member = key.member
                            && !matches!(&seed, Endpoint::Port(port) if !matches!(port, PartialFlowPort::Heap { .. }));
                        self.add_item_in_lane(
                            key.procedure.clone(),
                            key.root.clone(),
                            seed,
                            function,
                            path_quality,
                            Derivation::Step { hops, next: id },
                            member,
                        );
                    }
                    Endpoint::Sink(_)
                    | Endpoint::Object(_)
                    | Endpoint::CallHandoff { .. }
                    | Endpoint::StoreWrite(_)
                    | Endpoint::Location(_)
                    | Endpoint::Execution(_) => {
                        unreachable!("sinks and locations are never interior seeds")
                    }
                }
            }
        }
        match &key.node {
            Endpoint::Writeback {
                call,
                candidate,
                heap,
                uncertain,
                ..
            } => {
                let call_key = (key.procedure.clone(), *call);
                self.open_callee_root(
                    id,
                    &call_key,
                    &Arc::new((**candidate).clone()),
                    heap.clone(),
                    *uncertain,
                );
                Ok(())
            }
            Endpoint::Port(
                PartialFlowPort::CallResult { call, .. } | PartialFlowPort::CallThrown { call },
            ) => self.descend(id, *call, request),
            Endpoint::Port(PartialFlowPort::Heap { root, .. })
                if matches!(
                    root.as_ref(),
                    PartialFlowPort::CallReceiver { .. } | PartialFlowPort::CallArgument { .. }
                ) =>
            {
                self.descend_heap(id, request)
            }
            Endpoint::Port(PartialFlowPort::Heap { root, .. })
                if matches!(root.as_ref(), PartialFlowPort::CallResult { .. }) =>
            {
                let PartialFlowPort::CallResult { call, .. } = root.as_ref() else {
                    unreachable!()
                };
                self.descend(id, *call, request)
            }
            Endpoint::Port(
                port @ (PartialFlowPort::CallReceiver { call }
                | PartialFlowPort::CallArgument { call, .. }),
            ) => {
                let call_key = (key.procedure.clone(), *call);
                if self.model(&call_key, request)?.is_some_and(|model| {
                    model
                        .receiver_reads
                        .iter()
                        .any(|binding| &binding.actual == port)
                }) {
                    let handle = self
                        .live_handle(&key.procedure, request)?
                        .expect("a modeled call input's procedure has a live handle");
                    let site = handle
                        .semantics()
                        .call_site(*call)
                        .expect("a modeled call input belongs to its procedure");
                    let value = call_input_value(site, port)
                        .expect("a modeled call input has a live value");
                    self.written_location(
                        id,
                        &handle,
                        value,
                        site.point,
                        &[],
                        AccessPathTail::Exact,
                        Some(*call),
                        request,
                    )?;
                }
                Ok(())
            }
            Endpoint::Port(port) if is_formal_or_heap_input(port) => self.formal(id, request),
            Endpoint::Location(location) => {
                let Some(handle) = self.live_handle(&key.procedure, request)? else {
                    self.note(Incompleteness::Interior {
                        cause: super::IncompleteCause::Content,
                        procedure: key.procedure.clone(),
                        reason: "component observation has no live procedure handle".into(),
                    });
                    return Ok(());
                };
                let site = handle
                    .semantics()
                    .call_site(location.call)
                    .expect("a caller-side location names a call of its procedure");
                let value = call_input_value(site, &location.actual)
                    .expect("a caller-side location is rooted at a call input of its call");
                self.written_location(
                    id,
                    &handle,
                    value,
                    site.point,
                    &location.selectors,
                    location.tail,
                    Some(location.call),
                    request,
                )
            }
            Endpoint::Sink(sink) => {
                let spec = self
                    .value_flow
                    .expect("value observation has a value plan")
                    .sink(*sink)
                    .expect("a sink item names a sink of its plan");
                let ValueFlowCarrier::Location(location) = spec.carrier() else {
                    return Ok(());
                };
                let AccessPathRoot::Value(value) = location.path().root() else {
                    return Ok(());
                };
                let handle = spec.point().procedure().clone();
                let selectors = heap_selectors(location.path().selectors());
                self.written_location(
                    id,
                    &handle,
                    value.id(),
                    spec.point().id(),
                    &selectors,
                    location.path().tail(),
                    None,
                    request,
                )
            }
            Endpoint::Port(PartialFlowPort::Capture { .. }) => self.closure(id, request),
            _ => Ok(()),
        }
    }

    /// A demanded returned member that a whole return's flow cannot carry.
    fn note_uncarried_member(&mut self, procedure: &DurableProcedureKey) {
        self.note(Incompleteness::Interior {
            cause: super::IncompleteCause::Content,
            procedure: procedure.clone(),
            reason: "a returned member path cannot be carried through its whole return".into(),
        });
    }

    fn note_model_content_refusal(
        &mut self,
        call: &DurableCallSiteKey,
        model: &CallModel<L::Function>,
        dispatch: &DispatchAnswer,
        reason: ModelOutputRefusal,
        request: &mut SemanticRequest<'_>,
    ) {
        // The missing capability is a verdict about the selected model
        // only when its provider records that input for this consult.
        // Union every contributing typed cause before report retention;
        // a content certificate cannot erase an operational dependency.
        // A refused demand remains incomplete even when another path reaches
        // the sink: silently dropping a sibling demand is no proof (#12846).
        // An exclusive constructor witness proves a listed sibling absent.
        let mut causes = vec![self.provider.certify_model_content_refusal(request)];
        if let Completeness::Incomplete { cause, .. } = &model.completeness
            && !causes.contains(cause)
        {
            causes.push(*cause);
        }
        if let Some(cause) = dispatch.incomplete_cause
            && !causes.contains(&cause)
        {
            causes.push(cause);
        }
        let operational = causes
            .iter()
            .any(|cause| matches!(cause, super::IncompleteCause::Operational(_)));
        for cause in causes {
            if operational && cause == super::IncompleteCause::Content {
                continue;
            }
            self.note(Incompleteness::Model {
                cause,
                call: call.clone(),
                reason: reason.reason().into(),
            });
        }
    }

    /// A projected caller input can be rooted in a crossed call's return.
    /// Read existing call/reader-origin evidence only; never infer ownership
    /// from a shared type or from an unrelated call on the path.
    fn crossed_returned_members(
        &self,
        procedure: &DurableProcedureKey,
        call: CallSiteId,
        target: &Endpoint,
    ) -> Option<Vec<PartialFlowPort>> {
        if let Endpoint::Port(port @ PartialFlowPort::Heap { root, .. }) = target {
            return matches!(root.as_ref(), PartialFlowPort::CallResult { call: owner, .. }
                if *owner == call)
            .then(|| vec![port.clone()]);
        }
        let handle = &self.inputs.handles.get(procedure)?.procedure;
        let semantic = handle.semantics();
        let (actual, selectors, tail, reader) = match target {
            Endpoint::Location(location) => {
                let consumer = semantic.call_site(location.call)?;
                (
                    call_input_value(consumer, &location.actual)?,
                    location.selectors.clone(),
                    location.tail,
                    Some(location),
                )
            }
            Endpoint::Sink(sink) => {
                let spec = self.value_flow?.sink(*sink)?;
                let ValueFlowCarrier::Location(location) = spec.carrier() else {
                    return None;
                };
                let AccessPathRoot::Value(value) = location.path().root() else {
                    return None;
                };
                if value.procedure() != handle {
                    return None;
                }
                (
                    value.id(),
                    heap_selectors(location.path().selectors()),
                    location.path().tail(),
                    None,
                )
            }
            _ => return None,
        };
        let producer = semantic.call_site(call)?;
        let origins = reader
            .and_then(|location| {
                self.inputs
                    .modeled_reader_origins
                    .get(&(procedure.clone(), location.clone()))
            })
            .map_or(&[][..], Vec::as_slice);
        Some(returned_member_demands(
            handle, producer, actual, &selectors, tail, origins,
        ))
    }

    /// A certificate is usable only when this particular partial-flow head
    /// actually exposes all of its call-owned ports. A failed slot mapping
    /// leaves the ordinary call live and must never prove an empty transfer.
    fn covered_call_transfer(
        &mut self,
        call: &DurableCallSiteKey,
        exit: brokk_bifrost_analysis::analyzer::semantic::CallContinuationKind,
        request: &mut SemanticRequest<'_>,
    ) -> Result<super::ClosedCallTransfer, ComposeError> {
        use super::ClosedCallTransfer;
        use brokk_bifrost_analysis::analyzer::semantic::CallContinuationKind;
        if self.resolve_reached_call(call, request)? {
            let Some(decision) = self.call_decisions.get(call) else {
                return Ok(ClosedCallTransfer::Unsupported);
            };
            if self.active_member {
                return Ok(ClosedCallTransfer::Ordinary);
            }
            let normal = decision.transfer.clone();
            let exceptional = decision.exceptional.clone();
            // Record the reached occurrence's selected dispatch quality even
            // when its only demanded output is a call-owned receiver slot.
            let _ = self.dispatch(call, request)?;
            if exit == CallContinuationKind::Normal
                || !matches!(normal, ClosedCallTransfer::Exact(_))
            {
                return Ok(normal);
            }
            return Ok(
                exceptional.map_or(ClosedCallTransfer::Unsupported, ClosedCallTransfer::Exact)
            );
        }
        if self.provider.supports_call_frontier() {
            // The reached-site check either found this occurrence absent from
            // an authoritative selected-body inventory or stopped above.
            return Ok(ClosedCallTransfer::Ordinary);
        }
        if !self.closed_candidates.contains_key(&call.0) {
            let candidates = self
                .provider
                .closed_call_candidates(&call.0, request)
                .map_err(|error| classified_provider_error(self.provider, error))?;
            let candidates = match candidates {
                super::ClosedCallCandidates::Unavailable => None,
                super::ClosedCallCandidates::Empty
                | super::ClosedCallCandidates::SelectedEmpty(_) => {
                    return Ok(ClosedCallTransfer::Ordinary);
                }
                super::ClosedCallCandidates::Available { calls, reservation } => {
                    if calls.is_empty() {
                        return Ok(ClosedCallTransfer::Ordinary);
                    }
                    let calls = calls.iter().copied().collect();
                    drop(reservation);
                    Some(CandidateInventory {
                        calls,
                        _reservation: None,
                    })
                }
                super::ClosedCallCandidates::Refused => {
                    self.exhaust(BudgetLane::Semantic);
                    self.stopped = true;
                    return Ok(ClosedCallTransfer::Unsupported);
                }
            };
            if let Some(candidates) = candidates {
                self.closed_candidates
                    .insert(call.0.clone(), Some(candidates));
            }
        }
        if self
            .closed_candidates
            .get(&call.0)
            .and_then(Option::as_ref)
            .is_some_and(|ids| !ids.contains(&call.1))
        {
            return Ok(ClosedCallTransfer::Ordinary);
        }
        let cache_key = (call.clone(), exit);
        if let Some(answer) = self.closed_transfers.get(&cache_key) {
            return Ok(answer.clone());
        }
        let normal_key = (call.clone(), CallContinuationKind::Normal);
        let normal = if let Some(answer) = self.closed_transfers.get(&normal_key) {
            answer.clone()
        } else {
            self.provider
                .closed_call_transfer(call, CallContinuationKind::Normal, request)
                .map_err(|error| classified_provider_error(self.provider, error))?
        };
        let normal = match normal {
            ClosedCallTransfer::Exact(transfer) => transfer,
            other => {
                self.closed_transfers.insert(normal_key, other.clone());
                return Ok(other);
            }
        };
        let ports = &self
            .inputs
            .procedures
            .get(&call.0)
            .and_then(Option::as_ref)
            .expect("the call's procedure was entered")
            .flows
            .ports;
        let covered = super::provider::closed_call_ports_covered(call.1, &normal, ports);
        if !covered {
            self.note(Incompleteness::Interior {
                cause: super::IncompleteCause::Content,
                procedure: call.0.clone(),
                reason: "certified call transfer has incomplete receiver-slot coverage".into(),
            });
            self.closed_transfers
                .insert(normal_key, ClosedCallTransfer::Ordinary);
            return Ok(ClosedCallTransfer::Ordinary);
        }
        self.closed_transfers
            .insert(normal_key, ClosedCallTransfer::Exact(normal.clone()));
        if exit == CallContinuationKind::Normal {
            return Ok(ClosedCallTransfer::Exact(normal));
        }
        let answer = self
            .provider
            .closed_call_transfer(call, exit, request)
            .map_err(|error| classified_provider_error(self.provider, error))?;
        self.closed_transfers.insert(cache_key, answer.clone());
        Ok(answer)
    }

    /// Traverse certified edges only at query time, after policy endpoints
    /// have been bound. Slot ports identify memory on each side of the call;
    /// policy selectors on the receiver still apply to those ports.
    fn closed_call_edges(
        &mut self,
        id: usize,
        output: &PartialFlowPort,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(), ComposeError> {
        use brokk_bifrost_analysis::analyzer::semantic::partial_flow::CallSlotPhase;
        use brokk_bifrost_analysis::analyzer::semantic::{
            CallContinuationKind, ClosedCallInput, ClosedCallOutput,
        };
        let call = match output {
            PartialFlowPort::CallResult {
                call,
                ordinal: None,
            }
            | PartialFlowPort::CallReceiverSlot {
                call,
                phase: CallSlotPhase::After,
                ..
            } => *call,
            _ => return Ok(()),
        };
        let key = self.items[id].key.clone();
        let call_key = (key.procedure.clone(), call);
        let transfer =
            match self.covered_call_transfer(&call_key, CallContinuationKind::Normal, request)? {
                super::ClosedCallTransfer::Exact(transfer) => transfer,
                other @ (super::ClosedCallTransfer::Unsupported
                | super::ClosedCallTransfer::Ordinary) => {
                    if let PartialFlowPort::CallReceiverSlot {
                        slot,
                        phase: CallSlotPhase::After,
                        ..
                    } = output
                    {
                        let input = PartialFlowPort::CallReceiverSlot {
                            call,
                            slot: *slot,
                            phase: CallSlotPhase::Before,
                        };
                        let covered = self
                            .inputs
                            .procedures
                            .get(&key.procedure)
                            .and_then(Option::as_ref)
                            .is_some_and(|data| data.flows.ports.contains(&input));
                        if covered {
                            let dispatch = self.dispatch_noted(&call_key, request)?;
                            let continuation =
                                if matches!(other, super::ClosedCallTransfer::Unsupported) {
                                    dispatch.continuation.conjoin(HopQuality::UNCERTAIN)
                                } else {
                                    dispatch.continuation
                                };
                            let mut hops = vec![Hop::OrdinaryCallSlot {
                                call: call_key.clone(),
                                input: input.clone(),
                                output: output.clone(),
                                quality: continuation,
                            }];
                            let receiver = PartialFlowPort::CallReceiver { call };
                            hops.extend(self.annotations_for(
                                &call_key,
                                Some(&receiver),
                                &Endpoint::Port(receiver.clone()),
                            ));
                            let along = self.functions.hops(&hops);
                            let function = self.functions.then(along, key.function);
                            let quality = Hop::path_quality(&hops).conjoin(self.items[id].quality);
                            self.add_item(
                                key.procedure.clone(),
                                key.root.clone(),
                                Endpoint::Port(input),
                                function,
                                quality,
                                Derivation::Step { hops, next: id },
                            );
                        }
                        // The stored Before port only lets the ordinary hop
                        // reach existing member/model paths; it does not prove
                        // that the call's effects on this slot are covered.
                        // Without an exact transfer the slot stays a gap.
                        self.note(Incompleteness::Interior {
                            cause: match other {
                                super::ClosedCallTransfer::Unsupported => {
                                    super::IncompleteCause::Operational(
                                        super::OperationalCause::Provider,
                                    )
                                }
                                super::ClosedCallTransfer::Ordinary => {
                                    super::IncompleteCause::Content
                                }
                                super::ClosedCallTransfer::Exact(_) => unreachable!(),
                            },
                            procedure: key.procedure.clone(),
                            reason: "call-owned receiver slot has no supported transfer".into(),
                        });
                    }
                    return Ok(());
                }
            };
        for edge in transfer.edges {
            let from = match edge.from {
                ClosedCallInput::Argument(ordinal) => {
                    PartialFlowPort::CallArgument { call, ordinal }
                }
                ClosedCallInput::ReceiverSlot(slot) => PartialFlowPort::CallReceiverSlot {
                    call,
                    slot,
                    phase: CallSlotPhase::Before,
                },
            };
            let to = match edge.to {
                ClosedCallOutput::ReceiverSlot(slot) => PartialFlowPort::CallReceiverSlot {
                    call,
                    slot,
                    phase: CallSlotPhase::After,
                },
                ClosedCallOutput::Result => PartialFlowPort::CallResult {
                    call,
                    ordinal: None,
                },
            };
            if &to != output {
                continue;
            }
            let policy_input = match &from {
                PartialFlowPort::CallReceiverSlot { .. } => PartialFlowPort::CallReceiver { call },
                _ => from.clone(),
            };
            let policy_output = match &to {
                PartialFlowPort::CallReceiverSlot { .. } => PartialFlowPort::CallReceiver { call },
                _ => to.clone(),
            };
            let mut hops = vec![Hop::ClosedCall {
                call: call_key.clone(),
                input: from.clone(),
                output: to,
            }];
            hops.extend(self.annotations_for(
                &call_key,
                Some(&policy_input),
                &Endpoint::Port(policy_output),
            ));
            let along = self.functions.hops(&hops);
            let function = self.functions.then(along, key.function);
            let quality = Hop::path_quality(&hops).conjoin(self.items[id].quality);
            self.add_item(
                key.procedure.clone(),
                key.root.clone(),
                Endpoint::Port(from),
                function,
                quality,
                Derivation::Step { hops, next: id },
            );
        }
        Ok(())
    }

    /// Backward through a call result: through the call's model when one
    /// replaces the call, otherwise into each candidate's return port and,
    /// when the dispatch has no candidate or is not complete, through the
    /// policy's unmodeled-call behavior.
    fn descend(
        &mut self,
        id: usize,
        call: CallSiteId,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(), ComposeError> {
        let key = self.items[id].key.clone();
        let call_key = (key.procedure.clone(), call);
        self.linked(id, &call_key);
        let mut certified_member = false;
        if key.object_root().is_none() {
            // The closed form certifies scalar and slot transfers, not the
            // contents of an object returned by the call. Keep this demand
            // open even if scalar dispatch was closed by the certificate.
            if matches!(key.node, Endpoint::Port(PartialFlowPort::Heap { .. })) {
                certified_member = if self.provider.supports_call_frontier() {
                    self.resolve_reached_call(&call_key, request)?
                        && self.call_decisions.get(&call_key).is_some_and(|decision| {
                            matches!(decision.transfer, super::ClosedCallTransfer::Exact(_))
                        })
                } else {
                    matches!(
                        self.covered_call_transfer(
                            &call_key,
                            brokk_bifrost_analysis::analyzer::semantic::CallContinuationKind::Normal,
                            request,
                        )?,
                        super::ClosedCallTransfer::Exact(_)
                    )
                };
            }
            if certified_member && !self.provider.supports_call_frontier() {
                self.note(Incompleteness::Interior {
                    cause: super::IncompleteCause::Content,
                    procedure: key.procedure.clone(),
                    reason: "certified call does not cover returned member contents".into(),
                });
            }
            let exit = match &key.node {
                Endpoint::Port(PartialFlowPort::CallResult { .. }) => {
                    Some(brokk_bifrost_analysis::analyzer::semantic::CallContinuationKind::Normal)
                }
                Endpoint::Port(PartialFlowPort::CallThrown { .. }) => Some(
                    brokk_bifrost_analysis::analyzer::semantic::CallContinuationKind::Exceptional,
                ),
                _ => None,
            };
            if let Some(exit) = exit
                && matches!(
                    self.covered_call_transfer(&call_key, exit, request)?,
                    super::ClosedCallTransfer::Exact(_)
                )
            {
                return Ok(());
            }
        }
        let dispatch = self.dispatch(&call_key, request)?;
        let model = self.model(&call_key, request)?;
        if certified_member
            && self.provider.supports_call_frontier()
            && model.is_none()
            && dispatch.candidates.is_empty()
        {
            self.note(Incompleteness::Interior {
                cause: super::IncompleteCause::Content,
                procedure: key.procedure.clone(),
                reason: "certified call does not cover returned member contents".into(),
            });
        }
        if let Some(model) = model {
            self.note_dispatch_incomplete(&call_key, &dispatch);
            let Endpoint::Port(output) = &key.node else {
                unreachable!("only call results descend")
            };
            if let Some(reason) =
                model.returned_member_refusal(output, self.inputs.endpoint_projections)
            {
                if !model.describes_returned_member(output, self.inputs.endpoint_projections) {
                    self.note_model_content_refusal(&call_key, &model, &dispatch, reason, request);
                    if !model.retains_dispatch {
                        return Ok(());
                    }
                } else {
                    self.apply_model(id, &call_key, &model, &dispatch, output, request)?;
                }
            } else {
                let Endpoint::Port(output) = &key.node else {
                    unreachable!()
                };
                self.apply_model(id, &call_key, &model, &dispatch, output, request)?;
            }
            if !model.retains_dispatch {
                return Ok(());
            }
        }
        let Endpoint::Port(result) = &key.node else {
            unreachable!("only call results descend");
        };
        if key.object_root().is_some() && matches!(result, PartialFlowPort::CallResult { .. }) {
            for continuation in self
                .provider
                .unproven_object_continuations(&call_key, request)
                .map_err(|error| classified_provider_error(self.provider, error))?
            {
                let function = self.functions.intern(continuation.function);
                let function = self.functions.then(function, key.function);
                self.add_item(
                    key.procedure.clone(),
                    key.root.clone(),
                    continuation.from,
                    function,
                    self.items[id].quality.conjoin(continuation.quality),
                    Derivation::Step {
                        hops: Vec::new(),
                        next: id,
                    },
                );
            }
        }
        let mut object_handoffs = 0_usize;
        let mut absent_exits_complete = !dispatch.candidates.is_empty();
        for candidate in &dispatch.candidates {
            let exit = match result {
                PartialFlowPort::CallResult { .. } => {
                    Some(super::provider::CallHandoffExit::Normal)
                }
                PartialFlowPort::CallThrown { .. } => {
                    Some(super::provider::CallHandoffExit::Exceptional)
                }
                // A returned-member heap port also descends here. Its value
                // path uses returned_member_callee_ports below, not an object
                // handoff at the call's scalar continuation.
                PartialFlowPort::Heap { .. } => None,
                _ => unreachable!("only call continuations or returned members descend"),
            };
            if key.object_root().is_some() {
                self.binding_port_step::<()>(&call_key, candidate, result, Vec::new());
            }
            if let Some(exit) = exit {
                let inventory = self
                    .provider
                    .call_handoffs(&call_key, candidate, exit, request)
                    .map_err(|error| classified_provider_error(self.provider, error))?;
                absent_exits_complete &= inventory.complete;
                for handoff in inventory.handoffs {
                    assert_eq!(handoff.binding.exit, exit);
                    assert!(
                        handoff.binding.argument_index < candidate.arguments.len(),
                        "a client handoff indexes its selected candidate"
                    );
                    if handoff.binding.continuity == super::provider::CallObjectContinuity::Copy {
                        continue;
                    }
                    object_handoffs += 1;
                    let handoff_quality =
                        handoff.binding.quality.conjoin(HopQuality::from_uncertain(
                            dispatch.uncertain
                                || dispatch.candidates.len() != 1
                                || !handoff.binding.continuity.is_exact(),
                        ));
                    let function = self.functions.intern(handoff.function);
                    self.add_item(
                        key.procedure.clone(),
                        key.root.clone(),
                        Endpoint::CallHandoff {
                            call,
                            candidate: Box::new((**candidate).clone()),
                            binding: handoff.binding,
                            function,
                            quality: handoff_quality,
                        },
                        key.function,
                        self.items[id].quality,
                        Derivation::Step {
                            hops: Vec::new(),
                            next: id,
                        },
                    );
                }
            }
            if key.object_root().is_none() {
                let rows = self
                    .provider
                    .partial_flows(&candidate.procedure, request)
                    .map_err(|error| classified_provider_error(self.provider, error))?;
                let mappings =
                    returned_member_callee_ports(candidate, result, &rows.ports, |field| {
                        self.provider
                            .returns_field_owner(&candidate.procedure, field, request)
                    });
                let callee_ports = self.binding_port_step(&call_key, candidate, result, mappings);
                // A demanded result, or a member of one, that opens no callee
                // port is answered only by the callee's return-flow gaps. A
                // scalar return binding alone does not answer a member: the
                // callee may supply that member on a return path its rows
                // omit, and an unopened callee is never visited for openness.
                let demands_result = match result {
                    PartialFlowPort::CallResult { .. } => true,
                    PartialFlowPort::Heap { root, .. } => {
                        matches!(root.as_ref(), PartialFlowPort::CallResult { .. })
                    }
                    _ => false,
                };
                // A carried member path is answered only by the whole return's
                // published flows, and a member whose owner is unproven can be
                // another struct's, so an omitted member flow stays open too.
                let answered = callee_ports.iter().any(|(port, found)| {
                    *found == FieldMatch::Same && carried_return_member(port, &rows.ports).is_none()
                });
                if demands_result
                    && !answered
                    && rows.may_omit_flows()
                    && let Openness::Open {
                        residual,
                        residual_causes,
                        relation_cause,
                        cause,
                        blocked,
                        status,
                        reason,
                    } = self
                        .provider
                        .missing_return_openness(&candidate.procedure, request)
                        .map_err(|error| classified_provider_error(self.provider, error))?
                {
                    self.note(Incompleteness::Open {
                        procedure: candidate.procedure.clone(),
                        static_identity: None,
                        static_locations: Box::default(),
                        residual,
                        residual_causes,
                        relation_cause,
                        cause,
                        blocked,
                        status,
                        reason,
                    });
                }
                for (callee_port, found) in callee_ports {
                    self.open_callee_root(
                        id,
                        &call_key,
                        candidate,
                        callee_port,
                        dispatch.uncertain || found != FieldMatch::Same,
                    );
                }
            }
        }
        if let Some(root) = key.object_root()
            && object_handoffs == 0
            && let Some(gap) = &dispatch.external_body_unavailable
            && self
                .provider
                .certified_object_origin(root, &call_key, result, gap, request)
                .map_err(|error| classified_provider_error(self.provider, error))?
                .is_some()
        {
            return Ok(());
        }
        self.note_dispatch_incomplete(&call_key, &dispatch);
        if key.object_root().is_some()
            && ((object_handoffs == 0 && !absent_exits_complete) || dispatch.uncertain)
        {
            let Root::Object(root) = &key.root else {
                unreachable!()
            };
            self.note(Incompleteness::Object {
                cause: dispatch
                    .incomplete_cause
                    .unwrap_or(super::IncompleteCause::Content),
                anchor: root.clone(),
                reason: format!(
                    "call {} has unresolved or ambiguous dispatch",
                    call_site_text(&call_key)
                )
                .into(),
            });
        } else if dispatch.candidates.is_empty() || dispatch.uncertain {
            self.unmodeled(id, &call_key, request)?;
        }
        Ok(())
    }

    /// Bind a caller-side stored call heap port to each matching callee heap
    /// output. The producer publishes this port only for a call writeback;
    /// the search still checks each candidate's storage-sharing evidence.
    fn descend_heap(
        &mut self,
        id: usize,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(), ComposeError> {
        let key = self.items[id].key.clone();
        let Endpoint::Port(PartialFlowPort::Heap {
            root,
            selectors,
            tail,
        }) = &key.node
        else {
            unreachable!("only a call heap port descends here");
        };
        let call = match root.as_ref() {
            PartialFlowPort::CallReceiver { call } | PartialFlowPort::CallArgument { call, .. } => {
                *call
            }
            _ => unreachable!("a caller heap port is rooted at a call input"),
        };
        let call_key = (key.procedure.clone(), call);
        let dispatch = self.dispatch_noted(&call_key, request)?;
        if let Some(model) = self.model(&call_key, request)? {
            for binding in model
                .writeback
                .iter()
                .filter(|binding| &binding.actual == root.as_ref())
            {
                match heap_sharing(binding, selectors, *tail) {
                    brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Isolated => {
                        continue;
                    }
                    brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Unknown => {
                        self.note(Incompleteness::Model {
                            cause: super::IncompleteCause::Operational(
                                super::OperationalCause::Provider,
                            ),
                            call: call_key.clone(),
                            reason: "a modeled heap output has unknown storage sharing".into(),
                        });
                        continue;
                    }
                    brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Shares => {}
                }
                if !binding.complete {
                    self.note(Incompleteness::Model {
                        cause: super::IncompleteCause::Operational(
                            super::OperationalCause::Provider,
                        ),
                        call: call_key.clone(),
                        reason: "a modeled heap output has incomplete caller storage".into(),
                    });
                }
                if !binding.proven
                    || !binding.conversion_preserves_identity
                    || binding.storage.is_empty()
                {
                    self.note(Incompleteness::Model {
                        cause: super::IncompleteCause::Operational(
                            super::OperationalCause::Provider,
                        ),
                        call: call_key.clone(),
                        reason: "a modeled heap output has unproven shared storage".into(),
                    });
                    continue;
                }
                let Endpoint::Port(output) = &key.node else {
                    unreachable!()
                };
                self.apply_model(id, &call_key, &model, &dispatch, output, request)?;
            }
            if !model.retains_dispatch {
                return Ok(());
            }
        }
        for candidate in &dispatch.candidates {
            self.binding_port_step::<()>(&call_key, candidate, root, Vec::new());
            for binding in candidate
                .writeback
                .iter()
                .filter(|binding| &binding.actual == root.as_ref())
            {
                let sharing = heap_sharing(binding, selectors, *tail);
                match sharing {
                    brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Isolated => {
                        continue;
                    }
                    brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Unknown => {
                        self.note(Incompleteness::Dispatch {
                            cause: super::IncompleteCause::Content,
                            call: call_key.clone(),
                            reason: "a stored call heap port has unknown storage sharing".into(),
                        });
                    }
                    brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Shares => {}
                }
                if !binding.proven
                    || !binding.complete
                    || !binding.conversion_preserves_identity
                    || binding.storage.is_empty()
                {
                    self.note(Incompleteness::Dispatch {
                        cause: super::IncompleteCause::Content,
                        call: call_key.clone(),
                        reason: "a stored call heap port has unproven shared storage".into(),
                    });
                    continue;
                }
                let heap = PartialFlowPort::Heap {
                    root: Box::new(binding.formal.clone()),
                    selectors: selectors.clone(),
                    tail: *tail,
                };
                let Some(data) = self.procedure(&candidate.procedure, request)? else {
                    continue;
                };
                if data.into.contains_key(&heap) {
                    self.open_callee_root(
                        id,
                        &call_key,
                        candidate,
                        heap,
                        dispatch.uncertain
                            || sharing == brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Unknown,
                    );
                } else if data.flows.may_omit_flows() {
                    self.note(Incompleteness::Dispatch {
                        cause: super::IncompleteCause::Content,
                        call: call_key.clone(),
                        reason: "a callee heap output is not fully covered".into(),
                    });
                }
            }
        }
        if dispatch.candidates.is_empty() {
            self.note(Incompleteness::Dispatch {
                cause: super::IncompleteCause::Content,
                call: call_key.clone(),
                reason: "a post-call heap demand has no proven callee binding".into(),
            });
        }
        if dispatch.candidates.is_empty() || dispatch.uncertain {
            // Scalar fallback ports cannot describe a member of shared storage.
            // Still record the policy's unmodeled-call abstention when required.
            self.unmodeled(id, &call_key, request)?;
        }
        Ok(())
    }

    /// Backward through the matched transforms at `call` whose output is the
    /// item's node. Each is a flow beside the call's other edges, as the ICFG
    /// engine's policy-local relation is, so a model or a callee body does
    /// not replace it.
    fn linked(&mut self, id: usize, call: &DurableCallSiteKey) {
        let Some(links) = self.inputs.links.get(call).cloned() else {
            return;
        };
        let key = self.items[id].key.clone();
        let item_quality = self.items[id].quality;
        let Endpoint::Port(output) = &key.node else {
            unreachable!("only call results descend");
        };
        for link in links.into_iter().filter(|link| &link.output == output) {
            let hops = vec![link.hop];
            let along = self.functions.hops(&hops);
            let function = self.functions.then(along, key.function);
            let quality = Hop::path_quality(&hops).conjoin(item_quality);
            self.add_item(
                key.procedure.clone(),
                key.root.clone(),
                Endpoint::Port(link.input),
                function,
                quality,
                Derivation::Step { hops, next: id },
            );
        }
    }

    /// A call no model covers whose dispatch has no candidate or leaves a
    /// boundary beside its candidates, crossed as the ICFG engine crosses it
    /// (`ValueFlowPlan::visit_boundary_transfers`). Paranoid links the
    /// demanded result or thrown value to every call input with an
    /// uncertain hop. Optimistic adds nothing. Require-model adds nothing
    /// and records the abstention; in the ICFG engine an abstention only
    /// marks a fact kept on a call input uncertain, and the run's completion
    /// and diagnostics come from the call's dispatch, which the search
    /// already noted.
    fn unmodeled(
        &mut self,
        id: usize,
        call: &DurableCallSiteKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(), ComposeError> {
        match self.provider.unmodeled_call_behavior() {
            UnmodeledCallBehavior::Optimistic => {}
            UnmodeledCallBehavior::RequireModel => {
                if self.abstained_seen.insert(call.clone()) {
                    self.abstained.push(call.clone());
                }
            }
            UnmodeledCallBehavior::Paranoid => {
                let key = self.items[id].key.clone();
                let Endpoint::Port(output) = &key.node else {
                    unreachable!("only call results descend");
                };
                let ports = self
                    .provider
                    .fallback_ports(call, request)
                    .map_err(|error| classified_provider_error(self.provider, error))?;
                if !ports.outputs.contains(output) {
                    return Ok(());
                }
                for input in ports.inputs.iter() {
                    let mut hops = vec![Hop::Unmodeled {
                        call: call.clone(),
                        input: input.clone(),
                        output: output.clone(),
                    }];
                    hops.extend(self.annotations_for(call, Some(input), &key.node));
                    let along = self.functions.hops(&hops);
                    let function = self.functions.then(along, key.function);
                    self.add_item(
                        key.procedure.clone(),
                        key.root.clone(),
                        Endpoint::Port(input.clone()),
                        function,
                        HopQuality::UNCERTAIN,
                        Derivation::Step { hops, next: id },
                    );
                }
            }
        }
        Ok(())
    }

    /// Open a callee root at `callee_port` for the item `id` waiting at the
    /// caller side of `call`, and apply what already reaches the root.
    fn open_callee_root(
        &mut self,
        id: usize,
        call: &DurableCallSiteKey,
        candidate: &Arc<DispatchCandidate>,
        callee_port: PartialFlowPort,
        uncertain: bool,
    ) {
        let root = Root::Port(
            Box::new((candidate.procedure.clone(), callee_port.clone())),
            self.items[id].key.certificate.clone(),
        )
        .in_lane(self.items[id].key.member);
        let waiter = CallWaiter {
            item: id,
            call: call.clone(),
            candidate: Arc::clone(candidate),
            callee_port: callee_port.clone(),
            uncertain,
        };
        if self.registered_call_waiters.insert((id, root.clone())) {
            self.call_waiters
                .entry(root.clone())
                .or_default()
                .push(waiter.clone());
        }
        self.add_item(
            candidate.procedure.clone(),
            root.clone(),
            Endpoint::Port(callee_port),
            LabelFunctionId::IDENTITY,
            HopQuality::CERTAIN,
            Derivation::Root,
        );
        for summary in self.summaries.get(&root).cloned().unwrap_or_default() {
            self.apply_summary(&waiter, summary);
        }
        for reach in self.reaches_by_root.get(&root).cloned().unwrap_or_default() {
            self.apply_reach(&waiter, reach);
        }
    }

    /// Backward from a demanded location rooted at `value` of the item's
    /// procedure: a callee may have written it through a call input bound to
    /// `value` (or to a value with the same binding origin). Only those
    /// calls are dispatched, and each candidate's `Heap` output port on the
    /// bound formal is opened as a callee root that returns to this call
    /// only. `excluded` is the call the location is observed at, whose own
    /// effects come after the observation.
    #[allow(
        clippy::too_many_arguments,
        reason = "the location is a value, its selectors and tail, and the call it is observed at"
    )]
    fn written_location(
        &mut self,
        id: usize,
        procedure: &ProcedureHandle,
        value: ValueId,
        read_point: ProgramPointId,
        selectors: &[HeapSelector],
        tail: AccessPathTail,
        excluded: Option<CallSiteId>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(), ComposeError> {
        // Storage origins matter only when a modeled writer could reach
        // this read. The local interior already accounts for ordinary reads.
        if self.inputs.endpoint_projections
            && !procedure.semantics().call_sites().iter().any(|call| {
                Some(call.id) != excluded
                    && self
                        .provider
                        .may_have_modeled_storage_output(procedure, call.id)
            })
        {
            return Ok(());
        }
        let origins = BindingOriginIndex::new(procedure);
        let origin = |value: ValueId| {
            origins
                .unique_binding_origin(value)
                .or_else(|| origins.addressed_binding_origins(value).unique_binding())
        };
        let wanted = origin(value);
        let caller = procedure.durable_key();
        let before_read = {
            let mut budget = CfgAlgorithmBudget::default();
            let mut reach_request = CfgAlgorithmRequest::new(&mut budget, request.cancellation);
            match reverse_reachability(procedure.semantics(), read_point, &mut reach_request) {
                Ok(reachable) => reachable,
                Err(error) => {
                    let (cause, reason) = reader_ordering_failure(error);
                    self.note(Incompleteness::Interior {
                        cause,
                        procedure: caller.clone(),
                        reason: reason.into(),
                    });
                    return Ok(());
                }
            }
        };
        // Ordinary callee reads and writes are already represented by the
        // stored partial-flow path. This extra search serves only a modeled
        // receiver input whose model did not publish a local body.
        let Some(read_call) = excluded else {
            return Ok(());
        };
        let read_key = (caller.clone(), read_call);
        let Some(read_model) = self.model(&read_key, request)? else {
            return Ok(());
        };
        let read_site = procedure
            .semantics()
            .call_site(read_call)
            .expect("a modeled receiver read names a live call");
        let mut reader_storage = read_model
            .receiver_reads
            .iter()
            .filter(|binding| call_input_value(read_site, &binding.actual) == Some(value))
            .flat_map(|binding| binding.storage.iter().cloned())
            .collect::<Vec<_>>();
        for (location, storage) in &self.inputs.modeled_reader_origins {
            if location.0 == caller
                && location.1.call == read_call
                && call_input_value(read_site, &location.1.actual) == Some(value)
                && location.1.selectors.as_ref() == selectors
                && location.1.tail == tail
            {
                for origin in storage {
                    if !reader_storage.contains(origin) {
                        reader_storage.push(origin.clone());
                    }
                }
            }
        }
        if reader_storage.is_empty() {
            self.note(Incompleteness::Model {
                cause: super::IncompleteCause::Operational(super::OperationalCause::Provider),
                call: read_key,
                reason: "a modeled receiver read has no proven caller storage".into(),
            });
            return Ok(());
        }
        for call in procedure.semantics().call_sites() {
            if Some(call.id) == excluded {
                continue;
            }
            if !self
                .provider
                .may_have_modeled_storage_output(procedure, call.id)
            {
                continue;
            }
            let call_key = (caller.clone(), call.id);
            let between = match call.normal_continuation {
                ControlContinuation::Target(point) => {
                    before_read.contains(procedure.semantics(), point)
                }
                ControlContinuation::Absent => false,
                _ => true,
            };
            if !between {
                continue;
            }
            let sharing = self
                .provider
                .call_input_storage_overlap(procedure, value, selectors, tail, call.id, request)
                .map_err(|error| classified_provider_error(self.provider, error))?;
            if sharing == CallStorageSharing::Isolated {
                continue;
            }
            // Selection may still reject a same-named summary. Only the
            // selected model's concrete receiver/argument outputs qualify.
            let (raw_dispatch, model) = self
                .provider
                .dispatch(&call_key, request)
                .map_err(|error| classified_provider_error(self.provider, error))?;
            let Some(model) = model.map(Arc::new) else {
                continue;
            };
            if model.writeback.is_empty() {
                continue;
            }
            if sharing == CallStorageSharing::Unknown {
                self.note(Incompleteness::Model {
                    cause: super::IncompleteCause::Operational(super::OperationalCause::Provider),
                    call: call_key.clone(),
                    reason: "a modeled writer's storage overlap is unknown".into(),
                });
                continue;
            }
            if !matches!(call.normal_continuation, ControlContinuation::Target(_)) {
                self.note(Incompleteness::Dispatch {
                    cause: super::IncompleteCause::Content,
                    call: call_key.clone(),
                    reason: "a modeled writer has no proven normal-return point".into(),
                });
                continue;
            }
            if !raw_dispatch.completeness.is_complete() {
                self.note(Incompleteness::Dispatch {
                    cause: match &raw_dispatch.completeness {
                        Completeness::Incomplete { cause, .. } => *cause,
                        Completeness::Complete => unreachable!("checked incomplete dispatch"),
                    },
                    call: call_key.clone(),
                    reason: "a modeled writer's dispatch is incomplete".into(),
                });
            }
            for binding in model.writeback.iter() {
                let may_reach_read = binding.storage.iter().any(|storage| {
                        matches!(storage.path().root(), AccessPathRoot::Value(root) if Some(root.id()) == wanted)
                            || reader_storage.contains(storage)
                    });
                if !may_reach_read {
                    if wanted.is_none() || !binding.complete {
                        self.note(Incompleteness::Model {
                            cause: super::IncompleteCause::Operational(
                                super::OperationalCause::Provider,
                            ),
                            call: call_key.clone(),
                            reason: "a model output has unmapped caller storage".into(),
                        });
                    }
                    continue;
                }
                match heap_sharing(binding, selectors, tail) {
                    brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Isolated => {
                        continue;
                    }
                    brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Unknown => {
                        self.note(Incompleteness::Model {
                            cause: super::IncompleteCause::Operational(
                                super::OperationalCause::Provider,
                            ),
                            call: call_key.clone(),
                            reason: "a model output has unknown storage sharing".into(),
                        });
                        continue;
                    }
                    brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Shares => {}
                }
                if !binding.complete {
                    self.note(Incompleteness::Model {
                        cause: super::IncompleteCause::Operational(
                            super::OperationalCause::Provider,
                        ),
                        call: call_key.clone(),
                        reason: "a model output has incomplete caller storage".into(),
                    });
                }
                if !binding.proven
                    || !binding.conversion_preserves_identity
                    || binding.storage.is_empty()
                {
                    self.note(Incompleteness::Model {
                        cause: super::IncompleteCause::Operational(
                            super::OperationalCause::Provider,
                        ),
                        call: call_key.clone(),
                        reason: "a model output has unproven shared storage".into(),
                    });
                    continue;
                }
                for storage in &binding.storage {
                    let value_origin_matches = matches!(storage.path().root(),
                            AccessPathRoot::Value(root) if Some(root.id()) == wanted);
                    if !value_origin_matches && !reader_storage.contains(storage) {
                        continue;
                    }
                    if !storage.path().selectors().is_empty() {
                        self.note(Incompleteness::Model {
                            cause: super::IncompleteCause::Operational(
                                super::OperationalCause::Provider,
                            ),
                            call: call_key.clone(),
                            reason: "a model output location cannot be substituted".into(),
                        });
                        continue;
                    }
                    let heap = PartialFlowPort::Heap {
                        root: Box::new(binding.actual.clone()),
                        selectors: selectors.into(),
                        tail,
                    };
                    let dispatch = self.dispatch_noted(&call_key, request)?;
                    self.model(&call_key, request)?;
                    self.apply_model(id, &call_key, &model, &dispatch, &heap, request)?;
                }
            }
        }
        Ok(())
    }

    /// A model replaces the call: link its output to the caller-side
    /// inputs its transfers read. A model that covers the call is not a
    /// boundary, so its hops are uncertain only through the model itself.
    fn apply_model(
        &mut self,
        id: usize,
        call: &DurableCallSiteKey,
        model: &CallModel<L::Function>,
        dispatch: &DispatchAnswer,
        output: &PartialFlowPort,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(), ComposeError> {
        let key = self.items[id].key.clone();
        let item_quality = self.items[id].quality;
        for transfer in &model.transfers {
            let actual = if self.inputs.endpoint_projections {
                match projected_model_actual(transfer, output) {
                    Ok(Some(actual)) => actual,
                    Ok(None) => continue,
                    Err(reason) => {
                        self.note_model_content_refusal(call, model, dispatch, reason, request);
                        continue;
                    }
                }
            } else {
                let matches_output = &transfer.output == output
                    || matches!(output, PartialFlowPort::Heap { root, .. } if root.as_ref() == &transfer.output);
                if !matches_output {
                    continue;
                }
                transfer.actual.clone()
            };
            let mut actuals = vec![actual.clone()];
            // A whole input consumes known components of the same aggregate,
            // independently of projected siblings. Observe concrete members at invocation rather than
            // collapsing them into a shared whole-value fact, which would
            // contaminate the projected sibling and survive child overwrites.
            if self.inputs.endpoint_projections
                && matches!(
                    actual,
                    PartialFlowPort::CallReceiver { .. } | PartialFlowPort::CallArgument { .. }
                )
            {
                'components: {
                    let Some(handle) = self.live_handle(&key.procedure, request)? else {
                        self.note(Incompleteness::Model {
                            cause: super::IncompleteCause::Content,
                            call: call.clone(),
                            reason: "component input binding has no live procedure handle".into(),
                        });
                        break 'components;
                    };
                    let reads_projected_sibling = model.endpoint_projections
                        && model.transfers.iter().any(|transfer| {
                            matches!(
                            &transfer.actual, PartialFlowPort::Heap { root, .. }
                                if root.as_ref() == &actual)
                        });
                    let mut produced_locations = Vec::new();
                    let mut proven_modeled_locations = Vec::new();
                    for row in handle.semantics().call_sites() {
                        if !self.closed_candidates.is_empty()
                            && self.provider.supports_call_frontier()
                            && self
                                .closed_candidates
                                .get(&key.procedure)
                                .and_then(Option::as_ref)
                                .is_some_and(|calls| calls.contains(&row.id))
                            && !self.certified_writeback_may_reach(
                                &handle,
                                row,
                                &[InteriorObservation::Location(CallerLocation {
                                    call: call.1,
                                    actual: actual.clone(),
                                    selectors: Box::default(),
                                    tail: AccessPathTail::Exact,
                                })],
                                request,
                            )?
                        {
                            continue;
                        }
                        let Some(producer) =
                            self.model_for_discovery(&(key.procedure.clone(), row.id), request)?
                        else {
                            continue;
                        };
                        if request.stop_observed() {
                            return Ok(());
                        }
                        if !producer.endpoint_projections {
                            continue;
                        }
                        let first_produced = produced_locations.len();
                        for produced in &producer.transfers {
                            if let Some(InteriorSeed::Source {
                                carrier: ValueFlowCarrier::Location(location),
                                ..
                            }) =
                                crate::composition::projected_return_seed(&handle, &produced.output)
                            {
                                produced_locations.push(*location);
                            }
                            if let PartialFlowPort::Heap {
                                root,
                                selectors,
                                tail,
                            } = &produced.output
                            {
                                for binding in producer
                                    .writeback
                                    .iter()
                                    .filter(|binding| &binding.actual == root.as_ref())
                                {
                                    if !binding.proven
                                        || !binding.complete
                                        || !binding.conversion_preserves_identity
                                        || heap_sharing(binding, selectors, *tail)
                                            != CallStorageSharing::Shares
                                    {
                                        continue;
                                    }
                                    for origin in &binding.storage {
                                        if let Some(location) = brokk_bifrost_analysis::analyzer::semantic::partial_flow::caller_exact_read_location(
                                            &handle, origin, selectors, *tail) { produced_locations.push(location); }
                                    }
                                }
                            }
                        }
                        let quality = producer.quality();
                        if quality.proven && quality.complete {
                            proven_modeled_locations
                                .extend(produced_locations[first_produced..].iter().cloned());
                        }
                    }
                    // One owner observes native and modeled components. A
                    // schema-35 whole consumer needs this even without a
                    // modeled producer; legacy calls retain lazy behavior.
                    if produced_locations.is_empty() && !reads_projected_sibling {
                        break 'components;
                    }
                    let quality = model.quality();
                    if !produced_locations.is_empty() && (!quality.proven || !quality.complete) {
                        self.note(Incompleteness::Model {
                            cause: super::IncompleteCause::Content,
                            call: call.clone(),
                            reason:
                                "component consumption requires a proven complete input binding"
                                    .into(),
                        });
                        break 'components;
                    }
                    let answer = match self
                        .provider
                        .modeled_input_locations(&handle, call.1, &actual, request)
                    {
                        Ok(answer) => answer,
                        Err(error) => {
                            self.note(Incompleteness::Model {
                                cause: super::IncompleteCause::Operational(
                                    super::OperationalCause::Provider,
                                ),
                                call: call.clone(),
                                reason: format!("modeled input origins failed: {error}").into(),
                            });
                            None
                        }
                    };
                    if let Some(answer) = &answer {
                        // Every actual origin needs membership evidence. A
                        // known component on one alias branch cannot classify
                        // another branch, and complete producers cannot repair
                        // weak or dropped native observations.
                        let membership_known = !answer.locations.is_empty()
                            && answer.locations.iter().all(|origin| origin.proven_complete
                                && answer.components.iter().filter(|member| member.proven_complete)
                                    .map(|member| &member.location)
                                    .chain(proven_modeled_locations.iter())
                                    .any(|member| brokk_bifrost_analysis::analyzer::semantic::partial_flow::exact_location_covers_read(&origin.location, member)));
                        if !answer.complete
                            || (reads_projected_sibling
                                && (!answer.components_complete || !membership_known))
                        {
                            self.note(Incompleteness::Model {
                                cause: super::IncompleteCause::Content,
                                call: call.clone(),
                                reason: "modeled whole-input component membership is incomplete"
                                    .into(),
                            });
                        }
                        if reads_projected_sibling {
                            produced_locations.extend(
                                answer
                                    .components
                                    .iter()
                                    .filter(|item| item.proven_complete)
                                    .map(|item| item.location.clone()),
                            );
                        }
                    }
                    if !produced_locations.is_empty() && (!quality.proven || !quality.complete) {
                        self.note(Incompleteness::Model {
                            cause: super::IncompleteCause::Content,
                            call: call.clone(),
                            reason:
                                "component consumption requires a proven complete input binding"
                                    .into(),
                        });
                        break 'components;
                    }
                    let origins = match &answer {
                        Some(answer) => answer.locations.iter().filter(|origin| origin.proven_complete).map(|origin| &origin.location).collect::<Vec<_>>(),
                        None if model.endpoint_projections && model.transfers.iter().any(|transfer|
                            matches!(&transfer.actual, PartialFlowPort::Heap { root, .. } if root.as_ref() == &actual)) => model.receiver_reads.iter()
                                .filter(|binding| binding.actual == actual).flat_map(|binding| binding.storage.iter()).collect(),
                        None => Vec::new(),
                    };
                    for produced_location in produced_locations {
                        for origin in &origins {
                            if !brokk_bifrost_analysis::analyzer::semantic::partial_flow::exact_location_covers_read(
                                origin,
                                &produced_location,
                            ) {
                                continue;
                            }
                            let Some(selectors) =
                                crate::semantic_summary::substitute_projection_prefix(
                                    &heap_selectors(produced_location.path().selectors()),
                                    &heap_selectors(origin.path().selectors()),
                                    &[],
                                )
                            else {
                                continue;
                            };
                            if selectors.is_empty() {
                                continue;
                            }
                            let component = PartialFlowPort::Heap {
                                root: Box::new(actual.clone()),
                                selectors: selectors.into_boxed_slice(),
                                tail: AccessPathTail::Exact,
                            };
                            let PartialFlowPort::Heap {
                                root,
                                selectors,
                                tail,
                            } = &component
                            else {
                                unreachable!("component input is a heap port");
                            };
                            let origin_key = (
                                key.procedure.clone(),
                                CallerLocation {
                                    call: call.1,
                                    actual: *root.clone(),
                                    selectors: selectors.clone(),
                                    tail: *tail,
                                },
                            );
                            if !self
                                .inputs
                                .modeled_reader_origins
                                .get(&origin_key)
                                .is_some_and(|storage| storage.contains(origin))
                            {
                                if self.items.len()
                                    + self.reaches.len()
                                    + self.execution_reaches.len()
                                    + self.execution_procedure_reaches.len()
                                    + self.modeled_reader_origin_count
                                    >= self.budget.max_hops
                                {
                                    self.exhaust(BudgetLane::Hops);
                                    self.stopped = true;
                                    return Ok(());
                                }
                                self.inputs
                                    .modeled_reader_origins
                                    .entry(origin_key)
                                    .or_default()
                                    .push((*origin).clone());
                                self.modeled_reader_origin_count += 1;
                            }
                            if !actuals.contains(&component) {
                                actuals.push(component);
                            }
                        }
                    }
                }
            }

            for actual in actuals {
                let model_function = transfer.function.clone();
                let hop = Hop::Model {
                    call: call.clone(),
                    actual: actual.clone(),
                    result: output.clone(),
                    summary: model.summary.clone().map(Box::new),
                    retains_dispatch: model.retains_dispatch,
                    function: self.functions.intern(model_function),
                    quality: if model.retains_dispatch {
                        HopQuality::new(transfer.proven, false)
                    } else {
                        model.quality()
                    },
                };
                let mut hops = vec![hop];
                hops.extend(self.annotations_for(call, Some(&actual), &key.node));
                let along = self.functions.hops(&hops);
                let function = self.functions.then(along, key.function);
                let quality = Hop::path_quality(&hops).conjoin(item_quality);
                let predecessor = match actual {
                    PartialFlowPort::Heap {
                        root,
                        selectors,
                        tail,
                    } if self.inputs.endpoint_projections
                        && matches!(
                            root.as_ref(),
                            PartialFlowPort::CallReceiver { .. }
                                | PartialFlowPort::CallArgument { .. }
                        ) =>
                    {
                        Endpoint::Location(CallerLocation {
                            call: call.1,
                            actual: *root,
                            selectors,
                            tail,
                        })
                    }
                    actual => Endpoint::Port(actual),
                };
                // The authored transfer may consume a scalar even when its
                // output is a member. The downstream model hop retains its
                // ordinary recipe; the predecessor no longer has a suffix.
                let member = key.member
                    && !matches!(&predecessor, Endpoint::Port(port) if !matches!(port, PartialFlowPort::Heap { .. }));
                self.add_item_in_lane(
                    key.procedure.clone(),
                    key.root.clone(),
                    predecessor,
                    function,
                    quality,
                    Derivation::Step { hops, next: id },
                    member,
                );
            }
        }
        Ok(())
    }

    /// A callee reads caller storage behind an implicit receiver, which no
    /// caller-side location can root at.
    fn note_implicit_receiver_location(&mut self, call: &DurableCallSiteKey) {
        self.note(Incompleteness::Dispatch {
            cause: super::IncompleteCause::Content,
            call: call.clone(),
            reason:
                "a callee reads caller storage through an implicit receiver the call does not spell"
                    .into(),
        });
    }

    /// A callee formal reached a callee root: map it back through the call
    /// that opened the root.
    fn apply_summary(&mut self, waiter: &CallWaiter, summary: usize) {
        let inner = &self.items[summary];
        let Endpoint::Port(formal) = &inner.key.node else {
            unreachable!("a summary item is at a formal");
        };
        let formal = formal.clone();
        let inner_function = inner.key.function;
        let inner_quality = inner.quality;
        let next = self.items[waiter.item].key.clone();
        let next_quality = self.items[waiter.item].quality;
        let mappings = caller_side(&waiter.candidate, waiter.call.1, &formal);
        for (actual, caller_node) in
            self.binding_port_step(&waiter.call, &waiter.candidate, &formal, mappings)
        {
            self.binding_port_step::<()>(&waiter.call, &waiter.candidate, &actual, Vec::new());
            let Some(caller_node) = caller_node else {
                self.note_implicit_receiver_location(&waiter.call);
                continue;
            };
            let (caller_function, caller_quality) = self.call_boundary_label(
                &waiter.call,
                &waiter.candidate.procedure,
                &Endpoint::Port(actual.clone()),
                &Endpoint::Port(formal.clone()),
            );
            let (callee_function, callee_quality) = self.call_boundary_label(
                &waiter.call,
                &waiter.candidate.procedure,
                &Endpoint::Port(waiter.callee_port.clone()),
                &next.node,
            );
            let caller = Hop::Caller {
                call: waiter.call.clone(),
                callee: waiter.candidate.procedure.clone(),
                actual: actual.clone(),
                formal: formal.clone(),
                uncertain: waiter.uncertain || !caller_quality.is_certain(),
                function: caller_function,
            };
            let callee = Hop::Callee {
                call: waiter.call.clone(),
                callee: waiter.candidate.procedure.clone(),
                from: waiter.callee_port.clone(),
                to: next.node.clone(),
                uncertain: waiter.uncertain || !callee_quality.is_certain(),
                function: callee_function,
            };
            let annotations = self.annotations_for(&waiter.call, Some(&actual), &next.node);
            let along = self.functions.hops(&annotations);
            let along = self.functions.then(callee_function, along);
            let along = self.functions.then(inner_function, along);
            let along = self.functions.then(caller_function, along);
            let function = self.functions.then(along, next.function);
            let quality = HopQuality::from_uncertain(waiter.uncertain)
                .conjoin(caller_quality)
                .conjoin(inner_quality)
                .conjoin(callee_quality)
                .conjoin(Hop::path_quality(&annotations))
                .conjoin(next_quality);
            self.add_item(
                next.procedure.clone(),
                next.root.clone(),
                caller_node,
                function,
                quality,
                Derivation::Summary(Box::new(SummaryStep {
                    caller,
                    inner: summary,
                    callee,
                    annotations,
                    next: waiter.item,
                })),
            );
        }
    }

    /// A source reached a callee root: it reaches the caller-side item that
    /// opened the root.
    fn apply_reach(&mut self, waiter: &CallWaiter, reach: usize) {
        let reached = &self.reaches[reach];
        let source = reached.key.source;
        let reach_function = reached.key.function;
        let reach_quality = reached.quality;
        let next = self.items[waiter.item].key.clone();
        let next_quality = self.items[waiter.item].quality;
        let (callee_function, callee_quality) = self.call_boundary_label(
            &waiter.call,
            &waiter.candidate.procedure,
            &Endpoint::Port(waiter.callee_port.clone()),
            &next.node,
        );
        let callee = Hop::Callee {
            call: waiter.call.clone(),
            callee: waiter.candidate.procedure.clone(),
            from: waiter.callee_port.clone(),
            to: next.node.clone(),
            uncertain: waiter.uncertain || !callee_quality.is_certain(),
            function: callee_function,
        };
        let mut hops = vec![callee];
        hops.extend(self.annotations_for(&waiter.call, None, &next.node));
        let along = self.functions.hops(&hops);
        let along = self.functions.then(reach_function, along);
        let function = self.functions.then(along, next.function);
        let quality = reach_quality
            .conjoin(callee_quality)
            .conjoin(Hop::path_quality(&hops))
            .conjoin(next_quality);
        self.add_reach(
            next.root,
            source,
            function,
            quality,
            ReachDerivation::Through {
                inner: reach,
                hops,
                next: waiter.item,
            },
        );
    }

    /// A formal or heap input port of the item's procedure: record a summary
    /// for a root of the same procedure, and leave through every caller for
    /// an unbalanced root. A heap input climbs to the caller-side location
    /// rooted at the actual, which the caller's interior run observes.
    fn formal(&mut self, id: usize, request: &mut SemanticRequest<'_>) -> Result<(), ComposeError> {
        let key = self.items[id].key.clone();
        let quality = self.items[id].quality;
        let Endpoint::Port(formal) = &key.node else {
            unreachable!("a formal item is at a port");
        };
        if let Root::Port(port, _) = key.root.base()
            && port.0 == key.procedure
        {
            if self.summary_items.insert(id) {
                self.summaries.entry(key.root.clone()).or_default().push(id);
            }
            for waiter in self
                .call_waiters
                .get(&key.root)
                .cloned()
                .unwrap_or_default()
            {
                self.apply_summary(&waiter, id);
            }
        }
        if !key.root.unbalanced() {
            return Ok(());
        }
        let anchored_caller = if self.certified_procedure_reaches.is_some() {
            key.certificate.as_ref().map(|certificate| {
                certificate.find_map_reverse(|step| {
                    (step.target == ExecutionTarget::Procedure(Box::new(key.procedure.clone())))
                        .then(|| step.call.clone())
                })
            })
        } else {
            None
        };
        let callers = match anchored_caller {
            Some(Some(call)) => vec![call],
            Some(None) => {
                // An admitted root has no caller prefix to leave through.
                return Ok(());
            }
            None => self.callers(&key.procedure, request)?.to_vec(),
        };
        for call in callers.iter() {
            let dispatch = self.dispatch_noted(call, request)?;
            for candidate in dispatch
                .candidates
                .iter()
                .filter(|candidate| candidate.procedure == key.procedure)
            {
                let mappings = caller_side(candidate, call.1, formal);
                for (actual, caller_node) in
                    self.binding_port_step(call, candidate, formal, mappings)
                {
                    self.binding_port_step::<()>(call, candidate, &actual, Vec::new());
                    let Some(caller_node) = caller_node else {
                        self.note_implicit_receiver_location(call);
                        continue;
                    };
                    let (caller_function, caller_quality) = self.call_boundary_label(
                        call,
                        &key.procedure,
                        &Endpoint::Port(actual.clone()),
                        &Endpoint::Port(formal.clone()),
                    );
                    let hop = Hop::Caller {
                        call: call.clone(),
                        callee: key.procedure.clone(),
                        actual,
                        formal: formal.clone(),
                        uncertain: dispatch.uncertain || !caller_quality.is_certain(),
                        function: caller_function,
                    };
                    let function = self.functions.then(caller_function, key.function);
                    self.add_item(
                        call.0.clone(),
                        key.root.clone(),
                        caller_node,
                        function,
                        HopQuality::from_uncertain(dispatch.uncertain)
                            .conjoin(caller_quality)
                            .conjoin(quality),
                        Derivation::Step {
                            hops: vec![hop],
                            next: id,
                        },
                    );
                }
            }
        }
        Ok(())
    }

    /// A capture slot of a closure: its value comes from the parent's
    /// capture binding for that slot.
    fn closure(
        &mut self,
        id: usize,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(), ComposeError> {
        let key = self.items[id].key.clone();
        let quality = self.items[id].quality;
        let Endpoint::Port(slot @ PartialFlowPort::Capture { slot: destination }) = &key.node
        else {
            unreachable!("a closure item is at a capture slot");
        };
        let parent = match self.inputs.parents.get(&key.procedure) {
            Some(parent) => parent.clone(),
            None => {
                let parent = self
                    .provider
                    .lexical_parent(&key.procedure, request)
                    .map_err(|error| classified_provider_error(self.provider, error))?;
                self.inputs
                    .parents
                    .insert(key.procedure.clone(), parent.clone());
                parent
            }
        };
        let binding = PartialFlowPort::CaptureOut {
            target: key.procedure.1,
            destination: *destination,
        };
        let parent_data = match &parent {
            Some(parent) => self.procedure(parent, request)?,
            None => None,
        };
        let (Some(parent), Some(parent_data)) = (parent, parent_data) else {
            self.note(Incompleteness::MissingCaptureBinding {
                procedure: key.procedure.clone(),
                slot: slot.clone(),
            });
            return Ok(());
        };
        if !parent_data.flows.ports.contains(&binding) {
            self.note(Incompleteness::MissingCaptureBinding {
                procedure: key.procedure.clone(),
                slot: slot.clone(),
            });
            return Ok(());
        }
        let certified = self.certified_procedure_reaches.is_none()
            || key.certificate.as_ref().is_some_and(|certificate| {
                certificate.any_reverse(|step| {
                    step.target == ExecutionTarget::Procedure(Box::new(key.procedure.clone()))
                        && step.instance.as_ref().is_some_and(|instance| {
                            instance.producer == parent
                                && instance.capture_bindings.iter().any(|row| {
                                    row.target == key.procedure.1 && row.destination == *destination
                                })
                        })
                })
            });
        if !certified {
            self.note(Incompleteness::Execution {
                cause: super::IncompleteCause::Operational(super::OperationalCause::Provider),
                procedure: key.procedure.clone(),
                reason: "capture hop has no equal invoked instance and binding".into(),
            });
        }
        let quality = quality.conjoin(HopQuality::from_uncertain(!certified));
        let hop = Hop::Closure {
            parent: parent.clone(),
            closure: key.procedure.clone(),
            binding: binding.clone(),
            slot: slot.clone(),
            uncertain: !certified,
            certificate: key.certificate.clone(),
        };
        if key.root.unbalanced() {
            self.add_item(
                parent,
                key.root.clone(),
                Endpoint::Port(binding),
                key.function,
                quality,
                Derivation::Step {
                    hops: vec![hop],
                    next: id,
                },
            );
            return Ok(());
        }
        // A balanced root cannot leave through the parent's callers on its
        // own: open the parent's capture binding as a root of its own.
        let root = Root::Port(
            Box::new((parent.clone(), binding.clone())),
            key.certificate.clone(),
        )
        .in_lane(key.member);
        if self.registered_capture_waiters.insert((id, root.clone())) {
            self.capture_waiters
                .entry(root.clone())
                .or_default()
                .push(CaptureWaiter {
                    item: id,
                    hop: hop.clone(),
                });
        }
        self.add_item(
            parent,
            root.clone(),
            Endpoint::Port(binding),
            LabelFunctionId::IDENTITY,
            HopQuality::CERTAIN,
            Derivation::Root,
        );
        let waiter = CaptureWaiter { item: id, hop };
        for reach in self.reaches_by_root.get(&root).cloned().unwrap_or_default() {
            self.apply_capture_reach(&waiter, reach);
        }
        Ok(())
    }

    fn apply_capture_reach(&mut self, waiter: &CaptureWaiter, reach: usize) {
        let reached = &self.reaches[reach];
        let source = reached.key.source;
        let function = self
            .functions
            .then(reached.key.function, self.items[waiter.item].key.function);
        let quality = reached
            .quality
            .conjoin(self.items[waiter.item].quality)
            .conjoin(Hop::path_quality(std::slice::from_ref(&waiter.hop)));
        let root = self.items[waiter.item].key.root.clone();
        self.add_reach(
            root,
            source,
            function,
            quality,
            ReachDerivation::Through {
                inner: reach,
                hops: vec![waiter.hop.clone()],
                next: waiter.item,
            },
        );
    }

    fn process_reach(&mut self, id: usize) {
        let root = self.reaches[id].key.root.clone();
        if matches!(root.base(), Root::Sink(..)) {
            return;
        }
        for waiter in self.call_waiters.get(&root).cloned().unwrap_or_default() {
            self.apply_reach(&waiter, id);
        }
        for waiter in self.capture_waiters.get(&root).cloned().unwrap_or_default() {
            self.apply_capture_reach(&waiter, id);
        }
        for waiter in self.store_waiters.get(&root).cloned().unwrap_or_default() {
            self.apply_store_reach(&waiter, id);
        }
    }

    /// A read output demands every may-alias write observation. The root is
    /// separate from ordinary procedure output roots, so cycles have no
    /// origin unless a source independently reaches one of their writes.
    fn open_store_read(&mut self, item: usize, output: &PartialFlowPort) {
        let procedure = self.items[item].key.procedure.clone();
        let links = self.provider.store_links(&procedure, output);
        if let Some(reason) = links.incomplete {
            self.note(Incompleteness::StoreInventory {
                cause: super::IncompleteCause::Operational(super::OperationalCause::Provider),
                procedure,
                reason,
            });
        }
        for link in links.writes {
            assert!(
                link.write < self.inputs.store_writes.len(),
                "a store link names a selected write"
            );
            let root = Root::StoreWrite(link.write).in_lane(self.items[item].key.member);
            let waiter = StoreWaiter { item, link };
            if self.registered_store_waiters.insert((item, root.clone())) {
                self.store_waiters
                    .entry(root.clone())
                    .or_default()
                    .push(waiter.clone());
            }
            let write = &self.inputs.store_writes[waiter.link.write];
            self.add_item(
                write.procedure.clone(),
                root.clone(),
                Endpoint::StoreWrite(waiter.link.write),
                LabelFunctionId::IDENTITY,
                HopQuality::CERTAIN,
                Derivation::Root,
            );
            for reach in self.reaches_by_root.get(&root).cloned().unwrap_or_default() {
                self.apply_store_reach(&waiter, reach);
            }
        }
    }

    /// A reached write grows the linked read with its original source,
    /// classes, quality, and both sides of the witness path.
    fn apply_store_reach(&mut self, waiter: &StoreWaiter, reach: usize) {
        let inner = &self.reaches[reach];
        let outer = &self.items[waiter.item];
        let hop = Hop::Store {
            write_call: waiter.link.write_call.clone(),
            read_call: waiter.link.read_call.clone(),
            write_site: Box::new(waiter.link.write_site.clone()),
            read_site: Box::new(waiter.link.read_site.clone()),
            read_origin: waiter.link.read_origin.clone(),
            read_phase: waiter.link.read_phase,
            read_carrier: waiter.link.read_carrier.clone(),
            uncertain: waiter.link.uncertain,
        };
        let function = self.functions.then(inner.key.function, outer.key.function);
        let inner = &self.reaches[reach];
        let outer = &self.items[waiter.item];
        self.add_reach(
            outer.key.root.clone(),
            inner.key.source,
            function,
            inner.quality.conjoin(hop.quality()).conjoin(outer.quality),
            ReachDerivation::Through {
                inner: reach,
                hops: vec![hop],
                next: waiter.item,
            },
        );
    }

    /// The hops of one reach's path, from its source to its root: a certain
    /// path when present, else a proven path, else a complete path, else its first.
    fn reach_path(&self, reach: usize) -> Vec<Hop> {
        enum Piece<'p> {
            Reach(usize),
            Item(usize),
            Hops(&'p [Hop]),
            Hop(&'p Hop),
        }
        let quality = self.reaches[reach].quality;
        let chain = if quality.is_certain() {
            Chain::Certain
        } else if quality.proven {
            Chain::Proven
        } else if quality.complete {
            Chain::Complete
        } else {
            Chain::First
        };
        let mut hops = Vec::new();
        let mut stack = vec![Piece::Reach(reach)];
        while let Some(piece) = stack.pop() {
            match piece {
                Piece::Hop(hop) => hops.push(hop.clone()),
                Piece::Hops(run) => hops.extend(run.iter().cloned()),
                Piece::Reach(id) => match self.reaches[id].derivations.get(chain) {
                    ReachDerivation::Direct { hops, next } => {
                        stack.push(Piece::Item(*next));
                        stack.push(Piece::Hops(hops));
                    }
                    ReachDerivation::Through { inner, hops, next } => {
                        stack.push(Piece::Item(*next));
                        stack.push(Piece::Hops(hops));
                        stack.push(Piece::Reach(*inner));
                    }
                },
                Piece::Item(id) => match self.items[id].derivations.get(chain) {
                    Derivation::Root => {}
                    Derivation::Step { hops, next } => {
                        stack.push(Piece::Item(*next));
                        stack.push(Piece::Hops(hops));
                    }
                    Derivation::Summary(summary) => {
                        let SummaryStep {
                            caller,
                            inner,
                            callee,
                            annotations,
                            next,
                        } = summary.as_ref();
                        stack.push(Piece::Item(*next));
                        stack.push(Piece::Hops(annotations));
                        stack.push(Piece::Hop(callee));
                        stack.push(Piece::Item(*inner));
                        stack.push(Piece::Hop(caller));
                    }
                },
            }
        }
        hops
    }

    /// Group the reaches of sink roots into source-sink pairs, one path per
    /// distinct label function, in plan order.
    fn pairs(&self) -> Vec<SourceSinkPair> {
        self.refined_pairs
            .clone()
            .unwrap_or_else(|| self.current_pairs())
    }

    fn current_pairs(&self) -> Vec<SourceSinkPair> {
        let mut by_pair: HashMap<
            (
                ValueFlowSinkId,
                ComposedSourceId,
                Option<ExecutionCertificate>,
            ),
            Vec<usize>,
        > = HashMap::default();
        let mut keys = Vec::new();
        for (id, reach) in self.reaches.iter().enumerate() {
            if !reach.active {
                continue;
            }
            if let Root::Sink(sink, certificate) = reach.key.root.base() {
                let key = (*sink, reach.key.source, certificate.clone());
                if !by_pair.contains_key(&key) {
                    keys.push(key.clone());
                }
                by_pair.entry(key).or_default().push(id);
            }
        }
        keys.sort_by_key(|(sink, source, _)| (*sink, *source));
        keys.into_iter()
            .map(|(sink, source, certificate)| {
                let reaches = &by_pair[&(sink, source, certificate.clone())];
                SourceSinkPair {
                    source,
                    sink,
                    certificate,
                    paths: reaches
                        .iter()
                        .map(|&reach| (self.reach_path(reach), self.reaches[reach].quality))
                        .collect(),
                }
            })
            .collect()
    }
}

/// The quality of an endpoint's selector evidence, axis by axis.
pub(super) fn evidence_quality(
    proof: &ProofStatus,
    completeness: &EvidenceCompleteness,
) -> HopQuality {
    HopQuality::new(
        matches!(proof, ProofStatus::Proven),
        matches!(completeness, EvidenceCompleteness::Complete),
    )
}

/// Names a call site by its file and its procedure-local ids. A durable call
/// key also carries the workspace mount and artifact fingerprints, and replayed
/// diagnostic text must not depend on the mount.
fn call_site_text(((artifact, procedure, _interpretation), call): &DurableCallSiteKey) -> String {
    format!("{} {procedure:?} {call:?}", artifact.path())
}

// #12285: a formal-rooted seed does not prove that all later reads are
// connected to the written referent, even if some memory read is lowered.
fn formal_writeback(procedure: &ProcedureHandle, storage: &AbstractLocation) -> bool {
    use brokk_bifrost_analysis::analyzer::semantic::ProcedurePortKind;
    matches!(storage.path().root(), AccessPathRoot::ProcedurePort(port)
        if port.procedure() == procedure
            && matches!(port.kind(), ProcedurePortKind::Parameter { .. } | ProcedurePortKind::Receiver))
}

fn heap_sharing(
    binding: &super::provider::WritebackBinding,
    selectors: &[HeapSelector],
    tail: AccessPathTail,
) -> brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing {
    if tail == AccessPathTail::Exact
        && matches!(selectors, [HeapSelector::Field(field)] if binding.direct_fields.contains(field))
    {
        binding.direct_field_sharing
    } else {
        binding.shares_storage
    }
}

/// Whether a value enters the procedure's interior at this port.
fn is_input_port(port: &PartialFlowPort) -> bool {
    matches!(
        port,
        PartialFlowPort::Capture { .. }
            | PartialFlowPort::CallResult { .. }
            | PartialFlowPort::CallThrown { .. }
            | PartialFlowPort::CallReceiverSlot {
                phase:
                    brokk_bifrost_analysis::analyzer::semantic::partial_flow::CallSlotPhase::After,
                ..
            }
    ) || is_formal_or_heap_input(port)
        || matches!(port, PartialFlowPort::Heap { root, .. }
            if matches!(root.as_ref(), PartialFlowPort::CallResult { .. }))
}

/// Match the selected call result to its callee return, preserving the member
/// path. The return pairing supplies the boundary proof; the path is content,
/// not an alias certificate for the callee's storage. A whole-result demand
/// observes the returned aggregate's contents, so it also opens every member
/// the callee publishes on that return (#12777); a member demand opens only
/// its own path, carried into the whole return unless a published member is
/// proven to be the demanded one.
fn returned_member_callee_ports(
    candidate: &DispatchCandidate,
    result: &PartialFlowPort,
    ports: &[PartialFlowPort],
    mut returns_owner: impl FnMut(&brokk_bifrost_analysis::analyzer::semantic::SemanticLocator) -> bool,
) -> Vec<(PartialFlowPort, FieldMatch)> {
    candidate
        .returns
        .iter()
        .filter_map(|(returned, caller)| match result {
            PartialFlowPort::Heap {
                root,
                selectors,
                tail,
            } if root.as_ref() == caller
                && matches!(
                    returned,
                    PartialFlowPort::NormalReturn | PartialFlowPort::IndexedNormalReturn { .. }
                ) =>
            {
                let mut matched = ports
                    .iter()
                    .filter_map(|port| {
                        let found = bound_return_member_match(
                            result,
                            port,
                            caller,
                            returned,
                            &mut returns_owner,
                        );
                        (found != FieldMatch::Different).then(|| (port.clone(), found))
                    })
                    .collect::<Vec<_>>();
                // No published member is proven to answer this path: the member
                // may still live inside a whole returned value. Carry the path
                // into the callee's return (#12777) instead of dropping it.
                if matched.iter().all(|(_, found)| *found != FieldMatch::Same) {
                    matched.push((
                        PartialFlowPort::Heap {
                            root: Box::new(returned.clone()),
                            selectors: selectors.clone(),
                            tail: *tail,
                        },
                        FieldMatch::Same,
                    ));
                }
                Some(matched)
            }
            _ if caller == result => Some(
                std::iter::once(returned.clone())
                    .chain(
                        ports
                            .iter()
                            .filter(|port| super::provider::is_returned_member(port, returned))
                            .cloned(),
                    )
                    .map(|port| (port, FieldMatch::Same))
                    .collect(),
            ),
            _ => None,
        })
        .flatten()
        .collect()
}

/// A returned member path the callee does not publish as a port of its own
/// (#12777). It is answered by the longest published return port whose exact
/// path prefixes it, the whole return when none does, and the rest of the
/// path is carried onto that port's inflows.
fn carried_return_member<'p>(
    port: &'p PartialFlowPort,
    published: &[PartialFlowPort],
) -> Option<(PartialFlowPort, &'p [HeapSelector], AccessPathTail)> {
    let PartialFlowPort::Heap {
        root,
        selectors,
        tail,
    } = port
    else {
        return None;
    };
    if !matches!(
        root.as_ref(),
        PartialFlowPort::NormalReturn | PartialFlowPort::IndexedNormalReturn { .. }
    ) || published.contains(port)
    {
        return None;
    }
    let prefix = published
        .iter()
        .filter_map(|candidate| match candidate {
            PartialFlowPort::Heap {
                root: candidate_root,
                selectors: path,
                tail: AccessPathTail::Exact,
            } if candidate_root == root
                && path.len() < selectors.len()
                && selectors.starts_with(path) =>
            {
                Some((candidate, path.len()))
            }
            _ => None,
        })
        .max_by_key(|(_, length)| *length);
    Some(match prefix {
        Some((base, length)) => (base.clone(), &selectors[length..], *tail),
        None => (root.as_ref().clone(), selectors.as_ref(), *tail),
    })
}

/// A flow into a whole return, re-rooted to carry the demanded member path.
/// Only a local copy keeps the path: a call result or formal that reaches the
/// return without crossing another call becomes a member demand of its own.
/// A crossed call may rebuild the value (a variant re-wrap, a conversion), so
/// any other flow cannot answer the path and the caller fails closed.
fn carry_return_suffix(
    from: &PartialFlowPort,
    crossed: &CrossedCalls,
    selectors: &[HeapSelector],
    tail: AccessPathTail,
) -> Option<PartialFlowPort> {
    if crossed.iter().any(|class| !class.is_empty()) {
        return None;
    }
    let carries = |root: &PartialFlowPort| {
        matches!(
            root,
            PartialFlowPort::CallResult { .. }
                | PartialFlowPort::Parameter { .. }
                | PartialFlowPort::Receiver
        )
    };
    match from {
        root if carries(root) => Some(PartialFlowPort::Heap {
            root: Box::new(root.clone()),
            selectors: selectors.into(),
            tail,
        }),
        PartialFlowPort::Heap {
            root,
            selectors: prefix,
            tail: AccessPathTail::Exact,
        } if carries(root) => Some(PartialFlowPort::Heap {
            root: root.clone(),
            selectors: prefix.iter().chain(selectors).cloned().collect(),
            tail,
        }),
        _ => None,
    }
}

/// The call-result member paths a member observation may read: the observed
/// path itself, after no prefix (the actual is the result) or after a member
/// prefix the caller already selects from that result (the actual is that
/// member). Only calls whose whole result is already a seed qualify; a modeled
/// call whose whole frontier was dropped stays out.
fn returned_member_location_seeds(
    handle: &ProcedureHandle,
    ports: &[PartialFlowPort],
    seed_ends: &[Endpoint],
    location: &CallerLocation,
) -> Vec<(InteriorSeed, Endpoint)> {
    let mut added: Vec<(InteriorSeed, Endpoint)> = Vec::new();
    for end in seed_ends {
        let Endpoint::Port(result @ PartialFlowPort::CallResult { .. }) = end else {
            continue;
        };
        let prefixes = std::iter::once(&[][..]).chain(ports.iter().filter_map(|port| match port {
            PartialFlowPort::Heap {
                root,
                selectors,
                tail: AccessPathTail::Exact,
            } if root.as_ref() == result => Some(selectors.as_ref()),
            _ => None,
        }));
        for prefix in prefixes {
            let member = PartialFlowPort::Heap {
                root: Box::new(result.clone()),
                selectors: prefix.iter().chain(&location.selectors).cloned().collect(),
                tail: location.tail,
            };
            let end = Endpoint::Port(member.clone());
            if seed_ends.contains(&end) || added.iter().any(|(_, known)| known == &end) {
                continue;
            }
            if let Some(seed) = crate::composition::projected_return_seed(handle, &member) {
                added.push((seed, end));
            }
        }
    }
    added
}

/// Option 1 of #12777: a member observation keeps its path. A whole
/// call-result flow into it may stand for a sibling member, so it stays but
/// is never certain.
fn carry_member_suffixes(
    reaching: Vec<Inflow<Endpoint>>,
    selectors: &[HeapSelector],
    added: &[Endpoint],
) -> Vec<Inflow<Endpoint>> {
    if selectors.is_empty() {
        return reaching;
    }
    // An added seed inside another reaching member also reaches the read by
    // containment. Keeping the shortest reaching path over-approximates the
    // member read, never narrows it.
    let extends_another = |root: &PartialFlowPort, path: &[HeapSelector]| {
        reaching.iter().any(|other| {
            matches!(&other.from, Endpoint::Port(PartialFlowPort::Heap {
                root: other_root,
                selectors: other_path,
                ..
            }) if other_root.as_ref() == root
                && other_path.len() < path.len()
                && path.starts_with(other_path))
        })
    };
    let keep = reaching
        .iter()
        .map(|flow| match &flow.from {
            Endpoint::Port(PartialFlowPort::CallResult { .. }) => Some(true),
            Endpoint::Port(PartialFlowPort::Heap {
                root, selectors, ..
            }) if added.contains(&flow.from) && extends_another(root, selectors) => None,
            _ => Some(false),
        })
        .collect::<Vec<_>>();
    reaching
        .into_iter()
        .zip(keep)
        .filter_map(|(mut flow, keep)| {
            let widened = keep?;
            flow.uncertain |= widened;
            Some(flow)
        })
        .collect()
}

/// A formal (receiver or parameter), or a heap input port rooted at one. A
/// value reaches either from the caller's side of a call.
fn is_formal_or_heap_input(port: &PartialFlowPort) -> bool {
    match port {
        PartialFlowPort::Receiver | PartialFlowPort::Parameter { .. } => true,
        PartialFlowPort::Heap { root, .. } => matches!(
            root.as_ref(),
            PartialFlowPort::Receiver | PartialFlowPort::Parameter { .. }
        ),
        _ => false,
    }
}

/// The caller-side positions of a callee formal or heap input port at one
/// call: the actual bound to the formal, or the location rooted at that
/// actual with the heap port's selectors. Each comes with its actual port.
/// A heap input behind an implicit receiver has no caller-side location
/// (`None`): the call spells no receiver operand to root it at.
fn caller_side(
    candidate: &DispatchCandidate,
    call: CallSiteId,
    port: &PartialFlowPort,
) -> Vec<(PartialFlowPort, Option<Endpoint>)> {
    let (formal, heap) = match port {
        PartialFlowPort::Heap {
            root,
            selectors,
            tail,
        } => (root.as_ref(), Some((selectors, *tail))),
        formal => (formal, None),
    };
    candidate
        .arguments
        .iter()
        .filter(|(_, bound)| bound == formal)
        .map(|(actual, _)| {
            let node = match &heap {
                None => Some(Endpoint::Port(actual.clone())),
                Some(_)
                    if candidate.implicit_receiver
                        && matches!(actual, PartialFlowPort::CallReceiver { .. }) =>
                {
                    None
                }
                Some((selectors, tail)) => Some(Endpoint::Location(CallerLocation {
                    call,
                    actual: actual.clone(),
                    selectors: (*selectors).clone(),
                    tail: *tail,
                })),
            };
            (actual.clone(), node)
        })
        .collect()
}

/// Place an in-place matched-value transfer on every call use of its value,
/// and a two-carrier transfer on the one call whose ports carry both.
/// `input` and `output` are its carriers; an in-place binding sits on
/// whichever one call port its carrier is. `point` names the procedure.
fn place_transfer(
    point: &ProgramPointHandle,
    input: &ValueFlowCarrier,
    output: &ValueFlowCarrier,
    hop_for: impl Fn(DurableCallSiteKey) -> Hop,
) -> Vec<(DurableCallSiteKey, Annotation)> {
    let procedure = point.procedure().durable_key();
    let value_of = |carrier: &ValueFlowCarrier| match carrier {
        ValueFlowCarrier::Value(value) => Some(value.id()),
        _ => None,
    };
    let semantics = point.procedure().semantics();
    // Ports alone place a transfer; the selected observation point only
    // determines phase. Every use of an in-place matched value follows its
    // definition, even at a different point. A two-carrier transfer's output
    // is a value that exactly one call defines, and its observation point is
    // the output's: a result of a call with arguments is observed at the
    // call's normal continuation, not at the call's own point (#9987).
    let mut placements = Vec::new();
    for call in semantics.call_sites() {
        let input_port = value_of(input).and_then(|value| call_input_port(call, value));
        let output_port = value_of(output).and_then(|value| call_output_port(call, value));
        let placement = match (input == output, input_port, output_port) {
            (false, Some(input_port), Some(output_port)) => (Some(input_port), Some(output_port)),
            (true, Some(input_port), None) => (Some(input_port), None),
            (true, None, Some(output_port)) => (None, Some(output_port)),
            _ => continue,
        };
        let key = (procedure.clone(), call.id);
        placements.push((
            key.clone(),
            Annotation {
                input: placement.0,
                output: placement.1,
                hop: hop_for(key),
            },
        ));
    }
    debug_assert!(
        input == output || placements.len() <= 1,
        "a call output value has exactly one defining call"
    );
    placements
}

/// Map a reader-relative projection back to every owning return path.
/// Dropping an alias prefix can certify a sibling transfer instead (#12846).
pub(super) fn returned_member_demands(
    procedure: &ProcedureHandle,
    producer: &SemanticCallSite,
    actual: ValueId,
    selectors: &[HeapSelector],
    tail: AccessPathTail,
    origins: &[AbstractLocation],
) -> Vec<PartialFlowPort> {
    let mut demands = Vec::new();
    let mut add = |value, prefix: &[HeapSelector], origin_tail| {
        if prefix.is_empty()
            && selectors.is_empty()
            && origin_tail == AccessPathTail::Exact
            && tail == AccessPathTail::Exact
        {
            return;
        }
        let Some(root @ PartialFlowPort::CallResult { .. }) = call_output_port(producer, value)
        else {
            return;
        };
        let demand = PartialFlowPort::Heap {
            root: Box::new(root),
            // A summary boundary precedes the relative read. Moving that
            // read before the unknown suffix would certify a narrower member.
            selectors: if origin_tail == AccessPathTail::Summary {
                prefix.into()
            } else {
                prefix.iter().chain(selectors).cloned().collect()
            },
            tail: if tail == AccessPathTail::Summary || origin_tail == AccessPathTail::Summary {
                AccessPathTail::Summary
            } else {
                AccessPathTail::Exact
            },
        };
        if !demands.contains(&demand) {
            demands.push(demand);
        }
    };
    // The direct value is its own path; alias prefixes belong only to their
    // recorded origins, never to this independently known identity.
    add(actual, &[], AccessPathTail::Exact);
    for origin in origins {
        if let AccessPathRoot::Value(value) = origin.path().root()
            && value.procedure() == procedure
        {
            add(
                value.id(),
                &heap_selectors(origin.path().selectors()),
                origin.path().tail(),
            );
        }
    }
    demands
}

fn call_input_port(call: &SemanticCallSite, value: ValueId) -> Option<PartialFlowPort> {
    if call.receiver == Some(value) {
        return Some(PartialFlowPort::CallReceiver { call: call.id });
    }
    call.arguments
        .iter()
        .position(|argument| argument.value == value)
        .map(|ordinal| PartialFlowPort::CallArgument {
            call: call.id,
            ordinal: u32::try_from(ordinal).expect("a call's argument count fits u32"),
        })
}

fn call_output_port(call: &SemanticCallSite, value: ValueId) -> Option<PartialFlowPort> {
    if call.result == Some(value) {
        return Some(PartialFlowPort::CallResult {
            call: call.id,
            ordinal: None,
        });
    }
    if call.thrown == Some(value) {
        return Some(PartialFlowPort::CallThrown { call: call.id });
    }
    call.normal_results
        .iter()
        .position(|&result| result == value)
        .map(|ordinal| PartialFlowPort::CallResult {
            call: call.id,
            ordinal: Some(u32::try_from(ordinal).expect("a call's result count fits u32")),
        })
}

impl<Fact, Function> SearchInputs<Fact, Function> {
    pub(super) fn retained_reservations(&self, heap: &mut RetainedHeap) {
        fn guard(value: &QueryReservation, heap: &mut RetainedHeap) {
            let raw = std::mem::size_of_val(value._guard.as_ref());
            if raw != 0 {
                let identity = value._guard.as_ref() as *const _ as *const () as usize;
                heap.allocation(identity, raw);
            }
        }
        heap.vec(&self.frontier_reservations);
        for reservation in &self.frontier_reservations {
            guard(reservation, heap);
        }
        if let Some(reservation) = &self.frontier_reservation_storage {
            guard(reservation, heap);
        }
    }
    pub(super) fn discard_indexes(&mut self) {
        for data in self.procedures.values_mut().flatten() {
            let data = Arc::get_mut(data).expect("search owns its procedure cache after finishing");
            data.into = HashMap::default();
        }
        for data in self.interiors.values_mut().flatten() {
            let data = Arc::get_mut(data).expect("search owns its interior cache after finishing");
            data.into = HashMap::default();
        }
        for data in self.location_interiors.values_mut() {
            data.reaching = None;
        }
    }
}

#[cfg(test)]
mod reader_ordering_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::semantic::cfg_algorithms::{
        CfgAlgorithmBudgetExceeded, CfgAlgorithmLimit, CfgAlgorithmWork,
    };
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#12107: interrupted reader ordering proofs lost their typed CFG execution cause")]
    fn reader_ordering_preserves_typed_stops() {
        let cases = [
            (
                CfgAlgorithmError::InvalidNode(0u32),
                super::super::OperationalCause::Provider,
            ),
            (
                CfgAlgorithmError::Cancelled {
                    work: CfgAlgorithmWork::default(),
                },
                super::super::OperationalCause::Cancelled,
            ),
            (
                CfgAlgorithmError::ExceededBudget(CfgAlgorithmBudgetExceeded {
                    limit_kind: CfgAlgorithmLimit::NodeVisits,
                    limit: 0,
                    attempted: 1,
                    work: CfgAlgorithmWork::default(),
                }),
                super::super::OperationalCause::Budget(BudgetLane::Semantic),
            ),
        ];
        for (error, expected) in cases {
            let (cause, _) = reader_ordering_failure(error);
            assert_eq!(cause, super::super::IncompleteCause::Operational(expected));
        }
    }
}

#[cfg(test)]
mod pair_demand_tests {
    use super::*;

    #[test]
    fn pair_demand_tracks_found_pairs_without_the_demanded_product() {
        // 100,000 x 100,000 candidates: the tracker holds only what was found.
        let candidates: Vec<usize> = (0..100_000).collect();
        let mut demand = PairDemand::new(&candidates, &candidates);
        assert_eq!(demand.required, Some(10_000_000_000));
        demand.record(0, 0);
        demand.record(0, 0);
        assert_eq!(demand.found.len(), 1);
        assert!(!demand.is_satisfied());

        // Repeated carriers of one candidate count once on each side.
        let mut demand = PairDemand::new(&[0, 0, 1], &[7, 7]);
        assert_eq!(demand.required, Some(2));
        demand.record(0, 7);
        assert!(!demand.is_satisfied());
        demand.record(1, 7);
        assert!(demand.is_satisfied());

        assert!(!PairDemand::new(&[], &[1]).is_satisfied());
        assert_eq!(required_pairs(usize::MAX, 2), None);
        assert_eq!(required_pairs(0, 3), None);
    }
}
