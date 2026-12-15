//! The intra-procedural fixpoint behind partial flows. A fact is a seed port,
//! a carrier, an uncertainty bit and the calls its
//! paths crossed. Every call site is a boundary: facts flow through the
//! procedure's own relations and control edges only.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::hash::Hash;
use std::time::{Duration, Instant};

use crate::analyzer::semantic::partial_flow::FileLocalProjectionHost;

use crate::analyzer::semantic::partial_flow::ports::CallSlotPhase;
use crate::analyzer::semantic::partial_flow::ports::HeapSelector;

use crate::analyzer::semantic::partial_flow::ports::PartialFlowPort;

use crate::analyzer::semantic::partial_flow::ports::PortId;

use crate::analyzer::semantic::partial_flow::ports::PortTable;

use crate::analyzer::semantic::partial_flow::ports::DirectAwaits;
use crate::analyzer::semantic::partial_flow::ports::call_port_values;
use crate::analyzer::semantic::partial_flow::ports::canonical_field_member_matches;

use crate::analyzer::semantic::partial_flow::ports::heap_ports_overlap;
use crate::analyzer::semantic::partial_flow::ports::heap_selectors;

use crate::analyzer::semantic::partial_flow::file_local_procedure_relations;
use crate::analyzer::semantic::partial_flow::ports::port_of_endpoint;
use crate::analyzer::semantic::partial_flow::ports::written_heap_ports;

use crate::analyzer::semantic::partial_flow::rules::{GuardEdgeKill, guard_edge_kills};

use crate::analyzer::semantic::partial_flow::rules::invalidates_source;

use crate::analyzer::semantic::partial_flow::rules::{
    is_same_event_supplement, joins_same_event_alternatives, kills_target, same_event_rule,
};

use crate::analyzer::semantic::ir::{CallableTarget, CallableTargetResolution};
use crate::analyzer::semantic::oracle::call::{
    CallArgumentEndpoint, CallPassingMode, CallStorageRelationIndex, CallStorageSharing,
    CallWrittenMember, argument_shares_storage_with_formal, direct_formal_store_fields,
};
use crate::analyzer::semantic::{SemanticProviderError, SourceAnchor};

use crate::analyzer::semantic::ids::{SemanticDigestHasher, StableDigest};
use brokk_bifrost_core::budgeted_value_cache::{BudgetedValueAcquisition, BudgetedValueCache};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::profiling;
use brokk_bifrost_core::retention_budget::{ENTRY_OVERHEAD_BYTES, RetainedBytes, RetentionBudget};

use crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmBudget;

use crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmRequest;

use crate::analyzer::semantic::cfg_algorithms::{
    CfgAlgorithmError, FeasibleSuccessors, ProcedureFeasibility, depth_first_order,
    strongly_connected_components_with_order,
};

use crate::analyzer::semantic::icfg::is_call_scaffolding;

use crate::analyzer::semantic::workspace_oracle::gap_impacts_value_flow;

use crate::analyzer::semantic::workspace_oracle::project_procedure_relations;

use crate::analyzer::semantic::AbstractLocation;

use crate::analyzer::semantic::BindingOriginIndex;

use crate::analyzer::semantic::AccessPath;

use crate::analyzer::semantic::AccessPathRoot;

use crate::analyzer::semantic::AccessPathTail;

use crate::analyzer::semantic::AccessSelector;

use crate::analyzer::semantic::CallSiteId;

use crate::analyzer::semantic::CandidateCoverage;

use crate::analyzer::semantic::CaptureId;

use crate::analyzer::semantic::ControlContinuation;
use crate::analyzer::semantic::ControlEdgeId;

use crate::analyzer::semantic::ControlEdgeKind;

use crate::analyzer::semantic::IndexSelector;

use crate::analyzer::semantic::MemoryLocationKind;

use crate::analyzer::semantic::ObservationPhase;

use crate::analyzer::semantic::OracleCallContext;

use crate::analyzer::semantic::OracleLimits;

use crate::analyzer::semantic::ProcedureHandle;

use crate::analyzer::semantic::ProcedurePortHandle;

use crate::analyzer::semantic::ProcedurePortKind;

use crate::analyzer::semantic::ProcedureSemantics;

use crate::analyzer::semantic::ProgramPointId;

use crate::analyzer::semantic::ScopedSemanticLocator;

use crate::analyzer::semantic::SemanticArtifact;

use crate::analyzer::semantic::SemanticBudget;

use crate::analyzer::semantic::SemanticExecutionBudget;
use crate::analyzer::semantic::provider::BudgetRefusal;

use crate::analyzer::semantic::SemanticCallSite;

use crate::analyzer::semantic::SemanticEffect;

use crate::analyzer::semantic::SemanticOutcome;

use crate::analyzer::semantic::SemanticRequest;

use crate::analyzer::semantic::SemanticValueKind;

use crate::analyzer::semantic::ValueFlowEndpoint;

use crate::analyzer::semantic::ValueFlowKind;

use crate::analyzer::semantic::ValueFlowRelationKind;

use crate::analyzer::semantic::ValueFlowSnapshot;

use crate::analyzer::semantic::ValueId;

use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;
use std::sync::Arc;

pub use brokk_bifrost_semantic_api::analyzer::semantic::partial_flow::fixpoint::{
    CrossedCalls, PartialFlow, PartialFlowOutcome, ProcedurePartialFlows,
};

/// The most path classes one fact keeps. When a fact's distinct path classes
/// exceed it, the fact keeps one class from then on, the union of every
/// class's calls. That class is no better than any real path, so a quality
/// computed from it can only be lower than the ICFG engine's, never higher.
/// Without a bound, a procedure with several branches in sequence, each arm
/// holding its own call, would keep exponentially many classes.
pub const MAX_CROSSED_CLASSES: usize = 16;

// A per-procedure solver limit, calibrated against the #6392 corpora. Changing
// it changes the stored derivation and requires a semantic IR rows-version bump.
// Maximum measured: 300,017,377 in drive_scheduler_inner,
// crates/bifrost-store/src/analyzer/resolution/fact_resolution/demand_scheduler.rs.
// Its 13% rise from 264,531,860 is the expected cost of taken chains rerunning
// on every predecessor visit. Wasmtime's cranelift/codegen/src/isa/s390x/inst/
// emit_tests.rs::test_s390x_binemit visits 219,120,293 facts. The cap exceeds
// ten times the corpus maximum (3,000,173,770), rounded up with headroom.
const MAX_PARTIAL_FLOW_FACT_VISITS: usize = 3_500_000_000;

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static FIXPOINT_LIMIT_FOR_TEST: std::cell::Cell<usize> = const { std::cell::Cell::new(MAX_PARTIAL_FLOW_FACT_VISITS) };
}

/// Temporarily lower the fixed traversal limit for a producer regression.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn with_fixed_limit_for_test<T>(limit: usize, run: impl FnOnce() -> T) -> T {
    struct Restore(usize);
    impl Drop for Restore {
        fn drop(&mut self) {
            FIXPOINT_LIMIT_FOR_TEST.with(|current| current.set(self.0));
        }
    }
    let old = FIXPOINT_LIMIT_FOR_TEST.with(|current| current.replace(limit));
    let _restore = Restore(old);
    run()
}

/// The union of two flows' crossed-call sets, reduced to the sets that no
/// other set is a subset of, for one flow that two derivations reach. More
/// than [`MAX_CROSSED_CLASSES`] sets become their union.
pub fn join_crossed(left: &[Box<[CallSiteId]>], right: &[Box<[CallSiteId]>]) -> CrossedCalls {
    let mut sets = left.iter().chain(right).cloned().collect::<Vec<_>>();
    sets.sort();
    sets.dedup();
    let subset = |small: &[CallSiteId], large: &[CallSiteId]| {
        small.iter().all(|call| large.binary_search(call).is_ok())
    };
    let minimal = sets
        .iter()
        .filter(|set| {
            !sets
                .iter()
                .any(|other| other.len() < set.len() && subset(other, set))
        })
        .cloned()
        .collect::<Vec<_>>();
    if minimal.len() <= MAX_CROSSED_CLASSES {
        return minimal.into_boxed_slice();
    }
    let mut union = minimal.into_iter().flatten().collect::<Vec<_>>();
    union.sort();
    union.dedup();
    vec![union.into_boxed_slice()].into_boxed_slice()
}

/// Live facts at one program point, keyed by `(carrier, seed)`. The map is
/// ordered by carrier so that the facts on one carrier form a range.
type Facts = BTreeMap<(u32, u32), Fact>;

/// The derivation of one fact: the seed's marker and each relation application
/// that produced it, in order. Empty-by-`None` unless witnesses are recorded.
type Witness = Option<Arc<[WitnessStep]>>;

/// One fact's uncertainty, crossed calls and, when witnesses are recorded,
/// one derivation. When two derivations of one fact differ in uncertainty,
/// the uncertain one is kept, because it is the one the result must report.
/// The crossed calls of both are kept.
#[derive(Debug, Clone)]
struct Fact {
    uncertain: bool,
    crossed: Crossed,
    witness: Witness,
}

/// The crossed calls of one fact: for each distinct class of its paths, the
/// call sites the fact went past (from the call's point to its own
/// continuation), as a bit set over the procedure's call-site indexes. No
/// set is a superset of another, because a path class that crossed more
/// calls is never better than one that crossed fewer, and the sets are
/// sorted, so equal antichains compare equal.
///
/// `widened` marks the single union class a fact keeps once its classes
/// exceeded [`MAX_CROSSED_CLASSES`]. A widened fact stays widened and its one
/// set only grows, so the fixpoint still terminates.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Crossed {
    sets: Arc<[Box<[u64]>]>,
    widened: bool,
}

fn is_subset(small: &[u64], large: &[u64]) -> bool {
    small
        .iter()
        .zip(large)
        .all(|(small, large)| small & !large == 0)
}

fn union_of<'a>(sets: impl Iterator<Item = &'a Box<[u64]>>, words: usize) -> Box<[u64]> {
    let mut union = vec![0u64; words].into_boxed_slice();
    for set in sets {
        for (word, bits) in union.iter_mut().zip(set.iter()) {
            *word |= bits;
        }
    }
    union
}

impl Crossed {
    /// The crossed calls of a seed: one path class that crossed nothing.
    fn start(words: usize) -> Self {
        Self {
            sets: Arc::from(vec![vec![0u64; words].into_boxed_slice()]),
            widened: false,
        }
    }

    // Widening is order-dependent: processing order changes which classes merge.
    // Both results are sound; eager scheduling changes groupings and widens less often.
    fn widen(sets: &[Box<[u64]>], words: usize) -> Self {
        Self {
            sets: Arc::from(vec![union_of(sets.iter(), words)]),
            widened: true,
        }
    }

    /// The minimal sets of `sets`, sorted, widened past the bound.
    fn reduce(mut sets: Vec<Box<[u64]>>, words: usize) -> Self {
        sets.sort();
        sets.dedup();
        let minimal = sets
            .iter()
            .filter(|set| {
                !sets
                    .iter()
                    .any(|other| other != *set && is_subset(other, set))
            })
            .cloned()
            .collect::<Vec<_>>();
        if minimal.len() > MAX_CROSSED_CLASSES {
            return Self::widen(&minimal, words);
        }
        Self {
            sets: Arc::from(minimal),
            widened: false,
        }
    }

    fn words(&self) -> usize {
        self.sets[0].len()
    }

    /// The crossed calls of a fact that both `self` and `other` derive, or
    /// `None` when that is `self`.
    fn join(&self, other: &Self) -> Option<Self> {
        if self == other {
            return None;
        }
        let words = self.words();
        if self.widened || other.widened {
            let joined = Self {
                sets: Arc::from(vec![union_of(
                    self.sets.iter().chain(other.sets.iter()),
                    words,
                )]),
                widened: true,
            };
            return (joined != *self).then_some(joined);
        }
        // Every class of `other` is already no better than one of `self`.
        if other
            .sets
            .iter()
            .all(|set| self.sets.iter().any(|kept| is_subset(kept, set)))
        {
            return None;
        }
        let joined = Self::reduce(
            self.sets.iter().chain(other.sets.iter()).cloned().collect(),
            words,
        );
        (joined != *self).then_some(joined)
    }

    /// The crossed calls after every path class crossed the call with index
    /// `call`.
    fn cross(&self, call: usize) -> Self {
        let (word, bit) = (call / 64, 1u64 << (call % 64));
        let mut any_present = false;
        let mut all_present = true;
        for set in self.sets.iter() {
            let present = set[word] & bit != 0;
            any_present |= present;
            all_present &= present;
        }
        if all_present {
            return self.clone();
        }
        let crossed = self
            .sets
            .iter()
            .map(|set| {
                let mut set = set.clone();
                set[word] |= bit;
                set
            })
            .collect::<Vec<_>>();
        if !any_present {
            // Adding the same absent bit to every set preserves equality,
            // lexicographic order, and subset relations, so reduction is
            // unnecessary in this case.
            return Self {
                sets: Arc::from(crossed),
                widened: self.widened,
            };
        }
        // A widened fact has one set, so it took one of the uniform paths.
        debug_assert!(!self.widened);
        Self::reduce(crossed, self.words())
    }

    /// The sets as sorted call sites, in sorted order.
    fn calls(&self) -> CrossedCalls {
        let mut sets = self
            .sets
            .iter()
            .map(|set| {
                let mut calls = Vec::new();
                for (word, bits) in set.iter().enumerate() {
                    let mut bits = *bits;
                    while bits != 0 {
                        let index = word * 64 + bits.trailing_zeros() as usize;
                        calls.push(
                            CallSiteId::try_from_index(index).expect("a call-site index fits u32"),
                        );
                        bits &= bits - 1;
                    }
                }
                calls.into_boxed_slice()
            })
            .collect::<Vec<_>>();
        sets.sort();
        sets.into_boxed_slice()
    }
}

/// Event ordinal of a witness step that marks a seed: the seed moved no event.
pub const SEED_EVENT: u32 = u32::MAX;

/// One step of a witness: a program point and the ordinal of the event at that
/// point that moved the value, or [`SEED_EVENT`] for the seed itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WitnessStep {
    pub point: ProgramPointId,
    pub event: u32,
    /// Exact carrier values of this selected relation, not every operand of
    /// the event. Query-only evidence; no note enters the fact lattice.
    pub source: Option<ValueId>,
    pub target: Option<ValueId>,
    pub phase: ObservationPhase,
}

/// When an extra seed or observation applies, relative to the events of its
/// point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtraPhase {
    /// Before the point's relations: the in-state of the point.
    BeforeEffects,
    /// After the point's relations and continuation seeds: its out-state.
    AfterEffects,
}

/// A carrier that a value is in at one point and phase. An extended run
/// observes it as live from that point on.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExtraSeed {
    pub point: ProgramPointId,
    pub phase: ExtraPhase,
    pub carrier: ValueFlowEndpoint,
}

/// A carrier whose facts an extended run records as reaching the observation
/// at one point and phase.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExtraObservation {
    pub point: ProgramPointId,
    pub phase: ExtraPhase,
    pub carrier: ValueFlowEndpoint,
}

/// A query-local exact heap read and the value carriers whose source seeds
/// taint its containing value. Location writes are expanded structurally by
/// the fixpoint; value carriers apply only at source introduction, so loading
/// an old parent after a child overwrite cannot resurrect the child's taint.
#[derive(Debug, Clone)]
pub struct ImplicitHeapRead {
    pub location: AbstractLocation,
    /// Covering source carriers and whether their storage provenance is uncertain.
    pub seed_carriers: Vec<(ValueFlowEndpoint, bool)>,
}

/// Exact prefix coverage for a taint read. Sibling paths and inexact paths
/// never imply coverage, and the implication only runs toward descendants.
pub fn exact_location_covers_read(parent: &AbstractLocation, child: &AbstractLocation) -> bool {
    parent.path().is_exact()
        && child.path().is_exact()
        && parent.path().root() == child.path().root()
        && heap_selectors(child.path().selectors())
            .starts_with(&heap_selectors(parent.path().selectors()))
}

/// Where a fact of an extended run arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExtraTarget {
    /// The observation with this index in the run's observations.
    Observation(usize),
    /// An output port of the procedure, by its id in
    /// [`ProcedurePartialFlows::ports`].
    Port(PortId),
}

/// One fact of an extended run that started at an extra seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraFlow {
    /// Index into the run's extra seeds.
    pub seed: usize,
    pub target: ExtraTarget,
    pub uncertain: bool,
    /// The calls the fact's paths crossed, as [`PartialFlow::crossed`].
    pub crossed: CrossedCalls,
    /// The derivation of the fact, present exactly when witnesses were
    /// recorded.
    pub witness: Option<Box<[WitnessStep]>>,
}

/// The result of one extended run. `partial` holds the built-in seed flows
/// when the solve completes. `flows` holds the facts
/// that started at the extra seeds, in seed order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedPartialFlows {
    pub partial: ProcedurePartialFlows,
    pub flows: Vec<ExtraFlow>,
}

// Operational evidence remains outside the public answer and legacy codec.
struct SolvedPartialFlows {
    result: ExtendedPartialFlows,
    reusable: bool,
    fixed_limit_stop: bool,
}

impl SolvedPartialFlows {
    fn stopped_by_query_budget() -> Self {
        Self {
            result: ExtendedPartialFlows {
                partial: ProcedurePartialFlows::without_flows(PartialFlowOutcome::ExceededBudget),
                flows: Vec::new(),
            },
            reusable: false,
            fixed_limit_stop: false,
        }
    }
    fn stopped_by_fixed_limit() -> Self {
        Self {
            fixed_limit_stop: true,
            ..Self::stopped_by_query_budget()
        }
    }
}

/// The exact value of a carrier, if it denotes one. A storage location's
/// root is not the value stored in it and is deliberately not substituted.
pub fn observation_value(endpoint: &ValueFlowEndpoint) -> Option<ValueId> {
    match endpoint {
        ValueFlowEndpoint::Value(value) => Some(value.id()),
        ValueFlowEndpoint::Port(port) => {
            port.procedure()
                .semantics()
                .values()
                .iter()
                .find_map(|value| {
                    let matches = match (port.kind(), &value.kind) {
                        (ProcedurePortKind::Receiver, SemanticValueKind::Receiver { .. }) => true,
                        (
                            ProcedurePortKind::Parameter { ordinal },
                            SemanticValueKind::Parameter {
                                ordinal: candidate, ..
                            },
                        ) => ordinal == *candidate,
                        _ => false,
                    };
                    matches.then_some(value.id)
                })
        }
        ValueFlowEndpoint::Location(_) => None,
    }
}

/// Dense carrier index over the endpoints the fixpoint can see.
#[derive(Default)]
struct Carriers {
    ids: HashMap<ValueFlowEndpoint, u32>,
    endpoints: Vec<ValueFlowEndpoint>,
}

impl Carriers {
    /// Intern a carrier. A formal binding has one carrier, its port, so a
    /// `Value` naming a parameter or receiver is interned as that port. Capture
    /// relations name the captured parameter by value, where other relations
    /// and the entry seeds name it by port.
    fn intern(&mut self, endpoint: &ValueFlowEndpoint) -> u32 {
        let canonical = match endpoint {
            ValueFlowEndpoint::Value(value) => ValueFlowEndpoint::for_value(value.clone()),
            _ => endpoint.clone(),
        };
        if let Some(&id) = self.ids.get(&canonical) {
            return id;
        }
        let id = u32::try_from(self.endpoints.len()).expect("a procedure's carrier count fits u32");
        self.endpoints.push(canonical.clone());
        self.ids.insert(canonical, id);
        id
    }
}

/// One procedure's producer-only retirement proof. A rank advances only on
/// edges leaving a strongly connected component, so a use on a backedge
/// keeps its carrier live throughout the loop.
struct LocalCarrierLifetime {
    point_ranks: Vec<usize>,
    last_use_ranks: Vec<usize>,
}

impl LocalCarrierLifetime {
    fn from_producer_plan(
        semantics: &ProcedureSemantics,
        carriers: &Carriers,
        steps: &[Vec<RelationStep>],
        calls: &HashMap<CallSiteId, CallPlan>,
        observations: [&[Vec<(usize, u32)>]; 2],
        feasibility: &ProcedureFeasibility,
        cancellation: &CancellationToken,
    ) -> Option<Self> {
        let excluded = semantics
            .control_edges()
            .iter()
            .enumerate()
            .filter_map(|(index, edge)| {
                let id = ControlEdgeId::try_from_index(index).expect("validated edge index");
                (feasibility.excludes_edge(id)
                    || feasibility.is_dead(edge.source_point)
                    || feasibility.is_dead(edge.target_point))
                .then_some(id)
            });
        let graph = FeasibleSuccessors::new(semantics, excluded);
        let mut budget = CfgAlgorithmBudget::default();
        let mut request = CfgAlgorithmRequest::new(&mut budget, cancellation);
        let (components, dfs) = match strongly_connected_components_with_order(&graph, &mut request)
        {
            Ok(result) => result,
            Err(CfgAlgorithmError::Cancelled { .. }) => return None,
            Err(error) => panic!("validated control graph with unlimited visits: {error:?}"),
        };
        let mut component_ranks = vec![usize::MAX; components.components.len()];
        let mut next_rank = 0;
        let mut point_ranks = vec![0; semantics.points().len()];
        // Public SCC IDs follow dense node order. First appearances in this
        // graph's DFS reverse postorder yield the forward condensation order.
        for point in dfs.reverse_postorder {
            let component = components
                .component_of(&graph, point)
                .expect("DFS point has an SCC");
            let rank = &mut component_ranks[component];
            if *rank == usize::MAX {
                *rank = next_rank;
                next_rank += 1;
            }
            point_ranks[point.index()] = *rank;
        }
        let mut last_use_ranks = carriers
            .endpoints
            .iter()
            .map(|endpoint| match endpoint {
                ValueFlowEndpoint::Value(_) => 0,
                ValueFlowEndpoint::Port(_) | ValueFlowEndpoint::Location(_) => usize::MAX,
            })
            .collect::<Vec<_>>();
        for point in semantics.points() {
            if cancellation.is_cancelled() {
                return None;
            }
            let index = point.id.index();
            let rank = point_ranks[index];
            let mut use_carrier = |carrier: u32| {
                let last = &mut last_use_ranks[carrier as usize];
                *last = (*last).max(rank);
            };
            for step in &steps[index] {
                use_carrier(step.source);
            }
            for event in &point.events {
                if let SemanticEffect::Invoke { call_site } = event.effect {
                    for &(_, carrier) in &calls[&call_site].observed {
                        use_carrier(carrier);
                    }
                }
            }
            for observations in observations {
                for &(_, carrier) in &observations[index] {
                    use_carrier(carrier);
                }
            }
        }
        Some(Self {
            point_ranks,
            last_use_ranks,
        })
    }

    fn is_dead_before(&self, carrier: u32, rank: usize) -> bool {
        self.last_use_ranks[carrier as usize] < rank
    }
}

/// One relation of a point, reduced to what the transfer applies.
#[derive(Debug, Clone, Copy)]
struct RelationStep {
    event_index: u32,
    kind: ValueFlowRelationKind,
    source: u32,
    target: u32,
    strong_update: bool,
    direct_cell_overwrite: bool,
    kill_target: bool,
    /// The relation adds to its target instead of being a way the event
    /// writes it (see `is_same_event_supplement`).
    supplement: bool,
    invalidate_source: bool,
    uncertain: bool,
    /// The relation carries a captured source into a child's capture slot.
    captures: bool,
    before_call: bool,
}

/// The boundary facts of one call site.
#[derive(Default)]
struct CallPlan {
    /// Receiver and argument carriers, observed at the invocation.
    observed: Vec<(PortId, u32)>,
    /// Result and thrown carriers, which the call redefines.
    defined: Vec<u32>,
}

/// A query's observation policy. Implementations may only remove live facts;
/// the policy-independent producer uses the pass-through implementation.
/// An abstract carrier need not identify a value: the filter decides from the
/// structured endpoint rather than guessing a value from source text.
pub trait ObservationFilter {
    type Error;

    fn permits(
        &mut self,
        point: ProgramPointId,
        phase: ObservationPhase,
        endpoint: &ValueFlowEndpoint,
        request: &mut SemanticRequest<'_>,
    ) -> Result<bool, Self::Error>;
}

struct PassThrough;

impl ObservationFilter for PassThrough {
    type Error = std::convert::Infallible;

    fn permits(
        &mut self,
        _point: ProgramPointId,
        _phase: ObservationPhase,
        _endpoint: &ValueFlowEndpoint,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// Query-scoped worklist observations for the pending-frontier regressions.
#[cfg(feature = "test-support")]
#[derive(Debug, Default)]
pub struct FixpointTestMetrics {
    pub peak_pending_taken_maps: usize,
    pub pending_taken_maps: usize,
    /// Point, number of entry facts, and whether the visit came from the stack.
    pub transfers: Vec<(ProgramPointId, usize, bool)>,
    pub stale_heap_entries: usize,
    pub fact_visits: usize,
    pub callee_budget_stops: usize,
    pub fixed_limit_after_callee_stop: usize,
}

#[cfg(feature = "test-support")]
thread_local! {
    static FIXPOINT_TEST_METRICS: std::cell::RefCell<Option<FixpointTestMetrics>> = const {
        std::cell::RefCell::new(None)
    };
}

/// Measure a solve on this thread without sharing counters between tests.
#[cfg(feature = "test-support")]
pub fn with_fixpoint_test_metrics<T>(solve: impl FnOnce() -> T) -> (T, FixpointTestMetrics) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            FIXPOINT_TEST_METRICS.with(|metrics| *metrics.borrow_mut() = None);
        }
    }
    FIXPOINT_TEST_METRICS.with(|metrics| {
        assert!(
            metrics.borrow().is_none(),
            "fixpoint measurements cannot nest"
        );
        *metrics.borrow_mut() = Some(FixpointTestMetrics::default());
    });
    let _reset = Reset;
    let result = solve();
    let metrics = FIXPOINT_TEST_METRICS.with(|metrics| metrics.borrow_mut().take().unwrap());
    (result, metrics)
}

#[cfg(feature = "test-support")]
fn record_fixpoint_test_metrics(record: impl FnOnce(&mut FixpointTestMetrics)) {
    FIXPOINT_TEST_METRICS.with(|metrics| {
        if let Some(metrics) = metrics.borrow_mut().as_mut() {
            record(metrics);
        }
    });
}

/// A differential's accepted widening changes and separately observed witnesses.
#[cfg(feature = "test-support")]
#[derive(Debug, Default)]
pub struct PartialFlowReferenceComparison {
    pub crossed_differences: usize,
    pub witness_differences: usize,
    pub witness_example: Option<String>,
}

#[cfg(feature = "test-support")]
thread_local! {
    static REFERENCE_WIDENED: std::cell::RefCell<Option<std::collections::BTreeSet<(bool, u32, ExtraTarget)>>> = const {
        std::cell::RefCell::new(None)
    };
}

/// Solve identical relation snapshots with the producer and unpruned eager
/// schedules. Keep the exact ports, flows, crossed classes and outcomes so
/// tests can detect even a difference in the order of late output ports.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn compare_producer_partial_flows(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    max_fact_visits: usize,
) -> [(ProcedurePartialFlows, usize); 2] {
    fn solve<const PRUNE: bool>(
        procedure: &ProcedureHandle,
        snapshot: &ValueFlowSnapshot,
        max_fact_visits: usize,
    ) -> (ProcedurePartialFlows, usize) {
        let cancellation = CancellationToken::new();
        let mut budget = SemanticBudget::default();
        let execution = SemanticExecutionBudget::for_fixpoint(max_fact_visits);
        let mut request =
            SemanticRequest::with_execution_budget(&mut budget, &cancellation, &execution);
        let (result, metrics) = with_fixpoint_test_metrics(|| {
            compute_partial_flows_filtered_impl::<PassThrough, false, PRUNE>(
                procedure,
                snapshot,
                &[],
                &[],
                false,
                &[],
                &[],
                GuardProjectionMode::LegacyAutomatic,
                CallProjectionMasks::default(),
                &mut PassThrough,
                &mut request,
            )
            .unwrap()
        });
        (result.result.partial, metrics.fact_visits)
    }
    [
        solve::<false>(procedure, snapshot, max_fact_visits),
        solve::<true>(procedure, snapshot, max_fact_visits),
    ]
}

/// Compare the eager solver with the original retaining, rank-heap solver.
/// Accept only crossed changes on facts widened in at least one run. Witness
/// choices are counted separately. Filters must be repeatable across the runs.
#[cfg(feature = "test-support")]
#[allow(clippy::too_many_arguments)]
pub fn compare_partial_flows_with_reference<F: ObservationFilter>(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    extra_seeds: &[ExtraSeed],
    observations: &[ExtraObservation],
    record_witnesses: bool,
    implicit_reads: &[ImplicitHeapRead],
    filter: &mut F,
    request: &mut SemanticRequest<'_>,
) -> Result<(ExtendedPartialFlows, PartialFlowReferenceComparison), F::Error> {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            REFERENCE_WIDENED.with(|snapshot| *snapshot.borrow_mut() = None);
        }
    }
    REFERENCE_WIDENED.with(|snapshot| {
        assert!(
            snapshot.borrow().is_none(),
            "reference comparisons cannot nest"
        );
        *snapshot.borrow_mut() = Some(Default::default());
    });
    let _reset = Reset;
    let execution = request
        .execution_budget()
        .map(|budget| budget.fork().1)
        .unwrap_or_else(|| SemanticExecutionBudget::new(usize::MAX));
    let mut reference_request = request.staged_with_execution_budget(&execution);
    let reference = compute_partial_flows_filtered_impl::<F, true, false>(
        procedure,
        snapshot,
        extra_seeds,
        observations,
        record_witnesses,
        implicit_reads,
        &[],
        GuardProjectionMode::LegacyAutomatic,
        CallProjectionMasks::default(),
        filter,
        &mut reference_request,
    )?
    .result;
    let reference_widened =
        REFERENCE_WIDENED.with(|snapshot| std::mem::take(snapshot.borrow_mut().as_mut().unwrap()));
    let eager = compute_partial_flows_filtered_impl::<F, false, false>(
        procedure,
        snapshot,
        extra_seeds,
        observations,
        record_witnesses,
        implicit_reads,
        &[],
        GuardProjectionMode::LegacyAutomatic,
        CallProjectionMasks::default(),
        filter,
        request,
    )?
    .result;
    let eager_widened =
        REFERENCE_WIDENED.with(|snapshot| std::mem::take(snapshot.borrow_mut().as_mut().unwrap()));
    assert!(
        reference.partial.outcome == PartialFlowOutcome::Complete
            && eager.partial.outcome == PartialFlowOutcome::Complete,
        "reference equality requires complete answers: reference={:?}, eager={:?}",
        reference.partial.outcome,
        eager.partial.outcome,
    );
    let mut comparison = PartialFlowReferenceComparison::default();
    let mut expected = reference.clone();
    let accept = |key: (bool, u32, ExtraTarget)| {
        assert!(
            reference_widened.contains(&key) || eager_widened.contains(&key),
            "unwidened crossed difference in {:?}: {key:?}",
            procedure.semantics().locator()
        );
    };
    for (old, new) in expected.flows.iter_mut().zip(&eager.flows) {
        if old.seed == new.seed && old.target == new.target {
            if old.crossed != new.crossed {
                accept((false, u32::try_from(old.seed).unwrap(), old.target));
                comparison.crossed_differences += 1;
                old.crossed.clone_from(&new.crossed);
            }
            if old.witness != new.witness {
                comparison.witness_differences += 1;
                comparison.witness_example.get_or_insert_with(|| {
                    format!(
                        "{:?}: seed={} target={:?} reference={:?} eager={:?}",
                        procedure.semantics().locator(),
                        old.seed,
                        old.target,
                        old.witness,
                        new.witness
                    )
                });
                old.witness.clone_from(&new.witness);
            }
        }
    }
    for (old, new) in expected.partial.flows.iter_mut().zip(&eager.partial.flows) {
        if old.from == new.from && old.to == new.to && old.crossed != new.crossed {
            accept((
                true,
                u32::try_from(old.from.index()).unwrap(),
                ExtraTarget::Port(old.to),
            ));
            comparison.crossed_differences += 1;
            old.crossed.clone_from(&new.crossed);
        }
    }
    assert_eq!(
        expected,
        eager,
        "non-crossed reference difference in {:?}",
        procedure.semantics().locator()
    );
    Ok((eager, comparison))
}

struct Fixpoint<'a, 'r, F> {
    request: &'a mut SemanticRequest<'r>,
    traversal: SemanticExecutionBudget,
    filter: &'a mut F,
    semantics: &'a ProcedureSemantics,
    interference_ownership:
        crate::analyzer::semantic::workspace_oracle::MemoryInterferenceOwnership<'a>,
    /// The crossed calls of a seed: one path class that crossed nothing.
    start: Crossed,
    carriers: Carriers,
    ports: PortTable,
    witnesses: bool,
    /// The port of each seed key below `builtin_seeds.len()`: the procedure's
    /// own input seeds. Seed keys from `builtin_seeds.len()` on are extra
    /// seeds, numbered from zero.
    builtin_seeds: Vec<PortId>,
    /// Facts reaching each target, by seed key.
    flows: BTreeMap<(u32, ExtraTarget), Fact>,
    steps: Vec<Vec<RelationStep>>,
    /// The output port of each capture binding of the procedure.
    capture_outs: HashMap<CaptureId, PortId>,
    calls: HashMap<CallSiteId, CallPlan>,
    /// Seeds joined after a point's own events: `(seed key, carrier, uncertain)`. A call
    /// result or thrown port seeds at its continuation, and an extra seed with
    /// the after-effects phase seeds at its point.
    continuation_seeds: Vec<Vec<(u32, u32, bool)>>,
    /// Seeds reapplied before observations: `(seed key, carrier, uncertain)`.
    before_seeds: Vec<Vec<(u32, u32, bool)>>,
    /// Merges, retreating-edge targets and before-seeded points retain history.
    retain_entry: Vec<bool>,
    /// Observations taken before a point's events: `(observation, carrier)`.
    before_observations: Vec<Vec<(usize, u32)>>,
    /// Observations taken after a point's events and continuation seeds.
    after_observations: Vec<Vec<(usize, u32)>>,
    implicit_targets: HashMap<u32, Vec<u32>>,
    /// Synthetic read carriers observe existing callee inputs; they do not
    /// introduce output ports the caller's projection never published.
    observation_only: HashSet<u32>,
    edge_kills: HashMap<(ProgramPointId, ProgramPointId, ControlEdgeKind), Vec<u32>>,
    feasibility: ProcedureFeasibility,
    local_carrier_lifetime: Option<LocalCarrierLifetime>,
    in_states: Vec<Facts>,
    worklist: Worklist,
    taken_subtree_sizes: Vec<usize>,
}

/// The points of one fixpoint that still owe a transfer, and the seeds each
/// must transfer.
///
/// Retained joins keep their reverse-postorder waves in a rank heap; taken
/// trees drain eagerly from a stack, so the stack is empty whenever the heap
/// pops. A point's dirty seeds accumulate until it is taken, whichever way
/// it was reached.
struct Worklist {
    /// Dense reverse-postorder rank for each program point.
    ranks: Vec<usize>,
    /// The seed keys whose facts changed in each point's entry state, or
    /// whose seeds the point has not applied yet, since it last transferred.
    dirty: Vec<Vec<u32>>,
    /// Whether the point has a pending heap entry. Taking the point clears
    /// it, so an entry the stack overtook is skipped when it pops.
    queued: Vec<bool>,
    heap: BinaryHeap<Reverse<(usize, usize)>>,
    stack: Vec<usize>,
}

impl Worklist {
    fn new(ranks: Vec<usize>) -> Self {
        let point_count = ranks.len();
        Self {
            ranks,
            dirty: vec![Vec::new(); point_count],
            queued: vec![false; point_count],
            heap: BinaryHeap::new(),
            stack: Vec::new(),
        }
    }

    fn mark_dirty(&mut self, index: usize, seeds: impl IntoIterator<Item = u32>) {
        self.dirty[index].extend(seeds);
    }

    /// Queue a retained point in the rank heap, once while it is pending.
    fn schedule(&mut self, index: usize) {
        if !self.queued[index] {
            self.queued[index] = true;
            self.heap.push(Reverse((self.ranks[index], index)));
        }
    }

    /// Queue taken points to drain before the heap pops again; the last one
    /// pushed is taken first.
    fn push_taken(&mut self, indices: impl IntoIterator<Item = usize>) {
        self.stack.extend(indices);
    }

    /// The next point to transfer, and whether it came from the taken stack.
    fn next(&mut self) -> Option<(usize, bool)> {
        if let Some(index) = self.stack.pop() {
            return Some((index, true));
        }
        while let Some(Reverse((_, index))) = self.heap.pop() {
            if self.queued[index] {
                return Some((index, false));
            }
            #[cfg(feature = "test-support")]
            record_fixpoint_test_metrics(|metrics| metrics.stale_heap_entries += 1);
        }
        None
    }

    /// Take a point for transfer: it is no longer pending, and its dirty
    /// seeds, sorted and deduplicated, are returned.
    fn take(&mut self, index: usize) -> Vec<u32> {
        self.queued[index] = false;
        let mut seeds = std::mem::take(&mut self.dirty[index]);
        seeds.sort_unstable();
        seeds.dedup();
        seeds
    }
}

/// Join one fact into a map. A fact already present keeps its derivation
/// unless the incoming fact is uncertain and the present one is not, so the
/// derivation of an uncertain fact is always an uncertain path. The crossed
/// calls of both are joined. `witness` is called only when the derivation
/// changes.
fn join<K: Ord>(
    facts: &mut BTreeMap<K, Fact>,
    key: K,
    uncertain: bool,
    crossed: &Crossed,
    witness: impl FnOnce() -> Witness,
) -> bool {
    match facts.entry(key) {
        std::collections::btree_map::Entry::Vacant(entry) => {
            entry.insert(Fact {
                uncertain,
                crossed: crossed.clone(),
                witness: witness(),
            });
            true
        }
        std::collections::btree_map::Entry::Occupied(mut entry) => {
            let fact = entry.get_mut();
            let mut changed = false;
            if let Some(joined) = fact.crossed.join(crossed) {
                fact.crossed = joined;
                changed = true;
            }
            if uncertain && !fact.uncertain {
                fact.uncertain = true;
                fact.witness = witness();
                changed = true;
            }
            changed
        }
    }
}

fn carrier_range(carrier: u32) -> std::ops::Range<(u32, u32)> {
    (carrier, 0)..(carrier + 1, 0)
}

fn remove_carrier(facts: &mut Facts, carrier: u32) {
    let keys = facts
        .range(carrier_range(carrier))
        .map(|(&key, _)| key)
        .collect::<Vec<_>>();
    for key in keys {
        facts.remove(&key);
    }
}

impl<F: ObservationFilter> Fixpoint<'_, '_, F> {
    fn permits(
        &mut self,
        point: ProgramPointId,
        phase: ObservationPhase,
        carrier: u32,
    ) -> Result<bool, F::Error> {
        self.filter.permits(
            point,
            phase,
            &self.carriers.endpoints[carrier as usize],
            self.request,
        )
    }

    /// The witness of a fact that `base` derived and that a relation at
    /// `point` with event `event` carried one step further.
    fn extend(&self, base: &Witness, point: ProgramPointId, step: RelationStep) -> Witness {
        if !self.witnesses {
            return None;
        }
        let mut steps = base
            .as_deref()
            .map_or_else(Vec::new, <[WitnessStep]>::to_vec);
        steps.push(WitnessStep {
            point,
            event: step.event_index,
            source: observation_value(&self.carriers.endpoints[step.source as usize]),
            target: observation_value(&self.carriers.endpoints[step.target as usize]),
            phase: ObservationPhase::AfterEffects,
        });
        Some(Arc::from(steps))
    }

    /// The witness of a fact that a seed at `point` introduced.
    fn seed_witness(
        &self,
        point: ProgramPointId,
        carrier: u32,
        phase: ObservationPhase,
    ) -> Witness {
        self.witnesses.then(|| {
            Arc::from(vec![WitnessStep {
                point,
                event: SEED_EVENT,
                source: None,
                target: observation_value(&self.carriers.endpoints[carrier as usize]),
                phase,
            }])
        })
    }

    fn record(&mut self, seed: u32, target: ExtraTarget, fact: Fact) {
        let uncertain = fact.uncertain;
        join(
            &mut self.flows,
            (seed, target),
            uncertain,
            &fact.crossed,
            || fact.witness,
        );
    }

    /// Record every fact on `carrier` as reaching `target`.
    fn observe(
        &mut self,
        live: &mut Facts,
        point: ProgramPointId,
        phase: ObservationPhase,
        carrier: u32,
        target: ExtraTarget,
    ) -> Result<(), F::Error> {
        if live.range(carrier_range(carrier)).next().is_none() {
            return Ok(());
        }
        if !self.permits(point, phase, carrier)? {
            remove_carrier(live, carrier);
            return Ok(());
        }
        let observed = live
            .range(carrier_range(carrier))
            .map(|(&(_, seed), fact)| (seed, fact.clone()))
            .collect::<Vec<_>>();
        for (seed, fact) in observed {
            self.record(seed, target, fact);
        }
        Ok(())
    }

    /// Record facts that reach an output port at an exit point. Return ports
    /// are outputs at both exits; a heap location is an output at the normal
    /// exit only.
    fn observe_exit(
        &mut self,
        live: &mut Facts,
        point: ProgramPointId,
        normal_exit: bool,
    ) -> Result<(), F::Error> {
        let mut current = None;
        let mut output = None;
        let observed = live
            .iter()
            .map(|(&(carrier, seed), fact)| (carrier, seed, fact.clone()))
            .collect::<Vec<_>>();
        for (carrier, seed, fact) in observed {
            if current != Some(carrier) {
                current = Some(carrier);
                output = self.exit_output(carrier, normal_exit);
                if output.is_some()
                    && !self.permits(point, ObservationPhase::BeforeEffects, carrier)?
                {
                    remove_carrier(live, carrier);
                    output = None;
                }
            }
            if let Some(to) = output {
                self.record(seed, ExtraTarget::Port(to), fact);
            }
        }
        Ok(())
    }

    fn exit_output(&mut self, carrier: u32, normal_exit: bool) -> Option<PortId> {
        if self.observation_only.contains(&carrier) {
            return None;
        }
        let port = port_of_endpoint(&self.carriers.endpoints[carrier as usize])?;
        let is_output = match port {
            PartialFlowPort::NormalReturn
            | PartialFlowPort::IndexedNormalReturn { .. }
            | PartialFlowPort::ExceptionalReturn => true,
            PartialFlowPort::Heap { ref root, .. } => {
                normal_exit
                    && matches!(
                        root.as_ref(),
                        PartialFlowPort::NormalReturn
                            | PartialFlowPort::IndexedNormalReturn { .. }
                            | PartialFlowPort::Receiver
                            | PartialFlowPort::Parameter { .. }
                            | PartialFlowPort::Capture { .. }
                    )
            }
            _ => false,
        };
        is_output.then(|| self.ports.intern(port))
    }

    fn apply_relation(
        &mut self,
        live: &mut Facts,
        point: ProgramPointId,
        step: RelationStep,
    ) -> Result<(), F::Error> {
        let implicit_targets = self
            .implicit_targets
            .get(&step.target)
            .cloned()
            .unwrap_or_default();
        let targets = std::iter::once(step.target).chain(implicit_targets.iter().copied());
        if step.kill_target {
            for target in targets.clone() {
                remove_carrier(live, target);
            }
        }
        if live.range(carrier_range(step.source)).next().is_some()
            && !self.permits(point, ObservationPhase::BeforeEffects, step.source)?
        {
            remove_carrier(live, step.source);
        }
        let generated = live
            .range(carrier_range(step.source))
            .map(|(&(_, seed), fact)| (seed, fact.clone()))
            .collect::<Vec<_>>();
        if step.invalidate_source {
            remove_carrier(live, step.source);
            for target in self
                .implicit_targets
                .get(&step.source)
                .into_iter()
                .flatten()
            {
                remove_carrier(live, *target);
            }
        }
        if !generated.is_empty()
            && !self.permits(point, ObservationPhase::AfterEffects, step.target)?
        {
            return Ok(());
        }
        for (seed, fact) in generated {
            for target in targets.clone() {
                join(
                    live,
                    (target, seed),
                    fact.uncertain || step.uncertain,
                    &fact.crossed,
                    || self.extend(&fact.witness, point, step),
                );
            }
        }
        Ok(())
    }

    /// Apply one point: its events in order, each event's relations in relation
    /// order, then the continuation seeds. Prepared call inputs are observed
    /// after those seeds; extra observations use the phase they name.
    fn transfer(
        &mut self,
        point: ProgramPointId,
        mut live: Facts,
        seeds: &[u32],
    ) -> Result<Facts, F::Error> {
        let semantics = self.semantics;
        let index = point.index();
        for (seed, carrier, uncertain) in self.before_seeds[index].clone() {
            if seeds.binary_search(&seed).is_err() {
                continue;
            }
            if self.permits(point, ObservationPhase::BeforeEffects, carrier)? {
                let witness = self.seed_witness(point, carrier, ObservationPhase::BeforeEffects);
                join(&mut live, (carrier, seed), uncertain, &self.start, || {
                    witness
                });
            }
        }
        for (observation, carrier) in self.before_observations[index].clone() {
            self.observe(
                &mut live,
                point,
                ObservationPhase::BeforeEffects,
                carrier,
                ExtraTarget::Observation(observation),
            )?;
        }
        let mut cursor = 0;
        for (event_index, event) in semantics.points()[index].events.iter().enumerate() {
            let event_index = u32::try_from(event_index).expect("an event index fits u32");
            if event.effect == SemanticEffect::MemoryInterference {
                for (&(carrier, _), fact) in live.iter_mut() {
                    if let ValueFlowEndpoint::Location(location) =
                        &self.carriers.endpoints[carrier as usize]
                        && self.interference_ownership.may_modify(location)
                    {
                        fact.uncertain = true;
                    }
                }
            }
            if let SemanticEffect::CaptureBind { capture } = &event.effect {
                // The captured source is the source of this event's capture
                // relation, observed before the relation applies.
                let port = self.capture_outs[capture];
                let sources = self.steps[index][cursor..]
                    .iter()
                    .take_while(|step| step.event_index == event_index)
                    .filter(|step| step.captures)
                    .map(|step| step.source)
                    .collect::<Vec<_>>();
                for source in sources {
                    self.observe(
                        &mut live,
                        point,
                        ObservationPhase::BeforeEffects,
                        source,
                        ExtraTarget::Port(port),
                    )?;
                }
            }
            // A call is a boundary that keeps every fact live, including facts
            // on its result and thrown carriers, as the solver's boundary edge
            // does. Rust's vec! and dbg! lowerings write element flows into the
            // call's result before its Invoke, and removing them here erased
            // those flows. The continuation seeds the result after the call.
            while cursor < self.steps[index].len()
                && self.steps[index][cursor].event_index == event_index
            {
                self.apply_relation(&mut live, point, self.steps[index][cursor])?;
                cursor += 1;
            }
        }
        assert_eq!(
            cursor,
            self.steps[index].len(),
            "every relation at a point names one of its events"
        );
        if point == semantics.normal_exit_point() {
            self.observe_exit(&mut live, point, true)?;
        } else if point == semantics.exceptional_exit_point() {
            self.observe_exit(&mut live, point, false)?;
        }
        for (seed, carrier, uncertain) in self.continuation_seeds[index].clone() {
            if seeds.binary_search(&seed).is_err() {
                continue;
            }
            if !self.permits(point, ObservationPhase::AfterEffects, carrier)? {
                continue;
            }
            join(&mut live, (carrier, seed), uncertain, &self.start, || {
                self.seed_witness(point, carrier, ObservationPhase::AfterEffects)
            });
        }
        // Invoke itself preserves facts; call-port composition handles the
        // call edge. Observe prepared inputs after all point-local relations
        // and seeds, at the same boundary as ValueFlowProblem::call_transfer.
        for call in semantics.points()[index]
            .events
            .iter()
            .filter_map(|event| match event.effect {
                SemanticEffect::Invoke { call_site } => Some(
                    semantics
                        .call_site(call_site)
                        .expect("a validated Invoke names a call of its procedure"),
                ),
                _ => None,
            })
        {
            let observation = call.input_observation();
            for (port, carrier) in self.calls[&call.id].observed.clone() {
                self.observe(
                    &mut live,
                    observation.point(),
                    observation.phase(),
                    carrier,
                    ExtraTarget::Port(port),
                )?;
            }
        }
        for (observation, carrier) in self.after_observations[index].clone() {
            self.observe(
                &mut live,
                point,
                ObservationPhase::AfterEffects,
                carrier,
                ExtraTarget::Observation(observation),
            )?;
        }
        Ok(live)
    }

    /// Push the point's output along each feasible successor edge, minus the
    /// guard kills of that edge, and re-queue every successor whose entry
    /// state grew. Refuse before a fact visit would exceed a traversal ledger.
    fn propagate<const RETIRE_LOCAL_CARRIERS: bool>(
        &mut self,
        point: ProgramPointId,
        mut out: Facts,
    ) -> Result<(), BudgetRefusal> {
        let semantics = self.semantics;
        let call = invoked_call(semantics, point);
        let successors = semantics
            .successor_edges(point)
            .filter(|(edge, _)| !self.feasibility.excludes_edge(*edge))
            .map(|(_, edge)| {
                // The call's scaffolding edges are the ones the ICFG engine
                // replaces by its continuation edges; any other edge of the
                // call's point stays an ordinary local edge there.
                let crossed = call.filter(|call| is_call_scaffolding(edge, call));
                let uncertain =
                    !crate::analyzer::semantic::statement_entries::control_edge_proves_route(
                        semantics,
                        edge.evidence,
                    );
                (
                    edge.target_point,
                    edge.kind,
                    crossed.map(|call| call.id),
                    uncertain,
                )
            })
            .collect::<Vec<_>>();
        let lifetime = RETIRE_LOCAL_CARRIERS.then(|| {
            self.local_carrier_lifetime
                .as_ref()
                .expect("producer plan has lifetimes")
        });
        if let Some(lifetime) = lifetime
            && let Some(first_rank) = successors
                .iter()
                .filter(|(target, ..)| !self.feasibility.is_dead(*target))
                .map(|(target, ..)| lifetime.point_ranks[target.index()])
                .min()
        {
            // Charge a fact that is dead on every outgoing edge once. Do
            // not scan it again at every arm of a wide branch.
            for _ in out.extract_if(.., |&(carrier, _), _| {
                lifetime.is_dead_before(carrier, first_rank)
            }) {
                self.request.try_charge_execution_traversal(1)?;
                self.traversal.try_charge_traversal(1)?;
            }
        }
        let mut changed_taken = Vec::new();
        for (target, kind, crossed_call, edge_uncertain) in successors {
            if self.feasibility.is_dead(target) {
                continue;
            }
            let edge_lifetime =
                lifetime.map(|lifetime| (lifetime, lifetime.point_ranks[target.index()]));
            let killed = self.edge_kills.get(&(point, target, kind));
            let mut changed = false;
            #[cfg(feature = "test-support")]
            let was_empty = self.in_states[target.index()].is_empty();
            // Filtering the borrowed map matches removing killed carriers
            // from an edge-local clone while preserving its BTree order.
            // Keep replaying every edge visit: widening can discard an
            // incoming class at the cap, so a later visit must join it again.
            for (&key, fact) in &out {
                self.request.try_charge_execution_traversal(1)?;
                self.traversal.try_charge_traversal(1)?;
                // A fact that is dead on this edge alone still took a
                // comparison. The common retirement pass handled the rest.
                if edge_lifetime
                    .is_some_and(|(lifetime, rank)| lifetime.is_dead_before(key.0, rank))
                    || killed.is_some_and(|carriers| carriers.contains(&key.0))
                {
                    continue;
                }
                // Every fact on the call's continuation edges crossed the
                // call. Those edges carry dispatch quality, so each live fact
                // takes it whether or not it enters the callee.
                let incoming_crossed = crossed_call.map(|call| fact.crossed.cross(call.index()));
                let crossed = incoming_crossed.as_ref().unwrap_or(&fact.crossed);
                if join(
                    &mut self.in_states[target.index()],
                    key,
                    fact.uncertain || edge_uncertain,
                    crossed,
                    || fact.witness.clone(),
                ) {
                    changed = true;
                    self.worklist.mark_dirty(target.index(), [key.1]);
                }
            }
            #[cfg(feature = "test-support")]
            if was_empty
                && !self.in_states[target.index()].is_empty()
                && !self.retain_entry[target.index()]
            {
                record_fixpoint_test_metrics(|metrics| {
                    metrics.pending_taken_maps += 1;
                    metrics.peak_pending_taken_maps = metrics
                        .peak_pending_taken_maps
                        .max(metrics.pending_taken_maps);
                });
            }
            if changed {
                if self.retain_entry[target.index()] {
                    self.worklist.schedule(target.index());
                } else {
                    // A taken point has one predecessor, but several edges
                    // from it can contribute facts with different edge kills.
                    changed_taken.push(target.index());
                }
            }
        }
        changed_taken.sort_unstable();
        changed_taken.dedup();
        // Dense point IDs break size ties; neither hashes nor addresses choose order.
        changed_taken
            .sort_unstable_by_key(|&index| Reverse((self.taken_subtree_sizes[index], index)));
        self.worklist.push_taken(changed_taken);
        Ok(())
    }
}

/// The call invoked at `point`, if its events invoke one, as the ICFG engine
/// finds it (`invoked_call_at`).
fn invoked_call(
    semantics: &ProcedureSemantics,
    point: ProgramPointId,
) -> Option<&SemanticCallSite> {
    let call = semantics.points()[point.index()]
        .events
        .iter()
        .find_map(|event| match event.effect {
            SemanticEffect::Invoke { call_site } => Some(call_site),
            _ => None,
        })?;
    Some(
        semantics
            .call_site(call)
            .expect("an Invoke event names a call of its procedure"),
    )
}

/// The port of each builtin seed key, and the first key that holds each port.
#[derive(Default)]
struct BuiltinSeeds {
    ports: Vec<PortId>,
    first: HashMap<PortId, u32>,
}

impl BuiltinSeeds {
    /// A new seed key for `port`, even when an earlier key holds it.
    fn push(&mut self, port: PortId) -> u32 {
        let key = u32::try_from(self.ports.len()).expect("a seed count fits u32");
        self.ports.push(port);
        self.first.entry(port).or_insert(key);
        key
    }

    /// The first seed key of `port`, adding one when no seed holds it yet.
    /// Several relations or calls can name one port; a flow row is keyed by
    /// its (from, to) ports, so they must share one seed key to keep that row
    /// unique.
    fn shared(&mut self, port: PortId) -> u32 {
        match self.first.get(&port) {
            Some(&key) => key,
            None => self.push(port),
        }
    }
}

/// Query-local projection contract. Published parse-time partial flows use
/// LegacyAutomatic exclusively; PolicyProvedOnly is never a stored product.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GuardProjectionMode {
    #[default]
    LegacyAutomatic,
    PolicyProvedOnly,
}

/// Query-local call handling for one procedure. Ordinary sites suppress
/// call-owned ports and kills. The caller owns and budgets the set for the
/// whole head/interior replay.
#[derive(Clone, Copy, Default)]
pub struct CallProjectionMasks<'a> {
    pub ordinary: Option<&'a HashSet<CallSiteId>>,
}

impl CallProjectionMasks<'_> {
    fn is_ordinary(self, call: CallSiteId) -> bool {
        self.ordinary.is_some_and(|calls| calls.contains(&call))
    }
}

/// Partial flows of one procedure, from its relation snapshot and its IR.
///
/// The snapshot must belong to `procedure`. The result is computed without
/// any call resolution: every call is a boundary.
pub fn compute_partial_flows(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    request: &mut SemanticRequest<'_>,
) -> ProcedurePartialFlows {
    compute_partial_flows_with(procedure, snapshot, &[], &[], false, request).partial
}

/// The partial flows of one procedure, extended by extra seeds and extra
/// observations. The procedure's own input and call-result seeds
/// are always present. `partial` contains their boundary flows when the solve
/// completes. `flows` holds the facts of the extra seeds, with the derivation of each
/// when `record_witnesses` is set.
pub fn compute_partial_flows_with(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    extra_seeds: &[ExtraSeed],
    observations: &[ExtraObservation],
    record_witnesses: bool,
    request: &mut SemanticRequest<'_>,
) -> ExtendedPartialFlows {
    match compute_partial_flows_filtered(
        procedure,
        snapshot,
        extra_seeds,
        observations,
        record_witnesses,
        &[],
        &mut PassThrough,
        request,
    ) {
        Ok(flows) => flows,
        Err(never) => match never {},
    }
}

/// Extend a query with ephemeral exact descendant heap reads.
pub fn compute_partial_flows_with_implicit_reads(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    extra_seeds: &[ExtraSeed],
    observations: &[ExtraObservation],
    record_witnesses: bool,
    implicit_reads: &[ImplicitHeapRead],
    request: &mut SemanticRequest<'_>,
) -> ExtendedPartialFlows {
    match compute_partial_flows_filtered(
        procedure,
        snapshot,
        extra_seeds,
        observations,
        record_witnesses,
        implicit_reads,
        &mut PassThrough,
        request,
    ) {
        Ok(flows) => flows,
        Err(never) => match never {},
    }
}

/// Query-local implicit-read solve; its call-mask-specific result is never stored.
#[allow(clippy::too_many_arguments)]
pub fn compute_partial_flows_with_implicit_reads_and_call_masks(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    extra_seeds: &[ExtraSeed],
    observations: &[ExtraObservation],
    record_witnesses: bool,
    implicit_reads: &[ImplicitHeapRead],
    call_masks: CallProjectionMasks<'_>,
    request: &mut SemanticRequest<'_>,
) -> ExtendedPartialFlows {
    match compute_partial_flows_in_mode_with_call_masks(
        procedure,
        snapshot,
        extra_seeds,
        observations,
        record_witnesses,
        implicit_reads,
        &[],
        GuardProjectionMode::LegacyAutomatic,
        call_masks,
        &mut PassThrough,
        request,
    ) {
        Ok(flows) => flows,
        Err(never) => match never {},
    }
}

/// Run the same worklist with a query-local observation filter. No filtered
/// result is published as a policy-independent stored summary. Each invocation
/// has a fresh per-procedure traversal allowance and records fact visits in the
/// caller's request. A refusal returns an ExceededBudget head and no flows.
#[allow(clippy::too_many_arguments)]
pub fn compute_partial_flows_filtered<F: ObservationFilter>(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    extra_seeds: &[ExtraSeed],
    observations: &[ExtraObservation],
    record_witnesses: bool,
    implicit_reads: &[ImplicitHeapRead],
    filter: &mut F,
    request: &mut SemanticRequest<'_>,
) -> Result<ExtendedPartialFlows, F::Error> {
    compute_partial_flows_filtered_impl::<F, false, false>(
        procedure,
        snapshot,
        extra_seeds,
        observations,
        record_witnesses,
        implicit_reads,
        &[],
        GuardProjectionMode::LegacyAutomatic,
        CallProjectionMasks::default(),
        filter,
        request,
    )
    .map(|solved| solved.result)
}

/// Reproject one procedure with policy-proved CFG edge kills. The extra kills
/// live only for this invocation; stored partial-flow rows remain policy-free.
#[allow(clippy::too_many_arguments)]
pub fn compute_partial_flows_with_edge_kills<F: ObservationFilter>(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    extra_seeds: &[ExtraSeed],
    observations: &[ExtraObservation],
    record_witnesses: bool,
    implicit_reads: &[ImplicitHeapRead],
    extra_edge_kills: &[GuardEdgeKill],
    filter: &mut F,
    request: &mut SemanticRequest<'_>,
) -> Result<ExtendedPartialFlows, F::Error> {
    compute_partial_flows_filtered_impl::<F, false, false>(
        procedure,
        snapshot,
        extra_seeds,
        observations,
        record_witnesses,
        implicit_reads,
        extra_edge_kills,
        GuardProjectionMode::LegacyAutomatic,
        CallProjectionMasks::default(),
        filter,
        request,
    )
    .map(|solved| solved.result)
}

/// The existing projection with an explicit query-local guard contract.
/// Unlike parse-time wrappers, this entry point may omit legacy automatic
/// kills. Its output must stay in mode-keyed query-local memos.
#[allow(clippy::too_many_arguments)]
pub fn compute_partial_flows_in_mode<F: ObservationFilter>(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    extra_seeds: &[ExtraSeed],
    observations: &[ExtraObservation],
    record_witnesses: bool,
    implicit_reads: &[ImplicitHeapRead],
    extra_edge_kills: &[GuardEdgeKill],
    guard_mode: GuardProjectionMode,
    filter: &mut F,
    request: &mut SemanticRequest<'_>,
) -> Result<ExtendedPartialFlows, F::Error> {
    compute_partial_flows_filtered_impl::<F, false, false>(
        procedure,
        snapshot,
        extra_seeds,
        observations,
        record_witnesses,
        implicit_reads,
        extra_edge_kills,
        guard_mode,
        CallProjectionMasks::default(),
        filter,
        request,
    )
    .map(|solved| solved.result)
}

/// Query-local version of the mode-aware solve. Never persist its output.
#[allow(clippy::too_many_arguments)]
pub fn compute_partial_flows_in_mode_with_call_masks<F: ObservationFilter>(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    extra_seeds: &[ExtraSeed],
    observations: &[ExtraObservation],
    record_witnesses: bool,
    implicit_reads: &[ImplicitHeapRead],
    extra_edge_kills: &[GuardEdgeKill],
    guard_mode: GuardProjectionMode,
    call_masks: CallProjectionMasks<'_>,
    filter: &mut F,
    request: &mut SemanticRequest<'_>,
) -> Result<ExtendedPartialFlows, F::Error> {
    compute_partial_flows_filtered_impl::<F, false, false>(
        procedure,
        snapshot,
        extra_seeds,
        observations,
        record_witnesses,
        implicit_reads,
        extra_edge_kills,
        guard_mode,
        call_masks,
        filter,
        request,
    )
    .map(|solved| solved.result)
}

#[allow(clippy::too_many_arguments)]
fn compute_partial_flows_filtered_impl<
    F: ObservationFilter,
    const RETAIN_ALL: bool,
    const RETIRE_LOCAL_CARRIERS: bool,
>(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    extra_seeds: &[ExtraSeed],
    observations: &[ExtraObservation],
    record_witnesses: bool,
    implicit_reads: &[ImplicitHeapRead],
    extra_edge_kills: &[GuardEdgeKill],
    guard_mode: GuardProjectionMode,
    call_masks: CallProjectionMasks<'_>,
    filter: &mut F,
    request: &mut SemanticRequest<'_>,
) -> Result<SolvedPartialFlows, F::Error> {
    assert!(
        snapshot.procedure() == procedure,
        "a value-flow snapshot is computed for the procedure it describes"
    );
    let semantics = procedure.semantics();
    // A use-site field spelling is a canonical member only when its field
    // identity gap has been discharged. Otherwise even different anchors
    // cannot certify that two member paths are disjoint.
    let caller_field_identity_open = semantics.logical_gaps().any(|gap| {
        gap.base.capability == crate::analyzer::semantic::SemanticCapability::FieldMemory
            && !snapshot.gap_is_discharged(gap.key())
    });
    let point_count = semantics.points().len();
    #[cfg(any(test, feature = "test-support"))]
    let fixed_limit = FIXPOINT_LIMIT_FOR_TEST.with(|limit| limit.get());
    #[cfg(not(any(test, feature = "test-support")))]
    let fixed_limit = MAX_PARTIAL_FLOW_FACT_VISITS;
    let traversal = SemanticExecutionBudget::for_fixpoint(fixed_limit);
    // Refuse before the uninterruptible CFG ordering and relation indexing.
    let ownership_work = if semantics.points().iter().any(|point| {
        point
            .events
            .iter()
            .any(|event| event.effect == SemanticEffect::MemoryInterference)
    }) {
        crate::analyzer::semantic::SemanticWork {
            values: semantics.values().len(),
            events: semantics
                .points()
                .iter()
                .map(|point| point.events.len())
                .sum(),
            nested_entries: semantics.values().len().saturating_mul(10),
            ..Default::default()
        }
    } else {
        Default::default()
    };
    let ownership_admitted = request.budget.admit(ownership_work).is_ok();
    let preflight = point_count
        .saturating_add(semantics.control_edges().len())
        .saturating_add(ownership_work.values)
        .saturating_add(ownership_work.events);
    if !ownership_admitted
        || request.cancellation.is_cancelled()
        || !request.charge_execution_traversal(preflight)
    {
        return Ok(SolvedPartialFlows::stopped_by_query_budget());
    }
    if !traversal.charge_traversal(preflight) {
        return Ok(SolvedPartialFlows::stopped_by_fixed_limit());
    }
    let feasibility = ProcedureFeasibility::new(semantics);
    if request.cancellation.is_cancelled() {
        return Ok(SolvedPartialFlows::stopped_by_query_budget());
    }
    // Discovery precedes the fixpoint, but shares its traversal allowance.
    // Index the member reads of a local object by the object's unique binding
    // origin, in snapshot order: a call that receives that object can change
    // what a later read observes.
    let binding_origins = BindingOriginIndex::new(procedure);
    let mut origin_reads: HashMap<ValueId, Vec<(ProgramPointId, usize)>> = HashMap::new();
    for (relation_index, relation) in snapshot.relations().iter().enumerate() {
        if request.cancellation.is_cancelled() || !request.charge_execution_traversal(1) {
            return Ok(SolvedPartialFlows::stopped_by_query_budget());
        }
        if !traversal.charge_traversal(1) {
            return Ok(SolvedPartialFlows::stopped_by_fixed_limit());
        }
        let ValueFlowEndpoint::Location(_) = &relation.source else {
            continue;
        };
        let Some(SemanticEffect::MemoryLoad {
            location: memory, ..
        }) = semantics
            .point(relation.point.id())
            .and_then(|row| row.events.get(relation.event_index as usize))
            .map(|event| &event.effect)
        else {
            continue;
        };
        let Some(memory) = semantics.memory_location(*memory) else {
            continue;
        };
        let base = match memory.kind {
            MemoryLocationKind::Field { base, .. }
            | MemoryLocationKind::Property { base, .. }
            | MemoryLocationKind::Index { base, .. } => base,
            _ => continue,
        };
        if let Some(origin) = binding_origins.unique_binding_origin(base) {
            origin_reads
                .entry(origin)
                .or_default()
                .push((relation.point.id(), relation_index));
        }
    }
    let mut cfg_budget = CfgAlgorithmBudget::default();
    let cancellation = CancellationToken::new();
    let reverse_postorder = depth_first_order(
        semantics,
        &mut CfgAlgorithmRequest::new(&mut cfg_budget, &cancellation),
    )
    .expect("validated procedure semantics has an unlimited, uncancelled DFS order")
    .reverse_postorder;
    let mut point_ranks = vec![usize::MAX; point_count];
    for (rank, point) in reverse_postorder.iter().enumerate() {
        point_ranks[point.index()] = rank;
    }
    assert!(
        point_ranks.iter().all(|rank| *rank != usize::MAX),
        "DFS reverse postorder includes every procedure point, including isolated points"
    );
    let mut carriers = Carriers::default();
    let mut ports = PortTable::default();
    // Publish return-backed member content even when no built-in seed reaches
    // it. The caller can then demand the boundary path; return roots are not
    // input seeds.
    for relation in snapshot.relations() {
        if let ValueFlowEndpoint::Location(location) = &relation.target
            && let AccessPathRoot::ProcedurePort(root) = location.path().root()
            && matches!(
                root.kind(),
                ProcedurePortKind::NormalReturn | ProcedurePortKind::IndexedNormalReturn { .. }
            )
            && !location.path().selectors().is_empty()
            && let Some(port) = port_of_endpoint(&relation.target)
        {
            ports.intern(port);
        }
    }

    let member_reads = snapshot
        .member_receivers()
        .iter()
        .flat_map(|receiver| receiver.transfers())
        .filter(|transfer| transfer.before_call)
        .map(|transfer| {
            (
                transfer.point.id(),
                transfer.event_index,
                transfer.source,
                transfer.target,
            )
        })
        .collect::<HashSet<_>>();
    let mut steps = vec![Vec::new(); point_count];
    for relation in snapshot.relations() {
        let source = carriers.intern(&relation.source);
        let target = carriers.intern(&relation.target);
        steps[relation.point.id().index()].push(RelationStep {
            event_index: relation.event_index,
            kind: relation.kind,
            source,
            target,
            strong_update: relation.strong_update,
            direct_cell_overwrite: relation.direct_cell_overwrite,
            kill_target: kills_target(
                relation.kind,
                relation.source != relation.target,
                relation.strong_update,
                relation.direct_cell_overwrite,
            ),
            supplement: is_same_event_supplement(relation.kind),
            invalidate_source: invalidates_source(relation.transfer),
            uncertain: !relation.is_proven_complete(),
            captures: relation.kind == ValueFlowRelationKind::Capture,
            before_call: relation.kind == ValueFlowRelationKind::LanguageDefined
                && !member_reads.is_empty()
                && member_reads.contains(&(
                    relation.point.id(),
                    relation.event_index,
                    relation.source.clone(),
                    relation.target.clone(),
                )),
        });
    }
    for point_steps in &mut steps {
        point_steps.sort_by_key(|step| (step.event_index, step.supplement, !step.before_call));
        // The relations of one event that write one target are alternatives of
        // one transfer: the group kills once or not at all.
        for event in point_steps.chunk_by_mut(|left, right| left.event_index == right.event_index) {
            debug_assert!(
                event.is_sorted_by_key(|step| step.supplement),
                "an event's supplements follow its alternatives"
            );
            let event_targets = event
                .iter()
                .map(|step| {
                    same_event_rule(
                        step.kind,
                        step.source,
                        step.target,
                        step.strong_update,
                        step.direct_cell_overwrite,
                    )
                })
                .collect::<Vec<_>>();
            for (step, joins) in event
                .iter_mut()
                .zip(joins_same_event_alternatives(&event_targets))
            {
                step.kill_target &= !joins;
            }
        }
    }

    // Seeds live before a point's events: `(point, seed, carrier, uncertain)`.
    let mut before_seeds = Vec::new();
    let mut builtin_seeds = BuiltinSeeds::default();
    let mut continuation_seeds = vec![Vec::new(); point_count];
    let entry = semantics.entry_point();
    for value in semantics.values() {
        if !matches!(
            value.kind,
            SemanticValueKind::Receiver { .. } | SemanticValueKind::Parameter { .. }
        ) {
            continue;
        }
        let handle = procedure
            .value_handle(value.id)
            .expect("a live semantic value has a handle");
        let endpoint = ValueFlowEndpoint::for_value(handle);
        let port = port_of_endpoint(&endpoint).expect("an input value is a procedure port");
        let seed = builtin_seeds.push(ports.intern(port));
        before_seeds.push((entry, seed, carriers.intern(&endpoint), false));
    }
    for location in semantics.memory_locations() {
        if !matches!(location.kind, MemoryLocationKind::Capture { .. }) {
            continue;
        }
        let port = ProcedurePortHandle::new(
            procedure.clone(),
            ProcedurePortKind::Capture { slot: location.id },
        )
        .expect("a capture memory location is a capture port");
        let endpoint = ValueFlowEndpoint::Port(port);
        let seed = builtin_seeds.push(ports.intern(PartialFlowPort::Capture { slot: location.id }));
        before_seeds.push((entry, seed, carriers.intern(&endpoint), false));
    }

    // A relation that reads or copies out of a heap location rooted at a
    // receiver or parameter starts a fact on that location at entry: the value
    // the caller left in the field. Its port is the heap port of the location,
    // which is also the port a store into the location reaches.
    let mut heap_carriers = HashSet::new();
    for relation in snapshot.relations() {
        if !matches!(relation.source, ValueFlowEndpoint::Location(_)) {
            continue;
        }
        let Some(port) = port_of_endpoint(&relation.source) else {
            continue;
        };
        let PartialFlowPort::Heap { root, .. } = &port else {
            continue;
        };
        if !matches!(
            **root,
            PartialFlowPort::Receiver | PartialFlowPort::Parameter { .. }
        ) {
            continue;
        }
        let carrier = carriers.intern(&relation.source);
        if heap_carriers.insert(carrier) {
            let seed = builtin_seeds.shared(ports.intern(port));
            before_seeds.push((entry, seed, carrier, false));
        }
    }

    let mut calls = HashMap::new();
    let mut call_slot_kills = Vec::new();
    let storage_index = CallStorageRelationIndex::new(snapshot);
    // Heap reads rooted at each formal, in snapshot order. A call actual bound
    // to that formal seeds them at the call's continuation.
    let mut formal_heap_reads: HashMap<PartialFlowPort, Vec<_>> = HashMap::new();
    for relation in snapshot.relations() {
        if let Some(PartialFlowPort::Heap {
            root,
            selectors,
            tail,
        }) = port_of_endpoint(&relation.source)
        {
            formal_heap_reads
                .entry(*root)
                .or_default()
                .push((&relation.source, selectors, tail));
        }
    }
    let mut post_call_storage_unknown = false;
    let mut reusable = true;
    let mut callee_budget_or_cancelled = false;
    // An open snapshot has open gaps, which the head reports in `open`; only a
    // truncated snapshot is missing relations.
    // A call continuation the IR does not resolve leaves the procedure open.
    let mut continuation_open = false;
    // Both lists are in validated call-ID order. Merge them while visiting the
    // ordinary call plans, without scanning or searching the sparse rows for
    // each ordinary call.
    let mut certified_calls = semantics.certified_calls().iter();
    let mut next_certified_call = certified_calls.next();
    let direct_awaits = DirectAwaits::of(procedure);
    for call in semantics.call_sites() {
        let certificate = if next_certified_call.is_some_and(|row| row.call() == call.id) {
            let current = next_certified_call;
            next_certified_call = certified_calls.next();
            current
        } else {
            None
        };
        let continuation_feasible = |continuation, kind| match continuation {
            ControlContinuation::Target(point) => {
                !feasibility.is_dead(call.point)
                    && !feasibility.is_dead(point)
                    && feasibility.allows_continuation(semantics, call.point, point, kind, &[])
            }
            _ => !feasibility.is_dead(call.point),
        };
        let normal_seed_feasible =
            continuation_feasible(call.normal_continuation, ControlEdgeKind::Normal);
        let exceptional_seed_feasible =
            continuation_feasible(call.exceptional_continuation, ControlEdgeKind::Exceptional);
        let storage_callee = local_storage_callee(call);
        let mut plan = CallPlan::default();
        // The points reachable from the call's normal continuation, shared by
        // its arguments.
        let mut live_after_call: Option<HashSet<ProgramPointId>> = None;
        for (port, value) in call_port_values(call) {
            let handle = procedure
                .value_handle(value)
                .expect("a call's value is a live semantic value");
            let carrier = carriers.intern(&ValueFlowEndpoint::for_value(handle.clone()));
            match port {
                PartialFlowPort::CallReceiver { .. } | PartialFlowPort::CallArgument { .. } => {
                    plan.observed.push((ports.intern(port.clone()), carrier));
                    if let ControlContinuation::Target(point) = call.normal_continuation {
                        let actual = CallArgumentEndpoint::Value(handle.clone());
                        let formal = binding_origins
                            .unique_binding_origin(value)
                            .or_else(|| {
                                binding_origins
                                    .addressed_binding_origins(value)
                                    .unique_binding()
                            })
                            .and_then(|origin| procedure.value_handle(origin))
                            .and_then(|origin| {
                                port_of_endpoint(&ValueFlowEndpoint::for_value(origin))
                            });
                        let callee_formal = storage_callee
                            .and_then(|id| procedure.local_procedure_handle(id))
                            .map(|callee| {
                                let formal = match port {
                                    PartialFlowPort::CallArgument { ordinal, .. } => {
                                        PartialFlowPort::Parameter { ordinal }
                                    }
                                    PartialFlowPort::CallReceiver { .. } => {
                                        PartialFlowPort::Receiver
                                    }
                                    _ => unreachable!("the observed port names an actual argument"),
                                };
                                (callee, formal)
                            });
                        let direct_fields = callee_formal
                            .as_ref()
                            .map(|(callee, formal)| direct_formal_store_fields(callee, formal));
                        let written_ports = callee_formal.as_ref().and_then(|(callee, _)| {
                            let outcome = file_local_procedure_relations(
                                callee,
                                &OracleCallContext::empty(),
                                request,
                            );
                            let callee_stopped = matches!(
                                &outcome,
                                Ok(SemanticOutcome::ExceededBudget { .. }
                                    | SemanticOutcome::Cancelled { .. })
                            );
                            callee_budget_or_cancelled |= callee_stopped;
                            #[cfg(feature = "test-support")]
                            if callee_stopped {
                                record_fixpoint_test_metrics(|metrics| {
                                    metrics.callee_budget_stops += 1
                                });
                            }
                            reusable &= flow_projection_reusable(&outcome);
                            // This producer has no error channel. A failed projection
                            // cannot certify absence of writes, so retain the open path.
                            outcome
                                .ok()
                                .and_then(|outcome| written_heap_ports(&outcome))
                        });
                        // A member the callee provably never writes keeps its
                        // pre-call value, so it gets no post-call seed.
                        let unwritten = |selectors: &[HeapSelector], tail| {
                            callee_formal
                                .as_ref()
                                .zip(written_ports.as_ref())
                                .is_some_and(|((_, callee_port), written)| {
                                    let output = PartialFlowPort::Heap {
                                        root: Box::new(callee_port.clone()),
                                        selectors: Box::from(selectors),
                                        tail,
                                    };
                                    !caller_field_identity_open
                                        && !written
                                            .iter()
                                            .any(|port| heap_ports_overlap(&output, port))
                                })
                        };
                        let written_member = |selectors: &[HeapSelector], tail| {
                            if tail == AccessPathTail::Exact
                                && matches!(selectors, [HeapSelector::Field(field)]
                                    if !caller_field_identity_open && direct_fields.as_ref().is_some_and(|fields| fields.iter().any(|written| canonical_field_member_matches(field, written))))
                            {
                                CallWrittenMember::DirectField
                            } else {
                                CallWrittenMember::MayTraverseReferent
                            }
                        };
                        // The sharing of the actual depends only on the written
                        // member's class, never on the read that names it.
                        let mut sharing_by_member = [None; 2];
                        let mut sharing_of = |member| {
                            *sharing_by_member
                                [usize::from(member == CallWrittenMember::DirectField)]
                            .get_or_insert_with(|| {
                                argument_shares_storage_with_formal(
                                    &actual,
                                    CallPassingMode::Value,
                                    member,
                                    snapshot,
                                    &storage_index,
                                )
                            })
                        };
                        for (source, selectors, tail) in formal
                            .as_ref()
                            .and_then(|formal| formal_heap_reads.get(formal))
                            .into_iter()
                            .flatten()
                        {
                            if unwritten(selectors, *tail) {
                                continue;
                            }
                            let sharing = sharing_of(written_member(selectors, *tail));
                            if sharing == CallStorageSharing::Isolated {
                                continue;
                            }
                            let heap = PartialFlowPort::Heap {
                                root: Box::new(port.clone()),
                                selectors: selectors.clone(),
                                tail: *tail,
                            };
                            let seed = builtin_seeds.shared(ports.intern(heap));
                            if normal_seed_feasible {
                                continuation_seeds[point.index()].push((
                                    seed,
                                    carriers.intern(source),
                                    sharing == CallStorageSharing::Unknown,
                                ));
                            }
                            post_call_storage_unknown |= sharing == CallStorageSharing::Unknown;
                        }
                        // A local object's field read has a local-rooted source,
                        // so the formal-rooted transit loop above cannot seed it.
                        // Bind its exact read carrier to the call continuation.
                        let actual_origin = binding_origins.unique_binding_origin(value);
                        let addressed_origins = binding_origins.addressed_binding_origins(value);
                        let mut reads = actual_origin
                            .into_iter()
                            .chain(
                                addressed_origins
                                    .bindings()
                                    .iter()
                                    .copied()
                                    .filter(|origin| Some(*origin) != actual_origin),
                            )
                            .flat_map(|origin| {
                                origin_reads.get(&origin).into_iter().flatten().map(
                                    move |&(read_point, relation)| (read_point, relation, origin),
                                )
                            })
                            .collect::<Vec<_>>();
                        if reads.is_empty() {
                            continue;
                        }
                        if live_after_call.is_none() {
                            let mut live = HashSet::new();
                            let mut pending = vec![point];
                            while let Some(next) = pending.pop() {
                                if request.cancellation.is_cancelled()
                                    || !request.charge_execution_traversal(1)
                                {
                                    return Ok(SolvedPartialFlows::stopped_by_query_budget());
                                }
                                if !traversal.charge_traversal(1) {
                                    #[cfg(feature = "test-support")]
                                    if callee_budget_or_cancelled {
                                        record_fixpoint_test_metrics(|metrics| {
                                            metrics.fixed_limit_after_callee_stop += 1
                                        });
                                    }
                                    return Ok(
                                        if callee_budget_or_cancelled
                                            || request.cancellation.is_cancelled()
                                        {
                                            SolvedPartialFlows::stopped_by_query_budget()
                                        } else {
                                            SolvedPartialFlows::stopped_by_fixed_limit()
                                        },
                                    );
                                }
                                if live.insert(next) {
                                    for (_, edge) in semantics.successor_edges(next) {
                                        if request.cancellation.is_cancelled()
                                            || !request.charge_execution_traversal(1)
                                        {
                                            return Ok(
                                                SolvedPartialFlows::stopped_by_query_budget(),
                                            );
                                        }
                                        if !traversal.charge_traversal(1) {
                                            #[cfg(feature = "test-support")]
                                            if callee_budget_or_cancelled {
                                                record_fixpoint_test_metrics(|metrics| {
                                                    metrics.fixed_limit_after_callee_stop += 1
                                                });
                                            }
                                            return Ok(
                                                if callee_budget_or_cancelled
                                                    || request.cancellation.is_cancelled()
                                                {
                                                    SolvedPartialFlows::stopped_by_query_budget()
                                                } else {
                                                    SolvedPartialFlows::stopped_by_fixed_limit()
                                                },
                                            );
                                        }
                                        pending.push(edge.target_point);
                                    }
                                }
                            }
                            live_after_call = Some(live);
                        }
                        let live = live_after_call.as_ref().expect("computed above");
                        reads.retain(|(read_point, ..)| live.contains(read_point));
                        // Points in id order, then relations in snapshot order.
                        reads.sort_unstable();
                        for (_, relation_index, read_origin) in reads {
                            if request.cancellation.is_cancelled()
                                || !request.charge_execution_traversal(1)
                            {
                                return Ok(SolvedPartialFlows::stopped_by_query_budget());
                            }
                            if !traversal.charge_traversal(1) {
                                #[cfg(feature = "test-support")]
                                if callee_budget_or_cancelled {
                                    record_fixpoint_test_metrics(|metrics| {
                                        metrics.fixed_limit_after_callee_stop += 1
                                    });
                                }
                                return Ok(
                                    if callee_budget_or_cancelled
                                        || request.cancellation.is_cancelled()
                                    {
                                        SolvedPartialFlows::stopped_by_query_budget()
                                    } else {
                                        SolvedPartialFlows::stopped_by_fixed_limit()
                                    },
                                );
                            }
                            let relation = &snapshot.relations()[relation_index];
                            let ValueFlowEndpoint::Location(location) = &relation.source else {
                                unreachable!("an origin read has a location source")
                            };
                            let origin_uncertain = Some(read_origin) != actual_origin
                                && (!addressed_origins.is_complete()
                                    || addressed_origins.bindings().len() != 1);
                            let selectors = heap_selectors(location.path().selectors());
                            if selectors.is_empty() {
                                continue;
                            }
                            let tail = location.path().tail();
                            if unwritten(&selectors, tail) {
                                continue;
                            }
                            let sharing = sharing_of(written_member(&selectors, tail));
                            if sharing == CallStorageSharing::Isolated {
                                continue;
                            }
                            let heap = PartialFlowPort::Heap {
                                root: Box::new(port.clone()),
                                selectors,
                                tail,
                            };
                            let seed = builtin_seeds.shared(ports.intern(heap));
                            if normal_seed_feasible {
                                continuation_seeds[point.index()].push((
                                    seed,
                                    carriers.intern(&relation.source),
                                    sharing == CallStorageSharing::Unknown || origin_uncertain,
                                ));
                            }
                            post_call_storage_unknown |=
                                sharing == CallStorageSharing::Unknown || origin_uncertain;
                        }
                    }
                }
                PartialFlowPort::CallResult { ordinal, .. } => {
                    plan.defined.push(carrier);
                    // A directly awaited lazy call delivers its result at the
                    // await's normal resume, not as the constructed object.
                    let (delivered, continuation) = direct_awaits
                        .call_result_delivery(call, ordinal)
                        .expect("call_port_values yields only present call results");
                    let delivered_carrier = if delivered == value {
                        carrier
                    } else {
                        carriers.intern(&ValueFlowEndpoint::for_value(
                            procedure
                                .value_handle(delivered)
                                .expect("an await result is a live semantic value"),
                        ))
                    };
                    match continuation {
                        ControlContinuation::Target(point) => {
                            let seed = builtin_seeds.push(ports.intern(port));
                            if normal_seed_feasible && !feasibility.is_dead(point) {
                                continuation_seeds[point.index()].push((
                                    seed,
                                    delivered_carrier,
                                    false,
                                ));
                            }
                        }
                        ControlContinuation::Absent => {}
                        _ => continuation_open = true,
                    }
                }
                PartialFlowPort::CallThrown { .. } => {
                    plan.defined.push(carrier);
                    match call.exceptional_continuation {
                        ControlContinuation::Target(point) => {
                            let seed = builtin_seeds.push(ports.intern(port));
                            if exceptional_seed_feasible {
                                continuation_seeds[point.index()].push((seed, carrier, false));
                            }
                        }
                        ControlContinuation::Absent => {}
                        _ => continuation_open = true,
                    }
                }
                _ => unreachable!("call_port_values yields only call ports"),
            }
        }
        // Keep exact call effects as boundaries. Their edges are derived from
        // the certificate by the query, where each edge is subject to policy.
        // In particular no before-slot fact may bypass an overwritten slot on
        // the normal continuation. Exceptional continuation preserves it.
        if let Some(transfer) = certificate.and_then(|certificate| {
            crate::analyzer::semantic::ir::closed_call_transfer(
                Some(certificate.transfer()),
                crate::analyzer::semantic::CallContinuationKind::Normal,
            )
        }) {
            use crate::analyzer::semantic::ir::{ClosedCallInput, ClosedCallOutput};
            let mut before = BTreeSet::new();
            let mut after = BTreeSet::new();
            for edge in &transfer.edges {
                if let ClosedCallInput::ReceiverSlot(slot) = edge.from {
                    before.insert(slot);
                }
                if let ClosedCallOutput::ReceiverSlot(slot) = edge.to {
                    after.insert(slot);
                }
            }
            before.extend(transfer.overwritten_slots.iter().copied());
            after.extend(transfer.overwritten_slots.iter().copied());
            let slots = before.union(&after).copied().collect::<Vec<_>>();
            let binding = snapshot.closed_call_slots(call.id);
            let policy_suppressed = matches!(
                binding,
                Some(crate::analyzer::semantic::oracle::value_flow::ClosedCallSlots::PolicySuppressed {
                    binding_unavailable: false,
                })
            ) || (call_masks.is_ordinary(call.id)
                && matches!(binding, Some(crate::analyzer::semantic::oracle::value_flow::ClosedCallSlots::Available(_))));
            let locations = match binding.filter(|_| !call_masks.is_ordinary(call.id)) {
                Some(
                    crate::analyzer::semantic::oracle::value_flow::ClosedCallSlots::Available(
                        bound,
                    ),
                ) => slots
                    .iter()
                    .map(|slot| {
                        bound
                            .iter()
                            .find(|(bound, _)| bound == slot)
                            .map(|(_, location)| {
                                (
                                    *slot,
                                    ValueFlowEndpoint::Location(Box::new(location.clone())),
                                )
                            })
                    })
                    .collect::<Option<Vec<_>>>(),
                _ => None,
            };
            if let (Some(locations), ControlContinuation::Target(point)) =
                (locations, call.normal_continuation)
            {
                for (slot, endpoint) in locations {
                    let carrier = carriers.intern(&endpoint);
                    if before.contains(&slot) {
                        let port = ports.intern(PartialFlowPort::CallReceiverSlot {
                            call: call.id,
                            slot,
                            phase: CallSlotPhase::Before,
                        });
                        plan.observed.push((port, carrier));
                    }
                    if after.contains(&slot) {
                        let port = ports.intern(PartialFlowPort::CallReceiverSlot {
                            call: call.id,
                            slot,
                            phase: CallSlotPhase::After,
                        });
                        let seed = builtin_seeds.push(port);
                        if normal_seed_feasible {
                            continuation_seeds[point.index()].push((seed, carrier, false));
                        }
                    }
                    if transfer.overwritten_slots.contains(&slot) {
                        call_slot_kills.push((call.point, point, carrier));
                    }
                }
            } else {
                // An unbindable slot is not evidence of an empty cell. Keep
                // ordinary facts and mark this partial relation incomplete.
                continuation_open |= !policy_suppressed;
            }
        }
        calls.insert(call.id, plan);
    }

    // A member of a call result becomes live at that call's normal
    // continuation. It is never an entry seed or an exit output.
    let mut unbound_result_member = false;
    let call_results = CallResultIndex::new(procedure, snapshot);
    for relation in snapshot.relations() {
        let ValueFlowEndpoint::Location(_) = &relation.source else {
            continue;
        };
        let port = call_result_member_port(
            procedure,
            snapshot,
            &call_results,
            relation.point.id(),
            relation.event_index,
            &relation.source,
        );
        let Some(port @ PartialFlowPort::Heap { .. }) = port else {
            unbound_result_member = unbound_result_member
                || possible_call_result_member(
                    procedure,
                    &call_results,
                    relation.point.id(),
                    relation.event_index,
                );
            continue;
        };
        let PartialFlowPort::Heap { root, .. } = &port else {
            unreachable!()
        };
        let PartialFlowPort::CallResult { call, ordinal } = root.as_ref() else {
            continue;
        };
        let row = semantics
            .call_site(*call)
            .expect("a call-result member names a live call");
        if feasibility.is_dead(row.point) {
            continue;
        }
        let ControlContinuation::Target(continuation) = row.normal_continuation else {
            continuation_open = true;
            continue;
        };
        if feasibility.is_dead(continuation)
            || !feasibility.allows_continuation(
                semantics,
                row.point,
                continuation,
                ControlEdgeKind::Normal,
                &[],
            )
        {
            continue;
        }
        // A directly awaited lazy call's members become live at its resume.
        let Some((_, ControlContinuation::Target(point))) =
            direct_awaits.call_result_delivery(row, *ordinal)
        else {
            continuation_open = true;
            continue;
        };
        if feasibility.is_dead(point) {
            continue;
        }
        let carrier = carriers.intern(&relation.source);
        if heap_carriers.insert(carrier) {
            // Several projected locations can name one caller member.
            let seed = builtin_seeds.shared(ports.intern(port));
            continuation_seeds[point.index()].push((seed, carrier, false));
        }
    }

    let mut capture_outs = HashMap::new();
    for capture in semantics.captures() {
        let port = ports.intern(PartialFlowPort::CaptureOut {
            target: capture.target,
            destination: capture.destination,
        });
        capture_outs.insert(capture.id, port);
    }

    let projected_carriers = carriers.endpoints.len();
    let builtin_count = builtin_seeds.ports.len();
    for (extra_index, seed) in extra_seeds.iter().enumerate() {
        let key = u32::try_from(builtin_count + extra_index).expect("a seed count fits u32");
        let carrier = carriers.intern(&seed.carrier);
        // A value a call defines exists only after that call, so a seed before
        // the call on it is live from the call's effects on.
        let defined_by_call_here = semantics.call_sites().iter().any(|call| {
            call.point == seed.point
                && calls
                    .get(&call.id)
                    .is_some_and(|plan: &CallPlan| plan.defined.contains(&carrier))
        });
        match seed.phase {
            ExtraPhase::BeforeEffects if !defined_by_call_here => {
                before_seeds.push((seed.point, key, carrier, false));
            }
            ExtraPhase::BeforeEffects | ExtraPhase::AfterEffects => {
                continuation_seeds[seed.point.index()].push((key, carrier, false));
            }
        }
    }
    let mut before_observations = vec![Vec::new(); point_count];
    let mut after_observations = vec![Vec::new(); point_count];
    for (index, observation) in observations.iter().enumerate() {
        let carrier = carriers.intern(&observation.carrier);
        match observation.phase {
            ExtraPhase::BeforeEffects => {
                before_observations[observation.point.index()].push((index, carrier));
            }
            ExtraPhase::AfterEffects => {
                after_observations[observation.point.index()].push((index, carrier));
            }
        }
    }

    let mut implicit_targets: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut observation_only = HashSet::new();
    for read in implicit_reads {
        assert!(read.location.path().is_exact());
        let target = carriers.intern(&ValueFlowEndpoint::Location(Box::new(
            read.location.clone(),
        )));
        if target as usize >= projected_carriers {
            observation_only.insert(target);
        }
        for (index, endpoint) in carriers.endpoints.iter().enumerate() {
            if index as u32 != target
                && let ValueFlowEndpoint::Location(location) = endpoint
                && exact_location_covers_read(location, &read.location)
            {
                implicit_targets
                    .entry(index as u32)
                    .or_default()
                    .push(target);
            }
        }
        // Expand at the source's phase, before subsequent strong updates.
        for (extra_index, seed) in extra_seeds.iter().enumerate() {
            let quality = read
                .seed_carriers
                .iter()
                .find(|(carrier, _)| carrier == &seed.carrier)
                .map(|(_, uncertain)| *uncertain)
                .or_else(|| {
                    matches!(&seed.carrier, ValueFlowEndpoint::Location(location)
                    if exact_location_covers_read(location, &read.location))
                    .then_some(false)
                });
            if let Some(uncertain) = quality {
                let key =
                    u32::try_from(builtin_count + extra_index).expect("a seed count fits u32");
                let original = carriers.intern(&seed.carrier);
                let entry_points = before_seeds
                    .iter()
                    .filter(|(_, seed, carrier, _)| *seed == key && *carrier == original)
                    .map(|(point, _, _, _)| *point)
                    .collect::<Vec<_>>();
                for point in entry_points {
                    before_seeds.push((point, key, target, uncertain));
                }
                for seeds in &mut continuation_seeds {
                    if seeds
                        .iter()
                        .any(|(seed, carrier, _)| *seed == key && *carrier == original)
                    {
                        seeds.push((key, target, uncertain));
                    }
                }
            }
        }
    }
    let mut edge_kills: HashMap<(ProgramPointId, ProgramPointId, ControlEdgeKind), Vec<u32>> =
        HashMap::new();
    for (point, target, carrier) in call_slot_kills {
        edge_kills
            .entry((point, target, ControlEdgeKind::Normal))
            .or_default()
            .push(carrier);
    }
    let automatic = match guard_mode {
        GuardProjectionMode::LegacyAutomatic => guard_edge_kills(procedure),
        GuardProjectionMode::PolicyProvedOnly => Vec::new(),
    };
    for kill in automatic.iter().chain(extra_edge_kills) {
        let carrier = carriers.intern(&kill.carrier);
        edge_kills
            .entry((kill.point, kill.target_point, kill.kind))
            .or_default()
            .push(carrier);
    }

    for kills in edge_kills.values_mut() {
        let descendants = kills
            .iter()
            .flat_map(|carrier| implicit_targets.get(carrier).into_iter().flatten().copied())
            .collect::<Vec<_>>();
        kills.extend(descendants);
    }
    let local_carrier_lifetime = if RETIRE_LOCAL_CARRIERS {
        let Some(lifetime) = LocalCarrierLifetime::from_producer_plan(
            semantics,
            &carriers,
            &steps,
            &calls,
            [&before_observations, &after_observations],
            &feasibility,
            request.cancellation,
        ) else {
            return Ok(SolvedPartialFlows::stopped_by_query_budget());
        };
        Some(lifetime)
    } else {
        None
    };

    let mut predecessors = vec![HashSet::new(); point_count];
    for index in 0..point_count {
        let point = ProgramPointId::try_from_index(index).expect("a point index fits u32");
        for (_, edge) in semantics.successor_edges(point) {
            predecessors[edge.target_point.index()].insert(point);
        }
    }
    let mut retain_entry: Vec<bool> = predecessors
        .iter()
        .enumerate()
        .map(|(index, points)| {
            RETAIN_ALL
                || points.len() != 1
                || points
                    .iter()
                    .any(|point| point_ranks[point.index()] >= point_ranks[index])
        })
        .collect();
    for (point, ..) in &before_seeds {
        retain_entry[point.index()] = true;
    }
    // Taken successors have strictly greater ranks and one distinct
    // predecessor, so this descending-rank pass counts their disjoint trees.
    // Retained points terminate the trees. Infeasible edges may over-count.
    let mut taken_subtree_sizes = vec![1usize; point_count];
    for point in reverse_postorder.iter().rev() {
        let mut successors: Vec<_> = semantics
            .successor_edges(*point)
            .map(|(_, edge)| edge.target_point.index())
            .filter(|&index| !retain_entry[index])
            .collect();
        successors.sort_unstable();
        successors.dedup();
        for successor in successors {
            taken_subtree_sizes[point.index()] += taken_subtree_sizes[successor];
        }
    }
    drop(reverse_postorder);
    // Every cycle has a non-increasing rank edge, hence a retained join.
    // Taken chains strictly increase rank and rerun once per predecessor visit.
    // Taking uses the predecessor's latest out, which equals its historical
    // join only while transfer is monotone. Static kills and pointwise copies
    // preserve that property; Crossed::widen at the class cap can discard path
    // classes. Earlier observations and retained successors already joined the
    // earlier wave, so taking cannot erase those observations. Removing stale
    // dominated classes can make a later widened union smaller than the old
    // historical union; this is the intentional rows-versioned improvement.
    let mut fixpoint = Fixpoint {
        interference_ownership:
            crate::analyzer::semantic::workspace_oracle::MemoryInterferenceOwnership::new(procedure),
        request,
        traversal,
        filter,
        semantics,
        start: Crossed::start(semantics.call_sites().len().div_ceil(64)),
        carriers,
        ports,
        witnesses: record_witnesses,
        builtin_seeds: builtin_seeds.ports,
        flows: BTreeMap::new(),
        steps,
        capture_outs,
        calls,
        continuation_seeds,
        before_seeds: vec![Vec::new(); point_count],
        retain_entry,
        before_observations,
        after_observations,
        edge_kills,
        implicit_targets,
        observation_only,
        feasibility,
        local_carrier_lifetime,
        in_states: vec![Facts::new(); point_count],
        worklist: Worklist::new(point_ranks),
        taken_subtree_sizes,
    };
    for (point, seed, carrier, uncertain) in before_seeds {
        if fixpoint.feasibility.is_dead(point) {
            continue;
        }
        fixpoint.before_seeds[point.index()].push((seed, carrier, uncertain));
        fixpoint.worklist.mark_dirty(point.index(), [seed]);
        fixpoint.worklist.schedule(point.index());
    }
    // Continuation seeds join when their point is processed, and a point is
    // processed only when its entry state changes. A point that no fact
    // reaches would drop its seeds, so every feasible point with one is queued.
    for index in 0..point_count {
        if fixpoint.continuation_seeds[index].is_empty()
            || fixpoint
                .feasibility
                .is_dead(ProgramPointId::try_from_index(index).expect("validated point index"))
        {
            continue;
        }
        let seeds = fixpoint.continuation_seeds[index]
            .iter()
            .map(|(seed, ..)| *seed);
        fixpoint.worklist.mark_dirty(index, seeds);
        fixpoint.worklist.schedule(index);
    }
    // Retained joins keep their RPO waves; taken trees drain eagerly with
    // the smallest child first. A pending frontier holds at most
    // (fan-out - 1) * floor(log2(taken subtree size)) + 1 taken maps.
    // Propagation finishes every edge of a point, including parallel Normal
    // and Exceptional edges, before a successor consumes its input.
    while let Some((index, _from_stack)) = fixpoint.worklist.next() {
        // Facts of different seeds never meet, so only the seeds whose
        // entry facts changed since the last transfer can change the
        // output; the other seeds' facts were already propagated. A
        // taken entry holds only facts its predecessor just propagated.
        // Transferring every seed on every visit made a loop with many
        // post-call heap seeds quadratic (#9246). Re-joining an unchanged
        // fact could only add classes that reduction had dropped as
        // dominated to a widened union, so widened crossed sets may be
        // smaller than with full replay; schedule and other facts agree.
        let seeds = fixpoint.worklist.take(index);
        let point = ProgramPointId::try_from_index(index).expect("a point index fits u32");
        #[cfg(feature = "test-support")]
        record_fixpoint_test_metrics(|metrics| {
            metrics
                .transfers
                .push((point, fixpoint.in_states[index].len(), _from_stack));
            if !fixpoint.retain_entry[index] && !fixpoint.in_states[index].is_empty() {
                metrics.pending_taken_maps -= 1;
            }
        });
        let live = if fixpoint.retain_entry[index] {
            fixpoint.in_states[index]
                .iter()
                .filter(|((_, seed), _)| seeds.binary_search(seed).is_ok())
                .map(|(&key, fact)| (key, fact.clone()))
                .collect()
        } else {
            std::mem::take(&mut fixpoint.in_states[index])
        };
        debug_assert!(
            live.keys()
                .all(|(_, seed)| seeds.binary_search(seed).is_ok())
        );
        let out = fixpoint.transfer(point, live, &seeds)?;
        if let Err(_refusal) = fixpoint.propagate::<RETIRE_LOCAL_CARRIERS>(point, out) {
            #[cfg(feature = "test-support")]
            record_fixpoint_test_metrics(|metrics| {
                metrics.fact_visits = fixpoint.traversal.work().traversal_steps;
                if callee_budget_or_cancelled && fixpoint.traversal.work().exhausted {
                    metrics.fixed_limit_after_callee_stop += 1;
                }
            });
            brokk_bifrost_core::profiling::note_with(|| {
                format!(
                    "partial_flows.fixpoint outcome=ExceededBudget facts_visited={} flows=0 procedure={:?}",
                    fixpoint.traversal.work().traversal_steps,
                    procedure.semantics().locator(),
                )
            });
            return Ok(
                if fixpoint.traversal.work().exhausted
                    && !callee_budget_or_cancelled
                    && !fixpoint.request.cancellation.is_cancelled()
                {
                    SolvedPartialFlows::stopped_by_fixed_limit()
                } else {
                    SolvedPartialFlows::stopped_by_query_budget()
                },
            );
        }
    }

    #[cfg(feature = "test-support")]
    REFERENCE_WIDENED.with(|snapshot| {
        if let Some(snapshot) = snapshot.borrow_mut().as_mut() {
            *snapshot = fixpoint
                .flows
                .iter()
                .filter(|(_, fact)| fact.crossed.widened)
                .map(|(&(seed, target), _)| {
                    if (seed as usize) < builtin_count {
                        (
                            true,
                            u32::try_from(fixpoint.builtin_seeds[seed as usize].index()).unwrap(),
                            target,
                        )
                    } else {
                        (false, seed - u32::try_from(builtin_count).unwrap(), target)
                    }
                })
                .collect();
        }
    });
    let builtin_count = u32::try_from(builtin_count).expect("a seed count fits u32");
    let mut flows = Vec::new();
    let mut extra_flows = Vec::new();
    for ((seed, target), fact) in fixpoint.flows {
        if seed < builtin_count {
            if let ExtraTarget::Port(to) = target {
                // A widened union is a valid legacy approximation, but the
                // producer retains only uncut published path classes.
                reusable &= !fact.crossed.widened;
                flows.push(PartialFlow {
                    from: fixpoint.builtin_seeds[seed as usize],
                    to,
                    uncertain: fact.uncertain,
                    crossed: fact.crossed.calls(),
                });
            }
        } else {
            extra_flows.push(ExtraFlow {
                seed: usize::try_from(seed - builtin_count).expect("a seed index fits usize"),
                target,
                uncertain: fact.uncertain,
                crossed: fact.crossed.calls(),
                witness: fact
                    .witness
                    .map(|witness| witness.to_vec().into_boxed_slice()),
            });
        }
    }
    flows.sort_by_key(|flow| (flow.from, flow.to));
    debug_assert!(
        flows
            .windows(2)
            .all(|pair| (pair[0].from, pair[0].to) != (pair[1].from, pair[1].to)),
        "one partial flow per (from, to) port pair: {flows:?}"
    );

    let mut open = continuation_open;
    let mut discharged_gaps = Vec::new();
    for gap in semantics.gaps() {
        if !gap_impacts_value_flow(gap) {
            continue;
        }
        let stored_key = crate::analyzer::semantic::GapKey::Gap(gap.id);
        if snapshot.gap_is_discharged(stored_key) {
            discharged_gaps.push(stored_key);
            continue;
        }
        for logical in semantics.logical_gaps_of(gap) {
            if snapshot.gap_is_discharged(logical.key()) {
                // Preserve query-time owner keys; the encoder rejects them.
                // Never silently convert an owner proof to a stored base ID.
                discharged_gaps.push(logical.key());
            } else {
                open = true;
            }
        }
    }

    // A store through a dereference of a formal's field can mutate storage
    // shared with the caller even when the formal itself was copied by value.
    // Until that indirect address has a formal-rooted heap output, the
    // relation projection cannot certify the procedure as complete.
    let mut formal_field_addresses = snapshot
        .relations()
        .iter()
        .filter_map(|relation| {
            let ValueFlowEndpoint::Location(_) = &relation.source else {
                return None;
            };
            let PartialFlowPort::Heap {
                root, selectors, ..
            } = port_of_endpoint(&relation.source)?
            else {
                return None;
            };
            if selectors.is_empty()
                || !matches!(
                    *root,
                    PartialFlowPort::Parameter { .. } | PartialFlowPort::Receiver
                )
            {
                return None;
            }
            observation_value(&relation.target)
        })
        .collect::<HashSet<_>>();
    for point in semantics.points() {
        for event in &point.events {
            let SemanticEffect::MemoryLoad {
                location, result, ..
            } = &event.effect
            else {
                continue;
            };
            let Some(row) = semantics.memory_location(*location) else {
                continue;
            };
            let base = match row.kind {
                MemoryLocationKind::Field { base, .. }
                | MemoryLocationKind::Property { base, .. }
                | MemoryLocationKind::Index { base, .. } => base,
                _ => continue,
            };
            if semantics.value(base).is_some_and(|value| {
                matches!(
                    value.kind,
                    SemanticValueKind::Parameter { .. } | SemanticValueKind::Receiver { .. }
                )
            }) {
                formal_field_addresses.insert(*result);
            }
        }
    }
    let indirect_formal_store = semantics.points().iter().any(|point| {
        point.events.iter().any(|event| {
            let SemanticEffect::MemoryStore { location, .. } = &event.effect else {
                return false;
            };
            semantics.memory_location(*location).is_some_and(|row| {
                let base = match row.kind {
                    MemoryLocationKind::Dereference { address } => Some(address),
                    MemoryLocationKind::Field { base, .. }
                    | MemoryLocationKind::Property { base, .. }
                    | MemoryLocationKind::Index { base, .. } => Some(base),
                    _ => None,
                };
                base.is_some_and(|base| formal_field_addresses.contains(&base))
            })
        })
    });
    let published_ports = fixpoint.ports.into_ports();
    // A positive member relation can come from one return arm and must not
    // certify a different arm. Count the return events themselves: an arm
    // returning a fresh or constant value need not have a value-flow row.
    let return_alternatives = semantics
        .points()
        .iter()
        .flat_map(|point| &point.events)
        .filter(|event| {
            matches!(
                event.effect,
                SemanticEffect::ProcedureReturn { value: Some(_) }
            )
        })
        .count()
        + semantics
            .points()
            .iter()
            .flat_map(|point| &point.events)
            .filter(|event| {
                matches!(
                    event.effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::IndexedReturn { .. },
                        ..
                    }
                )
            })
            .count();
    let has_returned_member_relation = snapshot.relations().iter().any(|relation| {
        matches!(&relation.target,
            ValueFlowEndpoint::Location(location)
            if !location.path().selectors().is_empty()
                && matches!(location.path().root(), AccessPathRoot::ProcedurePort(root)
                    if matches!(root.kind(), ProcedurePortKind::NormalReturn | ProcedurePortKind::IndexedNormalReturn { .. })))
    });
    // A return-backed relation is a positive publication, not a census.
    // Walk each return's own value producers so a member that has no projected
    // relation still prevents the head from certifying a closed boundary.
    let mut value_sources: HashMap<ValueId, Vec<ValueId>> = HashMap::new();
    let mut return_values = Vec::new();
    for point in semantics.points() {
        for event in &point.events {
            match event.effect {
                SemanticEffect::Assignment { target, value } => {
                    value_sources.entry(target).or_default().push(value);
                }
                SemanticEffect::ValueFlow {
                    kind,
                    source,
                    target,
                } => match kind {
                    ValueFlowKind::Return | ValueFlowKind::IndexedReturn { .. } => {
                        return_values.push((source, kind));
                    }
                    ValueFlowKind::Transfer(transfer) if !transfer.preserves_member_contents() => {}
                    // The field value flows, but its storage and member contents
                    // are not known to survive this binding.
                    ValueFlowKind::OwnershipUnknown => {}
                    ValueFlowKind::IntegerOffset { .. } => {}
                    ValueFlowKind::Local
                    | ValueFlowKind::AddressOf
                    | ValueFlowKind::Transfer(_)
                    | ValueFlowKind::BackingStore { .. }
                    | ValueFlowKind::BackingStoreAlternative { .. }
                    | ValueFlowKind::Parameter
                    | ValueFlowKind::Receiver
                    | ValueFlowKind::ReferenceBoxing
                    | ValueFlowKind::ReferenceUnboxing
                    | ValueFlowKind::MemoryLoad { .. }
                    | ValueFlowKind::LanguageDefined
                    | ValueFlowKind::ByValueCapture => {
                        value_sources.entry(target).or_default().push(source)
                    }
                },
                _ => {}
            }
        }
    }
    let mut boundary_census_complete = !unbound_result_member;
    // The heap ports of the head, by root and first selector: a member of
    // that root is published.
    let published_members = published_ports
        .iter()
        .filter_map(|port| match port {
            PartialFlowPort::Heap {
                root, selectors, ..
            } => selectors.first().map(|selector| (root.as_ref(), selector)),
            _ => None,
        })
        .collect::<HashSet<_>>();
    // An address value passed to a call can expose its originating object to
    // callee writes. A later read of that object's member needs a caller
    // continuation port; until one is published, the boundary stays open.
    let mut address_origins: HashMap<ValueId, Vec<ValueId>> = HashMap::new();
    // The values each value's identity flows into: the inverse of the
    // identity sources a member read's base follows back to its origins.
    let mut identity_targets: HashMap<ValueId, Vec<ValueId>> = HashMap::new();
    for point in semantics.points() {
        for event in &point.events {
            match event.effect {
                SemanticEffect::Assignment { target, value } => {
                    identity_targets.entry(value).or_default().push(target);
                    if semantics
                        .value(target)
                        .is_some_and(|row| matches!(row.kind, SemanticValueKind::Address))
                    {
                        address_origins.entry(target).or_default().push(value);
                    }
                }
                SemanticEffect::ValueFlow {
                    kind:
                        ValueFlowKind::Local
                        | ValueFlowKind::AddressOf
                        | ValueFlowKind::MemoryLoad { .. }
                        | ValueFlowKind::LanguageDefined
                        | ValueFlowKind::ByValueCapture,
                    source,
                    target,
                } => {
                    identity_targets.entry(source).or_default().push(target);
                    if semantics
                        .value(target)
                        .is_some_and(|row| matches!(row.kind, SemanticValueKind::Address))
                    {
                        address_origins.entry(target).or_default().push(source);
                    }
                }
                _ => {}
            }
        }
    }
    let member_loads = if address_origins.is_empty() {
        Vec::new()
    } else {
        semantics
            .points()
            .iter()
            .flat_map(|point| point.events.iter().map(move |event| (point.id, event)))
            .filter_map(|(point, event)| {
                let SemanticEffect::MemoryLoad { location, .. } = event.effect else {
                    return None;
                };
                let (base, selector) = match &semantics.memory_location(location)?.kind {
                    MemoryLocationKind::Field { base, member } => {
                        (*base, HeapSelector::Field(member.clone()))
                    }
                    MemoryLocationKind::Property { base, key } => {
                        (*base, HeapSelector::Property(key.as_str().into()))
                    }
                    MemoryLocationKind::Index {
                        base,
                        constant_index,
                        ..
                    } => (
                        *base,
                        match constant_index {
                            Some(index) => {
                                HeapSelector::ConstantIndex(index.to_string().into_boxed_str())
                            }
                            None => HeapSelector::AnyIndex,
                        },
                    ),
                    _ => return None,
                };
                Some((point, base, selector))
            })
            .collect::<Vec<_>>()
    };
    'calls: for call in semantics.call_sites() {
        if !boundary_census_complete {
            break;
        }
        let ControlContinuation::Target(continuation) = call.normal_continuation else {
            continue;
        };
        let mut live_points: Option<HashSet<ProgramPointId>> = None;
        for (ordinal, argument) in call.arguments.iter().enumerate() {
            let Some(origins) = address_origins.get(&argument.value) else {
                continue;
            };
            let live_points = live_points.get_or_insert_with(|| {
                let mut live = HashSet::new();
                let mut pending = vec![continuation];
                while let Some(point) = pending.pop() {
                    if live.insert(point) {
                        pending.extend(
                            semantics
                                .successor_edges(point)
                                .map(|(_, edge)| edge.target_point),
                        );
                    }
                }
                live
            });
            // The values whose identity derives from an origin: a member
            // read's base reaches that origin through identity sources
            // exactly when it is one of them.
            let mut derived = HashSet::new();
            let mut values = origins.clone();
            while let Some(value) = values.pop() {
                if derived.insert(value)
                    && let Some(targets) = identity_targets.get(&value)
                {
                    values.extend(targets.iter().copied());
                }
            }
            let continuation_port = PartialFlowPort::CallArgument {
                call: call.id,
                ordinal: u32::try_from(ordinal).expect("call argument count fits u32"),
            };
            if member_loads.iter().any(|(point, base, selector)| {
                live_points.contains(point)
                    && derived.contains(base)
                    && !published_members.contains(&(&continuation_port, selector))
            }) {
                boundary_census_complete = false;
                break 'calls;
            }
        }
    }
    for (returned, kind) in return_values {
        if !boundary_census_complete {
            break;
        }
        let root = match kind {
            ValueFlowKind::Return => PartialFlowPort::NormalReturn,
            ValueFlowKind::IndexedReturn { ordinal } => {
                PartialFlowPort::IndexedNormalReturn { ordinal }
            }
            _ => unreachable!("return census records only normal returns"),
        };
        let mut reached = HashSet::new();
        let mut pending = vec![returned];
        while let Some(value) = pending.pop() {
            if reached.insert(value)
                && let Some(sources) = value_sources.get(&value)
            {
                pending.extend(sources.iter().copied());
            }
        }
        for location in semantics.memory_locations() {
            let selector = match &location.kind {
                MemoryLocationKind::Field { base, member } if reached.contains(base) => {
                    Some(HeapSelector::Field(member.clone()))
                }
                MemoryLocationKind::Property { base, key } if reached.contains(base) => {
                    Some(HeapSelector::Property(key.as_str().into()))
                }
                MemoryLocationKind::Index {
                    base,
                    constant_index,
                    ..
                } if reached.contains(base) => Some(match constant_index {
                    Some(index) => HeapSelector::ConstantIndex(index.to_string().into_boxed_str()),
                    None => HeapSelector::AnyIndex,
                }),
                // An address with no proven returned object identity cannot
                // certify the pointee's members from the return value alone.
                MemoryLocationKind::Dereference { address } if reached.contains(address) => {
                    boundary_census_complete = false;
                    None
                }
                _ => None,
            };
            if let Some(selector) = selector
                && !published_members.contains(&(&root, &selector))
            {
                boundary_census_complete = false;
            }
        }
    }
    let published = published_ports.iter().collect::<HashSet<_>>();
    let boundary_ports_complete = boundary_census_complete
        && (!(return_alternatives >= 2 && has_returned_member_relation)
            || selected_return_boundaries_are_certified(
                semantics.points(),
                snapshot.payload_projection(),
                &published,
            ))
        && snapshot.relations().iter().all(|relation| {
            let ValueFlowEndpoint::Location(location) = &relation.target else {
                return true;
            };
            let AccessPathRoot::ProcedurePort(root) = location.path().root() else {
                return true;
            };
            if location.path().selectors().is_empty() {
                return true;
            }
            match root.kind() {
                ProcedurePortKind::NormalReturn | ProcedurePortKind::IndexedNormalReturn { .. } => {
                    port_of_endpoint(&relation.target).is_some_and(|port| published.contains(&port))
                }
                ProcedurePortKind::ExceptionalReturn => false,
                _ => true,
            }
        });
    let partial = ProcedurePartialFlows::new(
        if snapshot.coverage() == CandidateCoverage::Truncated {
            PartialFlowOutcome::Truncated
        } else {
            PartialFlowOutcome::Complete
        },
        None,
        published_ports,
        flows,
        open,
        !indirect_formal_store
            && !post_call_storage_unknown
            && !snapshot.relations_may_be_missing()
            && snapshot
                .relations()
                .iter()
                .all(|relation| relation.is_proven_complete())
            && boundary_ports_complete,
        discharged_gaps,
    );
    #[cfg(feature = "test-support")]
    record_fixpoint_test_metrics(|metrics| {
        metrics.fact_visits = fixpoint.traversal.work().traversal_steps;
    });
    brokk_bifrost_core::profiling::note_with(|| {
        format!(
            "partial_flows.fixpoint outcome={:?} facts_visited={} flows={} procedure={:?}",
            partial.outcome,
            fixpoint.traversal.work().traversal_steps,
            partial.flows.len(),
            procedure.semantics().locator(),
        )
    });
    Ok(SolvedPartialFlows {
        result: ExtendedPartialFlows {
            partial,
            flows: extra_flows,
        },
        reusable,
        fixed_limit_stop: false,
    })
}

/// A positive member relation from one arm cannot certify another (#9010).
/// Selected replacements certify all relations of their exact producing event,
/// including a proven empty result. Require one for every return alternative;
/// a selected constructor elsewhere in the procedure proves nothing here.
fn selected_return_boundaries_are_certified(
    points: &[crate::analyzer::semantic::ProgramPoint],
    projection: &crate::analyzer::semantic::SelectedPayloadProjection,
    published: &HashSet<&PartialFlowPort>,
) -> bool {
    if !projection.limitations.is_empty() {
        return false;
    }
    let event_is_certified = |point, index, expected: PartialFlowPort| {
        let Some(replacement) = projection.replacement_at(point, index) else {
            return false;
        };
        replacement.relations.iter().all(|relation| {
            if relation.kind != ValueFlowRelationKind::NormalReturn {
                return false;
            }
            let Some(port) = port_of_endpoint(&relation.target) else {
                return false;
            };
            let root = match &port {
                PartialFlowPort::Heap { root, .. } => root.as_ref(),
                port => port,
            };
            root == &expected && published.contains(&port)
        })
    };
    points.iter().all(|point| {
        point.events.iter().enumerate().all(|(index, event)| {
            match event.effect {
                SemanticEffect::ProcedureReturn {
                    value: Some(returned),
                } => {
                    // The completion and its value-producing event describe
                    // one return, not two arms. Do not borrow a later writer.
                    let mut found = false;
                    let certified =
                        point.events[..index]
                            .iter()
                            .enumerate()
                            .all(|(index, event)| {
                                if !matches!(event.effect,
                            SemanticEffect::ValueFlow { kind: ValueFlowKind::Return, target, .. }
                            if target == returned)
                                {
                                    return true;
                                }
                                found = true;
                                event_is_certified(
                                    point.id,
                                    u32::try_from(index).expect("event count fits u32"),
                                    PartialFlowPort::NormalReturn,
                                )
                            });
                    found && certified
                }
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::IndexedReturn { ordinal },
                    ..
                } => event_is_certified(
                    point.id,
                    u32::try_from(index).expect("event count fits u32"),
                    PartialFlowPort::IndexedNormalReturn { ordinal },
                ),
                _ => true,
            }
        })
    })
}

/// The extra seed at which a run takes one input port of `procedure`: an
/// input port is live at its procedure's entry (receiver, parameter, capture
/// slot, or a heap location rooted at one of them) or at the continuation of
/// the call that defines it (call result and thrown value). `None` for a port
/// that is not an input, and for a heap port no relation of the snapshot
/// reads or writes: that location carries no value the run can follow.
fn call_result_member_port(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    call_results: &CallResultIndex,
    point: ProgramPointId,
    event_index: u32,
    source: &ValueFlowEndpoint,
) -> Option<PartialFlowPort> {
    let ValueFlowEndpoint::Location(_) = source else {
        return None;
    };
    let direct = port_of_endpoint(source).filter(|port| {
        matches!(port,
        PartialFlowPort::Heap { root, .. }
        if matches!(root.as_ref(), PartialFlowPort::CallResult { .. }))
    });
    let semantics = procedure.semantics();
    let event = semantics
        .point(point)?
        .events
        .get(usize::try_from(event_index).ok()?)?;
    let SemanticEffect::MemoryLoad { location, .. } = event.effect else {
        // Selected payload reads are attested by the same owner that excluded
        // this event's whole-value relation. Preserve reaching-definition
        // checks; a projected residual write is not a whole-object alias.
        let selected = snapshot
            .payload_projection()
            .replacement_at(point, event_index)?;
        if !selected.relations.iter().any(|row| &row.source == source) {
            return None;
        }
        let ValueFlowEndpoint::Location(location) = source else {
            unreachable!();
        };
        let AccessPathRoot::Value(value) = location.path().root() else {
            return direct;
        };
        let (root, mut prefix) = reaching_call_result(
            procedure,
            snapshot,
            call_results,
            point,
            event_index,
            value.id(),
        )?;
        prefix.extend(heap_selectors(location.path().selectors()));
        return Some(PartialFlowPort::Heap {
            root: Box::new(root),
            selectors: prefix.into_boxed_slice(),
            tail: location.path().tail(),
        });
    };
    // Prefix-store alternatives can resolve to a different root than the IR load.
    if let ValueFlowEndpoint::Location(location) = source
        && let AccessPathRoot::Value(value) = location.path().root()
        && let Some((root, mut prefix)) = reaching_call_result(
            procedure,
            snapshot,
            call_results,
            point,
            event_index,
            value.id(),
        )
    {
        prefix.extend(heap_selectors(location.path().selectors()));
        return Some(PartialFlowPort::Heap {
            root: Box::new(root),
            selectors: prefix.into_boxed_slice(),
            tail: location.path().tail(),
        });
    }
    let row = semantics.memory_location(location)?;
    let (base, selector) = match &row.kind {
        MemoryLocationKind::Field { base, member } => (*base, HeapSelector::Field(member.clone())),
        MemoryLocationKind::Property { base, key } => {
            (*base, HeapSelector::Property(key.as_str().into()))
        }
        MemoryLocationKind::Index {
            base,
            index,
            constant_index,
            ..
        } => (
            *base,
            match constant_index {
                Some(index) => HeapSelector::ConstantIndex(index.to_string().into_boxed_str()),
                None => match index {
                    Some(index) => HeapSelector::ExactIndex(*index),
                    None => HeapSelector::AnyIndex,
                },
            },
        ),
        _ => return None,
    };
    let (root, mut prefix) =
        reaching_call_result(procedure, snapshot, call_results, point, event_index, base)?;
    if let Some(port) = direct {
        let PartialFlowPort::Heap {
            root: direct_root, ..
        } = &port
        else {
            unreachable!("a direct call-result member is a heap port")
        };
        return (prefix.is_empty() && **direct_root == root).then_some(port);
    }
    prefix.push(selector);
    Some(PartialFlowPort::Heap {
        root: Box::new(root),
        selectors: prefix.into_boxed_slice(),
        tail: AccessPathTail::Exact,
    })
}

/// The unique call result whose contents reach one member read. Follow
/// definitions in execution order, so a later binding write replaces the
/// earlier call result. Every predecessor path must reach the same normal
/// continuation; a merge, unknown producer or unsupported transfer declines.
fn reaching_call_result(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    call_results: &CallResultIndex,
    point: ProgramPointId,
    event_index: u32,
    base: ValueId,
) -> Option<(PartialFlowPort, Vec<HeapSelector>)> {
    let semantics = procedure.semantics();
    let mut pending = vec![(point, event_index as usize, base, Vec::new())];
    let mut seen = HashSet::new();
    let mut result = None;
    while let Some((point, before, value, mut prefix)) = pending.pop() {
        if !seen.insert((point, before, value)) {
            // A cyclic path without a new definition has no unique origin.
            return None;
        }
        let events = &semantics.point(point)?.events;
        let mut source = None;
        for (index, event) in events[..before].iter().enumerate().rev() {
            if call_results.projected.contains(&(point, index))
                && matches!(event.effect, SemanticEffect::Assignment { target, .. }
                    | SemanticEffect::ValueFlow { target, .. } if target == value)
            {
                // A selected load extracts an aggregate without losing its
                // member prefix. Residual writes and ambiguous replacements
                // are not aliases of a whole call result.
                let selected = snapshot
                    .payload_projection()
                    .replacement_at(point, index as u32)?;
                let [row] = selected.relations.as_ref() else {
                    return None;
                };
                let (ValueFlowEndpoint::Location(location), ValueFlowEndpoint::Value(target)) =
                    (&row.source, &row.target)
                else {
                    return None;
                };
                if row.kind != ValueFlowRelationKind::MemoryLoad
                    || target.id() != value
                    || !location.path().is_exact()
                {
                    return None;
                }
                let AccessPathRoot::Value(root) = location.path().root() else {
                    return None;
                };
                let mut selected_prefix = heap_selectors(location.path().selectors()).into_vec();
                selected_prefix.append(&mut prefix);
                prefix = selected_prefix;
                source = Some((index, root.id()));
                break;
            }
            match event.effect {
                SemanticEffect::Assignment {
                    target,
                    value: input,
                } if target == value => {
                    source = Some((index, input));
                    break;
                }
                SemanticEffect::ValueFlow {
                    kind,
                    source: input,
                    target,
                } if target == value => {
                    if !matches!(
                        kind,
                        ValueFlowKind::Local
                            | ValueFlowKind::AddressOf
                            | ValueFlowKind::Parameter
                            | ValueFlowKind::Receiver
                    ) && !matches!(kind, ValueFlowKind::Transfer(transfer) if transfer.preserves_member_contents())
                    {
                        return None;
                    }
                    source = Some((index, input));
                    break;
                }
                _ => {}
            }
        }
        if let Some((index, input)) = source {
            pending.push((point, index, input, prefix));
            continue;
        }
        if let Some((_, port)) = call_results
            .live_at
            .get(&point)
            .into_iter()
            .flatten()
            .find(|(result, _)| *result == value)
        {
            let origin = (port.clone(), prefix);
            if result.as_ref().is_some_and(|old| old != &origin) {
                return None;
            }
            result = Some(origin);
            continue;
        }
        let before_count = pending.len();
        pending.extend(semantics.predecessor_edges(point).map(|(_, edge)| {
            (
                edge.source_point,
                semantics
                    .point(edge.source_point)
                    .expect("a control predecessor exists")
                    .events
                    .len(),
                value,
                prefix.clone(),
            )
        }));
        if pending.len() == before_count {
            return None;
        }
    }
    result
}

/// A may-origin only. It cannot bind a port, but a failed exact proof for a
/// possibly returned member must leave boundary coverage open.
fn possible_call_result_member(
    procedure: &ProcedureHandle,
    call_results: &CallResultIndex,
    point: ProgramPointId,
    event_index: u32,
) -> bool {
    let semantics = procedure.semantics();
    let Some(SemanticEffect::MemoryLoad { location, .. }) = semantics
        .point(point)
        .and_then(|row| row.events.get(event_index as usize))
        .map(|event| &event.effect)
    else {
        return false;
    };
    let Some(base) = semantics
        .memory_location(*location)
        .and_then(|row| match row.kind {
            MemoryLocationKind::Field { base, .. }
            | MemoryLocationKind::Property { base, .. }
            | MemoryLocationKind::Index { base, .. } => Some(base),
            _ => None,
        })
    else {
        return false;
    };
    let mut pending = vec![base];
    let mut seen = HashSet::new();
    while let Some(value) = pending.pop() {
        if !seen.insert(value) {
            continue;
        }
        if call_results.results.contains(&value) {
            return true;
        }
        pending.extend(call_results.sources.get(&value).into_iter().flatten());
    }
    false
}

/// The call results and value producers of one procedure, built once for the
/// per-read searches of `reaching_call_result` and
/// `possible_call_result_member`.
struct CallResultIndex {
    /// Call results by the normal continuation where they become live, in
    /// call and port order.
    live_at: HashMap<ProgramPointId, Vec<(ValueId, PartialFlowPort)>>,
    results: HashSet<ValueId>,
    /// The assignment and value-flow sources of each value.
    sources: HashMap<ValueId, Vec<ValueId>>,
    projected: HashSet<(ProgramPointId, usize)>,
}

impl CallResultIndex {
    fn new(procedure: &ProcedureHandle, snapshot: &ValueFlowSnapshot) -> Self {
        let semantics = procedure.semantics();
        let direct_awaits = DirectAwaits::of(procedure);
        let projected = snapshot
            .payload_projection()
            .replacements
            .iter()
            .map(|row| (row.point, row.event as usize))
            .collect::<HashSet<_>>();
        let mut live_at = HashMap::<_, Vec<_>>::new();
        let mut results = HashSet::new();
        for call in semantics.call_sites() {
            for (port, _) in call_port_values(call) {
                let PartialFlowPort::CallResult { ordinal, .. } = port else {
                    continue;
                };
                let (value, continuation) = direct_awaits
                    .call_result_delivery(call, ordinal)
                    .expect("call_port_values yields only present call results");
                results.insert(value);
                if let ControlContinuation::Target(point) = continuation {
                    live_at.entry(point).or_default().push((value, port));
                }
            }
        }
        let mut sources = HashMap::<_, Vec<_>>::new();
        for (point, index, event) in semantics.points().iter().flat_map(|point| {
            point
                .events
                .iter()
                .enumerate()
                .map(move |(index, event)| (point.id, index, event))
        }) {
            if projected.contains(&(point, index)) {
                continue;
            }
            match event.effect {
                SemanticEffect::Assignment {
                    target,
                    value: source,
                }
                | SemanticEffect::ValueFlow { target, source, .. } => {
                    sources.entry(target).or_default().push(source);
                }
                _ => {}
            }
        }
        Self {
            live_at,
            results,
            sources,
            projected,
        }
    }
}

pub fn input_port_seed(
    procedure: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    port: &PartialFlowPort,
) -> Option<ExtraSeed> {
    let semantics = procedure.semantics();
    let entry = semantics.entry_point();
    let port_endpoint = |kind| {
        ValueFlowEndpoint::Port(
            ProcedurePortHandle::new(procedure.clone(), kind)
                .expect("an input port of the procedure is a valid port handle"),
        )
    };
    let seed = match port {
        PartialFlowPort::Receiver => ExtraSeed {
            point: entry,
            phase: ExtraPhase::BeforeEffects,
            carrier: port_endpoint(ProcedurePortKind::Receiver),
        },
        PartialFlowPort::Parameter { ordinal } => ExtraSeed {
            point: entry,
            phase: ExtraPhase::BeforeEffects,
            carrier: port_endpoint(ProcedurePortKind::Parameter { ordinal: *ordinal }),
        },
        PartialFlowPort::Capture { slot } => ExtraSeed {
            point: entry,
            phase: ExtraPhase::BeforeEffects,
            carrier: port_endpoint(ProcedurePortKind::Capture { slot: *slot }),
        },
        PartialFlowPort::Heap {
            root,
            selectors,
            tail,
        } if !matches!(root.as_ref(), PartialFlowPort::CallResult { .. }) => {
            let (point, phase, formal) = match &**root {
                PartialFlowPort::CallReceiver { call }
                | PartialFlowPort::CallArgument { call, .. } => {
                    let row = semantics.call_site(*call)?;
                    let value = crate::analyzer::semantic::partial_flow::ports::call_input_value(
                        row, root,
                    )?;
                    let value = procedure.value_handle(value)?;
                    let formal = port_of_endpoint(&ValueFlowEndpoint::for_value(value))?;
                    let ControlContinuation::Target(point) = row.normal_continuation else {
                        return None;
                    };
                    (point, ExtraPhase::AfterEffects, formal)
                }
                _ => (entry, ExtraPhase::BeforeEffects, (**root).clone()),
            };
            let carrier = snapshot
                .relations()
                .iter()
                .flat_map(|relation| [&relation.source, &relation.target])
                .find(|endpoint| {
                    matches!(endpoint, ValueFlowEndpoint::Location(_))
                        && matches!(port_of_endpoint(endpoint), Some(PartialFlowPort::Heap {
                            root, selectors: member, tail: member_tail
                        }) if *root == formal && member == *selectors && member_tail == *tail)
                })?
                .clone();
            ExtraSeed {
                point,
                phase,
                carrier,
            }
        }
        PartialFlowPort::Heap { root, .. }
            if matches!(root.as_ref(), PartialFlowPort::CallResult { .. }) =>
        {
            let call_results = CallResultIndex::new(procedure, snapshot);
            let carrier = snapshot.relations().iter().find_map(|relation| {
                (call_result_member_port(
                    procedure,
                    snapshot,
                    &call_results,
                    relation.point.id(),
                    relation.event_index,
                    &relation.source,
                )
                .as_ref()
                    == Some(port))
                .then(|| relation.source.clone())
            })?;
            let PartialFlowPort::CallResult { call, ordinal } = root.as_ref() else {
                unreachable!()
            };
            let row = semantics
                .call_site(*call)
                .expect("a call-result member names a live call");
            let ControlContinuation::Target(point) =
                DirectAwaits::call_result_delivery_for(procedure, row, *ordinal)
                    .map_or(row.normal_continuation, |(_, continuation)| continuation)
            else {
                return None;
            };
            ExtraSeed {
                point,
                phase: ExtraPhase::AfterEffects,
                carrier,
            }
        }
        PartialFlowPort::CallResult { call, ordinal } => {
            let row = semantics
                .call_site(*call)
                .expect("a call-result port names a call of its procedure");
            let (value, ControlContinuation::Target(point)) =
                DirectAwaits::call_result_delivery_for(procedure, row, *ordinal)?
            else {
                return None;
            };
            ExtraSeed {
                point,
                phase: ExtraPhase::AfterEffects,
                carrier: ValueFlowEndpoint::for_value(
                    procedure
                        .value_handle(value)
                        .expect("a call's result is a live value"),
                ),
            }
        }
        PartialFlowPort::CallReceiverSlot {
            call,
            slot,
            phase: CallSlotPhase::After,
        } => {
            let row = semantics.call_site(*call)?;
            let ControlContinuation::Target(point) = row.normal_continuation else {
                return None;
            };
            let Some(crate::analyzer::semantic::oracle::value_flow::ClosedCallSlots::Available(
                bound,
            )) = snapshot.closed_call_slots(*call)
            else {
                return None;
            };
            let location = bound.iter().find(|(bound, _)| bound == slot)?.1.clone();
            ExtraSeed {
                point,
                phase: ExtraPhase::AfterEffects,
                carrier: ValueFlowEndpoint::Location(Box::new(location)),
            }
        }
        PartialFlowPort::CallThrown { call } => {
            let row = semantics
                .call_site(*call)
                .expect("a call-thrown port names a call of its procedure");
            let ControlContinuation::Target(point) = row.exceptional_continuation else {
                return None;
            };
            ExtraSeed {
                point,
                phase: ExtraPhase::AfterEffects,
                carrier: ValueFlowEndpoint::for_value(
                    procedure
                        .value_handle(row.thrown?)
                        .expect("a call's thrown value is a live value"),
                ),
            }
        }
        _ => return None,
    };
    Some(seed)
}

/// The carriers of a caller's `snapshot` that name the location a callee's
/// heap input port reads at one call: the callee's access path `selectors`
/// with `tail`, appended to `origin`, one caller location that backs the
/// bound actual. The result is what an extended run observes before the
/// call's effects. It is empty when no relation of the caller
/// names that location: the caller never wrote or read it, so it holds no
/// value the caller put there.
///
/// The appended selectors follow the plan's call-location substitution. An
/// exact index names a value of the callee, so it matches any index of the
/// caller; an index wildcard, an inexact origin or a summary tail makes the
/// caller path a summary. Field selectors use the caller's spelling of the
/// member, since use-site locators can carry different declaration chains.
pub fn caller_location_carriers(
    snapshot: &ValueFlowSnapshot,
    origin: &AbstractLocation,
    selectors: &[HeapSelector],
    tail: AccessPathTail,
) -> Vec<ValueFlowEndpoint> {
    let mut wanted = heap_selectors(origin.path().selectors()).into_vec();
    let mut lossy = !origin.path().is_exact() || tail == AccessPathTail::Summary;
    for selector in selectors {
        wanted.push(match selector {
            HeapSelector::ExactIndex(_) | HeapSelector::AnyIndex => {
                lossy = true;
                HeapSelector::AnyIndex
            }
            HeapSelector::Field(field) => {
                HeapSelector::Field(caller_member_locator(field, snapshot.procedure()))
            }
            other => other.clone(),
        });
    }
    let wanted_tail = if lossy {
        AccessPathTail::Summary
    } else {
        AccessPathTail::Exact
    };
    let mut carriers = Vec::new();
    let mut seen = HashSet::new();
    for endpoint in snapshot
        .relations()
        .iter()
        .flat_map(|relation| [&relation.source, &relation.target])
    {
        let ValueFlowEndpoint::Location(location) = endpoint else {
            continue;
        };
        let path = location.path();
        if path.root() == origin.path().root()
            && path.tail() == wanted_tail
            && *heap_selectors(path.selectors()) == *wanted
            && seen.insert(endpoint)
        {
            carriers.push(endpoint.clone());
        }
    }
    carriers
}

/// Spell a member from a callee location with the caller's use-site scope.
/// The source anchor identifies the member; the enclosing declaration can
/// differ between procedures that access it.
fn caller_member_locator(
    locator: &crate::analyzer::semantic::SemanticLocator,
    caller: &ProcedureHandle,
) -> crate::analyzer::semantic::SemanticLocator {
    let caller_locator = caller.semantics().locator();
    let use_site_scope = locator
        .declaration()
        .segments()
        .last()
        .is_some_and(|segment| {
            matches!(
                segment.kind(),
                crate::analyzer::semantic::DeclarationSegmentKind::Function
                    | crate::analyzer::semantic::DeclarationSegmentKind::Method
                    | crate::analyzer::semantic::DeclarationSegmentKind::Constructor
                    | crate::analyzer::semantic::DeclarationSegmentKind::Initializer
                    | crate::analyzer::semantic::DeclarationSegmentKind::LocalFunction
                    | crate::analyzer::semantic::DeclarationSegmentKind::Lambda
                    | crate::analyzer::semantic::DeclarationSegmentKind::Closure
                    | crate::analyzer::semantic::DeclarationSegmentKind::AnonymousCallable
            )
        });
    if !use_site_scope
        || locator.mount() != caller_locator.mount()
        || locator.path() != caller_locator.path()
    {
        return locator.clone();
    }
    crate::analyzer::semantic::SemanticLocator::new(
        locator.mount(),
        locator.path().clone(),
        locator.language(),
        caller_locator.declaration().clone(),
        locator.role(),
        locator.anchor(),
    )
}

/// The spelling of a returned member in a proven caller continuation.
pub fn caller_returned_member_locator(
    locator: &crate::analyzer::semantic::SemanticLocator,
    caller: &ProcedureHandle,
) -> crate::analyzer::semantic::SemanticLocator {
    caller_member_locator(locator, caller)
}

/// Substitute a callee read into a caller origin without strengthening its
/// selector evidence. A foreign or unknown index denotes a summarized cell.
#[doc(hidden)]
pub fn caller_read_location(
    procedure: &ProcedureHandle,
    origin: &AbstractLocation,
    selectors: &[HeapSelector],
    tail: AccessPathTail,
) -> AbstractLocation {
    let mut summarized = !origin.path().is_exact() || tail == AccessPathTail::Summary;
    let mut path = origin.path().selectors().to_vec();
    for selector in selectors {
        path.push(match selector {
            HeapSelector::Field(field) => AccessSelector::Field(
                ScopedSemanticLocator::new(
                    procedure.artifact().clone(),
                    caller_member_locator(field, procedure),
                )
                .expect("a substituted field belongs to the caller's mount"),
            ),
            HeapSelector::Property(name) => AccessSelector::Property(name.to_string()),
            HeapSelector::ConstantIndex(index) => AccessSelector::Index(IndexSelector::Constant(
                index.parse().expect("a constant heap index is an integer"),
            )),
            HeapSelector::ExactIndex(_) | HeapSelector::AnyIndex => {
                summarized = true;
                AccessSelector::Index(IndexSelector::Any)
            }
        });
    }
    // Both input paths are already bounded. Retain their full substitution:
    // applying the default limit again could silently drop a read.
    let mut limits = OracleLimits::default().values();
    limits.access_path_length = path.len().max(1);
    let limits = OracleLimits::new(limits).expect("the substituted path bound is positive");
    let tail = if summarized {
        AccessPathTail::Summary
    } else {
        AccessPathTail::Exact
    };
    let path = AccessPath::bounded(origin.path().root().clone(), path, tail, limits)
        .expect("a caller read extends a validated path");
    AbstractLocation::new(origin.object().clone(), path)
        .expect("a substituted read preserves its origin object")
}

/// Substitute an exact callee read into a caller origin. Inexact selectors
/// retain the ordinary carrier matching rather than acquiring prefix taint.
pub fn caller_exact_read_location(
    procedure: &ProcedureHandle,
    origin: &AbstractLocation,
    selectors: &[HeapSelector],
    tail: AccessPathTail,
) -> Option<AbstractLocation> {
    if !origin.path().is_exact()
        || tail != AccessPathTail::Exact
        || selectors.iter().any(|selector| {
            matches!(
                selector,
                HeapSelector::ExactIndex(_) | HeapSelector::AnyIndex
            )
        })
    {
        return None;
    }
    let location = caller_read_location(procedure, origin, selectors, tail);
    debug_assert!(location.path().is_exact());
    Some(location)
}

/// The partial flows of every procedure of one validated artifact, projected
/// from the file alone. Index `i` is procedure `i`. A projection
/// that fails, or either stage exhausting its budget, records that procedure's
/// head; the others are still computed. `None` means the request was cancelled.
#[doc(hidden)]
pub fn parse_time_partial_flows(
    artifact: &Arc<SemanticArtifact>,
    syntax: &PreparedSyntaxTree,
    cancellation: &CancellationToken,
) -> Option<Vec<ProcedurePartialFlows>> {
    parse_time_partial_flows_with_limits(artifact, syntax, cancellation, OracleLimits::default())
}

/// [`parse_time_partial_flows`] under explicit oracle limits. Production uses
/// the defaults; tests pass small limits to reach a real capacity truncation
/// without a procedure of thousands of relations.
#[doc(hidden)]
pub fn parse_time_partial_flows_with_limits(
    artifact: &Arc<SemanticArtifact>,
    syntax: &PreparedSyntaxTree,
    cancellation: &CancellationToken,
    limits: OracleLimits,
) -> Option<Vec<ProcedurePartialFlows>> {
    parse_time_partial_flows_impl::<false>(artifact, syntax, cancellation, limits, None)
        .map(|result| result.flows)
}

/// Parse-time rows and indices whose own fixed traversal limit was exhausted.
#[doc(hidden)]
pub struct ParseTimePartialFlows {
    pub flows: Vec<ProcedurePartialFlows>,
    pub fixed_limit_exceeded: Box<[u32]>,
}

/// Produce the partial-flow rows for an ordinary parse-time publication.
#[doc(hidden)]
pub fn produce_parse_time_partial_flows(
    artifact: &Arc<SemanticArtifact>,
    syntax: &PreparedSyntaxTree,
    cancellation: &CancellationToken,
) -> Option<ParseTimePartialFlows> {
    parse_time_partial_flows_impl::<true>(
        artifact,
        syntax,
        cancellation,
        OracleLimits::default(),
        None,
    )
}

/// Produces the same rows, retaining complete flow computations
/// only for the audited Rust file-local inputs.
#[doc(hidden)]
pub fn parse_time_partial_flows_cached(
    artifact: &Arc<SemanticArtifact>,
    syntax: &PreparedSyntaxTree,
    cancellation: &CancellationToken,
    producer_epoch: &str,
    ir_digests: &[Option<StableDigest>],
    file_anchor: SourceAnchor,
    cache: &ParseTimePartialFlowCache,
) -> Option<ParseTimePartialFlows> {
    debug_assert_eq!(
        artifact.key().language().language(),
        brokk_bifrost_core::analyzer::model::Language::Rust,
    );
    parse_time_partial_flows_impl::<true>(
        artifact,
        syntax,
        cancellation,
        OracleLimits::default(),
        Some((
            cache,
            ParseTimeFlowInputs::new(artifact, syntax, producer_epoch, ir_digests, file_anchor),
        )),
    )
}

fn parse_time_partial_flows_impl<const RETIRE_LOCAL_CARRIERS: bool>(
    artifact: &Arc<SemanticArtifact>,
    syntax: &PreparedSyntaxTree,
    cancellation: &CancellationToken,
    limits: OracleLimits,
    cache: Option<(&ParseTimePartialFlowCache, ParseTimeFlowInputs)>,
) -> Option<ParseTimePartialFlows> {
    let handles = artifact.procedures().iter().map(|procedure| {
        artifact
            .procedure_handle(procedure.id())
            .expect("validated procedure")
    });
    let (flows, fixed_limit_exceeded) = solve_parse_time_handles::<RETIRE_LOCAL_CARRIERS>(
        handles,
        syntax,
        cancellation,
        limits,
        cache,
    )?;
    brokk_bifrost_core::profiling::note_with(|| {
        let exceeded = artifact
            .procedures()
            .iter()
            .zip(&flows)
            .filter(|(_, partial)| partial.outcome == PartialFlowOutcome::ExceededBudget)
            .map(|(procedure, _)| procedure.locator())
            .collect::<Vec<_>>();
        let truncated = artifact
            .procedures()
            .iter()
            .zip(&flows)
            .filter(|(_, partial)| partial.outcome == PartialFlowOutcome::Truncated)
            .map(|(procedure, _)| procedure.locator())
            .collect::<Vec<_>>();
        format!("partial_flows.heads exceeded_budget={exceeded:?} truncated={truncated:?}")
    });
    Some(ParseTimePartialFlows {
        flows,
        fixed_limit_exceeded,
    })
}

/// Isolated, unadmitted alternate results. The procedure handle and flows must
/// travel together; ordinary artifact handles continue to expose the base IR.
#[doc(hidden)]
pub struct CandidateMacroPartialFlows {
    pub procedure: crate::analyzer::semantic::ir::ProcedureHandle,
    pub partial: ProcedurePartialFlows,
}

impl CandidateMacroPartialFlows {
    /// Final IR-and-flow identity, including the status of the flow solve.
    pub fn materialization_id(&self) -> crate::analyzer::semantic::ids::StableDigest {
        Self::materialization_id_for(
            self.procedure.semantics().parts_materialization_id(),
            self.procedure.id(),
            &self.partial,
        )
    }

    /// Compute the same paired identity for row-decoded alternate parts.
    #[doc(hidden)]
    pub fn materialization_id_for(
        parts: crate::analyzer::semantic::ids::StableDigest,
        procedure: crate::analyzer::semantic::ProcedureId,
        partial: &ProcedurePartialFlows,
    ) -> crate::analyzer::semantic::ids::StableDigest {
        use std::hash::Hash;
        let mut digest = crate::analyzer::semantic::ids::SemanticDigestHasher::new(
            b"candidate-macro-ir-and-flows-v1",
        );
        parts.hash(&mut digest);
        procedure.hash(&mut digest);
        partial.hash(&mut digest);
        digest.finish_digest()
    }

    pub fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() - std::mem::size_of::<ProcedurePartialFlows>()
            + self.partial.retained_bytes()
    }
}

#[doc(hidden)]
pub fn candidate_macro_partial_flows_with_limits(
    artifact: &Arc<SemanticArtifact>,
    syntax: &PreparedSyntaxTree,
    cancellation: &CancellationToken,
    limits: OracleLimits,
) -> Option<Vec<CandidateMacroPartialFlows>> {
    let handles = artifact
        .procedures()
        .iter()
        .filter(|procedure| procedure.candidate_macro_alternate().is_some())
        .map(|procedure| {
            artifact
                .candidate_alternate_handle(procedure.id())
                .expect("validated alternate")
        })
        .collect::<Vec<_>>();
    let (flows, _) = solve_parse_time_handles::<false>(
        handles.iter().cloned(),
        syntax,
        cancellation,
        limits,
        None,
    )?;
    Some(
        handles
            .into_iter()
            .zip(flows)
            .map(|(procedure, partial)| CandidateMacroPartialFlows { procedure, partial })
            .collect(),
    )
}

/// The partial flows of one guarded candidate-macro alternate. They are not
/// stored with the publication: a query that selects the alternate solves
/// them on first use, with the same file-local host, limits and budgets as the
/// parse-time producer's base flows, so they equal what an eager solve
/// returns (#10379). `None` means the request was cancelled.
pub fn candidate_alternate_partial_flows(
    alternate: &crate::analyzer::semantic::ir::ProcedureHandle,
    syntax: &PreparedSyntaxTree,
    cancellation: &CancellationToken,
) -> Option<ProcedurePartialFlows> {
    assert!(alternate.is_candidate_alternate());
    let (mut flows, _) = solve_parse_time_handles::<false>(
        std::iter::once(alternate.clone()),
        syntax,
        cancellation,
        OracleLimits::default(),
        None,
    )?;
    assert_eq!(flows.len(), 1);
    flows.pop()
}

/// Parse-time flow results own no artifact. The region charges the retained
/// facts under the same budget as all other analyzer caches.
#[doc(hidden)]
#[derive(Clone)]
pub struct ParseTimePartialFlowCache(Arc<ParseTimePartialFlowCacheInner>);

struct ParseTimePartialFlowCacheInner {
    entries: BudgetedValueCache<StableDigest, CachedPartialFlows>,
    owner: RetentionBudget,
    hits: std::sync::atomic::AtomicUsize,
}

impl Drop for ParseTimePartialFlowCacheInner {
    fn drop(&mut self) {
        if self.entries.region().accounted_bytes() != 0 {
            self.entries.invalidate_all();
            self.entries.region().run_pending_tasks();
        }
    }
}

impl ParseTimePartialFlowCache {
    #[doc(hidden)]
    pub fn new(owner: &RetentionBudget) -> Self {
        Self(Arc::new(ParseTimePartialFlowCacheInner {
            entries: BudgetedValueCache::new(owner.region("store.parse-time-partial-flows", None)),
            owner: owner.clone(),
            hits: std::sync::atomic::AtomicUsize::new(0),
        }))
    }

    #[doc(hidden)]
    pub fn can_retain(&self) -> bool {
        let possible = self.optional_capacity() >= Self::minimum_entry_charge() as u64;
        if !possible && self.0.owner.accounted_bytes() > 0 {
            self.0.owner.run_pending_tasks();
        }
        possible
    }

    fn minimum_entry_charge() -> usize {
        ENTRY_OVERHEAD_BYTES
            + std::mem::size_of::<StableDigest>()
            + std::mem::size_of::<SourceAnchor>()
            + std::mem::size_of::<ProcedurePartialFlows>()
    }

    fn optional_capacity(&self) -> u64 {
        self.0
            .owner
            .capacity_bytes()
            .saturating_sub(self.0.owner.process_required_bytes())
    }

    fn can_fit(&self, key: &StableDigest, flows: &ProcedurePartialFlows) -> bool {
        let charge = CachedPartialFlows::retained_bytes_for(flows)
            .saturating_add(key.retained_bytes())
            .saturating_add(ENTRY_OVERHEAD_BYTES) as u64;
        let fits = charge <= self.optional_capacity().min(u64::from(u32::MAX));
        if !fits {
            // The early refusal skips region insertion, which would settle
            // the owner against any growth in process-required memory.
            self.0.owner.run_pending_tasks();
        }
        fits
    }

    /// Complete flow computations reused by this producer since it opened.
    #[doc(hidden)]
    pub fn hits(&self) -> usize {
        self.0.hits.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[doc(hidden)]
    pub fn stats(
        &self,
    ) -> (
        &'static str,
        brokk_bifrost_core::retention_budget::RegionStats,
    ) {
        (
            self.0.entries.region().name(),
            self.0.entries.region().stats(),
        )
    }
}

struct CachedPartialFlows {
    file_anchor: SourceAnchor,
    flows: ProcedurePartialFlows,
}

impl RetainedBytes for CachedPartialFlows {
    fn retained_bytes(&self) -> usize {
        Self::retained_bytes_for(&self.flows)
    }
}

impl CachedPartialFlows {
    fn retained_bytes_for(flows: &ProcedurePartialFlows) -> usize {
        std::mem::size_of::<SourceAnchor>().saturating_add(RetainedBytes::retained_bytes(flows))
    }

    fn for_file(
        &self,
        path: &crate::analyzer::semantic::WorkspaceRelativePath,
        anchor: SourceAnchor,
    ) -> ProcedurePartialFlows {
        let mut flows = self.flows.clone();
        if self.file_anchor != anchor {
            for port in &mut flows.ports {
                let mut current = port;
                while let PartialFlowPort::Heap {
                    root, selectors, ..
                } = current
                {
                    for selector in selectors {
                        if let HeapSelector::Field(locator) = selector
                            && locator.path() == path
                        {
                            locator.remount_file_declaration(self.file_anchor, anchor);
                        }
                    }
                    current = root;
                }
            }
        }
        flows
    }
}

// The call plan only queries formal stores for inputs that have a normal
// continuation. A proven target on a call with no inputs reads no callee IR.
fn local_storage_callee(call: &SemanticCallSite) -> Option<crate::analyzer::semantic::ProcedureId> {
    if let (
        ControlContinuation::Target(_),
        CallableTargetResolution::Proven(CallableTarget::Local(callee)),
    ) = (call.normal_continuation, &call.declared_targets)
        && (call.receiver.is_some() || !call.arguments.is_empty())
    {
        Some(*callee)
    } else {
        None
    }
}

struct ParseTimeFlowInputs {
    context: StableDigest,
    with_captures: Vec<Option<StableDigest>>,
    file_anchor: SourceAnchor,
}

impl ParseTimeFlowInputs {
    fn new(
        artifact: &SemanticArtifact,
        syntax: &PreparedSyntaxTree,
        epoch: &str,
        bodies: &[Option<StableDigest>],
        file_anchor: SourceAnchor,
    ) -> Self {
        assert_eq!(artifact.procedures().len(), bodies.len());
        let mut context = SemanticDigestHasher::new(b"parse-time-flow-context-v1");
        epoch.hash(&mut context);
        syntax.parse_variant().hash(&mut context);
        artifact.key().language().hash(&mut context);
        artifact.key().mount().hash(&mut context);
        artifact.key().path().hash(&mut context);
        for (capability, support) in artifact.capabilities().iter() {
            capability.hash(&mut context);
            support.hash(&mut context);
        }
        artifact
            .go_predeclared_builtin_assumptions()
            .hash(&mut context);
        let with_captures = artifact
            .procedures()
            .iter()
            .map(|procedure| {
                let mut digest = SemanticDigestHasher::new(b"parse-time-flow-projection-v1");
                bodies[procedure.id().index()]?.hash(&mut digest);
                // CaptureBind projection reads the child's destination location.
                // An unverified target prevents reuse of the enclosing projection.
                for capture in procedure.captures() {
                    bodies[capture.target.index()]?.hash(&mut digest);
                }
                Some(digest.finish_digest())
            })
            .collect();
        Self {
            context: context.finish_digest(),
            with_captures,
            file_anchor,
        }
    }

    fn key(
        &self,
        procedure: &crate::analyzer::semantic::ir::ProcedureSemantics,
    ) -> Option<StableDigest> {
        let mut digest = SemanticDigestHasher::new(b"parse-time-flow-solve-v1");
        self.context.hash(&mut digest);
        self.with_captures[procedure.id().index()]?.hash(&mut digest);
        // The fixpoint reads direct formal stores and a file-local projection
        // of a proven local callee. This is an IR read, not recursive flow
        // computation. Candidate sets and unknown targets are in the own IR.
        for call in procedure.call_sites() {
            if let Some(callee) = local_storage_callee(call) {
                self.with_captures[callee.index()]?.hash(&mut digest);
            }
        }
        Some(digest.finish_digest())
    }
}

fn solve_parse_time_handles<const RETIRE_LOCAL_CARRIERS: bool>(
    handles: impl Iterator<Item = crate::analyzer::semantic::ir::ProcedureHandle>,
    syntax: &PreparedSyntaxTree,
    cancellation: &CancellationToken,
    limits: OracleLimits,
    cached: Option<(&ParseTimePartialFlowCache, ParseTimeFlowInputs)>,
) -> Option<(Vec<ProcedurePartialFlows>, Box<[u32]>)> {
    let profile = profiling::enabled();
    let mut verify_elapsed = Duration::ZERO;
    let mut solve_elapsed = Duration::ZERO;
    let mut hits = 0usize;
    let bytes_before = cached
        .as_ref()
        .filter(|_| profile)
        .map_or(0, |(cache, _)| cache.0.entries.region().accounted_bytes());

    let host = FileLocalProjectionHost {
        syntax: Some(syntax),
    };
    let context = OracleCallContext::empty();
    let mut flows = Vec::new();
    let mut fixed_limit_exceeded = Vec::new();
    for handle in handles {
        if cancellation.is_cancelled() {
            return None;
        }
        let started = profile.then(Instant::now);
        let acquisition = cached.as_ref().and_then(|(cache, inputs)| {
            let key = inputs.key(handle.semantics())?;
            let (acquisition, _) = cache.0.entries.acquire(&key, cancellation);
            Some((cache, inputs.file_anchor, acquisition))
        });
        let leader = match acquisition {
            Some((_, anchor, BudgetedValueAcquisition::Cached { value })) => {
                if cancellation.is_cancelled() {
                    return None;
                }
                hits += 1;
                flows.push(value.for_file(handle.semantics().locator().path(), anchor));
                if let Some(started) = started {
                    verify_elapsed += started.elapsed();
                }
                continue;
            }
            Some((cache, anchor, BudgetedValueAcquisition::Leader { permit })) => {
                Some((cache, anchor, permit))
            }
            Some((_, _, BudgetedValueAcquisition::Cancelled)) => return None,
            Some((_, _, BudgetedValueAcquisition::Rejected)) | None => None,
        };
        if let Some(started) = started {
            verify_elapsed += started.elapsed();
        }

        let started = profile.then(Instant::now);
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, cancellation);
        let solve = |request: &mut SemanticRequest<'_>| {
            let projected = project_procedure_relations(&host, &handle, &context, limits, request);
            project_partial_flows::<RETIRE_LOCAL_CARRIERS>(
                &handle,
                projected,
                GuardProjectionMode::LegacyAutomatic,
                CallProjectionMasks::default(),
                request,
            )
        };
        let solved = if leader.is_some() {
            let judged = request.judged(solve);
            judged.value.map(|(result, reusable, fixed)| {
                (result, reusable && judged.reuse.is_content(), fixed)
            })
        } else {
            solve(&mut request)
        };
        let Some((mut result, reusable, fixed_limit_stop)) = solved else {
            if let Some((_, _, permit)) = leader {
                permit.publish_rejected();
            }
            return None;
        };
        if fixed_limit_stop
            && result.outcome == PartialFlowOutcome::ExceededBudget
            && request.budget.refusal_count() == 0
            && !cancellation.is_cancelled()
        {
            fixed_limit_exceeded
                .push(u32::try_from(flows.len()).expect("a procedure index fits u32"));
        }
        if let Some(started) = started {
            solve_elapsed += started.elapsed();
        }
        if let Some((cache, file_anchor, permit)) = leader {
            if reusable
                && !cancellation.soft_deadline_passed_unrecorded()
                && !cancellation.is_cancelled()
                && cache.can_fit(permit.key(), &result)
            {
                result = match permit.publish_retained(CachedPartialFlows {
                    file_anchor,
                    flows: result,
                }) {
                    Ok(retained) => retained.flows.clone(),
                    Err(unretained) => unretained.flows,
                };
            } else {
                // A follower falls back to its own solve immediately rather
                // than waiting for another potentially uncacheable leader.
                permit.publish_rejected();
            }
        }
        flows.push(result);
    }
    // compute_partial_flows reports a cancellation as an ExceededBudget head,
    // which is a different cause. A cancelled preparation holds no heads.
    if cancellation.is_cancelled() {
        return None;
    }
    if let Some((cache, _)) = cached {
        cache
            .0
            .hits
            .fetch_add(hits, std::sync::atomic::Ordering::Relaxed);
        profiling::note_with(|| {
            let resident = cache.0.entries.region().accounted_bytes();
            format!(
                "semantic_ir.partial_flows.reuse hits={hits} misses={} verify_ms={:.3} solve_ms={:.3} bytes_before={bytes_before} bytes_after={resident} region_lifetime_peak_bytes={} retention_capacity_bytes={}",
                flows.len() - hits,
                verify_elapsed.as_secs_f64() * 1000.0,
                solve_elapsed.as_secs_f64() * 1000.0,
                cache.0.entries.region().peak_accounted_bytes(),
                cache.0.owner.capacity_bytes(),
            )
        });
    }
    Some((flows, fixed_limit_exceeded.into_boxed_slice()))
}

/// Common status-preserving flow solve for both stored publication and query fallback.
pub fn partial_flows_from_projection(
    handle: &crate::analyzer::semantic::ProcedureHandle,
    projected: Result<
        SemanticOutcome<crate::analyzer::semantic::ValueFlowSnapshot>,
        crate::analyzer::semantic::SemanticProviderError,
    >,
    request: &mut SemanticRequest<'_>,
) -> Option<ProcedurePartialFlows> {
    partial_flows_from_projection_in_mode(
        handle,
        projected,
        GuardProjectionMode::LegacyAutomatic,
        request,
    )
}

/// Same status-preserving projection for query-local, mode-keyed products.
pub fn partial_flows_from_projection_in_mode(
    handle: &crate::analyzer::semantic::ProcedureHandle,
    projected: Result<
        SemanticOutcome<crate::analyzer::semantic::ValueFlowSnapshot>,
        crate::analyzer::semantic::SemanticProviderError,
    >,
    guard_mode: GuardProjectionMode,
    request: &mut SemanticRequest<'_>,
) -> Option<ProcedurePartialFlows> {
    partial_flows_from_projection_in_mode_with_call_masks(
        handle,
        projected,
        guard_mode,
        CallProjectionMasks::default(),
        request,
    )
}

/// Query-local head projection. Never publish or persist this masked result.
pub fn partial_flows_from_projection_in_mode_with_call_masks(
    handle: &ProcedureHandle,
    projected: Result<SemanticOutcome<ValueFlowSnapshot>, SemanticProviderError>,
    guard_mode: GuardProjectionMode,
    call_masks: CallProjectionMasks<'_>,
    request: &mut SemanticRequest<'_>,
) -> Option<ProcedurePartialFlows> {
    project_partial_flows::<false>(handle, projected, guard_mode, call_masks, request)
        .map(|(flows, _, _)| flows)
}

fn project_partial_flows<const RETIRE_LOCAL_CARRIERS: bool>(
    handle: &ProcedureHandle,
    projected: Result<SemanticOutcome<ValueFlowSnapshot>, SemanticProviderError>,
    guard_mode: GuardProjectionMode,
    call_masks: CallProjectionMasks<'_>,
    request: &mut SemanticRequest<'_>,
) -> Option<(ProcedurePartialFlows, bool, bool)> {
    let mut reusable = flow_projection_reusable(&projected);
    let mut fixed_limit_stop = false;
    let mut project = |snapshot: &ValueFlowSnapshot, request: &mut SemanticRequest<'_>| {
        match compute_partial_flows_filtered_impl::<PassThrough, false, RETIRE_LOCAL_CARRIERS>(
            handle,
            snapshot,
            &[],
            &[],
            false,
            &[],
            &[],
            guard_mode,
            call_masks,
            &mut PassThrough,
            request,
        ) {
            Ok(flows) => {
                reusable &= flows.reusable;
                fixed_limit_stop = flows.fixed_limit_stop;
                flows.result.partial
            }
            Err(never) => match never {},
        }
    };
    let flows = match projected {
        Ok(SemanticOutcome::Complete { value, .. }) => project(&value, request),
        Ok(SemanticOutcome::Cancelled { .. }) => return None,
        Ok(SemanticOutcome::ExceededBudget { .. }) => {
            ProcedurePartialFlows::without_flows(PartialFlowOutcome::ExceededBudget)
        }
        // An unresolved dispatch gap makes the projection incomplete while
        // its snapshot is still the answer for every relation it names. The
        // procedure is open, and its flows are the ones the snapshot proves.
        Ok(outcome) => match outcome.available_value() {
            Some(snapshot) => {
                let mut result = project(snapshot, request);
                match result.outcome {
                    // A budget stop records no flows and no label.
                    PartialFlowOutcome::ExceededBudget => {}
                    // The snapshot's candidate set was cut by a constant
                    // limit, so the relations are not all present. The head
                    // stays Truncated, which readers re-project. A Truncated
                    // head carries no text (the stored-head decoder rejects
                    // it); the outcome names the cause.
                    PartialFlowOutcome::Truncated => result.mark_open(),
                    PartialFlowOutcome::Complete => {
                        result.mark_open();
                        result.detail = Some(outcome.label().to_owned());
                    }
                    PartialFlowOutcome::Error => {
                        unreachable!("a solved snapshot never yields an error head")
                    }
                }
                result
            }
            None => ProcedurePartialFlows::failed(outcome.label().to_owned()),
        },
        Err(error) => ProcedurePartialFlows::failed(error.to_string()),
    };
    reusable &= flows.outcome == PartialFlowOutcome::Complete && !request.stop_observed();
    Some((flows, reusable, fixed_limit_stop))
}

#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn project_partial_flows_with_stop_cause_for_test(
    handle: &ProcedureHandle,
    projected: Result<SemanticOutcome<ValueFlowSnapshot>, SemanticProviderError>,
    request: &mut SemanticRequest<'_>,
) -> Option<(ProcedurePartialFlows, bool)> {
    project_partial_flows::<true>(
        handle,
        projected,
        GuardProjectionMode::LegacyAutomatic,
        CallProjectionMasks::default(),
        request,
    )
    .map(|(flows, _, fixed)| (flows, fixed))
}

fn flow_projection_reusable(
    projected: &Result<SemanticOutcome<ValueFlowSnapshot>, SemanticProviderError>,
) -> bool {
    projected.as_ref().is_ok_and(|outcome| {
        !matches!(
            outcome,
            SemanticOutcome::ExceededBudget { .. } | SemanticOutcome::Cancelled { .. }
        ) && outcome.available_value().is_some_and(|snapshot| {
            !snapshot.is_execution_dependent()
                && snapshot.coverage() != CandidateCoverage::Truncated
        })
    })
}

#[cfg(test)]
mod return_boundary_tests {
    use super::*;
    use crate::analyzer::semantic::{
        BlockId, EvidenceId, ProgramPoint, SelectedPayloadEvent, SelectedPayloadProjection,
        SemanticEvent, SourceMappingId, StableDigest,
    };
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn fixed_limit_attribution_excludes_projection_and_request_refusals() {
        use crate::analyzer::semantic::cfg::ProcedureCfgBuilder;
        use crate::analyzer::semantic::*;
        use brokk_bifrost_core::analyzer::model::LanguageDialect as SemanticLanguage;

        let anchor = SourceAnchor::new(
            SourceSpan::new(SourcePosition::new(0, 0, 0), SourcePosition::new(1, 0, 1)).unwrap(),
            0,
        );
        let declaration = DeclarationLocator::new(vec![
            DeclarationSegment::named(DeclarationSegmentKind::Function, "fixture", anchor, 0)
                .unwrap(),
        ])
        .unwrap();
        let mount = WorkspaceMountId::hash_bytes(b"fixed-limit-test");
        let path = WorkspaceRelativePath::new("fixture.rs").unwrap();
        let language =
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust);
        let locator = SemanticLocator::new(
            mount,
            path.clone(),
            language,
            declaration,
            SemanticRole::Procedure,
            anchor,
        );
        let (source, evidence) = (SourceMappingId::new(0), EvidenceId::new(0));
        let mut parts = ProcedureSemanticsParts::new(
            ProcedureId::new(0),
            locator.clone(),
            ProcedureKind::Function,
            source,
            evidence,
            ProcedureSemanticsParts::may_replace_properties(),
        );
        parts.source_mappings.push(SourceMapping {
            id: source,
            locator,
            kind: SourceMappingKind::Exact,
            ast_identity: None,
        });
        parts.evidence_rows.push(Evidence {
            id: evidence,
            proof: ProofStatus::Proven,
            completeness: EvidenceCompleteness::Complete,
            sources: Box::new([source]),
        });
        let mut builder = ProcedureCfgBuilder::new(parts, &SemanticBudget::default()).unwrap();
        let mut point = |effect| {
            builder
                .add_point(
                    vec![SemanticEvent::new(effect, source, evidence)],
                    source,
                    evidence,
                )
                .unwrap()
        };
        let entry = point(SemanticEffect::Entry);
        let interference = point(SemanticEffect::MemoryInterference);
        let normal = point(SemanticEffect::NormalExit);
        let exceptional = point(SemanticEffect::ExceptionalExit);
        for (from, to, kind) in [
            (entry, interference, ControlEdgeKind::Normal),
            (interference, normal, ControlEdgeKind::Normal),
            (interference, exceptional, ControlEdgeKind::Exceptional),
        ] {
            builder
                .add_edge(ControlEdge {
                    source_point: from,
                    target_point: to,
                    kind,
                    source,
                    evidence,
                })
                .unwrap();
        }
        let parts = builder
            .finish_with_work(&CancellationToken::new())
            .unwrap()
            .0;
        let key = SemanticArtifactKey::new(
            mount,
            path,
            language,
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"fixed-limit"),
            },
            AdapterSemanticsVersion::new("test", StableDigest::sha256(b"test")).unwrap(),
            SemanticIrVersion::from_digest(StableDigest::sha256(b"test")),
            ConfigurationFingerprint::hash_bytes(b"test"),
            DependencyFingerprint::hash_bytes(b"test"),
        );
        let artifact = Arc::new(
            SemanticArtifact::try_new(key, tree_sitter_adapter_capabilities().build(), vec![parts])
                .unwrap(),
        );
        let handle = artifact.procedure_handle(ProcedureId::new(0)).unwrap();
        let snapshot = ValueFlowSnapshot::new(
            handle.clone(),
            OracleCallContext::empty(),
            vec![],
            CandidateCoverage::Exhaustive,
            OracleLimits::default(),
        )
        .unwrap();
        let cancellation = CancellationToken::new();
        let mut budget = SemanticBudget::producer();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let refusal = SemanticBudgetExceeded::new(SemanticBudgetDimension::Values, 1, 2);
        let (flows, _, fixed) = project_partial_flows::<false>(
            &handle,
            Ok(SemanticOutcome::ExceededBudget {
                partial: None,
                exceeded: refusal,
                work: SemanticWork::default(),
            }),
            GuardProjectionMode::LegacyAutomatic,
            CallProjectionMasks::default(),
            &mut request,
        )
        .unwrap();
        assert_eq!(flows.outcome, PartialFlowOutcome::ExceededBudget);
        assert!(!fixed);
        let execution = SemanticExecutionBudget::for_fixpoint(1);
        let mut budget = SemanticBudget::producer();
        let mut request =
            SemanticRequest::with_execution_budget(&mut budget, &cancellation, &execution);
        let solve = |request: &mut SemanticRequest<'_>| {
            compute_partial_flows_filtered_impl::<PassThrough, false, false>(
                &handle,
                &snapshot,
                &[],
                &[],
                false,
                &[],
                &[],
                GuardProjectionMode::LegacyAutomatic,
                CallProjectionMasks::default(),
                &mut PassThrough,
                request,
            )
            .unwrap()
        };
        let mut small_budget = SemanticBudget::new(SemanticWork::uniform(1)).unwrap();
        let mut small_request = SemanticRequest::new(&mut small_budget, &cancellation);
        let ownership_stop = solve(&mut small_request);
        assert_eq!(
            ownership_stop.result.partial.outcome,
            PartialFlowOutcome::ExceededBudget
        );
        assert!(!ownership_stop.fixed_limit_stop);
        assert!(small_budget.refusal_count() > 0);
        let query_stop = solve(&mut request);
        assert_eq!(
            query_stop.result.partial.outcome,
            PartialFlowOutcome::ExceededBudget
        );
        assert!(!query_stop.fixed_limit_stop);
        FIXPOINT_LIMIT_FOR_TEST.with(|limit| limit.set(1));
        let mut budget = SemanticBudget::producer();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let fixed_stop = solve(&mut request);
        FIXPOINT_LIMIT_FOR_TEST.with(|limit| limit.set(MAX_PARTIAL_FLOW_FACT_VISITS));
        assert_eq!(
            fixed_stop.result.partial.outcome,
            PartialFlowOutcome::ExceededBudget
        );
        assert!(fixed_stop.fixed_limit_stop);
    }

    #[test]
    #[hardwon("#12250: one selected return arm must not certify another arm without a replacement")]
    fn partial_flow_selected_return_certificates_cover_every_arm() {
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        let points = [0, 1].map(|id| ProgramPoint {
            id: ProgramPointId::new(id),
            block: BlockId::new(id),
            events: vec![
                SemanticEvent::new(
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Return,
                        source: ValueId::new(0),
                        target: ValueId::new(1),
                    },
                    source,
                    evidence,
                ),
                SemanticEvent::new(
                    SemanticEffect::ProcedureReturn {
                        value: Some(ValueId::new(1)),
                    },
                    source,
                    evidence,
                ),
            ]
            .into_boxed_slice(),
            source,
            evidence,
        });
        let replacement = |point| SelectedPayloadEvent {
            point,
            event: 0,
            relations: Box::default(),
            constructor_path: None,
            exclusive_variant_output: None,
            absent_variant_outputs: Box::default(),
        };
        let mut projection = SelectedPayloadProjection {
            identity: Some(StableDigest::sha256(b"test-only-12250")),
            replacements: vec![replacement(points[0].id)].into_boxed_slice(),
            limitations: Box::default(),
        };
        let published = HashSet::new();
        assert!(!selected_return_boundaries_are_certified(
            &points,
            &projection,
            &published
        ));
        projection.replacements = points.iter().map(|point| replacement(point.id)).collect();
        assert!(
            selected_return_boundaries_are_certified(&points, &projection, &published),
            "both proven empty returns certify their own events"
        );
        projection.replacements[1].event = 1;
        assert!(
            !selected_return_boundaries_are_certified(&points, &projection, &published),
            "a completion replacement cannot stand in for its producing event"
        );

        let mut indexed = points[1].clone();
        indexed.events = vec![SemanticEvent::new(
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::IndexedReturn { ordinal: 0 },
                source: ValueId::new(0),
                target: ValueId::new(1),
            },
            source,
            evidence,
        )]
        .into_boxed_slice();
        projection.replacements[1].event = 0;
        assert!(selected_return_boundaries_are_certified(
            &[points[0].clone(), indexed.clone()],
            &projection,
            &published
        ));
        projection.replacements = vec![replacement(points[0].id)].into_boxed_slice();
        assert!(
            !selected_return_boundaries_are_certified(
                &[points[0].clone(), indexed],
                &projection,
                &published
            ),
            "an indexed return needs its own producing-event proof too"
        );
    }
}
