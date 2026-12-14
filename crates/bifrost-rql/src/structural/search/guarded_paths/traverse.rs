//! Acyclic path enumeration and row assembly for one procedure.
//!
//! A path is a simple path through the control-flow graph from the entry to
//! the event point. Loops are never unrolled: a back edge to a point already on
//! the path is not followed, and every loop that can reach the event is
//! reported as open cross-iteration state instead.

use super::analysis::*;
use super::guard_identity::GuardIdentity;
use super::held::HeldContext;
use super::irrelevance::GuardRead;
use super::*;
use crate::analyzer::semantic::cfg_algorithms::{
    CfgAlgorithmBudget, CfgAlgorithmRequest, DenseUsizeGraph, Dominators, FeasibleSuccessors,
    LoopEntryStructure, Reachability, ReachabilityScratch, dominators, forward_reachability,
    guard_predicate_values, reverse_reachability, strongly_connected_components,
};
use crate::analyzer::semantic::{
    ControlEdge, ControlEdgeId, ControlEdgeKind, GuardPredicate, ProgramPointId,
    ReturnTransferKind, SemanticEffect, SourceMappingId,
};
use crate::text_utils::compute_line_starts;
use std::ops::Range as ByteRange;
use tree_sitter::Node;

pub(super) mod families;

#[cfg(test)]
thread_local! {
    pub(super) static EDGE_RENDERS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static RENDERED_EDGES: std::cell::RefCell<std::collections::HashMap<ControlEdgeId, usize>> = std::cell::RefCell::new(std::collections::HashMap::new());
    pub(super) static REACHING_ENTRIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Zero optional headroom exercises recomputation without changing mandatory admission.
    pub(super) static VERIFY_SCC_FAST_PATH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(super) static MEMO_HEADROOM: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
    /// Compare every event's families with a plain route enumeration.
    pub(super) static ORACLE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Nested inlining exposed raw held facts to an enclosing arm.
    pub(super) static RAW_SUMMARY_UPDATES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Forget the memoized arm sets before each event, so a test can compare
    /// a run that reuses them across events with one that does not.
    pub(super) static NO_CROSS_EVENT_MEMO: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Build event summaries in reverse to exercise cross-event memo independence.
    pub(super) static REVERSE_EVENT_ORDER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// How many of those were an event's header or scratch.
    pub(super) static EVENT_ADMISSION_RETRIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many answer admissions were refused until the optional cache and proofs were released.
    pub(super) static OPTIONAL_RELEASE_RETRIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many times the guard cache was dropped because the account refused it.
    pub(super) static GUARD_CACHE_REFUSALS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Exercise admission and eviction of raw value-hammock groups.
    pub(super) static VALUE_INDEX_EXTRA_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static VALUE_INDEX_REFUSALS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static VALUE_INDEX_REQUEST_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static VALUE_INDEX_PRE_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static VALUE_HELD_INDEX_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static VALUE_INDEX_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static VALUE_INDEX_WORK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static VALUE_INDEX_EVICTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static VALUE_INDEX_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static RAW_ARM_CACHE_PRESSURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(super) static VALUE_RAW_REFUSALS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Region bytes currently charged to raw walks and evictable entries.
    pub(super) static VALUE_RAW_REGION_LIVE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static VALUE_RAW_REGION_ACTUAL: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static VALUE_RAW_REGION_ACTUAL_PEAK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static VALUE_RAW_REGION_PEAK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static VALUE_RAW_REGION_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static VALUE_RAW_REGION_REFUSALS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static VALUE_RAW_REGION_HEADROOM: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
    pub(super) static VALUE_RAW_EVICTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// The account charge just before a raw-region admission, and the full
    /// admission request, which includes the walk's polarity arrays.
    pub(super) static VALUE_RAW_ADMISSION_BASE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static VALUE_RAW_ADMISSION_REQUEST: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Guard-universe polarity array bytes held by live raw walks.
    pub(super) static VALUE_RAW_ARRAY_LIVE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static VALUE_RAW_ARRAY_PEAK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Force optional raw-arm refusal while keeping ordinary admissions intact.
    pub(super) static VALUE_INDEX_HEADROOM: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
    pub(super) static VALUE_PROOF_REFUSALS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Deferred candidates whose tested keys the promotion proof compared with
    /// one candidate's tested keys in its overlap scan.
    pub(super) static VALUE_OVERLAP_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Copy-chain propagation steps performed while building a family's
    /// skeleton guard reach.
    pub(super) static VALUE_GUARD_REACH_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Guard edges examined latest-first, and how many started a propagation
    /// because their binding was not finalized yet.
    pub(super) static VALUE_GUARD_REACH_EDGES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static VALUE_GUARD_REACH_ROOTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static VALUE_FALLBACK_BRANCHES: std::cell::RefCell<BTreeSet<ProgramPointId>> = const { std::cell::RefCell::new(BTreeSet::new()) };
    pub(super) static PROMOTED_CHARGES: std::cell::RefCell<Vec<(usize, usize, usize)>> = const { std::cell::RefCell::new(Vec::new()) };
    pub(super) static VALUE_OUTPUT_HEADROOM: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
    pub(super) static VALUE_PROMOTION_HEADROOM: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
    pub(super) static VALUE_RAW_HEADROOM: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
    pub(super) static VALUE_RAW_REFUSE_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Targets of calls whose points a test makes fold blockers.
    pub(super) static FOLD_BLOCKER_TARGETS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// A witness target at an ordered IR effect, independent of classified events.
pub(super) struct PointTarget {
    pub(super) point: ProgramPointId,
    pub(super) effect_index: usize,
    pub(super) source: crate::analyzer::semantic::SourceMappingId,
    pub(super) operands: Vec<crate::analyzer::semantic::ValueId>,
    /// False when the target can read additional values not represented here.
    pub(super) operands_complete: bool,
    pub(super) call_site: Option<crate::analyzer::semantic::CallSiteId>,
}

#[derive(Clone, Copy)]
pub(super) enum WitnessTarget<'a> {
    Event(usize),
    Point(&'a PointTarget),
}

/// One simple path from the entry to an event point.
#[derive(Clone)]
pub(super) struct LocalPath<'a> {
    pub(super) points: &'a [ProgramPointId],
    pub(super) edges: &'a [ControlEdgeId],
    pub(super) collapsed_branches: &'a [ProgramPointId],
    /// Interior calls of the collapsed hammocks, as event indexes in `(point, event)` order.
    pub(super) may_prior: &'a [usize],
    /// Decisions folded into alternatives, in route order.
    pub(super) folds: &'a [families::FoldStep],
    /// The canonical sequence that identifies this route within its event:
    /// the skeleton's choice edges, then every fold with its env group and arms.
    pub(super) identity: &'a [u32],
}

/// Observes a family's ordered skeleton while the analysis window is open.
/// A callback retains only its bounded projection and charges it separately.
pub(super) type SkeletonObserver<'a> = dyn FnMut(
        &LocalPath<'_>,
        &PathParts,
        &mut SemanticQueryContext<'_>,
        &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
    ) -> Result<(), Truncation>
    + 'a;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Truncation {
    None,
    BudgetRefused,
    Cancelled,
}

/// How many straight-line points a continuation search follows.
const CONTINUATION_HORIZON: usize = 64;

/// A row plus the keys that order it deterministically.
pub(super) struct RowDraft {
    pub(super) row: CodeQueryGuardedPath,
    pub(super) event_location: Option<(ProjectFile, Option<ByteRange<usize>>)>,
    pub(super) sort_key: Vec<u32>,
    pub(super) event_ordinal: (usize, usize),
}

/// Everything one procedure contributes to a row about the path to one of its
/// events: an interprocedural row concatenates one of these per call frame.
pub(super) struct PathParts {
    pub(super) payload: Option<super::payload::ExitPayload>,
    /// The receiver and formal state the route reads and writes; present
    /// whenever `payload` is.
    pub(super) effects: Option<super::state_effects::RouteEffects>,
    /// Raw family retained only by the exhaustive test oracle.
    #[cfg(test)]
    pub(super) oracle_segment: Option<families::Segment>,
    pub(super) collapsed_branches: Vec<GuardedPathCollapsedBranch>,
    pub(super) guards: Vec<GuardedPathGuard>,
    pub(super) non_constant_guards: usize,
    pub(super) anchor: bool,
    pub(super) feasibility: GuardedPathFeasibility,
    pub(super) prior: Vec<GuardedPathPriorEvent>,
    pub(super) may_prior: Vec<GuardedPathMayPriorEvent>,
    pub(super) loops: Vec<GuardedPathLoopSummary>,
    pub(super) held: Vec<GuardedPathHeldValue>,
    /// Structured omitted predecessors retained for inter-frame union.
    pub(super) omitted: Vec<LocatedOmitted>,
    /// Where this frame's list-detail omitted aggregate is emitted, present
    /// exactly when `omitted` is not empty. The row emits the aggregate once
    /// when it is finished, so a merge only unions the items and keeps the
    /// least location; it never has to recognize the aggregate among the
    /// ordinary opens, which include the macro-specific
    /// `OmittedPredecessorOpen` entries and pass through unchanged.
    pub(super) omitted_open: Option<(Option<String>, Option<CodeQueryRange>)>,
    /// Guarded match arms retained as structured data for inter-frame union.
    pub(super) guarded_match: Vec<LocatedGuardedMatch>,
    pub(super) open: Vec<GuardedPathOpenFrontier>,
    /// Folded decisions, each with the number of `guards` that precede it.
    pub(super) alternatives: Vec<(u32, std::rc::Rc<families::MultiGroup>)>,
    /// The routes this family stands for. Zero for a budget fallback anchor,
    /// which has no route witness.
    pub(super) route_count: u64,
    pub(super) identity: Vec<u32>,
}

/// Locations are part of each item: equal coordinates in different files
/// identify different arms or predecessors.
pub(super) type LocatedGuardedMatch = (Option<String>, CodeQueryRange);
pub(super) type LocatedOmitted = (Option<String>, String);

impl PathParts {
    /// The one canonical sequence that identifies this family within its
    /// event: skeleton choice edges in path order, then per fold in path order
    /// a marker, the branch point, the sorted env-group key and each arm's full
    /// edge sequence in arm order, nested folds inline. It holds neither the
    /// direction nor any operator-dependent frame tag; callers push those into
    /// their digest outside the key.
    pub(super) fn identity_key(&self) -> &[u32] {
        &self.identity
    }
}

/// Add an open frontier in canonical order, choosing the least location when
/// the same kind and detail occur more than once.
pub(super) fn push_open(
    open: &mut Vec<GuardedPathOpenFrontier>,
    kind: GuardedPathOpenKind,
    detail: String,
    file: Option<String>,
    range: Option<CodeQueryRange>,
) {
    let file = file.map(|path| path.replace('\\', "/"));
    // Two gaps are two frontiers wherever they are; any other open keeps its
    // least location.
    let by_location = kind == GuardedPathOpenKind::SemanticGap && range.is_some();
    if let Some(existing) = open.iter_mut().find(|existing| {
        existing.kind == kind
            && existing.detail == detail
            && (!by_location || (existing.file == file && existing.range == range))
    }) {
        if (&file, range) < (&existing.file, existing.range) {
            existing.file = file;
            existing.range = range;
        }
    } else {
        open.push(GuardedPathOpenFrontier {
            kind,
            file,
            range,
            detail,
        });
        open.sort_by(|a, b| {
            (a.kind as u8, &a.detail, &a.file, a.range).cmp(&(
                b.kind as u8,
                &b.detail,
                &b.file,
                b.range,
            ))
        });
    }
}

pub(super) struct RowBuilder<'a, 'p> {
    pub(super) analysis: &'a ProcedureAnalysis<'p>,
    pub(super) payload: Option<super::payload::PayloadContext>,
    pub(super) held: HeldContext,
    /// Optional index has its own resident charge and can be evicted.
    conditional_index: Option<analysis::ConditionalIndex>,
    conditional_index_bytes: usize,
    guard_identities: HashMap<crate::analyzer::semantic::CallSiteId, GuardIdentity>,
    line_starts: Vec<usize>,
    reach_scratch: ReachabilityScratch,
    /// The forward feasible graph, built on first use.
    fwd: Option<std::rc::Rc<families::ForwardGraph>>,
    /// Rendered guards by edge, shared by every family of the procedure, and
    /// the exact total charged bytes.
    guard_cache: std::cell::RefCell<HashMap<ControlEdgeId, std::rc::Rc<families::EdgeGuard>>>,
    guard_cache_charged: std::cell::Cell<usize>,
    /// Fold regions by `(branch, join)`; `None` records a proof that failed.
    regions: HashMap<(usize, usize), Option<std::rc::Rc<families::Region>>>,
    /// Built arm sets, memoized for the procedure.
    entries: HashMap<families::EntryKey, std::rc::Rc<families::Entry>>,
    /// Points that no fold region or pure collapse may contain, so that a
    /// consumer's own tracer sees them on the skeleton.
    fold_blockers: HashSet<ProgramPointId>,
    pub(super) walk_state_limit: Option<usize>,
    pub(super) walk_limit_reached: bool,
    waypoint: Option<ProgramPointId>,
    forward: HashMap<ProgramPointId, Reachability<ProgramPointId>>,
    region_dominators: HashMap<usize, Option<RegionDominance>>,
    hammocks: HashMap<ProgramPointId, Option<Hammock>>,
    /// Whether the walk selects or expands each event, indexed like
    /// `analysis.events`: the same `Needs` the summary applies.
    selected: Vec<bool>,
    /// Why the procedure's semantic selection is partial; it opens every local
    /// path and anchor, and survives composition through this frame.
    selection_incomplete: Vec<String>,
    pub(super) cancellation: &'a CancellationToken,
}

/// The structure of one exhaustive acyclic branch hammock. It does not depend
/// on the event being reached; `escapes` is checked against each event.
struct Hammock {
    join: ProgramPointId,
    interior: HashSet<ProgramPointId>,
    /// A binding assignment receives this conditional's joined value.
    value_candidate: bool,
    /// Admissible interior calls that may have run, as event indexes sorted by `(point, event)`.
    calls: Vec<usize>,
    /// Targets of exceptional edges leaving an interior call. The hammock is
    /// exhaustive for an event only when none of them can reach it.
    escapes: Vec<ProgramPointId>,
}

struct RegionDominance {
    local: HashMap<ProgramPointId, usize>,
    graph: DenseUsizeGraph,
    doms: Dominators<usize>,
}

impl<'a, 'p> RowBuilder<'a, 'p> {
    #[cfg(test)]
    pub(super) fn new(
        analysis: &'a ProcedureAnalysis<'p>,
        cancellation: &'a CancellationToken,
        selected: Vec<bool>,
    ) -> Self {
        Self::with_held(
            analysis,
            cancellation,
            selected,
            HeldContext::build(analysis, cancellation),
            None,
        )
    }

    pub(super) fn with_held(
        analysis: &'a ProcedureAnalysis<'p>,
        cancellation: &'a CancellationToken,
        selected: Vec<bool>,
        held: HeldContext,
        waypoint: Option<ProgramPointId>,
    ) -> Self {
        assert_eq!(selected.len(), analysis.events.len());
        Self {
            analysis,
            payload: None,
            held,
            conditional_index: None,
            conditional_index_bytes: 0,
            guard_identities: HashMap::default(),
            line_starts: compute_line_starts(analysis.procedure.source_text()),
            reach_scratch: ReachabilityScratch::default(),
            fwd: None,
            guard_cache: std::cell::RefCell::default(),
            guard_cache_charged: std::cell::Cell::new(0),
            regions: HashMap::default(),
            entries: HashMap::default(),
            fold_blockers: waypoint.into_iter().collect(),
            walk_state_limit: None,
            walk_limit_reached: false,
            waypoint,
            forward: HashMap::default(),
            region_dominators: HashMap::default(),
            hammocks: HashMap::default(),
            selected,
            selection_incomplete: Vec::new(),
            cancellation,
        }
    }

    pub(super) fn set_conditional_index(
        &mut self,
        index: Option<analysis::ConditionalIndex>,
        bytes: usize,
    ) {
        assert_eq!(index.is_some(), bytes != 0);
        self.conditional_index = index;
        self.conditional_index_bytes = bytes;
    }

    pub(super) fn set_selection_incomplete(&mut self, reasons: Vec<String>) {
        self.selection_incomplete = reasons;
    }

    pub(super) fn cancelled(&self) -> bool {
        self.cancellation.is_cancelled()
    }

    fn push_selection_gap(&self, open: &mut Vec<GuardedPathOpenFrontier>) {
        for reason in &self.selection_incomplete {
            push_open(
                open,
                GuardedPathOpenKind::SemanticGap,
                reason.clone(),
                Some(self.path_string()),
                None,
            );
        }
    }

    /// Record what the dispatch authority proved about the acquisition calls.
    pub(super) fn set_guard_identities(
        &mut self,
        identities: HashMap<crate::analyzer::semantic::CallSiteId, GuardIdentity>,
    ) {
        self.guard_identities = identities;
    }

    pub(super) fn guard_identity(
        &self,
        call: crate::analyzer::semantic::CallSiteId,
    ) -> &GuardIdentity {
        static UNRESOLVED: GuardIdentity = GuardIdentity::Unknown(String::new());
        self.guard_identities.get(&call).unwrap_or(&UNRESOLVED)
    }

    /// Unknown identities remain possible guards; resolved non-guards do not.
    pub(super) fn may_hold_guard(&self, call: crate::analyzer::semantic::CallSiteId) -> bool {
        !matches!(self.guard_identity(call), GuardIdentity::NotGuard)
    }

    pub(super) fn range_of(&self, span: &ByteRange<usize>) -> CodeQueryRange {
        super::super::render::range_for_offsets(
            self.analysis.procedure.source_text(),
            &self.line_starts,
            span.start,
            span.end,
        )
    }

    pub(super) fn path_string(&self) -> String {
        rel_path_string(self.analysis.procedure.file())
    }

    /// A guard sink that pushes an open frontier located at the mapping the
    /// guard decision came from.
    fn open_sink<'o>(
        &'o self,
        open: &'o mut Vec<GuardedPathOpenFrontier>,
    ) -> impl FnMut(GuardedPathOpenKind, String, SourceMappingId) + 'o {
        move |kind, detail, source| {
            let located = !mapping_is_synthetic(self.analysis.sem, source);
            push_open(
                open,
                kind,
                detail,
                located.then(|| self.path_string()),
                located.then(|| self.range_of(&self.analysis.span_of(source))),
            );
        }
    }

    /// The values one decision edge's reported guard reads.
    ///
    /// `fact_backed` says the row's guard came from a `GuardFact`, whose
    /// subject and predicate operands are its reads. A syntax-derived match,
    /// switch or fallthrough guard has no modeled selector, so its reads are
    /// unknown even when the edge also carries a fact for a narrower test.
    fn guard_read(
        &self,
        edge_id: ControlEdgeId,
        edge: &ControlEdge,
        fact_backed: bool,
    ) -> GuardRead {
        let analysis = self.analysis;
        let Some((guard_id, _polarity)) = analysis.guard_edges.get(&edge_id) else {
            return GuardRead {
                point: edge.source_point,
                edge: edge_id,
                values: Vec::new(),
                unknown: true,
            };
        };
        let fact = analysis
            .sem
            .guard_fact(*guard_id)
            .expect("guard table owns its ids");
        let mut values = Vec::new();
        values.extend(fact.subject);
        guard_predicate_values(&fact.predicate, &mut values);
        // An opaque predicate with no subject (`let ... else`, ordered match
        // tests) has no modeled operand: its read set is unknown, not empty.
        let unmodeled =
            matches!(fact.predicate, GuardPredicate::Opaque { .. }) && fact.subject.is_none();
        GuardRead {
            point: fact.point,
            edge: edge_id,
            values,
            unknown: !fact_backed || unmodeled,
        }
    }

    /// Prove an exhaustive hammock over non-infeasible CFG edges, independently of target pruning.
    fn discover_hammock(
        &self,
        branch: ProgramPointId,
        states: &mut usize,
        edge_guard: &mut dyn FnMut(&Self, ControlEdgeId) -> std::rc::Rc<families::EdgeGuard>,
    ) -> Result<Option<Hammock>, Truncation> {
        let mut stopped = None;
        let mut charge = || -> Option<()> {
            *states = states.saturating_add(1);
            if self.cancellation.is_cancelled() {
                stopped = Some(Truncation::Cancelled);
                return None;
            }
            Some(())
        };
        let proof = (|| -> Option<Hammock> {
            charge()?;
            let analysis = self.analysis;
            let sem = analysis.sem;
            if self.fold_blockers.contains(&branch) {
                return None;
            }
            if analysis.region_of[branch.index()].is_some()
                || analysis.control.successor_edges(branch).take(2).count() <= 1
            {
                return None;
            }
            if sem.scope_ends().iter().any(|fact| analysis.control.live_scope_end(fact.at) && matches!(fact.at,
                crate::analyzer::semantic::ScopeEndAt::Edge { source_point, .. } if source_point == branch)) {
                return None;
            }
            let (graph, doms) = analysis.post_doms.as_ref()?;
            let join = doms.immediate_dominator(graph, branch.index())?;
            if join == sem.points().len() || join == branch.index() {
                return None;
            }
            let join = sem.points()[join].id;
            let mut interior = HashSet::default();
            // Interior calls whose exceptional edges leave the hammock, and the
            // targets of those edges.
            let mut calls = Vec::new();
            let mut exempt_points = HashSet::default();
            let mut escapes = Vec::new();
            let mut pending = vec![branch];
            while let Some(point) = pending.pop() {
                charge()?;
                if point == join || !interior.insert(point) {
                    continue;
                }
                if self.fold_blockers.contains(&point) {
                    return None;
                }
                if analysis.region_of[point.index()].is_some() {
                    return None;
                }
                let events = &analysis.point_events[point.index()];
                if point != branch {
                    if self
                        .held
                        .changes_at(point, |call| self.may_hold_guard(call))
                    {
                        return None;
                    }
                    // An interior event is allowed only when it is a call the
                    // walk neither selects nor expands, with nothing open.
                    if !events.iter().all(|index| {
                        let event = &analysis.events[*index];
                        event.kind == GuardedPathEventKind::Call
                            && event.call_site.is_some()
                            && event.opens.is_empty()
                            && event.continuation_opens.is_empty()
                            && !event.omitted_expansion
                            && !event.error_propagation
                            && !self.selected[*index]
                    }) {
                        return None;
                    }
                    if !events.is_empty() {
                        exempt_points.insert(point);
                        calls.extend(events.iter().copied());
                    }
                }
                let mut traversed = 0;
                for (id, edge) in analysis.control.successor_edges(point) {
                    charge()?;
                    if exempt_points.contains(&point)
                        && matches!(
                            edge.kind,
                            ControlEdgeKind::Exceptional | ControlEdgeKind::AsyncExceptional
                        )
                    {
                        // The call's own failure leaves the hammock; each event
                        // decides whether that target can reach it.
                        escapes.push(edge.target_point);
                        continue;
                    }
                    traversed += 1;
                    if matches!(
                        edge.kind,
                        ControlEdgeKind::ConditionalTrue
                            | ControlEdgeKind::ConditionalFalse
                            | ControlEdgeKind::SwitchCase
                    ) {
                        let (guard, _) = analysis.guard_edges.get(&id)?;
                        if analysis.reaching_skipped.is_some()
                            && sem.guard_fact(*guard)?.subject.is_some()
                        {
                            return None;
                        }
                    }
                    // Reuse the row guard interpreter to reject every open-producing dispatch.
                    if !edge_guard(self, id).opens.is_empty() {
                        return None;
                    }
                    pending.push(edge.target_point);
                }
                // A point with no way forward but an exempt failure edge never
                // returns normally: it is not part of an exhaustive hammock.
                if traversed == 0 {
                    return None;
                }
            }
            // Independently verify cycles with a three-color DFS on {branch} + interior.
            let mut color = HashMap::default();
            let mut stack = vec![(branch, false)];
            while let Some((point, leaving)) = stack.pop() {
                charge()?;
                if leaving {
                    color.insert(point, 2u8);
                    continue;
                }
                match color.get(&point) {
                    Some(1) => return None,
                    Some(2) => continue,
                    _ => {}
                }
                color.insert(point, 1);
                stack.push((point, true));
                for (_, edge) in analysis.control.successor_edges(point) {
                    charge()?;
                    if edge.target_point != join
                        && !(exempt_points.contains(&point)
                            && matches!(
                                edge.kind,
                                ControlEdgeKind::Exceptional | ControlEdgeKind::AsyncExceptional
                            ))
                    {
                        stack.push((edge.target_point, false));
                    }
                }
            }
            calls.sort_unstable_by_key(|index| {
                let event = &analysis.events[*index];
                (event.point.index(), event.index)
            });
            escapes.sort_unstable();
            escapes.dedup();
            interior.remove(&branch);
            charge()?;
            #[cfg(test)]
            VALUE_INDEX_LOOKUPS.with(|count| count.set(count.get() + 1));
            let value_candidate = self
                .conditional_index
                .as_ref()
                .is_some_and(|index| index.decision_has_conditional_definition(branch));
            Some(Hammock {
                join,
                interior,
                value_candidate,
                calls,
                escapes,
            })
        })();
        match stopped {
            Some(stop) => Err(stop),
            None => Ok(proof),
        }
    }

    fn forward_from(&mut self, point: ProgramPointId) -> Option<&Reachability<ProgramPointId>> {
        if !self.forward.contains_key(&point) {
            let mut budget = CfgAlgorithmBudget::default();
            let mut request = CfgAlgorithmRequest::new(&mut budget, self.cancellation);
            let reachability =
                forward_reachability(&self.analysis.control, point, &mut request).ok()?;
            self.forward.insert(point, reachability);
        }
        self.forward.get(&point)
    }

    fn region_dominance(&mut self, region: usize) -> Option<&RegionDominance> {
        if !self.region_dominators.contains_key(&region) {
            let computed = self.compute_region_dominance(region);
            self.region_dominators.insert(region, computed);
        }
        self.region_dominators.get(&region)?.as_ref()
    }

    /// Dominance inside one loop iteration: the region's edges without its
    /// back edges, from its single entry.
    fn compute_region_dominance(&self, region: usize) -> Option<RegionDominance> {
        let analysis = self.analysis;
        let region = &analysis.regions.regions[region];
        if region.entry_structure != LoopEntryStructure::Single {
            return None;
        }
        let local: HashMap<ProgramPointId, usize> = region
            .members
            .iter()
            .enumerate()
            .map(|(index, point)| (*point, index))
            .collect();
        let back: HashSet<ControlEdgeId> = region.back_edges.iter().copied().collect();
        let mut edges = Vec::new();
        for member in region.members.iter() {
            for (id, edge) in analysis.control.successor_edges(*member) {
                if back.contains(&id) {
                    continue;
                }
                if let Some(target) = local.get(&edge.target_point) {
                    edges.push((local[member], *target));
                }
            }
        }
        let graph = DenseUsizeGraph::new(region.members.len(), edges);
        let mut budget = CfgAlgorithmBudget::default();
        let mut request = CfgAlgorithmRequest::new(&mut budget, self.cancellation);
        let doms = dominators(&graph, local[&region.entries[0]], &mut request).ok()?;
        Some(RegionDominance { local, graph, doms })
    }

    pub(super) fn reverse_reach(
        &self,
        target: ProgramPointId,
    ) -> Option<Reachability<ProgramPointId>> {
        let mut budget = CfgAlgorithmBudget::default();
        let mut request = CfgAlgorithmRequest::new(&mut budget, self.cancellation);
        reverse_reachability(&self.analysis.control, target, &mut request).ok()
    }

    /// Points hidden by a previously discovered collapsed hammock.
    pub(super) fn collapsed_interior(
        &self,
        branch: ProgramPointId,
    ) -> Option<&HashSet<ProgramPointId>> {
        self.hammocks
            .get(&branch)?
            .as_ref()
            .map(|hammock| &hammock.interior)
    }

    /// Reach the body end without traversing a point that already returned.
    pub(super) fn fallthrough_reverse_reach(&self) -> Option<Reachability<ProgramPointId>> {
        let sem = self.analysis.sem;
        let returns: HashSet<_> = sem
            .points()
            .iter()
            .filter(|point| {
                point
                    .events
                    .iter()
                    .any(|event| matches!(event.effect, SemanticEffect::ProcedureReturn { .. }))
            })
            .map(|point| point.id)
            .collect();
        let target = self.analysis.control.normal_exit_point();
        if returns.contains(&target) {
            return None;
        }
        let mut excluded = Vec::new();
        for point in sem.points() {
            for (id, edge) in self.analysis.control.successor_edges(point.id) {
                if returns.contains(&edge.source_point) || returns.contains(&edge.target_point) {
                    excluded.push(id);
                }
            }
        }
        let graph = FeasibleSuccessors::new(&self.analysis.control, excluded);
        let mut budget = CfgAlgorithmBudget::default();
        let mut request = CfgAlgorithmRequest::new(&mut budget, self.cancellation);
        reverse_reachability(&graph, target, &mut request).ok()
    }

    pub(super) fn site_ref(
        &self,
        mapping: SourceMappingId,
        call: Option<crate::analyzer::semantic::CallSiteId>,
    ) -> GuardedPathSiteRef {
        let analysis = self.analysis;
        let span = analysis.span_of(mapping);
        GuardedPathSiteRef {
            file: self.path_string(),
            range: Some(self.range_of(&span)),
            call_site_id: call.and_then(|call| {
                analysis
                    .procedure
                    .handle
                    .call_site_handle(call)
                    .map(|handle| super::super::semantic::call_site_wire_id(&handle))
            }),
            ast_id: None,
            snippet: analysis.text_of(mapping).map(clip),
        }
    }

    /// A site at `span`, which is not a recorded source mapping.
    pub(super) fn site_at(&self, span: &ByteRange<usize>) -> GuardedPathSiteRef {
        GuardedPathSiteRef {
            file: self.path_string(),
            range: Some(self.range_of(span)),
            call_site_id: None,
            ast_id: None,
            snippet: self
                .analysis
                .procedure
                .source_text()
                .get(span.clone())
                .map(clip),
        }
    }

    pub(super) fn procedure_ref(&self) -> GuardedPathProcedureRef {
        let analysis = self.analysis;
        let public = analysis.procedure.public();
        GuardedPathProcedureRef {
            file: self.path_string(),
            name: analysis
                .sem
                .locator()
                .declaration()
                .last_segment_name()
                .unwrap_or("<anonymous>")
                .to_owned(),
            range: Some(public.range),
            declaration_id: None,
            procedure_id: Some(analysis.procedure.wire_id()),
        }
    }

    pub(super) fn budget_anchor(&self, event_index: usize) -> PathParts {
        let event = &self.analysis.events[event_index];
        debug_assert!(self.analysis.control.live(event.point));
        let record = self.event_record(event_index);
        let mut open = Vec::new();
        for (kind, detail) in &event.opens {
            push_open(
                &mut open,
                *kind,
                detail.clone(),
                record.file.clone(),
                record.range,
            );
        }
        push_open(
            &mut open,
            GuardedPathOpenKind::BudgetExceeded,
            "resident memory refused paths to this event".to_owned(),
            record.file,
            record.range,
        );
        self.push_selection_gap(&mut open);
        if let Some(payload) = &self.payload {
            for (kind, detail, span) in &payload.seed_opens {
                push_open(
                    &mut open,
                    *kind,
                    detail.clone(),
                    Some(self.path_string()),
                    Some(self.range_of(span)),
                );
            }
        }
        PathParts {
            effects: self
                .payload
                .as_ref()
                .map(|_| super::state_effects::RouteEffects::unknown()),
            payload: self.payload.as_ref().map(|context| {
                super::payload::trace(
                    self,
                    context,
                    event_index,
                    &LocalPath {
                        points: &[],
                        edges: &[],
                        collapsed_branches: &[],
                        may_prior: &[],
                        folds: &[],
                        identity: &[],
                    },
                )
            }),
            #[cfg(test)]
            oracle_segment: None,
            anchor: true,
            feasibility: GuardedPathFeasibility::RepresentedCfgPath,
            non_constant_guards: 0,
            collapsed_branches: Vec::new(),
            guards: Vec::new(),
            prior: Vec::new(),
            may_prior: Vec::new(),
            loops: Vec::new(),
            held: Vec::new(),
            omitted: Vec::new(),
            omitted_open: None,
            guarded_match: Vec::new(),
            open,
            alternatives: Vec::new(),
            // No route survived the refusal: this anchor stands for none, and
            // composition multiplies counts, so it can never turn into a
            // route-count claim downstream.
            route_count: 0,
            identity: Vec::new(),
        }
    }

    /// The event as the row reports it.
    pub(super) fn event_record(&self, event_index: usize) -> GuardedPathEvent {
        let analysis = self.analysis;
        let sem = analysis.sem;
        let event = &analysis.events[event_index];
        let location = analysis.procedure.mapping_source(event.source);
        let located = !mapping_is_synthetic(sem, event.source);
        let (raise_certainty, cfg_gate) = match event.raise {
            Some((certainty, gate)) => (Some(certainty), gate.map(str::to_owned)),
            None => (None, None),
        };
        GuardedPathEvent {
            kind: event.kind,
            file: located.then(|| self.path_string()),
            range: located.then_some(location.range),
            point_id: analysis
                .procedure
                .handle
                .point_handle(event.point)
                .map(|handle| super::super::semantic::program_point_wire_id(&handle)),
            containing_invocation: event
                .call_site
                .and_then(|call| self.containing_invocation(call)),
            target_or_place: event.target_or_place.clone(),
            operands: event.operands.clone(),
            async_mode: event.async_mode,
            raise_certainty,
            cfg_gate,
            exit_or_panic_origin: event.exit_or_panic_origin.clone(),
        }
    }

    /// Everything the path to one event contributes to a row except the
    /// event itself and its continuation.
    #[cfg(test)]
    pub(super) fn path_parts(
        &mut self,
        event_index: usize,
        path: &LocalPath<'_>,
        reaches: &Reachability<ProgramPointId>,
    ) -> Result<PathParts, Truncation> {
        let held = self.held_values(path, event_index)?;
        self.path_parts_with_held(event_index, path, reaches, held)
    }

    pub(super) fn path_parts_target(
        &mut self,
        target: WitnessTarget<'_>,
        path: &LocalPath<'_>,
        reaches: &Reachability<ProgramPointId>,
    ) -> Result<PathParts, Truncation> {
        let held = self.held_values_for_target(path, target, &mut |_, _, _, _| Ok(()))?;
        self.path_parts_for_target(target, path, reaches, held)
    }

    /// Render one family with the held contributions already evaluated for
    /// its member routes. The ordinary path uses the same renderer.
    #[cfg(test)]
    pub(super) fn path_parts_with_held(
        &mut self,
        event_index: usize,
        path: &LocalPath<'_>,
        reaches: &Reachability<ProgramPointId>,
        (held, held_opens): super::held::HeldOutput,
    ) -> Result<PathParts, Truncation> {
        self.path_parts_for_target(
            WitnessTarget::Event(event_index),
            path,
            reaches,
            (held, held_opens),
        )
    }

    /// Render a family against either a classified event or an explicit point.
    pub(super) fn path_parts_for_target(
        &mut self,
        target: WitnessTarget<'_>,
        path: &LocalPath<'_>,
        reaches: &Reachability<ProgramPointId>,
        (held, held_opens): super::held::HeldOutput,
    ) -> Result<PathParts, Truncation> {
        let analysis = self.analysis;
        let sem = analysis.sem;
        let (target_point, target_index, target_source, event) = match target {
            WitnessTarget::Event(index) => {
                let event = &analysis.events[index];
                (event.point, event.index, event.source, Some(event))
            }
            WitnessTarget::Point(point) => (point.point, point.effect_index, point.source, None),
        };
        debug_assert!(analysis.control.live(target_point));
        debug_assert!(
            path.points
                .iter()
                .all(|point| analysis.control.live(*point))
        );
        debug_assert!(
            path.edges
                .iter()
                .all(|edge| analysis.control.control_edge(*edge).is_some())
        );
        let mut open: Vec<GuardedPathOpenFrontier> = Vec::new();
        let location = analysis.procedure.mapping_source(target_source);
        let located = !mapping_is_synthetic(sem, target_source);
        let event_file = located.then(|| self.path_string());
        if !located {
            push_open(
                &mut open,
                GuardedPathOpenKind::MissingEventLocation,
                "the event has only a synthetic source mapping".to_owned(),
                None,
                None,
            );
        }
        for (kind, detail) in event.into_iter().flat_map(|event| &event.opens) {
            push_open(
                &mut open,
                *kind,
                detail.clone(),
                event_file.clone(),
                located.then_some(location.range),
            );
        }

        // Guards, in path order, and the decisions folded between them.
        let families::RenderedEdges {
            guards,
            non_constant: mut non_constant_guards,
            alternatives,
            guard_reads: skeleton_reads,
        } = self.render_edges(path.edges, path.folds, &mut open);
        // A folded arm's guards are reported too, so the loop proof must read
        // every arm's values, not only the skeleton's.
        let mut guard_reads = skeleton_reads;
        let mut route_count = 1u64;
        let mut arm_events: Vec<usize> = Vec::new();
        let mut arm_omitted: Vec<LocatedOmitted> = Vec::new();
        for (_, group) in &alternatives {
            route_count = route_count.saturating_mul(group.routes);
            non_constant_guards += group.non_constant;
            guard_reads.extend(group.guard_reads.iter().cloned());
            arm_events.extend_from_slice(&group.events);
            for frontier in &group.opens {
                push_open(
                    &mut open,
                    frontier.kind,
                    frontier.detail.clone(),
                    frontier.file.clone(),
                    frontier.range,
                );
            }
            arm_omitted.extend(group.omitted.iter().cloned());
        }

        // Prior events on the path, in execution order.
        let mut prior = Vec::new();
        let mut omitted: Vec<LocatedOmitted> = Vec::new();
        let prior_events = self.prior_event_indexes(path, target_point, target_index);
        for prior_index in &prior_events {
            let prior_index = *prior_index;
            let prior_event = &analysis.events[prior_index];
            let prior_span = analysis.span_of(prior_event.source);
            let prior_located = !mapping_is_synthetic(sem, prior_event.source);
            let (ordering, scc_id) = self.ordering(prior_event, target_point, target_index);
            prior.push(GuardedPathPriorEvent {
                kind: prior_event.kind,
                file: prior_located.then(|| self.path_string()),
                range: prior_located.then(|| self.range_of(&prior_span)),
                target_or_place: prior_event.target_or_place.clone(),
                ordering,
                scc_id,
            });
            for (kind, detail) in &prior_event.opens {
                push_open(
                    &mut open,
                    *kind,
                    detail.clone(),
                    prior_located.then(|| self.path_string()),
                    prior_located.then(|| self.range_of(&prior_span)),
                );
            }
            for (kind, detail) in &prior_event.continuation_opens {
                push_open(
                    &mut open,
                    *kind,
                    detail.clone(),
                    prior_located.then(|| self.path_string()),
                    prior_located.then(|| self.range_of(&prior_span)),
                );
            }
            if prior_event.omitted_expansion {
                omitted.push((
                    prior_located.then(|| self.path_string()),
                    format!(
                        "{} at {:?}",
                        prior_event.target_or_place.as_deref().unwrap_or("<macro>"),
                        prior_span
                    ),
                ));
            }
        }
        omitted.extend(arm_omitted);
        omitted.sort_unstable();
        omitted.dedup();
        // The aggregate itself is emitted when the row is finished, so frames
        // can union the items without mistaking a macro-specific open for it.
        let omitted_open =
            (!omitted.is_empty()).then(|| (event_file.clone(), located.then_some(location.range)));

        // Calls inside collapsed hammocks that ran on some routes. Their
        // classification is clean by construction (see `discover_hammock`).
        let mut every_may_prior = path.may_prior.to_vec();
        every_may_prior.extend(arm_events);
        every_may_prior.sort_unstable_by_key(|index| {
            let event = &analysis.events[*index];
            (event.point.index(), event.index)
        });
        every_may_prior.dedup();
        let may_prior = every_may_prior
            .iter()
            .map(|index| {
                let call = &analysis.events[*index];
                let located = !mapping_is_synthetic(sem, call.source);
                GuardedPathMayPriorEvent {
                    kind: call.kind,
                    file: located.then(|| self.path_string()),
                    range: located.then(|| self.range_of(&analysis.span_of(call.source))),
                    target_or_place: call.target_or_place.clone(),
                }
            })
            .collect();

        // Held values are computed before the loop proof so the proof can
        // consult the same lifecycle facts; their opens are appended after the
        // loop opens so the reported order is unchanged.
        let (event_reads, event_reads_unknown) = match target {
            WitnessTarget::Event(index) => self.event_read_values(index),
            WitnessTarget::Point(point) => (
                point
                    .operands
                    .iter()
                    .map(|value| (point.point, *value))
                    .collect(),
                !point.operands_complete,
            ),
        };

        // Loops that can reach the event keep cross-iteration state open
        // unless the proof shows the reported facts cannot depend on how many
        // iterations ran.
        let mut loops = Vec::new();
        self.forward_from(self.analysis.control.entry_point());
        for (index, region) in analysis.regions.regions.iter().enumerate() {
            if !region
                .members
                .iter()
                .any(|member| reaches.contains(&analysis.control, *member))
            {
                continue;
            }
            let reachable_from_entry = self
                .forward
                .get(&self.analysis.control.entry_point())
                .is_some_and(|forward| {
                    region
                        .members
                        .iter()
                        .any(|member| forward.contains(&analysis.control, *member))
                });
            if !reachable_from_entry {
                continue;
            }
            let headers = if region.entries.is_empty() {
                region.members.iter().take(1).copied().collect::<Vec<_>>()
            } else {
                region.entries.to_vec()
            };
            let multiple = region.entry_structure == LoopEntryStructure::Multiple;
            let contains_event = region.members.contains(&target_point);
            let proven = !contains_event
                && self.loop_history_irrelevant(
                    index,
                    target_point,
                    path,
                    &guard_reads,
                    &event_reads,
                    event_reads_unknown,
                );
            loops.push(GuardedPathLoopSummary {
                scc_id: index as u32,
                header_ranges: headers
                    .iter()
                    .map(|header| self.range_of(&analysis.point_span(*header)))
                    .collect(),
                has_multiple_entries: multiple,
                contains_event,
                cross_iteration_state_open: !proven,
            });
            if !proven {
                push_open(
                    &mut open,
                    GuardedPathOpenKind::LoopCrossIterationHistoryOpen,
                    format!(
                        "loop region {index} can reach the event; state carried across iterations is not enumerated"
                    ),
                    event_file.clone(),
                    located.then_some(location.range),
                );
            }
            if multiple {
                push_open(
                    &mut open,
                    GuardedPathOpenKind::MultiEntryLoopOpen,
                    format!(
                        "loop region {index} has more than one entry, so no iteration order is claimed"
                    ),
                    event_file.clone(),
                    located.then_some(location.range),
                );
            }
        }

        // Held values.
        for (kind, detail) in held_opens {
            push_open(
                &mut open,
                kind,
                detail,
                event_file.clone(),
                located.then_some(location.range),
            );
        }
        self.push_selection_gap(&mut open);
        if let Some(payload) = &self.payload {
            for (kind, detail, span) in &payload.seed_opens {
                push_open(
                    &mut open,
                    *kind,
                    detail.clone(),
                    Some(self.path_string()),
                    Some(self.range_of(span)),
                );
            }
        }
        let mut guarded_match: Vec<LocatedGuardedMatch> = guards
            .iter()
            .flat_map(|guard| {
                guard
                    .prior_arm_guards_possible
                    .iter()
                    .map(|range| (guard.file.clone(), *range))
            })
            .collect();
        let mut pending: Vec<&GuardedPathAlternatives> =
            alternatives.iter().map(|(_, group)| &group.alt).collect();
        while let Some(entry) = pending.pop() {
            if self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            for arm in &entry.arms {
                guarded_match.extend(arm.guards.iter().flat_map(|guard| {
                    guard
                        .prior_arm_guards_possible
                        .iter()
                        .map(|range| (guard.file.clone(), *range))
                }));
                pending.extend(arm.alternatives.iter());
            }
        }
        guarded_match.sort_unstable();
        guarded_match.dedup();
        let effects = self
            .payload
            .as_ref()
            .map(|context| self.route_effects(context, path, &prior_events, &every_may_prior));
        Ok(PathParts {
            payload: self.payload.as_ref().and_then(|context| match target {
                WitnessTarget::Event(index) => {
                    Some(super::payload::trace(self, context, index, path))
                }
                WitnessTarget::Point(_) => None,
            }),
            effects,
            #[cfg(test)]
            oracle_segment: None,
            collapsed_branches: path
                .collapsed_branches
                .iter()
                .map(|point| self.collapsed_branch(*point))
                .collect(),
            guards,
            non_constant_guards,
            anchor: false,
            feasibility: if non_constant_guards == 0 {
                GuardedPathFeasibility::ConstantProven
            } else {
                GuardedPathFeasibility::RepresentedCfgPath
            },
            prior,
            may_prior,
            loops,
            held,
            omitted,
            omitted_open,
            guarded_match,
            open,
            alternatives,
            route_count,
            identity: path.identity.to_vec(),
        })
    }

    pub(super) fn containing_invocation(
        &self,
        call: crate::analyzer::semantic::CallSiteId,
    ) -> Option<GuardedPathSiteRef> {
        let analysis = self.analysis;
        let own = analysis.span_of(analysis.sem.call_site(call)?.source);
        analysis
            .sem
            .call_sites()
            .iter()
            .filter(|other| other.id != call)
            .filter_map(|other| {
                let span = analysis.span_of(other.source);
                (span.start <= own.start
                    && own.end <= span.end
                    && (span.start < own.start || own.end < span.end))
                    .then_some((span.end - span.start, other))
            })
            .min_by_key(|(width, other)| (*width, other.id.index()))
            .map(|(_, other)| self.site_ref(other.source, Some(other.id)))
    }

    /// Events strictly before the ordered target on `path`, in execution order.
    fn prior_event_indexes(
        &self,
        path: &LocalPath<'_>,
        target_point: ProgramPointId,
        target_index: usize,
    ) -> Vec<usize> {
        let analysis = self.analysis;
        let mut prior = Vec::new();
        for point in path.points {
            for index in &analysis.point_events[point.index()] {
                if *point == target_point {
                    if analysis.events[*index].index < target_index {
                        prior.push(*index);
                    }
                } else {
                    prior.push(*index);
                }
            }
        }
        prior
    }

    /// The proven order of `prior` relative to `event`, and the loop region
    /// that qualifies it.
    fn ordering(
        &mut self,
        prior: &Event,
        target_point: ProgramPointId,
        target_index: usize,
    ) -> (GuardedPathPriorOrdering, Option<u32>) {
        let analysis = self.analysis;
        let prior_region = analysis.region_of[prior.point.index()];
        let event_region = analysis.region_of[target_point.index()];
        let scc_id = prior_region.map(|region| region as u32);
        let dominates = analysis
            .doms
            .dominates(&analysis.control, prior.point, target_point)
            && (prior.point != target_point || prior.index < target_index);
        let ordering = match (prior_region, event_region) {
            (Some(region), Some(other)) if region == other => {
                let proven = dominates
                    && self.region_dominance(region).is_some_and(|dominance| {
                        let (prior_local, event_local) = (
                            dominance.local[&prior.point],
                            dominance.local[&target_point],
                        );
                        dominance
                            .doms
                            .dominates(&dominance.graph, prior_local, event_local)
                    });
                if proven {
                    GuardedPathPriorOrdering::SameIterationOrderProven
                } else {
                    GuardedPathPriorOrdering::PathPrefixOnly
                }
            }
            (Some(_), Some(_)) => GuardedPathPriorOrdering::PathPrefixOnly,
            _ if dominates => GuardedPathPriorOrdering::AlwaysBeforeOnRepresentedGraph,
            _ => GuardedPathPriorOrdering::PathPrefixOnly,
        };
        (ordering, scc_id)
    }

    /// Whether `edge` is an exceptional edge that is a non-constant choice.
    ///
    /// This is the one rule for exceptional edges, called wherever a route's
    /// non-constant choices are counted (the guard cache entry that
    /// `render_edges` reads for skeletons and arms). An explicit throw always
    /// takes its exceptional edge, so that edge is no choice. Any other point
    /// reaches a handler only if something it calls throws, which the path does
    /// not prove. It reads only the edge and the effects of its source point.
    pub(super) fn exceptional_edge_is_non_constant(&self, edge: &ControlEdge) -> bool {
        matches!(
            edge.kind,
            ControlEdgeKind::Exceptional | ControlEdgeKind::AsyncExceptional
        ) && !self
            .analysis
            .sem
            .point(edge.source_point)
            .is_some_and(|point| {
                point
                    .events
                    .iter()
                    .any(|event| matches!(event.effect, SemanticEffect::Throw { .. }))
            })
    }

    /// A conditional or switch decision edge as one guard. The flag says
    /// whether the guard is constant-proven.
    ///
    /// A guard shown must be true: an edge with no rendering and no guard
    /// fact opens a `SemanticGap` and returns no guard, never an invented
    /// condition.
    fn decision_guard(
        &self,
        edge_id: ControlEdgeId,
        edge: &ControlEdge,
        opens: &mut dyn FnMut(GuardedPathOpenKind, String, SourceMappingId),
    ) -> Option<(GuardedPathGuard, bool)> {
        let analysis = self.analysis;
        let sem = analysis.sem;
        if analysis.language == Language::Rust
            && edge.kind == ControlEdgeKind::SwitchCase
            && let Some(guard) = self.match_arm_guard(edge, opens)
        {
            return Some((guard, false));
        }
        if let Some(guard) = self.switch_case_guard(edge) {
            return Some((guard, false));
        }
        if let Some((guard_id, polarity)) = analysis.guard_edges.get(&edge_id) {
            let fact = sem.guard_fact(*guard_id).expect("guard table owns its ids");
            let span = analysis.span_of(fact.source);
            if analysis.language == Language::Rust
                && fact.subject.is_none()
                && matches!(fact.predicate, GuardPredicate::Opaque { .. })
                && analysis.point_span(fact.point) == span
                && !mapping_is_synthetic(sem, fact.source)
                && let Some(syntax) = analysis.syntax.as_ref()
                && let Some((pattern, owner)) =
                    ordered_match_pattern(syntax.tree(), analysis.procedure.source_text(), &span)
            {
                return Some((
                    GuardedPathGuard {
                        file: Some(self.path_string()),
                        range: Some(self.range_of(&owner)),
                        kind: GuardedPathGuardKind::MatchArmSelected,
                        polarity: Some(*polarity),
                        normalized: None,
                        pattern_span: Some(self.range_of(&pattern)),
                        pattern_text: analysis.procedure.source_text().get(pattern).map(clip),
                        prior_arms_unselected: Vec::new(),
                        prior_arm_guards_possible: Vec::new(),
                        reaching_defs: Vec::new(),
                        avoids_early_exit: None,
                    },
                    false,
                ));
            }
            if analysis.language == Language::Rust
                && analysis.syntax.as_ref().is_some_and(|syntax| {
                    let Some(mut node) = syntax
                        .tree()
                        .root_node()
                        .descendant_for_byte_range(span.start, span.end)
                    else {
                        return false;
                    };
                    loop {
                        if node.kind() == "macro_invocation"
                            && brokk_bifrost_rust::macro_matcher::invocation_names_matches(
                                node,
                                analysis.procedure.source_text(),
                            )
                        {
                            return brokk_bifrost_rust::macro_matcher::parse_macro_operands(
                                node,
                                analysis.procedure.source_text(),
                            )
                            .and_then(|operands| {
                                operands.get(1).map(|pattern| pattern.node().byte_range())
                            })
                            .is_none_or(|pattern| {
                                pattern.start <= span.start && pattern.end >= span.end
                            });
                        }
                        if node.kind() == "match_pattern" {
                            return node.byte_range() == span
                                || node.child(0).is_some_and(|inner| {
                                    inner.start_byte() <= span.start && inner.end_byte() >= span.end
                                });
                        }
                        let Some(parent) = node.parent() else {
                            return false;
                        };
                        node = parent;
                    }
                })
            {
                opens(
                    GuardedPathOpenKind::SemanticGap,
                    "match pattern test does not satisfy the ordered fact contract".to_owned(),
                    fact.source,
                );
            }
            let text = analysis.text_of(fact.source).map(clip);
            let pattern_test = matches!(fact.predicate, GuardPredicate::Opaque { .. })
                && analysis.syntax.as_ref().is_some_and(|syntax| {
                    super::events::exact_chain(syntax.tree(), &span)
                        .iter()
                        .any(|node| matches!(node.kind(), "let_condition" | "let_chain"))
                });
            let constant =
                matches!(fact.predicate.constant_value(), Some(value) if value == *polarity);
            if let Some(cells) = analysis.reaching_skipped
                && fact.subject.is_some()
            {
                opens(
                    GuardedPathOpenKind::BudgetExceeded,
                    format!(
                        "reaching definitions were skipped: {cells} point-by-definition cells did not fit resident memory"
                    ),
                    fact.source,
                );
            }
            let reaching_defs = fact
                .subject
                .and_then(|subject| analysis.root_binding(subject))
                .map(|binding| {
                    analysis
                        .reaching_definitions_at(fact.point, binding)
                        .into_iter()
                        .map(|definition| self.reaching_def(definition))
                        .collect()
                })
                .unwrap_or_default();
            let sibling = if *polarity {
                fact.false_edge
            } else {
                fact.true_edge
            };
            return Some((
                GuardedPathGuard {
                    file: Some(self.path_string()),
                    range: Some(self.range_of(&span)),
                    kind: if pattern_test {
                        GuardedPathGuardKind::PatternTestOpaque
                    } else {
                        GuardedPathGuardKind::Condition
                    },
                    polarity: Some(*polarity),
                    normalized: text,
                    pattern_span: None,
                    pattern_text: None,
                    prior_arms_unselected: Vec::new(),
                    prior_arm_guards_possible: Vec::new(),
                    reaching_defs,
                    avoids_early_exit: sibling
                        .and_then(|sibling| self.early_exit_label(sibling, fact.point))
                        .map(str::to_owned),
                },
                constant,
            ));
        }
        // No rendering and no guard fact: the choice is real or unknown, so the
        // gap stays and no guard is invented. Whether the gap can be dropped
        // is left to an ordered lowering that gives the edge a fact.
        opens(
            GuardedPathOpenKind::SemanticGap,
            "a conditional edge has no guard fact".to_owned(),
            edge.source,
        );
        None
    }

    fn reaching_def(&self, definition: &Definition) -> GuardedPathReachingDef {
        let analysis = self.analysis;
        let span = analysis.span_of(definition.source);
        let located = !mapping_is_synthetic(analysis.sem, definition.source);
        let identity = definition.value.unwrap_or(definition.binding);
        GuardedPathReachingDef {
            file: located.then(|| self.path_string()),
            range: located.then(|| self.range_of(&span)),
            value_version: analysis
                .procedure
                .handle
                .value_handle(identity)
                .map(|handle| super::super::semantic::semantic_value_wire_id(&handle)),
            origin_kind: definition.origin_kind.to_owned(),
            snippet: located
                .then(|| analysis.procedure.source_text().get(span).map(clip))
                .flatten(),
        }
    }

    /// Whether the sibling arm leaves the construct by return, throw, break or
    /// continue before it can rejoin the other arm.
    fn early_exit_label(
        &self,
        sibling: ControlEdgeId,
        decision: ProgramPointId,
    ) -> Option<&'static str> {
        let analysis = self.analysis;
        let sem = analysis.sem;
        let first = analysis.control.control_edge(sibling)?.target_point;
        let region = analysis.region_of[decision.index()];
        let mut point = first;
        for _ in 0..64 {
            if !analysis.doms.dominates(&analysis.control, first, point) {
                return None;
            }
            let program_point = sem.point(point)?;
            for effect in program_point.events.iter() {
                match effect.effect {
                    SemanticEffect::ProcedureReturn { .. } => return Some("return"),
                    SemanticEffect::Throw { .. } => return Some("throw"),
                    _ => {}
                }
            }
            if let Some(label) = jump_label(analysis, program_point.source) {
                return Some(label);
            }
            let normal: Vec<_> = analysis
                .control
                .successor_edges(point)
                .filter(|(_, edge)| {
                    !matches!(
                        edge.kind,
                        ControlEdgeKind::Exceptional | ControlEdgeKind::AsyncExceptional
                    )
                })
                .collect();
            let [(_, edge)] = normal.as_slice() else {
                return None;
            };
            let next = edge.target_point;
            if let Some(region) = region
                && analysis.region_of[next.index()] != Some(region)
                && analysis.regions.regions[region].members.contains(&point)
            {
                return Some("break");
            }
            point = next;
        }
        None
    }

    /// The selected arm of a Rust `match`, reconstructed from the syntax tree.
    fn match_arm_guard(
        &self,
        edge: &ControlEdge,
        opens: &mut dyn FnMut(GuardedPathOpenKind, String, SourceMappingId),
    ) -> Option<GuardedPathGuard> {
        let analysis = self.analysis;
        let syntax = analysis.syntax.as_ref()?;
        let source = analysis.procedure.source_text();
        let matched = super::events::exact_chain(syntax.tree(), &analysis.span_of(edge.source))
            .into_iter()
            .find(|node| node.kind() == "match_expression")?;
        let body = matched.child_by_field_name("body")?;
        let mut cursor = body.walk();
        let arms: Vec<Node<'_>> = body
            .named_children(&mut cursor)
            .filter(|node| node.kind() == "match_arm")
            .collect();
        let target = analysis.point_span(edge.target_point);
        let selected = arms.iter().position(|arm| {
            arm.child_by_field_name("pattern")
                .is_some_and(|pattern| pattern.byte_range() == target)
        })?;
        let pattern_of = |arm: &Node<'_>| {
            let pattern = arm.child_by_field_name("pattern")?;
            let guard = pattern.child_by_field_name("condition");
            let inner = pattern.child(0)?;
            Some((inner.byte_range(), guard.is_some()))
        };
        let (selected_pattern, _) = pattern_of(&arms[selected])?;
        let mut unselected = Vec::new();
        let mut guarded = Vec::new();
        for arm in &arms[..selected] {
            let (range, has_guard) = pattern_of(arm)?;
            if has_guard {
                guarded.push(self.range_of(&range));
            } else {
                unselected.push(self.range_of(&range));
            }
        }
        if !guarded.is_empty() {
            opens(
                GuardedPathOpenKind::GuardedMatchDispatchOpen,
                format!(
                    "earlier match arms {guarded:?} have `if` guards, so their patterns may match without being selected"
                ),
                edge.source,
            );
        }
        Some(GuardedPathGuard {
            file: Some(self.path_string()),
            range: Some(self.range_of(&arms[selected].byte_range())),
            kind: GuardedPathGuardKind::MatchArmSelected,
            polarity: Some(true),
            normalized: None,
            pattern_span: Some(self.range_of(&selected_pattern)),
            pattern_text: source.get(selected_pattern).map(clip),
            prior_arms_unselected: unselected,
            prior_arm_guards_possible: guarded,
            reaching_defs: Vec::new(),
            avoids_early_exit: None,
        })
    }

    /// A `case` dispatch (or its miss) of a switch whose clauses the syntax
    /// tree exposes with `value` fields.
    fn switch_case_guard(&self, edge: &ControlEdge) -> Option<GuardedPathGuard> {
        let analysis = self.analysis;
        let syntax = analysis.syntax.as_ref()?;
        let source = analysis.procedure.source_text();
        let clause = super::events::exact_chain(syntax.tree(), &analysis.span_of(edge.source))
            .into_iter()
            .find(|node| is_case_clause(node))?;
        let predicate = clause_predicate(source, clause)?;
        Some(GuardedPathGuard {
            file: Some(self.path_string()),
            range: Some(self.range_of(&clause.byte_range())),
            kind: GuardedPathGuardKind::SwitchCase,
            polarity: Some(edge.kind == ControlEdgeKind::SwitchCase),
            normalized: Some(predicate.text),
            pattern_span: Some(self.range_of(&predicate.case_range)),
            pattern_text: source.get(predicate.case_range).map(clip),
            prior_arms_unselected: Vec::new(),
            prior_arm_guards_possible: Vec::new(),
            reaching_defs: Vec::new(),
            avoids_early_exit: None,
        })
    }

    /// Entering a switch clause by falling out of the preceding clause's body.
    fn fallthrough_guard(
        &self,
        edge: &ControlEdge,
        opens: &mut dyn FnMut(GuardedPathOpenKind, String, SourceMappingId),
    ) -> Option<(GuardedPathGuard, bool)> {
        let analysis = self.analysis;
        let syntax = analysis.syntax.as_ref()?;
        let source = analysis.procedure.source_text();
        let target_span = analysis.point_span(edge.target_point);
        let entered = super::events::exact_chain(syntax.tree(), &target_span)
            .into_iter()
            .find(|node| is_clause(node))?;
        let origin_span = analysis.point_span(edge.source_point);
        let mut origin = syntax
            .tree()
            .root_node()
            .descendant_for_byte_range(origin_span.start, origin_span.end)?;
        let from = loop {
            if is_clause(&origin) {
                break Some(origin);
            }
            match origin.parent() {
                Some(parent) => origin = parent,
                None => break None,
            }
        };
        let from = from.filter(|from| from.id() != entered.id())?;
        let predicate = is_case_clause(&from)
            .then(|| clause_predicate(source, from))
            .flatten();
        if predicate.is_none() {
            opens(
                GuardedPathOpenKind::SwitchFallthroughOpen,
                "the clause that falls through has no case predicate".to_owned(),
                edge.source,
            );
        }
        Some((
            GuardedPathGuard {
                file: Some(self.path_string()),
                range: Some(self.range_of(&from.byte_range())),
                kind: GuardedPathGuardKind::SwitchFallthrough,
                polarity: predicate.as_ref().map(|_| true),
                pattern_span: predicate
                    .as_ref()
                    .map(|predicate| self.range_of(&predicate.case_range)),
                pattern_text: predicate
                    .as_ref()
                    .and_then(|predicate| source.get(predicate.case_range.clone()).map(clip)),
                normalized: predicate.map(|predicate| predicate.text),
                prior_arms_unselected: Vec::new(),
                prior_arm_guards_possible: Vec::new(),
                reaching_defs: Vec::new(),
                avoids_early_exit: None,
            },
            false,
        ))
    }

    /// Classify the local continuation after the event.
    pub(super) fn continuation(
        &self,
        event_index: usize,
    ) -> (GuardedPathContinuation, Option<String>) {
        use crate::analyzer::semantic::ControlContinuation;
        let analysis = self.analysis;
        let sem = analysis.sem;
        let event = &analysis.events[event_index];
        let located = !mapping_is_synthetic(sem, event.source);
        let simple = |kind, complete, detail: Option<String>| GuardedPathContinuation {
            kind,
            file: located.then(|| self.path_string()),
            range: located.then(|| self.range_of(&analysis.span_of(event.source))),
            complete,
            detail,
        };
        match event.kind {
            GuardedPathEventKind::Return => {
                let kind = if event.error_propagation {
                    GuardedPathContinuationKind::ErrorPropagation
                } else {
                    GuardedPathContinuationKind::Return
                };
                return (simple(kind, true, None), None);
            }
            GuardedPathEventKind::Raise => {
                let fallthrough = event
                    .raise
                    .and_then(|(certainty, _)| certainty.fallthrough_detail());
                let kind = if fallthrough.is_some() {
                    GuardedPathContinuationKind::Fallthrough
                } else {
                    GuardedPathContinuationKind::Raise
                };
                return (simple(kind, true, fallthrough.map(str::to_owned)), None);
            }
            _ => {}
        }
        let start = match event.call_site.and_then(|call| sem.call_site(call)) {
            Some(call) => match analysis.control.normal_continuation(call) {
                ControlContinuation::Target(point) => Some(point),
                ControlContinuation::Absent => {
                    return (
                        simple(GuardedPathContinuationKind::Diverges, true, None),
                        None,
                    );
                }
                other => {
                    let detail = format!("the call's normal continuation is {}", other.label());
                    return (
                        simple(
                            GuardedPathContinuationKind::Unknown,
                            false,
                            Some(detail.clone()),
                        ),
                        Some(detail),
                    );
                }
            },
            None => analysis
                .control
                .successor_edges(event.point)
                .find(|(_, edge)| edge.kind == ControlEdgeKind::Normal)
                .map(|(_, edge)| edge.target_point),
        };
        let (kind, unsettled) = self.classify_from(start);
        if let Some(detail) = unsettled {
            return (
                simple(
                    GuardedPathContinuationKind::Unknown,
                    false,
                    Some(detail.clone()),
                ),
                Some(detail),
            );
        }
        // A call whose never-return check did not finish keeps its normal edge
        // without proof, so what follows it is not a settled continuation.
        if !event.continuation_opens.is_empty() {
            let detail = event
                .continuation_opens
                .iter()
                .map(|(_, detail)| detail.as_str())
                .collect::<Vec<_>>()
                .join("; ");
            return (
                simple(
                    GuardedPathContinuationKind::Unknown,
                    false,
                    Some(detail.clone()),
                ),
                Some(detail),
            );
        }
        (simple(kind, true, None), None)
    }

    /// Why crossing `point` makes a continuation walk incomplete, when it
    /// does. One rule serves every walk. A call whose never-return check did
    /// not finish keeps its normal edge without proof, and a macro whose
    /// expansion is not modeled may raise, return or diverge; in both the
    /// walk through the point is not settled.
    fn crossing_makes_incomplete(&self, point: ProgramPointId) -> Option<String> {
        let analysis = self.analysis;
        let mut reasons: Vec<String> = Vec::new();
        for index in &analysis.point_events[point.index()] {
            let event = &analysis.events[*index];
            reasons.extend(
                event
                    .continuation_opens
                    .iter()
                    .map(|(_, detail)| detail.clone()),
            );
            if event.omitted_expansion {
                reasons.push(format!(
                    "the continuation crosses {} with unmodeled expansion, which may raise, return or diverge",
                    event.target_or_place.as_deref().unwrap_or("<macro>")
                ));
            }
        }
        (!reasons.is_empty()).then(|| reasons.join("; "))
    }

    /// What the straight-line code from `start` does next, and why the answer
    /// is not settled when it is not: the search ran out of its horizon, or it
    /// crossed a point that makes the continuation incomplete, with the first
    /// such reason.
    fn classify_from(
        &self,
        start: Option<ProgramPointId>,
    ) -> (GuardedPathContinuationKind, Option<String>) {
        let analysis = self.analysis;
        let sem = analysis.sem;
        let mut kind = GuardedPathContinuationKind::Fallthrough;
        let mut point = start;
        let mut settled = false;
        let mut incomplete = None;
        for _ in 0..CONTINUATION_HORIZON {
            let Some(current) = point else {
                settled = true;
                break;
            };
            let Some(program_point) = sem.point(current) else {
                settled = true;
                break;
            };
            if incomplete.is_none() {
                incomplete = self.crossing_makes_incomplete(current);
            }
            if analysis.control.diverges_at(current) {
                // Reaching a proven cut settles the kind, not the uncertainty
                // the walk crossed on the way: an unmodeled macro or a call whose
                // check stopped may have left earlier.
                return (GuardedPathContinuationKind::Diverges, incomplete);
            }
            let mut decided = None;
            for effect in program_point.events.iter() {
                match effect.effect {
                    SemanticEffect::AsyncSuspend { .. } => {
                        decided = Some(GuardedPathContinuationKind::Await)
                    }
                    SemanticEffect::ProcedureReturn { .. } => {
                        decided = Some(GuardedPathContinuationKind::Return)
                    }
                    SemanticEffect::Throw { .. } => {
                        decided = Some(GuardedPathContinuationKind::Raise)
                    }
                    _ => {}
                }
            }
            if decided.is_none() {
                decided = match jump_label(analysis, program_point.source) {
                    Some("break") => Some(GuardedPathContinuationKind::Break),
                    Some("continue") => Some(GuardedPathContinuationKind::Continue),
                    _ => None,
                };
            }
            if let Some(decided) = decided {
                kind = decided;
                settled = true;
                break;
            }
            let normal: Vec<_> = analysis
                .control
                .successor_edges(current)
                .filter(|(_, edge)| {
                    !matches!(
                        edge.kind,
                        ControlEdgeKind::Exceptional | ControlEdgeKind::AsyncExceptional
                    )
                })
                .collect();
            let [(_, edge)] = normal.as_slice() else {
                settled = true;
                break;
            };
            if edge.kind == ControlEdgeKind::Cleanup {
                kind = GuardedPathContinuationKind::Cleanup;
                settled = true;
                break;
            }
            point = Some(edge.target_point);
        }
        if !settled {
            kind = GuardedPathContinuationKind::Unknown;
            incomplete.get_or_insert_with(|| {
                format!("continuation search exceeded {CONTINUATION_HORIZON}-point horizon")
            });
        }
        (kind, incomplete)
    }

    /// The caller-side resumption point of a matched return: what the caller
    /// does from `point`, located in the caller's own file.
    pub(super) fn resumption_at(&self, point: ProgramPointId) -> GuardedPathContinuation {
        let analysis = self.analysis;
        // The continuation point of a call carries the call's own source
        // range; the caller's next statement is the first point beyond it.
        let call_span = analysis.point_span(point);
        let mut point = point;
        for _ in 0..16 {
            let normal: Vec<_> = analysis
                .control
                .successor_edges(point)
                .filter(|(_, edge)| edge.kind == ControlEdgeKind::Normal)
                .collect();
            match normal.as_slice() {
                [(_, edge)]
                    if analysis.point_span(point) == call_span
                        && analysis.point_events_are_plumbing(point) =>
                {
                    point = edge.target_point
                }
                _ => break,
            }
        }
        let (kind, unsettled) = if point == self.analysis.control.exceptional_exit_point() {
            (GuardedPathContinuationKind::Raise, None)
        } else if point == self.analysis.control.normal_exit_point() {
            (GuardedPathContinuationKind::Return, None)
        } else {
            self.classify_from(Some(point))
        };
        self.located_continuation(kind, unsettled, point)
    }

    fn located_continuation(
        &self,
        kind: GuardedPathContinuationKind,
        unsettled: Option<String>,
        point: ProgramPointId,
    ) -> GuardedPathContinuation {
        let analysis = self.analysis;
        GuardedPathContinuation {
            kind: if unsettled.is_some() {
                GuardedPathContinuationKind::Unknown
            } else {
                kind
            },
            file: Some(self.path_string()),
            range: Some(self.range_of(&analysis.point_span(point))),
            complete: unsettled.is_none(),
            detail: unsettled,
        }
    }

    /// Where an exception leaving a call resumes the caller: the one catch
    /// handler its dispatch can enter, or propagation out of the caller when
    /// no handler is reachable.
    pub(super) fn exceptional_resumption_at(
        &self,
        point: ProgramPointId,
    ) -> GuardedPathContinuation {
        let analysis = self.analysis;
        let mut seen = vec![point];
        let mut handlers = Vec::new();
        let mut index = 0;
        while index < seen.len() && index < 64 {
            let current = seen[index];
            index += 1;
            let exhaustive_dispatcher = analysis.exhaustive_handler_dispatchers.contains(&current);
            for (_, edge) in analysis.control.successor_edges(current) {
                if edge.kind == ControlEdgeKind::SwitchCase {
                    // A handler entry ends the search along this edge: a
                    // `switch` inside the catch body is not another handler.
                    handlers.push((current, edge.target_point));
                    continue;
                }
                if exhaustive_dispatcher && edge.kind == ControlEdgeKind::Exceptional {
                    // The dispatcher's clauses cover every exception, so its
                    // unmatched edge cannot run. Following it would collect an
                    // outer handler the exception never reaches.
                    continue;
                }
                if !seen.contains(&edge.target_point) {
                    seen.push(edge.target_point);
                }
            }
        }
        if index < seen.len() {
            // Unvisited points remain: the handlers found are not exhaustive.
            return GuardedPathContinuation {
                kind: GuardedPathContinuationKind::Unknown,
                file: Some(self.path_string()),
                range: Some(self.range_of(&analysis.point_span(point))),
                complete: false,
                detail: Some("exceptional handler search exceeded 64-point horizon".to_owned()),
            };
        }
        // Entering the handler resumes the exception only when it is the only
        // completion the search reaches. A cleanup on the way can return,
        // propagate, or otherwise complete the procedure on another route, so
        // a single handler is not evidence that it receives the exception.
        let handler_is_only_completion = !seen.iter().any(|point| {
            *point == analysis.control.normal_exit_point()
                || *point == analysis.control.exceptional_exit_point()
                || analysis.control.successor_edges(*point).next().is_none()
        });
        match handlers.as_slice() {
            [] => {
                let mut continuation = self.resumption_at(point);
                if seen.contains(&self.analysis.control.exceptional_exit_point()) {
                    continuation.kind = GuardedPathContinuationKind::Raise;
                }
                continuation
            }
            [(_, handler)] if handler_is_only_completion => {
                let (kind, unsettled) = self.classify_from(Some(*handler));
                self.located_continuation(kind, unsettled, *handler)
            }
            [_] => GuardedPathContinuation {
                kind: GuardedPathContinuationKind::Unknown,
                file: Some(self.path_string()),
                range: Some(self.range_of(&analysis.point_span(point))),
                complete: false,
                detail: Some(
                    if seen.contains(&analysis.control.exceptional_exit_point()) {
                        "the exception may resume in the handler or propagate out of the caller"
                            .to_owned()
                    } else {
                        "the handler is not the only completion the exception can reach".to_owned()
                    },
                ),
            },
            _ => GuardedPathContinuation {
                kind: GuardedPathContinuationKind::Unknown,
                file: Some(self.path_string()),
                range: Some(self.range_of(&analysis.point_span(point))),
                complete: false,
                detail: Some("more than one handler can receive the exception".to_owned()),
            },
        }
    }

    /// The procedure exit the event's path leaves through immediately, when
    /// nothing else happens between the event and that exit.
    pub(super) fn exit_after(&self, event_index: usize) -> Option<ReturnTransferKind> {
        use crate::analyzer::semantic::ControlContinuation;
        let analysis = self.analysis;
        let sem = analysis.sem;
        let event = &analysis.events[event_index];
        match event.kind {
            GuardedPathEventKind::Return => Some(ReturnTransferKind::Normal),
            GuardedPathEventKind::Raise => {
                let exceptional = self.analysis.control.exceptional_exit_point();
                let direct = analysis
                    .control
                    .successor_edges(event.point)
                    .any(|(_, edge)| edge.target_point == exceptional)
                    || event
                        .call_site
                        .and_then(|call| sem.call_site(call))
                        .is_some_and(|call| {
                            analysis.control.exceptional_continuation(call)
                                == ControlContinuation::Target(exceptional)
                        });
                direct.then_some(ReturnTransferKind::Exceptional)
            }
            _ => {
                if analysis.point_events[event.point.index()]
                    .iter()
                    .any(|other| analysis.events[*other].index > event.index)
                {
                    return None;
                }
                let mut point = match event.call_site.and_then(|call| sem.call_site(call)) {
                    Some(call) => match analysis.control.normal_continuation(call) {
                        ControlContinuation::Target(point) => Some(point),
                        _ => None,
                    },
                    None => analysis
                        .control
                        .successor_edges(event.point)
                        .find(|(_, edge)| edge.kind == ControlEdgeKind::Normal)
                        .map(|(_, edge)| edge.target_point),
                };
                for _ in 0..64 {
                    let current = point?;
                    if current == self.analysis.control.normal_exit_point() {
                        return Some(ReturnTransferKind::Normal);
                    }
                    if !analysis.point_events[current.index()].is_empty() {
                        return None;
                    }
                    let normal: Vec<_> = analysis
                        .control
                        .successor_edges(current)
                        .filter(|(_, edge)| {
                            !matches!(
                                edge.kind,
                                ControlEdgeKind::Exceptional | ControlEdgeKind::AsyncExceptional
                            )
                        })
                        .collect();
                    let [(_, edge)] = normal.as_slice() else {
                        return None;
                    };
                    point = Some(edge.target_point);
                }
                None
            }
        }
    }
}

pub(super) fn clip(text: &str) -> String {
    let text = text.trim();
    if text.len() <= 160 {
        return text.to_owned();
    }
    let mut end = 160;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

fn is_case_clause(node: &Node<'_>) -> bool {
    matches!(node.kind(), "switch_case" | "case_statement")
}

fn is_clause(node: &Node<'_>) -> bool {
    is_case_clause(node) || matches!(node.kind(), "switch_default" | "default_statement")
}

struct CasePredicate {
    text: String,
    case_range: ByteRange<usize>,
}

/// `selector == case` for a clause whose `value` field and switch selector the
/// grammar exposes.
fn clause_predicate(source: &str, clause: Node<'_>) -> Option<CasePredicate> {
    let case = clause.child_by_field_name("value")?;
    let mut switch = clause.parent();
    while let Some(node) = switch {
        if matches!(node.kind(), "switch_statement" | "switch_expression") {
            break;
        }
        switch = node.parent();
    }
    let switch = switch?;
    let mut selector = switch
        .child_by_field_name("value")
        .or_else(|| switch.child_by_field_name("condition"))?;
    while matches!(
        selector.kind(),
        "parenthesized_expression" | "condition_clause"
    ) && selector.named_child_count() == 1
    {
        selector = selector.named_child(0)?;
    }
    Some(CasePredicate {
        text: format!(
            "{} == {}",
            source.get(selector.byte_range())?.trim(),
            source.get(case.byte_range())?.trim()
        ),
        case_range: case.byte_range(),
    })
}

/// The jump a statement performs, from the syntax node its point maps to. A
/// statement wrapper (`continue;`) is looked through to its jump expression.
fn jump_label(analysis: &ProcedureAnalysis<'_>, mapping: SourceMappingId) -> Option<&'static str> {
    let syntax = analysis.syntax.as_ref()?;
    let label = |node: &Node<'_>| match node.kind() {
        "break_expression" | "break_statement" => Some("break"),
        "continue_expression" | "continue_statement" => Some("continue"),
        "return_expression" | "return_statement" => Some("return"),
        "throw_statement" => Some("throw"),
        _ => None,
    };
    super::events::exact_chain(syntax.tree(), &analysis.span_of(mapping))
        .iter()
        .find_map(|node| {
            label(node).or_else(|| {
                (node.kind() == "expression_statement")
                    .then(|| node.named_child(0))
                    .flatten()
                    .and_then(|child| label(&child))
            })
        })
}

/// The producer maps ordered tests to the inner pattern, never the wrapper
/// containing an arm's optional condition. Macro operands use the shared
/// fragment parser because token trees do not expose pattern syntax.
fn ordered_match_pattern(
    tree: &tree_sitter::Tree,
    source: &str,
    span: &ByteRange<usize>,
) -> Option<(ByteRange<usize>, ByteRange<usize>)> {
    for node in super::events::exact_chain(tree, span) {
        if let Some(wrapper) = node.parent()
            && wrapper.kind() == "match_pattern"
            && wrapper
                .child(0)
                .is_some_and(|inner| inner.id() == node.id())
            && let Some(arm) = wrapper.parent()
            && arm.kind() == "match_arm"
        {
            return Some((span.clone(), arm.byte_range()));
        }
    }
    let mut node = tree
        .root_node()
        .descendant_for_byte_range(span.start, span.end)?;
    loop {
        if node.kind() == "macro_invocation" {
            use brokk_bifrost_rust::macro_matcher::{
                invocation_names_matches, parse_macro_operands,
            };
            if invocation_names_matches(node, source) {
                let operands = parse_macro_operands(node, source)?;
                let pattern = operands.get(1)?;
                if pattern.node().byte_range() == *span {
                    return Some((span.clone(), node.byte_range()));
                }
            }
            return None;
        }
        node = node.parent()?;
    }
}

#[cfg(test)]
mod ordered_tests {
    use super::super::super::tests::inline_project::InlineTestProject;
    use super::*;
    use crate::analyzer::semantic::*;
    use crate::analyzer::{AnalyzerConfig, AnalyzerQueryScope, QueryScope};

    #[test]
    fn duplicate_open_chooses_normalized_least_location() {
        let mut opens = Vec::new();
        push_open(
            &mut opens,
            GuardedPathOpenKind::SemanticGap,
            "same".to_owned(),
            Some("z\\file.rs".to_owned()),
            None,
        );
        push_open(
            &mut opens,
            GuardedPathOpenKind::SemanticGap,
            "same".to_owned(),
            Some("a\\file.rs".to_owned()),
            None,
        );
        assert_eq!(opens.len(), 1);
        assert_eq!(opens[0].file.as_deref(), Some("a/file.rs"));
        push_open(
            &mut opens,
            GuardedPathOpenKind::SemanticGap,
            "same".to_owned(),
            None,
            None,
        );
        assert_eq!(opens[0].file, None);
    }

    /// Stand in for ordered lowering until slice P lands. Keep the real
    /// procedure's events and mappings, replacing its dispatch edges and
    /// guards with ordered pattern tests and guard-failure continuations.
    fn ordered_fixture(artifact: &SemanticArtifact, tree: &tree_sitter::Tree) -> SemanticArtifact {
        let original = artifact
            .procedures()
            .iter()
            .find(|p| {
                p.control_edges()
                    .iter()
                    .any(|edge| edge.kind == ControlEdgeKind::SwitchCase)
            })
            .unwrap();
        let mut p = ProcedureSemanticsParts::new(
            ProcedureId::new(0),
            original.locator().clone(),
            original.kind(),
            original.source(),
            original.evidence(),
            ProcedureSemanticsParts::may_replace_properties(),
        );
        p.properties = original.properties();
        p.values = original.values().to_vec();
        p.memory_locations = original.memory_locations().to_vec();
        p.allocations = original.allocations().to_vec();
        p.captures = original.captures().to_vec();
        p.cleanup_chains = original.cleanup_chains().clone();
        p.drops = original.drops().to_vec();
        p.move_outs = original.move_outs().to_vec();
        p.scope_ends = original.scope_ends().to_vec();
        p.gaps = original.gaps().to_vec();
        p.incomplete_facts = original.incomplete_facts().to_vec();
        p.pointer_origins = original.pointer_origins().to_vec();
        p.pointer_aliases = original.pointer_aliases().to_vec();
        p.pointer_accesses = original.pointer_accesses().to_vec();
        p.pointer_invalidations = original.pointer_invalidations().to_vec();
        p.statement_entries = original.statement_entries().to_vec();
        p.loop_sites = original.loop_sites().to_vec();
        p.receiver_type_facts = original.receiver_type_facts().to_vec();
        p.guarded_pattern_projections = original.guarded_pattern_projections().to_vec();
        p.call_sites = original.call_sites().to_vec();
        p.source_mappings = original.source_mappings().to_vec();
        p.evidence_rows = original.evidence_rows().to_vec();
        p.blocks = original.blocks().to_vec();
        p.points = original.points().to_vec();
        p.control_edges = original.control_edges().to_vec();
        let dispatch_point = p
            .control_edges
            .iter()
            .find(|edge| edge.kind == ControlEdgeKind::SwitchCase)
            .unwrap()
            .source_point;
        let dispatch: Vec<_> = p
            .control_edges
            .iter()
            .filter(|e| e.kind == ControlEdgeKind::SwitchCase && e.source_point == dispatch_point)
            .cloned()
            .collect();
        assert_eq!(dispatch.len(), 3);
        let mut tests = Vec::new();
        for edge in &dispatch {
            let mapping = &p.source_mappings[p.points[edge.target_point.index()].source.index()];
            let span = mapping.locator.anchor().span();
            let wrapper = super::super::events::exact_chain(
                tree,
                &(span.start_byte() as usize..span.end_byte() as usize),
            )
            .into_iter()
            .find(|n| n.kind() == "match_pattern")
            .unwrap();
            let inner = wrapper.child(0).unwrap();
            let start = inner.start_position();
            let end = inner.end_position();
            let anchor = SourceAnchor::new(
                SourceSpan::new(
                    SourcePosition::new(
                        inner.start_byte() as u32,
                        start.row as u32,
                        start.column as u32,
                    ),
                    SourcePosition::new(inner.end_byte() as u32, end.row as u32, end.column as u32),
                )
                .unwrap(),
                0,
            );
            let locator = &mapping.locator;
            let source_id = SourceMappingId::new(p.source_mappings.len() as u32);
            p.source_mappings.push(SourceMapping {
                id: source_id,
                locator: SemanticLocator::new(
                    locator.mount(),
                    locator.path().clone(),
                    locator.language(),
                    locator.declaration().clone(),
                    locator.role(),
                    anchor,
                ),
                kind: SourceMappingKind::Exact,
                ast_identity: None,
            });
            let id = ProgramPointId::new(p.points.len() as u32);
            let mut point = p.points[edge.target_point.index()].clone();
            point.id = id;
            point.source = source_id;
            point.events = Box::new([]);
            let block = &mut p.blocks[point.block.index()];
            let mut points = block.points.to_vec();
            points.push(id);
            block.points = points.into_boxed_slice();
            p.points.push(point);
            tests.push((id, source_id));
        }
        p.control_edges
            .retain(|e| e.source_point != dispatch_point || e.kind != ControlEdgeKind::SwitchCase);
        for edge in &mut p.control_edges {
            if edge.kind == ControlEdgeKind::SwitchCase {
                edge.kind = ControlEdgeKind::Normal;
            }
        }
        p.control_edges.push(ControlEdge {
            source_point: dispatch[0].source_point,
            target_point: tests[0].0,
            kind: ControlEdgeKind::Normal,
            source: dispatch[0].source,
            evidence: dispatch[0].evidence,
        });
        for (i, edge) in dispatch.iter().enumerate() {
            let (point, mapping) = tests[i];
            let true_arm = GuardArm {
                target_point: edge.target_point,
                kind: ControlEdgeKind::ConditionalTrue,
            };
            let false_arm = tests.get(i + 1).map(|(next, _)| GuardArm {
                target_point: *next,
                kind: ControlEdgeKind::ConditionalFalse,
            });
            for arm in [Some(true_arm), false_arm].into_iter().flatten() {
                p.control_edges.push(ControlEdge {
                    source_point: point,
                    target_point: arm.target_point,
                    kind: arm.kind,
                    source: mapping,
                    evidence: edge.evidence,
                });
            }
            p.guard_facts.push(GuardFactParts {
                id: GuardId::new(p.guard_facts.len() as u32),
                point,
                subject: None,
                predicate: GuardPredicate::Opaque {
                    digest: GuardConditionDigest::from_syntax_kind("match_pattern"),
                },
                true_arm: Some(true_arm),
                false_arm,
                source: mapping,
                evidence: edge.evidence,
            });
        }
        for guard in original.guard_facts() {
            let arm = |id: Option<ControlEdgeId>| {
                id.map(|id| {
                    let e = original.control_edge(id).unwrap();
                    GuardArm {
                        target_point: e.target_point,
                        kind: e.kind,
                    }
                })
            };
            let mut false_arm = arm(guard.false_edge);
            if let Some(id) = guard.false_edge {
                let old = original.control_edge(id).unwrap();
                p.control_edges
                    .iter_mut()
                    .find(|e| e.source_point == old.source_point && e.kind == old.kind)
                    .unwrap()
                    .target_point = tests[1].0;
                false_arm.as_mut().unwrap().target_point = tests[1].0;
            }
            p.guard_facts.push(GuardFactParts {
                id: GuardId::new(p.guard_facts.len() as u32),
                point: guard.point,
                subject: guard.subject,
                predicate: guard.predicate,
                true_arm: arm(guard.true_edge),
                false_arm,
                source: guard.source,
                evidence: guard.evidence,
            });
        }
        SemanticArtifact::try_new(
            artifact.key().clone(),
            artifact.capabilities().clone(),
            vec![p],
        )
        .unwrap()
    }

    #[test]
    fn matches_operand_requires_exact_pattern_mapping() {
        let source = "fn f(x: Option<i32>, busy: bool) { matches!(x, Some(_) if busy); }";
        let project = InlineTestProject::with_language(Language::Rust)
            .file("lib.rs", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let syntax = super::super::super::language_rules::selected_syntax(
            workspace.analyzer(),
            &project.file("lib.rs"),
            source,
        )
        .ok()
        .expect("fixture syntax");
        let invocation = syntax
            .tree()
            .root_node()
            .named_child(0)
            .unwrap()
            .child_by_field_name("body")
            .unwrap()
            .named_child(0)
            .unwrap()
            .named_child(0)
            .unwrap();
        let operands =
            brokk_bifrost_rust::macro_matcher::parse_macro_operands(invocation, source).unwrap();
        let span = operands[1].node().byte_range();
        assert_eq!(
            ordered_match_pattern(syntax.tree(), source, &span),
            Some((span.clone(), invocation.byte_range()))
        );
        assert!(
            ordered_match_pattern(syntax.tree(), source, &operands[0].node().byte_range())
                .is_none()
        );
        assert!(
            ordered_match_pattern(syntax.tree(), source, &operands[2].node().byte_range())
                .is_none()
        );
        assert!(
            ordered_match_pattern(syntax.tree(), source, &(span.start + 1..span.end)).is_none()
        );
    }

    #[test]
    fn ordered_guarded_earlier_arm_crosses_both_routes() {
        let source = "enum Interaction { Cancel } fn a() {} fn b() {} fn c() {} fn f(x: Option<Interaction>, busy: bool) { match x { Some(Interaction::Cancel) if busy => a(), Some(_) => b(), None => c() } }";
        let project = InlineTestProject::with_language(Language::Rust)
            .file("lib.rs", source)
            .build();
        let file = project.file("lib.rs");
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        assert!(matches!(
            workspace
                .ensure_resolution_for_languages(&[Language::Rust], &cancellation, &cancellation)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        let syntax = super::super::super::language_rules::selected_syntax(
            workspace.analyzer(),
            &file,
            source,
        )
        .ok()
        .expect("fixture syntax");
        let artifact = ordered_fixture(outcome.available_value().unwrap(), syntax.tree());
        let artifact = Arc::new(artifact);
        let handle = artifact
            .procedure_handle(artifact.procedures()[0].id())
            .unwrap();
        let procedure = SemanticProcedureValue::fixture(handle, file, source);
        let scope = AnalyzerQueryScope::new(workspace.analyzer());
        let analysis = analyze_procedure(
            workspace.analyzer(),
            scope.token(),
            &procedure,
            &std::cell::RefCell::new(super::calls::CallNameCache::default()),
            &cancellation,
            None,
            &mut |_, _| true,
        )
        .unwrap();
        let event = analysis
            .events
            .iter()
            .position(|e| e.target_or_place.as_deref() == Some("b"))
            .unwrap();
        let selected = vec![false; analysis.events.len()];
        let mut builder = RowBuilder::new(&analysis, &cancellation, selected);
        let mut semantic =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let account =
            super::super::super::semantic::GuardedPathsResidentAccount::new(&mut semantic);
        let reaches = builder.reverse_reach(analysis.events[event].point).unwrap();
        let mut parts = Vec::new();
        let truncated = builder.visit_local_paths(
            WitnessTarget::Event(event),
            &reaches,
            &mut 0,
            &mut account.semantic.borrow_mut(),
            &account,
            |_, part, _, _, _| {
                parts.push(part);
                Ok(())
            },
        );
        assert_eq!(truncated, Truncation::None);
        // The two routes may fold into one family: read the guards of every arm too.
        assert_eq!(parts.iter().map(|part| part.route_count).sum::<u64>(), 2);
        let mut guards: Vec<GuardedPathGuard> = Vec::new();
        for part in &parts {
            assert!(part.open.is_empty(), "{:?}", part.open);
            guards.extend(part.guards.iter().cloned());
            let mut pending: Vec<&GuardedPathAlternatives> = part
                .alternatives
                .iter()
                .map(|(_, group)| &group.alt)
                .collect();
            while let Some(entry) = pending.pop() {
                for arm in &entry.arms {
                    guards.extend(arm.guards.iter().cloned());
                    pending.extend(arm.alternatives.iter());
                }
            }
        }
        assert!(
            guards
                .iter()
                .all(|guard| guard.prior_arms_unselected.is_empty()
                    && guard.prior_arm_guards_possible.is_empty())
        );
        assert!(
            guards
                .iter()
                .any(|g| g.kind == GuardedPathGuardKind::MatchArmSelected
                    && g.pattern_text.as_deref() == Some("Some(_)")
                    && g.polarity == Some(true))
        );
        assert!(
            guards
                .iter()
                .any(|g| g.kind == GuardedPathGuardKind::MatchArmSelected
                    && g.polarity == Some(false))
        );
        assert!(
            guards
                .iter()
                .any(|g| g.kind == GuardedPathGuardKind::Condition && g.polarity == Some(false))
        );
    }
}
