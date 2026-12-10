//! Query-local control refinement. Raw semantic facts remain available for
//! values and source information; topology is read through this view.

use super::analysis::AnalysisStop;
use crate::analyzer::semantic::cfg_algorithms::{
    CfgAlgorithmRequest, DenseBidirectionalGraph, FeasibleSuccessors, Reachability,
    forward_reachability,
};
use crate::analyzer::semantic::{
    CallSiteId, ControlContinuation, ControlEdge, ControlEdgeId, ControlEdgeKind,
    ProcedureSemantics, ProgramPointId, ScopeEndAt, SemanticCallSite,
};
use std::collections::{BTreeSet, HashMap, HashSet};

#[cfg(test)]
thread_local! {
    pub(super) static VIEW_CONSTRUCTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static EDGE_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static EXCEPTION_EDGES_PRESERVED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn visit_edge() {
    #[cfg(test)]
    EDGE_VISITS.with(|count| count.set(count.get() + 1));
}

/// Phase-A facts independent of any graph-derived analysis.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum StdDivergingMacro {
    Panic,
    Unreachable,
    Todo,
    Unimplemented,
    AssertFalse,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DivergenceKind {
    StdMacro(StdDivergingMacro),
    /// A call whose every possible target is proven never to return.
    NeverReturningCall,
}

#[derive(Default)]
pub(super) struct CallControlFacts {
    pub(super) never_returns: HashMap<CallSiteId, DivergenceKind>,
}

pub(super) struct ProcedureControlView<'p> {
    sem: &'p ProcedureSemantics,
    graph: FeasibleSuccessors<'p, ProcedureSemantics>,
    live: Reachability<ProgramPointId>,
    excluded: BTreeSet<ControlEdgeId>,
    diverging: Vec<(ProgramPointId, DivergenceKind)>,
    diverging_at: Vec<bool>,
    cut_calls: HashSet<CallSiteId>,
}

impl<'p> ProcedureControlView<'p> {
    pub(super) fn new(
        sem: &'p ProcedureSemantics,
        facts: &CallControlFacts,
        request: &mut CfgAlgorithmRequest<'_>,
    ) -> Result<Self, AnalysisStop> {
        #[cfg(test)]
        VIEW_CONSTRUCTIONS.with(|count| count.set(count.get() + 1));
        let mut excluded = BTreeSet::new();
        for guard in sem.guard_facts() {
            if request.cancellation.is_cancelled() {
                return Err(AnalysisStop::Cancelled);
            }
            if let Some(edge) = guard.infeasible_edge() {
                excluded.insert(edge);
            }
        }
        let mut cut_calls = HashSet::new();
        let mut diverging = Vec::new();
        let mut diverging_at = vec![false; sem.points().len()];
        for call in sem.call_sites() {
            if request.cancellation.is_cancelled() {
                return Err(AnalysisStop::Cancelled);
            }
            if let Some(kind) = facts.never_returns.get(&call.id) {
                diverging.push((call.point, *kind));
                diverging_at[call.point.index()] = true;
                if let ControlContinuation::Target(target) = call.normal_continuation {
                    for (id, edge) in sem.successor_edges(call.point).inspect(|_| visit_edge()) {
                        if edge.target_point == target
                            && matches!(
                                edge.kind,
                                ControlEdgeKind::Normal | ControlEdgeKind::AsyncNormal
                            )
                        {
                            excluded.insert(id);
                            cut_calls.insert(call.id);
                        }
                    }
                }
            }
        }
        let graph = FeasibleSuccessors::new(sem, excluded.iter().copied());
        #[cfg(test)]
        for call in sem
            .call_sites()
            .iter()
            .filter(|call| cut_calls.contains(&call.id))
        {
            for (edge, _) in sem.successor_edges(call.point).filter(|(_, edge)| {
                matches!(
                    edge.kind,
                    ControlEdgeKind::Exceptional | ControlEdgeKind::AsyncExceptional
                )
            }) {
                assert!(
                    graph.edge_endpoints(edge).is_some(),
                    "a macro cut removed an exceptional edge"
                );
                EXCEPTION_EDGES_PRESERVED.with(|count| count.set(count.get() + 1));
            }
        }
        let live = forward_reachability(&graph, sem.entry_point(), request)?;
        #[cfg(test)]
        EDGE_VISITS.with(|count| count.set(count.get() + live.work().edge_visits));
        Ok(Self {
            sem,
            graph,
            live,
            excluded,
            diverging,
            diverging_at,
            cut_calls,
        })
    }

    pub(super) fn retained_bytes(&self) -> usize {
        // The shared graph retains two usize counters per point and one tree
        // of excluded IDs; this view retains a second tree, liveness, a
        // per-point divergence index and facts.
        self.sem
            .points()
            .len()
            .saturating_mul(2 * std::mem::size_of::<usize>() + 2)
            .saturating_add(256)
            .saturating_add(self.excluded.len().saturating_mul(128))
            .saturating_add(self.diverging.len().saturating_mul(64))
    }
    pub(super) fn control_changed(&self) -> bool {
        !self.excluded.is_empty()
    }
    #[allow(dead_code)]
    pub(super) fn excluded_edges(&self) -> &BTreeSet<ControlEdgeId> {
        &self.excluded
    }
    #[allow(dead_code)]
    pub(super) fn diverging_points(
        &self,
    ) -> impl Iterator<Item = (ProgramPointId, DivergenceKind)> + '_ {
        self.diverging
            .iter()
            .copied()
            .filter(|(point, _)| self.live(*point))
    }
    pub(super) fn diverges_at(&self, point: ProgramPointId) -> bool {
        self.diverging_at[point.index()] && self.live(point)
    }
    pub(super) fn predecessor_edges(
        &self,
        point: ProgramPointId,
    ) -> impl DoubleEndedIterator<Item = (ControlEdgeId, &ControlEdge)> + ExactSizeIterator + '_
    {
        self.graph
            .predecessors(point)
            .inspect(|_| visit_edge())
            .map(|(id, _)| {
                (
                    id,
                    self.sem
                        .control_edge(id)
                        .expect("view edge belongs to semantics"),
                )
            })
    }
    pub(super) fn entry_point(&self) -> ProgramPointId {
        self.sem.entry_point()
    }
    pub(super) fn normal_exit_point(&self) -> ProgramPointId {
        self.sem.normal_exit_point()
    }
    pub(super) fn exceptional_exit_point(&self) -> ProgramPointId {
        self.sem.exceptional_exit_point()
    }
    pub(super) fn live(&self, point: ProgramPointId) -> bool {
        self.live.contains(&self.graph, point)
    }
    pub(super) fn live_scope_end(&self, at: ScopeEndAt) -> bool {
        match at {
            ScopeEndAt::Point(point) => self.live(point),
            ScopeEndAt::Edge {
                source_point,
                target_point,
                kind,
            } => {
                self.live(source_point)
                    && self
                        .successor_edges(source_point)
                        .any(|(_, edge)| edge.target_point == target_point && edge.kind == kind)
            }
        }
    }
    pub(super) fn successor_edges(
        &self,
        point: ProgramPointId,
    ) -> impl DoubleEndedIterator<Item = (ControlEdgeId, &ControlEdge)> + ExactSizeIterator + '_
    {
        self.graph
            .successors(point)
            .inspect(|_| visit_edge())
            .map(|(id, _)| {
                (
                    id,
                    self.sem
                        .control_edge(id)
                        .expect("view edge belongs to semantics"),
                )
            })
    }
    pub(super) fn control_edge(&self, id: ControlEdgeId) -> Option<&ControlEdge> {
        self.graph
            .edge_endpoints(id)
            .and_then(|_| self.sem.control_edge(id))
    }
    pub(super) fn normal_continuation(&self, call: &SemanticCallSite) -> ControlContinuation {
        match call.normal_continuation {
            ControlContinuation::Target(_) if self.cut_calls.contains(&call.id) => {
                ControlContinuation::Absent
            }
            other => other,
        }
    }
    pub(super) fn exceptional_continuation(&self, call: &SemanticCallSite) -> ControlContinuation {
        call.exceptional_continuation
    }
}

impl DenseBidirectionalGraph for ProcedureControlView<'_> {
    type Node = ProgramPointId;
    type Edge = ControlEdgeId;
    fn node_count(&self) -> usize {
        self.graph.node_count()
    }
    fn node_at(&self, index: usize) -> Option<Self::Node> {
        self.graph.node_at(index)
    }
    fn node_index(&self, node: Self::Node) -> Option<usize> {
        self.graph.node_index(node)
    }
    fn successors(
        &self,
        node: Self::Node,
    ) -> impl DoubleEndedIterator<Item = (Self::Edge, Self::Node)> + ExactSizeIterator + '_ {
        self.graph.successors(node).inspect(|_| visit_edge())
    }
    fn predecessors(
        &self,
        node: Self::Node,
    ) -> impl DoubleEndedIterator<Item = (Self::Edge, Self::Node)> + ExactSizeIterator + '_ {
        self.graph.predecessors(node).inspect(|_| visit_edge())
    }
    fn edge_endpoints(&self, edge: Self::Edge) -> Option<(Self::Node, Self::Node)> {
        self.graph.edge_endpoints(edge)
    }
}
