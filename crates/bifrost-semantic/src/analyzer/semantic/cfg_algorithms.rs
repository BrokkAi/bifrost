//! Stack-safe, request-bounded algorithms over immutable dense control-flow graphs.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use brokk_bifrost_core::cancellation::CancellationToken;

use crate::analyzer::semantic::ControlEdgeId;

use crate::analyzer::semantic::{ProcedureBody, ProcedureSemantics};

use crate::analyzer::semantic::ProgramPointId;

use brokk_bifrost_core::analyzer::work_budget::BudgetLedger;

use brokk_bifrost_core::analyzer::work_budget::WorkBudgetExceeded;

use brokk_bifrost_core::analyzer::work_budget::define_work_dimensions;

pub fn dense_usize_node_at(outgoing: &[Vec<usize>], index: usize) -> Option<usize> {
    (index < outgoing.len()).then_some(index)
}

pub fn dense_usize_node_index(outgoing: &[Vec<usize>], node: usize) -> Option<usize> {
    (node < outgoing.len()).then_some(node)
}

/// Canonical edge rows with their dense outgoing and incoming edge indexes.
pub type DenseBidirectionalAdjacency = (Vec<(usize, usize)>, Vec<Vec<usize>>, Vec<Vec<usize>>);

/// Build sorted, deduplicated edges and dense forward and reverse adjacency.
pub fn dense_bidirectional_adjacency(
    node_count: usize,
    edges: impl IntoIterator<Item = (usize, usize)>,
) -> DenseBidirectionalAdjacency {
    let mut edges = edges.into_iter().collect::<Vec<_>>();
    edges.sort_unstable();
    edges.dedup();
    let mut outgoing = vec![Vec::new(); node_count];
    let mut incoming = vec![Vec::new(); node_count];
    for (edge, &(caller, callee)) in edges.iter().enumerate() {
        outgoing[caller].push(edge);
        incoming[callee].push(edge);
    }
    (edges, outgoing, incoming)
}

pub fn dense_usize_edge_endpoints(edges: &[(usize, usize)], edge: usize) -> Option<(usize, usize)> {
    edges.get(edge).copied()
}

pub fn dense_usize_predecessors<'a>(
    incoming: &'a [Vec<usize>],
    edges: &'a [(usize, usize)],
    node: usize,
) -> impl DoubleEndedIterator<Item = (usize, usize)> + ExactSizeIterator + 'a {
    incoming[node]
        .iter()
        .copied()
        .map(move |edge| (edge, edges[edge].0))
}

/// Immutable directed graph with dense node identities and canonical adjacency.
///
/// Successor and predecessor iteration must be canonical and every returned edge
/// must have the same endpoints as `edge_endpoints`. Implementations are views:
/// algorithms never require a copied or normalized graph.
pub trait DenseBidirectionalGraph {
    type Node: Copy + Eq + Ord + std::fmt::Debug;
    type Edge: Copy + Eq + Ord + std::fmt::Debug;

    fn node_count(&self) -> usize;
    fn node_at(&self, index: usize) -> Option<Self::Node>;
    fn node_index(&self, node: Self::Node) -> Option<usize>;
    fn successors(
        &self,
        node: Self::Node,
    ) -> impl DoubleEndedIterator<Item = (Self::Edge, Self::Node)> + ExactSizeIterator + '_;
    fn predecessors(
        &self,
        node: Self::Node,
    ) -> impl DoubleEndedIterator<Item = (Self::Edge, Self::Node)> + ExactSizeIterator + '_;
    fn edge_endpoints(&self, edge: Self::Edge) -> Option<(Self::Node, Self::Node)>;
}

/// Content-only constant-guard exclusions and the points lost because of them.
/// Structurally disconnected points are deliberately not classified as dead.
/// A procedure with no excluded edge keeps both sets empty, so guard-free
/// procedures pay no per-point or per-edge storage.
#[derive(Debug, Clone)]
pub struct ProcedureFeasibility {
    excluded: Vec<bool>,
    dead: Vec<bool>,
}

impl ProcedureFeasibility {
    pub fn new(procedure: &ProcedureSemantics) -> Self {
        let mut infeasible = procedure
            .guard_facts()
            .iter()
            .filter_map(|guard| Some((guard.point, guard.infeasible_edge()?)))
            .peekable();
        if infeasible.peek().is_none() {
            return Self {
                excluded: Vec::new(),
                dead: Vec::new(),
            };
        }
        // A guard arm is a (target, kind) successor of the guard point, frozen
        // to the first matching row. Parallel rows that differ only in source
        // or evidence belong to the same impossible arm, so exclude them all.
        let mut excluded = vec![false; procedure.control_edges().len()];
        for (point, arm) in infeasible {
            let (_, arm) = procedure
                .successor_edges(point)
                .find(|(id, _)| *id == arm)
                .expect("a frozen guard arm is an outgoing edge of its guard point");
            for (id, edge) in procedure.successor_edges(point) {
                if edge.target_point == arm.target_point && edge.kind == arm.kind {
                    excluded[id.index()] = true;
                }
            }
        }
        let mut dead = vec![false; procedure.points().len()];
        {
            let cancellation = CancellationToken::new();
            let mut budget = CfgAlgorithmBudget::default();
            let mut request = CfgAlgorithmRequest::new(&mut budget, &cancellation);
            let before = forward_reachability(procedure, procedure.entry_point(), &mut request)
                .expect("validated graph and unlimited reachability budget");
            let after = forward_reachability_with_filtered_successors(
                procedure,
                procedure.entry_point(),
                |_| true,
                |edge| !excluded[edge.index()],
                |_| (&[], &[]),
                &mut request,
            )
            .expect("validated graph and unlimited reachability budget");
            for (index, (before, after)) in before
                .membership()
                .iter()
                .zip(after.membership())
                .enumerate()
            {
                dead[index] = *before && !*after;
            }
        }
        Self { excluded, dead }
    }

    pub fn excludes_edge(&self, edge: ControlEdgeId) -> bool {
        !self.excluded.is_empty() && self.excluded[edge.index()]
    }

    pub fn is_dead(&self, point: ProgramPointId) -> bool {
        !self.dead.is_empty() && self.dead[point.index()]
    }

    /// A synthetic call continuation may replace several parallel local edges.
    /// Keep it if any matching edge survives both independently sourced proofs.
    /// With no matching row, preserve the provider's continuation as before.
    pub fn allows_continuation(
        &self,
        procedure: &ProcedureSemantics,
        source: ProgramPointId,
        target: ProgramPointId,
        kind: crate::analyzer::semantic::ControlEdgeKind,
        provider_excluded: &[ControlEdgeId],
    ) -> bool {
        let mut found = false;
        for (id, edge) in procedure.successor_edges(source) {
            if edge.target_point == target && edge.kind == kind {
                found = true;
                if !self.excludes_edge(id) && !provider_excluded.contains(&id) {
                    return true;
                }
            }
        }
        !found
    }

    pub fn excluded_edges(&self) -> impl Iterator<Item = ControlEdgeId> + '_ {
        self.excluded
            .iter()
            .enumerate()
            .filter(|(_, excluded)| **excluded)
            .map(|(index, _)| ControlEdgeId::try_from_index(index).expect("validated edge index"))
    }

    pub fn dead_points(&self) -> impl Iterator<Item = ProgramPointId> + '_ {
        self.dead
            .iter()
            .enumerate()
            .filter(|(_, dead)| **dead)
            .map(|(index, _)| ProgramPointId::try_from_index(index).expect("validated point index"))
    }
}

/// A procedure-local view that excludes proven infeasible control edges.
/// Other graph consumers continue to see the retained topology until they
/// explicitly adopt this view.
pub struct FeasibleSuccessors<'a, G: DenseBidirectionalGraph> {
    graph: &'a G,
    excluded: BTreeSet<G::Edge>,
    outgoing: Vec<usize>,
    incoming: Vec<usize>,
}

impl<'a, G: DenseBidirectionalGraph> FeasibleSuccessors<'a, G> {
    pub fn new(graph: &'a G, excluded: impl IntoIterator<Item = G::Edge>) -> Self {
        let mut view = Self {
            graph,
            excluded: BTreeSet::new(),
            outgoing: vec![0; graph.node_count()],
            incoming: vec![0; graph.node_count()],
        };
        for edge in excluded {
            if let Some((source, target)) = graph.edge_endpoints(edge)
                && view.excluded.insert(edge)
            {
                view.outgoing[graph.node_index(source).expect("valid control source")] += 1;
                view.incoming[graph.node_index(target).expect("valid control target")] += 1;
            }
        }
        view
    }
}

struct FeasibleEdges<'a, I, E> {
    inner: I,
    excluded: &'a BTreeSet<E>,
    remaining: usize,
}

impl<I, E, N> Iterator for FeasibleEdges<'_, I, E>
where
    I: Iterator<Item = (E, N)>,
    E: Ord,
{
    type Item = (E, N);
    fn next(&mut self) -> Option<Self::Item> {
        let item = self.inner.find(|(edge, _)| !self.excluded.contains(edge));
        if item.is_some() {
            self.remaining -= 1;
        }
        item
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<I, E, N> DoubleEndedIterator for FeasibleEdges<'_, I, E>
where
    I: DoubleEndedIterator<Item = (E, N)>,
    E: Ord,
{
    fn next_back(&mut self) -> Option<Self::Item> {
        let item = self.inner.rfind(|(edge, _)| !self.excluded.contains(edge));
        if item.is_some() {
            self.remaining -= 1;
        }
        item
    }
}

impl<I, E, N> ExactSizeIterator for FeasibleEdges<'_, I, E>
where
    I: ExactSizeIterator<Item = (E, N)>,
    E: Ord,
{
    fn len(&self) -> usize {
        self.remaining
    }
}

impl<G: DenseBidirectionalGraph> DenseBidirectionalGraph for FeasibleSuccessors<'_, G> {
    type Node = G::Node;
    type Edge = G::Edge;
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
        let inner = self.graph.successors(node);
        let remaining =
            inner.len() - self.outgoing[self.graph.node_index(node).expect("valid control node")];
        FeasibleEdges {
            inner,
            excluded: &self.excluded,
            remaining,
        }
    }
    fn predecessors(
        &self,
        node: Self::Node,
    ) -> impl DoubleEndedIterator<Item = (Self::Edge, Self::Node)> + ExactSizeIterator + '_ {
        let inner = self.graph.predecessors(node);
        let remaining =
            inner.len() - self.incoming[self.graph.node_index(node).expect("valid control node")];
        FeasibleEdges {
            inner,
            excluded: &self.excluded,
            remaining,
        }
    }
    fn edge_endpoints(&self, edge: Self::Edge) -> Option<(Self::Node, Self::Node)> {
        (!self.excluded.contains(&edge))
            .then(|| self.graph.edge_endpoints(edge))
            .flatten()
    }
}

/// A dense graph over `usize` nodes built from its edge list, for the callers
/// whose graph is not already a semantic structure: a call graph, a crate
/// dependency graph.
#[derive(Debug)]
pub struct DenseUsizeGraph {
    outgoing: Vec<Vec<usize>>,
    incoming: Vec<Vec<usize>>,
    edges: Vec<(usize, usize)>,
}

impl DenseUsizeGraph {
    pub fn new(node_count: usize, edges: impl IntoIterator<Item = (usize, usize)>) -> Self {
        let (edges, outgoing, incoming) = dense_bidirectional_adjacency(node_count, edges);
        Self {
            outgoing,
            incoming,
            edges,
        }
    }
}

impl DenseBidirectionalGraph for DenseUsizeGraph {
    type Node = usize;
    type Edge = usize;

    fn node_count(&self) -> usize {
        self.outgoing.len()
    }

    fn node_at(&self, index: usize) -> Option<Self::Node> {
        dense_usize_node_at(&self.outgoing, index)
    }

    fn node_index(&self, node: Self::Node) -> Option<usize> {
        dense_usize_node_index(&self.outgoing, node)
    }

    fn successors(
        &self,
        node: Self::Node,
    ) -> impl DoubleEndedIterator<Item = (Self::Edge, Self::Node)> + ExactSizeIterator + '_ {
        self.outgoing[node]
            .iter()
            .copied()
            .map(|edge| (edge, self.edges[edge].1))
    }

    fn predecessors(
        &self,
        node: Self::Node,
    ) -> impl DoubleEndedIterator<Item = (Self::Edge, Self::Node)> + ExactSizeIterator + '_ {
        dense_usize_predecessors(&self.incoming, &self.edges, node)
    }

    fn edge_endpoints(&self, edge: Self::Edge) -> Option<(Self::Node, Self::Node)> {
        dense_usize_edge_endpoints(&self.edges, edge)
    }
}

impl DenseBidirectionalGraph for ProcedureBody {
    type Node = ProgramPointId;
    type Edge = ControlEdgeId;

    fn node_count(&self) -> usize {
        self.points().len()
    }

    fn node_at(&self, index: usize) -> Option<Self::Node> {
        (index < self.points().len())
            .then(|| ProgramPointId::try_from_index(index).expect("validated point index fits u32"))
    }

    fn node_index(&self, node: Self::Node) -> Option<usize> {
        (node.index() < self.points().len()).then_some(node.index())
    }

    fn successors(
        &self,
        node: Self::Node,
    ) -> impl DoubleEndedIterator<Item = (Self::Edge, Self::Node)> + ExactSizeIterator + '_ {
        self.successor_edges_bidirectional(node)
            .map(|(edge_id, edge)| (edge_id, edge.target_point))
    }

    fn predecessors(
        &self,
        node: Self::Node,
    ) -> impl DoubleEndedIterator<Item = (Self::Edge, Self::Node)> + ExactSizeIterator + '_ {
        self.predecessor_edges_bidirectional(node)
            .map(|(edge_id, edge)| (edge_id, edge.source_point))
    }

    fn edge_endpoints(&self, edge: Self::Edge) -> Option<(Self::Node, Self::Node)> {
        self.control_edge(edge)
            .map(|edge| (edge.source_point, edge.target_point))
    }
}

/// A procedure with its attached alternate is the same graph as its shared rows.
impl DenseBidirectionalGraph for ProcedureSemantics {
    type Node = ProgramPointId;
    type Edge = ControlEdgeId;

    fn node_count(&self) -> usize {
        DenseBidirectionalGraph::node_count(&**self)
    }

    fn node_at(&self, index: usize) -> Option<Self::Node> {
        DenseBidirectionalGraph::node_at(&**self, index)
    }

    fn node_index(&self, node: Self::Node) -> Option<usize> {
        DenseBidirectionalGraph::node_index(&**self, node)
    }

    fn successors(
        &self,
        node: Self::Node,
    ) -> impl DoubleEndedIterator<Item = (Self::Edge, Self::Node)> + ExactSizeIterator + '_ {
        DenseBidirectionalGraph::successors(&**self, node)
    }

    fn predecessors(
        &self,
        node: Self::Node,
    ) -> impl DoubleEndedIterator<Item = (Self::Edge, Self::Node)> + ExactSizeIterator + '_ {
        DenseBidirectionalGraph::predecessors(&**self, node)
    }

    fn edge_endpoints(&self, edge: Self::Edge) -> Option<(Self::Node, Self::Node)> {
        DenseBidirectionalGraph::edge_endpoints(&**self, edge)
    }
}

define_work_dimensions! {
    /// Independently bounded kinds of CFG work.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum CfgAlgorithmLimit;
    /// Work completed by one or more algorithms sharing a request-local budget.
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct CfgAlgorithmWork;
    all: [2];
    NodeVisits => node_visits = usize::MAX,
    EdgeVisits => edge_visits = usize::MAX,
}

/// Exact failed node- or edge-visit charge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CfgAlgorithmBudgetExceeded {
    pub limit_kind: CfgAlgorithmLimit,
    pub limit: usize,
    pub attempted: usize,
    pub work: CfgAlgorithmWork,
}

/// Request-local two-dimensional CFG work budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CfgAlgorithmBudget {
    ledger: BudgetLedger<CfgAlgorithmWork>,
}

impl CfgAlgorithmBudget {
    pub fn new(limits: CfgAlgorithmWork) -> Self {
        Self {
            ledger: BudgetLedger::with_zero_usage(limits),
        }
    }

    pub fn uniform(limit: usize) -> Self {
        Self::new(CfgAlgorithmWork::uniform(limit))
    }

    pub fn refusal_count(&self) -> usize {
        self.ledger.refusal_count()
    }

    pub const fn limits(&self) -> CfgAlgorithmWork {
        self.ledger.limits()
    }

    pub const fn used(&self) -> CfgAlgorithmWork {
        self.ledger.used()
    }

    fn charge(&mut self, work: CfgAlgorithmWork) -> Result<(), CfgAlgorithmBudgetExceeded> {
        self.ledger
            .charge(work)
            .map_err(|exceeded| budget_exceeded(exceeded, self.ledger.used()))
    }
}

impl Default for CfgAlgorithmBudget {
    fn default() -> Self {
        Self::new(CfgAlgorithmWork::default_limits())
    }
}

fn budget_exceeded(
    exceeded: WorkBudgetExceeded<CfgAlgorithmLimit>,
    work: CfgAlgorithmWork,
) -> CfgAlgorithmBudgetExceeded {
    CfgAlgorithmBudgetExceeded {
        limit_kind: exceeded.dimension(),
        limit: exceeded.limit(),
        attempted: exceeded.attempted(),
        work,
    }
}

/// Complete failure of a bounded algorithm. No variant contains a partial result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CfgAlgorithmError<Node> {
    InvalidNode(Node),
    Cancelled { work: CfgAlgorithmWork },
    ExceededBudget(CfgAlgorithmBudgetExceeded),
}

/// Borrowed controls shared by all CFG algorithms.
#[derive(Debug)]
pub struct CfgAlgorithmRequest<'request> {
    pub budget: &'request mut CfgAlgorithmBudget,
    pub cancellation: &'request CancellationToken,
}

impl<'request> CfgAlgorithmRequest<'request> {
    pub const fn new(
        budget: &'request mut CfgAlgorithmBudget,
        cancellation: &'request CancellationToken,
    ) -> Self {
        Self {
            budget,
            cancellation,
        }
    }

    fn checkpoint<Node>(&mut self) -> Result<(), CfgAlgorithmError<Node>> {
        if self.cancellation.is_cancelled() {
            Err(CfgAlgorithmError::Cancelled {
                work: self.budget.used(),
            })
        } else {
            Ok(())
        }
    }

    // Statement assessment in bifrost-analysis charges potential CFG edges to this shared budget.
    #[doc(hidden)]
    pub fn visit_node<Node>(&mut self) -> Result<(), CfgAlgorithmError<Node>> {
        self.checkpoint()?;
        self.budget
            .charge(CfgAlgorithmWork {
                node_visits: 1,
                edge_visits: 0,
            })
            .map_err(CfgAlgorithmError::ExceededBudget)
    }

    /// Charge one unit for considering one candidate node pair.
    ///
    /// A pairwise relation over a dense graph is quadratic in the node count,
    /// and a caller that enumerates such a relation is doing graph work under
    /// the same ledger the algorithms here charge against. Exposing the charge
    /// keeps that work inside one budget instead of letting a consumer invent
    /// a second, unrelated bound (issue #2443).
    pub fn visit_pair<Node>(&mut self) -> Result<(), CfgAlgorithmError<Node>> {
        self.visit_node()
    }

    /// Precharge a dense relation's cell count before allocating its matrices.
    pub fn visit_pairs<Node>(&mut self, count: usize) -> Result<(), CfgAlgorithmError<Node>> {
        self.checkpoint()?;
        self.budget
            .charge(CfgAlgorithmWork {
                node_visits: count,
                edge_visits: 0,
            })
            .map_err(CfgAlgorithmError::ExceededBudget)
    }

    #[doc(hidden)]
    pub fn visit_edge<Node>(&mut self) -> Result<(), CfgAlgorithmError<Node>> {
        self.checkpoint()?;
        self.budget
            .charge(CfgAlgorithmWork {
                node_visits: 0,
                edge_visits: 1,
            })
            .map_err(CfgAlgorithmError::ExceededBudget)
    }
}

/// Complete reachability membership with dense-order iteration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reachability<Node> {
    membership: Box<[bool]>,
    work: CfgAlgorithmWork,
    node: std::marker::PhantomData<Node>,
}

impl<Node: Copy> Reachability<Node> {
    /// Allocator-rounded owned membership storage.
    pub fn allocated_heap_bytes(&self) -> usize {
        brokk_bifrost_core::allocation_size::allocation_size(std::mem::size_of_val(
            &*self.membership,
        ))
    }

    pub fn contains<G>(&self, graph: &G, node: Node) -> bool
    where
        G: DenseBidirectionalGraph<Node = Node>,
    {
        graph
            .node_index(node)
            .and_then(|index| self.membership.get(index))
            .copied()
            .unwrap_or(false)
    }

    pub fn iter<'graph, G>(&'graph self, graph: &'graph G) -> impl Iterator<Item = Node> + 'graph
    where
        G: DenseBidirectionalGraph<Node = Node> + 'graph,
    {
        self.membership
            .iter()
            .enumerate()
            .filter(|(_, reachable)| **reachable)
            .map(|(index, _)| required_node(graph, index))
    }

    pub fn membership(&self) -> &[bool] {
        &self.membership
    }

    pub const fn work(&self) -> CfgAlgorithmWork {
        self.work
    }
}

#[derive(Debug, Clone, Copy)]
enum Direction {
    Forward,
    Reverse,
}

pub fn forward_reachability<G>(
    graph: &G,
    start: G::Node,
    request: &mut CfgAlgorithmRequest<'_>,
) -> Result<Reachability<G::Node>, CfgAlgorithmError<G::Node>>
where
    G: DenseBidirectionalGraph,
{
    reachability(
        graph,
        [start],
        Direction::Forward,
        &|_| false,
        &|_| true,
        &|_| true,
        &|_| (&[], &[]),
        request,
    )
}

/// Forward closure from all starts, sharing one charged traversal.
pub fn forward_reachability_from_all<G>(
    graph: &G,
    starts: impl IntoIterator<Item = G::Node>,
    request: &mut CfgAlgorithmRequest<'_>,
) -> Result<Reachability<G::Node>, CfgAlgorithmError<G::Node>>
where
    G: DenseBidirectionalGraph,
{
    reachability(
        graph,
        starts,
        Direction::Forward,
        &|_| false,
        &|_| true,
        &|_| true,
        &|_| (&[], &[]),
        request,
    )
}

/// Forward closure over retained edges and caller-supplied potential successors.
/// `continue_from` can stop a path at an uncertain completion. Every potential
/// successor is charged to the same request as a retained edge.
pub fn forward_reachability_with_successors<'a, G>(
    graph: &G,
    start: G::Node,
    continue_from: impl Fn(G::Node) -> bool,
    added_successors: impl Fn(G::Node) -> (&'a [G::Node], &'a [G::Node]),
    request: &mut CfgAlgorithmRequest<'_>,
) -> Result<Reachability<G::Node>, CfgAlgorithmError<G::Node>>
where
    G: DenseBidirectionalGraph,
    G::Node: 'a,
{
    forward_reachability_with_filtered_successors(
        graph,
        start,
        continue_from,
        |_| true,
        added_successors,
        request,
    )
}

/// Forward closure with a proof filter for retained control edges.
pub fn forward_reachability_with_filtered_successors<'a, G>(
    graph: &G,
    start: G::Node,
    continue_from: impl Fn(G::Node) -> bool,
    edge_allowed: impl Fn(G::Edge) -> bool,
    added_successors: impl Fn(G::Node) -> (&'a [G::Node], &'a [G::Node]),
    request: &mut CfgAlgorithmRequest<'_>,
) -> Result<Reachability<G::Node>, CfgAlgorithmError<G::Node>>
where
    G: DenseBidirectionalGraph,
    G::Node: 'a,
{
    reachability(
        graph,
        [start],
        Direction::Forward,
        &|_| false,
        &continue_from,
        &edge_allowed,
        &added_successors,
        request,
    )
}

/// Fallible forward closure of popped nodes whose continuation is proven.
/// Callback errors stop the traversal.
pub fn try_forward_reachability_with_filtered_successors<'a, G, E>(
    graph: &G,
    start: G::Node,
    continue_from: &mut impl FnMut(G::Node) -> Result<bool, E>,
    edge_allowed: impl Fn(G::Edge) -> bool,
    added_successors: impl Fn(G::Node) -> (&'a [G::Node], &'a [G::Node]),
    request: &mut CfgAlgorithmRequest<'_>,
) -> Result<Reachability<G::Node>, TryReachabilityError<G::Node, E>>
where
    G: DenseBidirectionalGraph,
    G::Node: 'a,
{
    let mut proven = vec![false; graph.node_count()];
    let mut reachable = try_reachability(
        graph,
        [start],
        Direction::Forward,
        &|_| false,
        &mut |node| {
            let result = continue_from(node)?;
            if result {
                proven[graph
                    .node_index(node)
                    .expect("visited node belongs to graph")] = true;
            }
            Ok(result)
        },
        &edge_allowed,
        &added_successors,
        request,
    )?;
    reachable.membership = proven.into_boxed_slice();
    Ok(reachable)
}

pub fn reverse_reachability<G>(
    graph: &G,
    start: G::Node,
    request: &mut CfgAlgorithmRequest<'_>,
) -> Result<Reachability<G::Node>, CfgAlgorithmError<G::Node>>
where
    G: DenseBidirectionalGraph,
{
    reachability(
        graph,
        [start],
        Direction::Reverse,
        &|_| false,
        &|_| true,
        &|_| true,
        &|_| (&[], &[]),
        request,
    )
}

/// Reachability in the forward direction where an `avoid`ed node is a barrier.
///
/// An avoided node is never entered and never leaves the membership: the walk
/// neither claims the avoided node is reachable nor traverses through it, so a
/// successor of an avoided node is reachable only on a path that does not pass
/// the avoided node. An avoided `start` therefore yields empty membership,
/// which is the answer the callers want from "can the walk reach anything
/// without first passing a barrier at the start?".
pub fn forward_reachability_avoiding<G>(
    graph: &G,
    start: G::Node,
    avoid: impl Fn(G::Node) -> bool,
    request: &mut CfgAlgorithmRequest<'_>,
) -> Result<Reachability<G::Node>, CfgAlgorithmError<G::Node>>
where
    G: DenseBidirectionalGraph,
{
    reachability(
        graph,
        [start],
        Direction::Forward,
        &avoid,
        &|_| true,
        &|_| true,
        &|_| (&[], &[]),
        request,
    )
}

/// Reusable scratch for repeated reachability questions with changing barriers.
/// Each question visits at most the graph's nodes and edges; epoch stamps avoid
/// clearing a graph-sized membership array for every short successful question.
#[derive(Default)]
pub struct ReachabilityScratch {
    visited: Vec<u32>,
    epoch: u32,
    pending: Vec<usize>,
}

impl ReachabilityScratch {
    pub fn reaches_avoiding<G: DenseBidirectionalGraph>(
        &mut self,
        graph: &G,
        start: G::Node,
        target: G::Node,
        avoid: impl Fn(G::Node) -> bool,
        request: &mut CfgAlgorithmRequest<'_>,
    ) -> Result<bool, CfgAlgorithmError<G::Node>> {
        request.checkpoint()?;
        graph
            .node_index(start)
            .ok_or(CfgAlgorithmError::InvalidNode(start))?;
        graph
            .node_index(target)
            .ok_or(CfgAlgorithmError::InvalidNode(target))?;
        if avoid(target) {
            return Ok(false);
        }
        self.reaches_matching_avoiding(graph, start, |node| node == target, avoid, request)
    }

    /// Stop at any matching node without expanding its successors.
    pub fn reaches_matching_avoiding<G: DenseBidirectionalGraph>(
        &mut self,
        graph: &G,
        start: G::Node,
        matches: impl Fn(G::Node) -> bool,
        avoid: impl Fn(G::Node) -> bool,
        request: &mut CfgAlgorithmRequest<'_>,
    ) -> Result<bool, CfgAlgorithmError<G::Node>> {
        request.checkpoint()?;
        let start_index = graph
            .node_index(start)
            .ok_or(CfgAlgorithmError::InvalidNode(start))?;
        if self.visited.len() != graph.node_count() {
            self.visited.resize(graph.node_count(), 0);
            self.visited.fill(0);
            self.epoch = 0;
        }
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.visited.fill(0);
            self.epoch = 1;
        }
        self.pending.clear();
        if avoid(start) {
            return Ok(false);
        }
        if matches(start) {
            return Ok(true);
        }
        self.visited[start_index] = self.epoch;
        self.pending.push(start_index);
        let mut cursor = 0;
        while cursor < self.pending.len() {
            let node = graph
                .node_at(self.pending[cursor])
                .expect("validated dense node index");
            cursor += 1;
            request.visit_node()?;
            for (_, next) in graph.successors(node) {
                request.visit_edge()?;
                if avoid(next) {
                    continue;
                }
                let index = graph
                    .node_index(next)
                    .expect("graph successor belongs to graph");
                if matches(next) {
                    return Ok(true);
                }
                if self.visited[index] != self.epoch {
                    self.visited[index] = self.epoch;
                    self.pending.push(index);
                }
            }
        }
        Ok(false)
    }
}

// Full closure traversals share this walker, including proven-edge closure.
#[allow(clippy::too_many_arguments)]
fn reachability<'a, G>(
    graph: &G,
    starts: impl IntoIterator<Item = G::Node>,
    direction: Direction,
    avoid: &impl Fn(G::Node) -> bool,
    continue_from: &impl Fn(G::Node) -> bool,
    edge_allowed: &impl Fn(G::Edge) -> bool,
    added_successors: &impl Fn(G::Node) -> (&'a [G::Node], &'a [G::Node]),
    request: &mut CfgAlgorithmRequest<'_>,
) -> Result<Reachability<G::Node>, CfgAlgorithmError<G::Node>>
where
    G: DenseBidirectionalGraph,
    G::Node: 'a,
{
    match try_reachability(
        graph,
        starts,
        direction,
        avoid,
        &mut |node| Ok::<_, std::convert::Infallible>(continue_from(node)),
        edge_allowed,
        added_successors,
        request,
    ) {
        Ok(result) => Ok(result),
        Err(TryReachabilityError::Algorithm(error)) => Err(error),
        Err(TryReachabilityError::Callback(never)) => match never {},
    }
}

#[derive(Debug)]
pub enum TryReachabilityError<N, E> {
    Algorithm(CfgAlgorithmError<N>),
    Callback(E),
}

impl<N, E> From<CfgAlgorithmError<N>> for TryReachabilityError<N, E> {
    fn from(error: CfgAlgorithmError<N>) -> Self {
        Self::Algorithm(error)
    }
}

#[allow(clippy::too_many_arguments)]
fn try_reachability<'a, G, E>(
    graph: &G,
    starts: impl IntoIterator<Item = G::Node>,
    direction: Direction,
    avoid: &impl Fn(G::Node) -> bool,
    continue_from: &mut impl FnMut(G::Node) -> Result<bool, E>,
    edge_allowed: &impl Fn(G::Edge) -> bool,
    added_successors: &impl Fn(G::Node) -> (&'a [G::Node], &'a [G::Node]),
    request: &mut CfgAlgorithmRequest<'_>,
) -> Result<Reachability<G::Node>, TryReachabilityError<G::Node, E>>
where
    G: DenseBidirectionalGraph,
    G::Node: 'a,
{
    request.checkpoint()?;
    let started = request.budget.used();
    let mut membership = vec![false; graph.node_count()];
    let mut stack = Vec::new();
    for start in starts {
        let index = graph
            .node_index(start)
            .ok_or(CfgAlgorithmError::InvalidNode(start))?;
        if !avoid(start) && !membership[index] {
            membership[index] = true;
            request.visit_node()?;
            stack.push(start);
        }
    }

    while let Some(node) = stack.pop() {
        request.checkpoint()?;
        if !continue_from(node).map_err(TryReachabilityError::Callback)? {
            continue;
        }
        match direction {
            Direction::Forward => discover_adjacent(
                graph,
                graph.successors(node).rev(),
                &mut membership,
                &mut stack,
                avoid,
                edge_allowed,
                request,
            )?,
            Direction::Reverse => discover_adjacent(
                graph,
                graph.predecessors(node),
                &mut membership,
                &mut stack,
                avoid,
                edge_allowed,
                request,
            )?,
        }
        if matches!(direction, Direction::Forward) {
            let (explicit, dense_suffix) = added_successors(node);
            for &adjacent_node in explicit.iter().chain(dense_suffix) {
                request.visit_edge()?;
                if avoid(adjacent_node) {
                    continue;
                }
                let index = graph
                    .node_index(adjacent_node)
                    .ok_or(CfgAlgorithmError::InvalidNode(adjacent_node))?;
                if !membership[index] {
                    membership[index] = true;
                    request.visit_node()?;
                    stack.push(adjacent_node);
                }
            }
        }
    }

    Ok(Reachability {
        membership: membership.into_boxed_slice(),
        work: request.budget.used().saturating_sub(started),
        node: std::marker::PhantomData,
    })
}

fn discover_adjacent<G>(
    graph: &G,
    adjacent: impl Iterator<Item = (G::Edge, G::Node)>,
    membership: &mut [bool],
    stack: &mut Vec<G::Node>,
    avoid: &impl Fn(G::Node) -> bool,
    edge_allowed: &impl Fn(G::Edge) -> bool,
    request: &mut CfgAlgorithmRequest<'_>,
) -> Result<(), CfgAlgorithmError<G::Node>>
where
    G: DenseBidirectionalGraph,
{
    for (edge, adjacent_node) in adjacent {
        request.visit_edge()?;
        if !edge_allowed(edge) || avoid(adjacent_node) {
            continue;
        }
        let index = graph
            .node_index(adjacent_node)
            .ok_or(CfgAlgorithmError::InvalidNode(adjacent_node))?;
        if !membership[index] {
            membership[index] = true;
            request.visit_node()?;
            stack.push(adjacent_node);
        }
    }
    Ok(())
}

/// Complete deterministic iterative DFS forest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepthFirstOrder<Node, Edge> {
    pub preorder: Box<[Node]>,
    pub postorder: Box<[Node]>,
    pub reverse_postorder: Box<[Node]>,
    pub back_edges: Box<[Edge]>,
    pub work: CfgAlgorithmWork,
}

type AlgorithmResult<T, Node> = Result<T, CfgAlgorithmError<Node>>;
type ComponentsWithOrder<Node, Edge> = (
    StronglyConnectedComponents<Node>,
    DepthFirstOrder<Node, Edge>,
);
type ShortestPathResult<Node, Edge> = AlgorithmResult<Option<ShortestPath<Node, Edge>>, Node>;

enum DfsAction<Node, Edge> {
    Enter(Node),
    Examine(Edge, Node),
    Finish(Node),
}

pub fn depth_first_order<G>(
    graph: &G,
    request: &mut CfgAlgorithmRequest<'_>,
) -> AlgorithmResult<DepthFirstOrder<G::Node, G::Edge>, G::Node>
where
    G: DenseBidirectionalGraph,
{
    request.checkpoint()?;
    let started = request.budget.used();
    let mut colors = vec![0_u8; graph.node_count()];
    let mut preorder = Vec::with_capacity(graph.node_count());
    let mut postorder = Vec::with_capacity(graph.node_count());
    let mut back_edges = Vec::new();
    let mut actions = Vec::new();

    for root_index in 0..graph.node_count() {
        if colors[root_index] != 0 {
            continue;
        }
        actions.push(DfsAction::Enter(required_node(graph, root_index)));
        while let Some(action) = actions.pop() {
            request.checkpoint()?;
            match action {
                DfsAction::Enter(node) => {
                    let index = required_index(graph, node)?;
                    if colors[index] != 0 {
                        continue;
                    }
                    request.visit_node()?;
                    colors[index] = 1;
                    preorder.push(node);
                    actions.push(DfsAction::Finish(node));
                    for (edge, target) in graph.successors(node).rev() {
                        request.visit_edge()?;
                        actions.push(DfsAction::Examine(edge, target));
                    }
                }
                DfsAction::Examine(edge, target) => {
                    let target_index = required_index(graph, target)?;
                    match colors[target_index] {
                        0 => actions.push(DfsAction::Enter(target)),
                        1 => back_edges.push(edge),
                        _ => {}
                    }
                }
                DfsAction::Finish(node) => {
                    let index = required_index(graph, node)?;
                    colors[index] = 2;
                    postorder.push(node);
                }
            }
        }
    }

    let reverse_postorder = postorder.iter().rev().copied().collect();
    Ok(DepthFirstOrder {
        preorder: preorder.into_boxed_slice(),
        postorder: postorder.into_boxed_slice(),
        reverse_postorder,
        back_edges: back_edges.into_boxed_slice(),
        work: request.budget.used().saturating_sub(started),
    })
}

/// Canonically ordered strongly connected components and dense membership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StronglyConnectedComponents<Node> {
    pub components: Box<[Box<[Node]>]>,
    component_by_node: Box<[usize]>,
    pub work: CfgAlgorithmWork,
}

impl<Node: Copy> StronglyConnectedComponents<Node> {
    pub fn component_of<G>(&self, graph: &G, node: Node) -> Option<usize>
    where
        G: DenseBidirectionalGraph<Node = Node>,
    {
        graph
            .node_index(node)
            .and_then(|index| self.component_by_node.get(index))
            .copied()
    }
}

pub fn strongly_connected_components<G>(
    graph: &G,
    request: &mut CfgAlgorithmRequest<'_>,
) -> Result<StronglyConnectedComponents<G::Node>, CfgAlgorithmError<G::Node>>
where
    G: DenseBidirectionalGraph,
{
    strongly_connected_components_with_order(graph, request).map(|(components, _)| components)
}

pub fn strongly_connected_components_with_order<G>(
    graph: &G,
    request: &mut CfgAlgorithmRequest<'_>,
) -> AlgorithmResult<ComponentsWithOrder<G::Node, G::Edge>, G::Node>
where
    G: DenseBidirectionalGraph,
{
    request.checkpoint()?;
    let started = request.budget.used();
    let order = depth_first_order(graph, request)?;
    let mut assigned = vec![false; graph.node_count()];
    let mut raw_component_by_node = vec![usize::MAX; graph.node_count()];
    let mut raw_component_count = 0usize;

    for seed in order.reverse_postorder.iter().copied() {
        let seed_index = required_index(graph, seed)?;
        if assigned[seed_index] {
            continue;
        }
        let raw_component = raw_component_count;
        raw_component_count += 1;
        assigned[seed_index] = true;
        raw_component_by_node[seed_index] = raw_component;
        let mut stack = vec![seed];
        while let Some(node) = stack.pop() {
            request.visit_node()?;
            for (_, predecessor) in graph.predecessors(node).rev() {
                request.visit_edge()?;
                let predecessor_index = required_index(graph, predecessor)?;
                if !assigned[predecessor_index] {
                    assigned[predecessor_index] = true;
                    raw_component_by_node[predecessor_index] = raw_component;
                    stack.push(predecessor);
                }
            }
        }
    }

    let mut members_by_raw = (0..raw_component_count)
        .map(|_| Vec::<G::Node>::new())
        .collect::<Vec<_>>();
    let mut raw_order = Vec::with_capacity(raw_component_count);
    let mut raw_seen = vec![false; raw_component_count];
    for (index, &raw_component) in raw_component_by_node.iter().enumerate() {
        request.checkpoint()?;
        debug_assert_ne!(raw_component, usize::MAX);
        if !raw_seen[raw_component] {
            raw_seen[raw_component] = true;
            raw_order.push(raw_component);
        }
        members_by_raw[raw_component].push(required_node(graph, index));
    }

    let mut canonical_by_raw = vec![usize::MAX; raw_component_count];
    for (canonical, &raw_component) in raw_order.iter().enumerate() {
        request.checkpoint()?;
        canonical_by_raw[raw_component] = canonical;
    }
    let mut component_by_node = Vec::with_capacity(graph.node_count());
    for raw_component in raw_component_by_node {
        request.checkpoint()?;
        component_by_node.push(canonical_by_raw[raw_component]);
    }
    let mut components = Vec::with_capacity(raw_component_count);
    for raw_component in raw_order {
        request.checkpoint()?;
        components.push(std::mem::take(&mut members_by_raw[raw_component]).into_boxed_slice());
    }

    Ok((
        StronglyConnectedComponents {
            components: components.into_boxed_slice(),
            component_by_node: component_by_node.into_boxed_slice(),
            work: request.budget.used().saturating_sub(started),
        },
        order,
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopEntryStructure {
    None,
    Single,
    Multiple,
}

/// One cyclic SCC described without an unsupported dominance claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopRegion<Node, Edge> {
    pub members: Box<[Node]>,
    pub entries: Box<[Node]>,
    pub entry_structure: LoopEntryStructure,
    pub back_edges: Box<[Edge]>,
    pub has_self_loop: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopRegions<Node, Edge> {
    pub regions: Box<[LoopRegion<Node, Edge>]>,
    pub work: CfgAlgorithmWork,
}

pub fn loop_regions<G>(
    graph: &G,
    request: &mut CfgAlgorithmRequest<'_>,
) -> AlgorithmResult<LoopRegions<G::Node, G::Edge>, G::Node>
where
    G: DenseBidirectionalGraph,
{
    request.checkpoint()?;
    let started = request.budget.used();
    let (components, dfs) = strongly_connected_components_with_order(graph, request)?;
    let mut self_loops = vec![false; components.components.len()];
    let mut entry_membership = vec![false; graph.node_count()];
    let mut back_edges = vec![Vec::<G::Edge>::new(); components.components.len()];

    for edge in dfs.back_edges {
        request.checkpoint()?;
        let (source, target) = graph
            .edge_endpoints(edge)
            .expect("DFS returned an edge belonging to the graph");
        let source_index = required_index(graph, source)?;
        let target_index = required_index(graph, target)?;
        let component = components.component_by_node[source_index];
        if component == components.component_by_node[target_index] {
            back_edges[component].push(edge);
        }
    }

    for source_index in 0..graph.node_count() {
        request.visit_node()?;
        let source = required_node(graph, source_index);
        let source_component = components.component_by_node[source_index];
        for (_, target) in graph.successors(source) {
            request.visit_edge()?;
            let target_index = required_index(graph, target)?;
            let target_component = components.component_by_node[target_index];
            if source == target {
                self_loops[source_component] = true;
            }
            if source_component != target_component {
                entry_membership[target_index] = true;
            }
        }
    }

    let mut regions = Vec::new();
    for (component, members) in components.components.iter().enumerate() {
        request.checkpoint()?;
        if members.len() == 1 && !self_loops[component] {
            continue;
        }
        let mut canonical_members = Vec::with_capacity(members.len());
        let mut canonical_entries = Vec::new();
        for &member in members {
            request.checkpoint()?;
            canonical_members.push(member);
            let member_index = required_index(graph, member)?;
            if entry_membership[member_index] {
                canonical_entries.push(member);
            }
        }
        let entry_structure = match canonical_entries.len() {
            0 => LoopEntryStructure::None,
            1 => LoopEntryStructure::Single,
            _ => LoopEntryStructure::Multiple,
        };
        let internal_back_edges = std::mem::take(&mut back_edges[component]);
        request.checkpoint()?;
        regions.push(LoopRegion {
            members: canonical_members.into_boxed_slice(),
            entries: canonical_entries.into_boxed_slice(),
            entry_structure,
            back_edges: internal_back_edges.into_boxed_slice(),
            has_self_loop: self_loops[component],
        });
    }

    request.checkpoint()?;
    Ok(LoopRegions {
        regions: regions.into_boxed_slice(),
        work: request.budget.used().saturating_sub(started),
    })
}

/// One deterministic shortest path, including the exact selected rich edges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortestPath<Node, Edge> {
    pub nodes: Box<[Node]>,
    pub edges: Box<[Edge]>,
    pub work: CfgAlgorithmWork,
}

pub fn shortest_path<G>(
    graph: &G,
    start: G::Node,
    goal: G::Node,
    request: &mut CfgAlgorithmRequest<'_>,
) -> ShortestPathResult<G::Node, G::Edge>
where
    G: DenseBidirectionalGraph,
{
    request.checkpoint()?;
    let started = request.budget.used();
    let start_index = required_index(graph, start)?;
    let goal_index = required_index(graph, goal)?;
    request.visit_node()?;
    if start_index == goal_index {
        return Ok(Some(ShortestPath {
            nodes: vec![start].into_boxed_slice(),
            edges: Box::default(),
            work: request.budget.used().saturating_sub(started),
        }));
    }

    let mut discovered = vec![false; graph.node_count()];
    let mut parent = vec![None::<(G::Node, G::Edge)>; graph.node_count()];
    let mut queue = VecDeque::new();
    discovered[start_index] = true;
    queue.push_back(start);

    while let Some(node) = queue.pop_front() {
        request.checkpoint()?;
        for (edge, target) in graph.successors(node) {
            request.visit_edge()?;
            let target_index = required_index(graph, target)?;
            if discovered[target_index] {
                continue;
            }
            discovered[target_index] = true;
            parent[target_index] = Some((node, edge));
            request.visit_node()?;
            if target_index == goal_index {
                return Ok(Some(reconstruct_path(
                    graph, start, goal, &parent, started, request,
                )?));
            }
            queue.push_back(target);
        }
    }
    Ok(None)
}

fn reconstruct_path<G>(
    graph: &G,
    start: G::Node,
    goal: G::Node,
    parent: &[Option<(G::Node, G::Edge)>],
    started: CfgAlgorithmWork,
    request: &mut CfgAlgorithmRequest<'_>,
) -> AlgorithmResult<ShortestPath<G::Node, G::Edge>, G::Node>
where
    G: DenseBidirectionalGraph,
{
    let mut nodes = vec![goal];
    let mut edges = Vec::new();
    let mut cursor = goal;
    while cursor != start {
        let index = required_index(graph, cursor)?;
        let (previous, edge) = parent[index].expect("discovered path node has a parent");
        request.visit_edge()?;
        request.visit_node()?;
        edges.push(edge);
        nodes.push(previous);
        cursor = previous;
    }
    nodes.reverse();
    edges.reverse();
    Ok(ShortestPath {
        nodes: nodes.into_boxed_slice(),
        edges: edges.into_boxed_slice(),
        work: request.budget.used().saturating_sub(started),
    })
}

/// Complete immediate-dominator relation for one entry, dense by node index.
///
/// Unreachable nodes carry no dominator: they dominate nothing and nothing
/// dominates them. The entry stores itself internally so the chain walk has a
/// fixed point, and reports `None` externally because no node dominates it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dominators<Node> {
    immediate: Box<[Option<usize>]>,
    work: CfgAlgorithmWork,
    node: std::marker::PhantomData<Node>,
}

impl<Node: Copy> Dominators<Node> {
    pub fn immediate_dominator<G>(&self, graph: &G, node: Node) -> Option<Node>
    where
        G: DenseBidirectionalGraph<Node = Node>,
    {
        let index = graph.node_index(node)?;
        visible_immediate_parent(graph, &self.immediate, index, index)
    }

    /// Reflexive dominance: `a` dominates itself, and dominates `b` when every
    /// entry-to-`b` path passes through `a`. The idom chain is walked
    /// iteratively and strictly ascends, so the walk always terminates.
    pub fn dominates<G>(&self, graph: &G, a: Node, b: Node) -> bool
    where
        G: DenseBidirectionalGraph<Node = Node>,
    {
        dominates_with_parent(graph, a, b, |index| {
            self.immediate.get(index).copied().flatten()
        })
    }

    pub(crate) fn into_compact(self) -> CompactDominators {
        CompactDominators {
            immediate: self
                .immediate
                .into_iter()
                .map(|parent| {
                    parent.map_or(u32::MAX, |index| {
                        assert!(
                            index < u32::MAX as usize,
                            "compact dominance requires u32 point counts"
                        );
                        index as u32
                    })
                })
                .collect(),
        }
    }

    pub const fn work(&self) -> CfgAlgorithmWork {
        self.work
    }
}

/// Compact immutable dominance retained by a validated procedure.
#[derive(Debug)]
pub(crate) struct CompactDominators {
    immediate: Box<[u32]>,
}

impl CompactDominators {
    pub(crate) fn dominates<G: DenseBidirectionalGraph>(
        &self,
        graph: &G,
        a: G::Node,
        b: G::Node,
    ) -> bool {
        dominates_with_parent(graph, a, b, |index| {
            self.immediate
                .get(index)
                .copied()
                .filter(|parent| *parent != u32::MAX)
                .map(|parent| parent as usize)
        })
    }
}

fn dominates_with_parent<G: DenseBidirectionalGraph>(
    graph: &G,
    a: G::Node,
    b: G::Node,
    parent: impl Fn(usize) -> Option<usize>,
) -> bool {
    let (Some(a_index), Some(b_index)) = (graph.node_index(a), graph.node_index(b)) else {
        return false;
    };
    if parent(a_index).is_none() {
        return false;
    }
    let mut cursor = b_index;
    loop {
        let Some(next) = parent(cursor) else {
            return false;
        };
        if cursor == a_index {
            return true;
        }
        if next == cursor {
            return false;
        }
        cursor = next;
    }
}

/// Privately cached dominance has no caller-supplied work limit.
pub(crate) fn unbounded_dominators<G: DenseBidirectionalGraph>(
    graph: &G,
    entry: G::Node,
) -> AlgorithmResult<Dominators<G::Node>, G::Node> {
    let mut budget = CfgAlgorithmBudget::default();
    let cancellation = CancellationToken::new();
    dominators_impl::<G, true>(
        graph,
        entry,
        &mut CfgAlgorithmRequest::new(&mut budget, &cancellation),
    )
}

/// Cooper-Harvey-Kennedy iterative dominance over the nodes reachable from `entry`.
pub fn dominators<G>(
    graph: &G,
    entry: G::Node,
    request: &mut CfgAlgorithmRequest<'_>,
) -> AlgorithmResult<Dominators<G::Node>, G::Node>
where
    G: DenseBidirectionalGraph,
{
    dominators_impl::<G, false>(graph, entry, request)
}

fn dominators_impl<G, const ORDER_BY_RPO: bool>(
    graph: &G,
    entry: G::Node,
    request: &mut CfgAlgorithmRequest<'_>,
) -> AlgorithmResult<Dominators<G::Node>, G::Node>
where
    G: DenseBidirectionalGraph,
{
    request.checkpoint()?;
    let started = request.budget.used();
    let entry_index = required_index(graph, entry)?;
    let order = reverse_postorder_from(graph, entry, request)?;
    debug_assert_eq!(
        order.first().copied(),
        Some(entry),
        "reverse postorder from the entry must start at the entry"
    );
    let mut rpo_position = vec![usize::MAX; graph.node_count()];
    for (position, node) in order.iter().copied().enumerate() {
        request.checkpoint()?;
        rpo_position[required_index(graph, node)?] = position;
    }

    let mut immediate = vec![None::<usize>; graph.node_count()];
    immediate[entry_index] = Some(entry_index);
    let mut changed = true;
    let mut ordered_predecessors = Vec::new();
    while changed {
        changed = false;
        for node in order.iter().copied().skip(1) {
            let index = required_index(graph, node)?;
            request.visit_node()?;
            let mut candidate = None::<usize>;
            let predecessors = graph.predecessors(node);
            let order_predecessors = ORDER_BY_RPO && predecessors.len() > 1;
            ordered_predecessors.clear();
            if order_predecessors {
                for (_, predecessor) in graph.predecessors(node) {
                    request.visit_edge()?;
                    let predecessor = required_index(graph, predecessor)?;
                    if immediate[predecessor].is_some() {
                        ordered_predecessors.push(predecessor);
                    }
                }
                // Wide joins often receive edges from successive points of
                // one chain. Folding toward the entry avoids walking that
                // chain again from every later predecessor.
                ordered_predecessors.sort_unstable_by_key(|&predecessor| {
                    std::cmp::Reverse(rpo_position[predecessor])
                });
            }
            let original = predecessors
                .take(if order_predecessors { 0 } else { usize::MAX })
                .map(|(_, predecessor)| predecessor);
            let ordered = ordered_predecessors
                .iter()
                .map(|&index| required_node(graph, index));
            for predecessor in ordered.chain(original) {
                if !order_predecessors {
                    request.visit_edge()?;
                }
                let predecessor_index = required_index(graph, predecessor)?;
                if immediate[predecessor_index].is_none() {
                    continue;
                }
                candidate = Some(match candidate {
                    None => predecessor_index,
                    Some(current) => intersect_dominators(
                        &immediate,
                        &rpo_position,
                        current,
                        predecessor_index,
                        request,
                    )?,
                });
            }
            let candidate = candidate.expect(
                "reverse postorder reaches a node only after its depth-first tree predecessor",
            );
            if immediate[index] != Some(candidate) {
                immediate[index] = Some(candidate);
                changed = true;
            }
        }
    }

    Ok(Dominators {
        immediate: immediate.into_boxed_slice(),
        work: request.budget.used().saturating_sub(started),
        node: std::marker::PhantomData,
    })
}

/// Canonical live regions which are reachable from the procedure entry but
/// have no structural path to either real exit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonExitingRegion<Node> {
    pub members: Box<[Node]>,
}

/// Complete postdominator relation for the analyzable part of one procedure.
///
/// The synthetic common exit is stored as index `graph.node_count()` and is
/// never returned by the public queries. Live non-exiting points have no
/// postdominator parent and are reported separately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Postdominators<Node> {
    immediate: Box<[Option<usize>]>,
    synthetic_exit: usize,
    pub non_exiting_regions: Box<[NonExitingRegion<Node>]>,
    pub unreachable_points: usize,
    pub work: CfgAlgorithmWork,
}

impl<Node: Copy> Postdominators<Node> {
    pub fn immediate_postdominator<G>(&self, graph: &G, node: Node) -> Option<Node>
    where
        G: DenseBidirectionalGraph<Node = Node>,
    {
        let index = graph.node_index(node)?;
        visible_immediate_parent(graph, &self.immediate, index, self.synthetic_exit)
    }

    pub fn postdominates<G>(&self, graph: &G, a: Node, b: Node) -> bool
    where
        G: DenseBidirectionalGraph<Node = Node>,
    {
        let (Some(a), Some(mut cursor)) = (graph.node_index(a), graph.node_index(b)) else {
            return false;
        };
        loop {
            if cursor == a {
                return true;
            }
            let Some(parent) = self.immediate.get(cursor).copied().flatten() else {
                return false;
            };
            if parent == cursor || parent == self.synthetic_exit {
                return false;
            }
            cursor = parent;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ControlDependenceRow<Edge, Node> {
    pub controlling_edge: Edge,
    pub governed: Node,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlDependenceResult<Edge, Node> {
    pub rows: Box<[ControlDependenceRow<Edge, Node>]>,
    pub non_exiting_regions: Box<[NonExitingRegion<Node>]>,
    pub unreachable_points: usize,
    pub work: CfgAlgorithmWork,
}

/// Narrow cross-crate projection used by the extension runtime. The extension
/// contract maps these procedure-local identities to stable source identities;
/// it never exposes them to callers.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcedureControlDependence {
    pub rows: Box<[(ControlEdgeId, ProgramPointId)]>,
    pub non_exiting_regions: Box<[Box<[ProgramPointId]>]>,
    pub unreachable_points: usize,
    pub node_visits: usize,
    pub edge_visits: usize,
}

/// Why a control-dependence derivation produced no result.
///
/// `ExceededBudget` is separated from the rest because a caller-supplied work
/// limit is not a failure: it is an answer about the caller's own limit, and a
/// host that conflates the two reports an execution error where it should
/// report a truncated result (issue #2412).
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcedureControlDependenceStop {
    /// `max_work` was exhausted. No partial result exists.
    ExceededBudget {
        limit: usize,
        attempted: usize,
    },
    Cancelled,
    Failed(Box<str>),
}

#[doc(hidden)]
pub fn derive_procedure_control_dependence(
    procedure: &ProcedureSemantics,
    max_work: usize,
    cancellation: &CancellationToken,
) -> Result<ProcedureControlDependence, ProcedureControlDependenceStop> {
    let mut budget = CfgAlgorithmBudget::uniform(max_work);
    let mut request = CfgAlgorithmRequest::new(&mut budget, cancellation);
    let result = control_dependence(
        procedure,
        procedure.entry_point(),
        procedure.normal_exit_point(),
        procedure.exceptional_exit_point(),
        &mut request,
    )
    .map_err(|error| match error {
        CfgAlgorithmError::ExceededBudget(exceeded) => {
            ProcedureControlDependenceStop::ExceededBudget {
                limit: exceeded.limit,
                attempted: exceeded.attempted,
            }
        }
        CfgAlgorithmError::Cancelled { .. } => ProcedureControlDependenceStop::Cancelled,
        CfgAlgorithmError::InvalidNode(node) => ProcedureControlDependenceStop::Failed(
            format!("invalid node {node:?}").into_boxed_str(),
        ),
    })?;
    Ok(ProcedureControlDependence {
        rows: result
            .rows
            .iter()
            .map(|row| (row.controlling_edge, row.governed))
            .collect(),
        non_exiting_regions: result
            .non_exiting_regions
            .iter()
            .map(|region| region.members.clone())
            .collect(),
        unreachable_points: result.unreachable_points,
        node_visits: result.work.node_visits,
        edge_visits: result.work.edge_visits,
    })
}

pub fn postdominators<G>(
    graph: &G,
    entry: G::Node,
    normal_exit: G::Node,
    exceptional_exit: G::Node,
    request: &mut CfgAlgorithmRequest<'_>,
) -> AlgorithmResult<Postdominators<G::Node>, G::Node>
where
    G: DenseBidirectionalGraph,
{
    request.checkpoint()?;
    let started = request.budget.used();
    required_index(graph, entry)?;
    required_index(graph, normal_exit)?;
    required_index(graph, exceptional_exit)?;
    let live = forward_reachability(graph, entry, request)?;
    let normal_reaching = reverse_reachability(graph, normal_exit, request)?;
    let exceptional_reaching = reverse_reachability(graph, exceptional_exit, request)?;
    let analyzable = live
        .membership()
        .iter()
        .zip(normal_reaching.membership())
        .zip(exceptional_reaching.membership())
        .map(|((&live, &normal), &exceptional)| live && (normal || exceptional))
        .collect::<Vec<_>>();

    let components = strongly_connected_components(graph, request)?;
    let mut non_exiting_regions = Vec::new();
    for members in &components.components {
        request.checkpoint()?;
        let retained = members
            .iter()
            .copied()
            .filter(|node| {
                let index = graph
                    .node_index(*node)
                    .expect("SCC member belongs to graph");
                live.membership()[index] && !analyzable[index]
            })
            .collect::<Vec<_>>();
        if !retained.is_empty() {
            for _ in &retained {
                request.visit_node()?;
            }
            non_exiting_regions.push(NonExitingRegion {
                members: retained.into_boxed_slice(),
            });
        }
    }

    let synthetic = graph.node_count();
    let mut order = reverse_postorder_postdom(
        graph,
        synthetic,
        normal_exit,
        exceptional_exit,
        &analyzable,
        request,
    )?;
    debug_assert_eq!(order.first().copied(), Some(synthetic));
    let mut position = vec![usize::MAX; graph.node_count() + 1];
    for (offset, index) in order.iter().copied().enumerate() {
        request.checkpoint()?;
        position[index] = offset;
    }
    let mut immediate = vec![None; graph.node_count() + 1];
    immediate[synthetic] = Some(synthetic);
    let mut changed = true;
    while changed {
        changed = false;
        for index in order.iter().copied().skip(1) {
            request.visit_node()?;
            let node = required_node(graph, index);
            let mut predecessors = graph.successors(node).map(|(_, target)| target);
            let mut candidate = None;
            for successor in predecessors.by_ref() {
                request.visit_edge()?;
                let successor = required_index(graph, successor)?;
                if !analyzable[successor] || immediate[successor].is_none() {
                    continue;
                }
                candidate = Some(match candidate {
                    None => successor,
                    Some(current) => {
                        intersect_dominators(&immediate, &position, current, successor, request)?
                    }
                });
            }
            if node == normal_exit || node == exceptional_exit {
                request.visit_edge()?;
                candidate = Some(match candidate {
                    None => synthetic,
                    Some(current) => {
                        intersect_dominators(&immediate, &position, current, synthetic, request)?
                    }
                });
            }
            let candidate = candidate.expect("analyzable node reaches a real exit");
            if immediate[index] != Some(candidate) {
                immediate[index] = Some(candidate);
                changed = true;
            }
        }
    }
    order.clear();
    Ok(Postdominators {
        immediate: immediate.into_boxed_slice(),
        synthetic_exit: synthetic,
        non_exiting_regions: non_exiting_regions.into_boxed_slice(),
        unreachable_points: live.membership().iter().filter(|live| !**live).count(),
        work: request.budget.used().saturating_sub(started),
    })
}

fn reverse_postorder_postdom<G>(
    graph: &G,
    synthetic: usize,
    normal_exit: G::Node,
    exceptional_exit: G::Node,
    analyzable: &[bool],
    request: &mut CfgAlgorithmRequest<'_>,
) -> AlgorithmResult<Vec<usize>, G::Node>
where
    G: DenseBidirectionalGraph,
{
    let mut colors = vec![0_u8; graph.node_count() + 1];
    let mut postorder = Vec::new();
    let mut actions = vec![(synthetic, false)];
    while let Some((index, finish)) = actions.pop() {
        request.checkpoint()?;
        if finish {
            colors[index] = 2;
            postorder.push(index);
            continue;
        }
        if colors[index] != 0 {
            continue;
        }
        request.visit_node()?;
        colors[index] = 1;
        actions.push((index, true));
        if index == synthetic {
            for exit in [exceptional_exit, normal_exit] {
                request.visit_edge()?;
                let exit = required_index(graph, exit)?;
                if analyzable[exit] && colors[exit] == 0 {
                    actions.push((exit, false));
                }
            }
        } else {
            let node = required_node(graph, index);
            for (_, predecessor) in graph.predecessors(node).rev() {
                request.visit_edge()?;
                let predecessor = required_index(graph, predecessor)?;
                if analyzable[predecessor] && colors[predecessor] == 0 {
                    actions.push((predecessor, false));
                }
            }
        }
    }
    postorder.reverse();
    Ok(postorder)
}

pub fn control_dependence<G>(
    graph: &G,
    entry: G::Node,
    normal_exit: G::Node,
    exceptional_exit: G::Node,
    request: &mut CfgAlgorithmRequest<'_>,
) -> AlgorithmResult<ControlDependenceResult<G::Edge, G::Node>, G::Node>
where
    G: DenseBidirectionalGraph,
{
    let mut rows = Vec::new();
    let summary = visit_control_dependence(
        graph,
        entry,
        normal_exit,
        exceptional_exit,
        request,
        |row| rows.push(row),
    )?;
    rows.sort_unstable();
    rows.dedup();
    Ok(ControlDependenceResult {
        rows: rows.into_boxed_slice(),
        non_exiting_regions: summary.non_exiting_regions,
        unreachable_points: summary.unreachable_points,
        work: summary.work,
    })
}

/// Summary of pairs emitted without retaining a dependence closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlDependenceSummary<Node> {
    pub non_exiting_regions: Box<[NonExitingRegion<Node>]>,
    pub unreachable_points: usize,
    pub work: CfgAlgorithmWork,
}

/// Emit each dependence pair using the shared postdominator-chain algorithm.
/// Visitors may count before resident admission, then revisit to materialize.
/// Work is checkpointed in both passes through the same request token.
pub fn visit_control_dependence<G>(
    graph: &G,
    entry: G::Node,
    normal_exit: G::Node,
    exceptional_exit: G::Node,
    request: &mut CfgAlgorithmRequest<'_>,
    visit: impl FnMut(ControlDependenceRow<G::Edge, G::Node>),
) -> AlgorithmResult<ControlDependenceSummary<G::Node>, G::Node>
where
    G: DenseBidirectionalGraph,
{
    let started = request.budget.used();
    let postdom = postdominators(graph, entry, normal_exit, exceptional_exit, request)?;
    visit_control_dependence_pairs(graph, &postdom, request, visit)?;
    Ok(ControlDependenceSummary {
        non_exiting_regions: postdom.non_exiting_regions,
        unreachable_points: postdom.unreachable_points,
        work: request.budget.used().saturating_sub(started),
    })
}

/// Emit each dependence pair from postdominators the caller already computed,
/// so a caller that counts and then materializes (or also needs the
/// postdominator tree) derives them once.
pub fn visit_control_dependence_pairs<G>(
    graph: &G,
    postdom: &Postdominators<G::Node>,
    request: &mut CfgAlgorithmRequest<'_>,
    mut visit: impl FnMut(ControlDependenceRow<G::Edge, G::Node>),
) -> AlgorithmResult<(), G::Node>
where
    G: DenseBidirectionalGraph,
{
    for index in 0..graph.node_count() {
        request.checkpoint()?;
        let source = required_node(graph, index);
        if postdom.immediate[index].is_none() {
            continue;
        }
        let stop = postdom.immediate[index].expect("analyzable node has parent");
        for (edge, target) in graph.successors(source) {
            request.visit_edge()?;
            let mut runner = required_index(graph, target)?;
            if postdom.immediate[runner].is_none() || postdom.postdominates(graph, target, source) {
                continue;
            }
            while runner != stop {
                request.visit_node()?;
                if runner == postdom.synthetic_exit {
                    return Err(CfgAlgorithmError::InvalidNode(source));
                }
                visit(ControlDependenceRow {
                    controlling_edge: edge,
                    governed: required_node(graph, runner),
                });
                runner = postdom.immediate[runner]
                    .expect("analyzable postdominator chain reaches expected stop");
            }
        }
    }
    request.checkpoint()
}

fn intersect_dominators<Node>(
    immediate: &[Option<usize>],
    rpo_position: &[usize],
    mut first: usize,
    mut second: usize,
    request: &mut CfgAlgorithmRequest<'_>,
) -> Result<usize, CfgAlgorithmError<Node>> {
    while first != second {
        while rpo_position[first] > rpo_position[second] {
            request.visit_node::<Node>()?;
            first = immediate[first].expect("a processed node has an immediate dominator");
        }
        while rpo_position[second] > rpo_position[first] {
            request.visit_node::<Node>()?;
            second = immediate[second].expect("a processed node has an immediate dominator");
        }
    }
    Ok(first)
}

/// Deterministic reverse postorder over exactly the nodes reachable from `entry`.
fn reverse_postorder_from<G>(
    graph: &G,
    entry: G::Node,
    request: &mut CfgAlgorithmRequest<'_>,
) -> AlgorithmResult<Vec<G::Node>, G::Node>
where
    G: DenseBidirectionalGraph,
{
    required_index(graph, entry)?;
    let mut colors = vec![0_u8; graph.node_count()];
    let mut postorder = Vec::new();
    let mut actions = vec![DfsAction::Enter(entry)];

    while let Some(action) = actions.pop() {
        request.checkpoint()?;
        match action {
            DfsAction::Enter(node) => {
                let index = required_index(graph, node)?;
                if colors[index] != 0 {
                    continue;
                }
                request.visit_node()?;
                colors[index] = 1;
                actions.push(DfsAction::Finish(node));
                for (edge, target) in graph.successors(node).rev() {
                    request.visit_edge()?;
                    actions.push(DfsAction::Examine(edge, target));
                }
            }
            DfsAction::Examine(_, target) => {
                let target_index = required_index(graph, target)?;
                if colors[target_index] == 0 {
                    actions.push(DfsAction::Enter(target));
                }
            }
            DfsAction::Finish(node) => {
                let index = required_index(graph, node)?;
                colors[index] = 2;
                postorder.push(node);
            }
        }
    }

    postorder.reverse();
    Ok(postorder)
}

/// Definition identities per dense bitset word.
const DEFINITIONS_PER_WORD: usize = u64::BITS as usize;

/// Dense per-node generated and killed definition sets.
///
/// Definition identities are dense `usize` values minted by the caller. The
/// node count must match the graph the facts are solved over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenKillFacts {
    node_count: usize,
    definition_count: usize,
    words_per_node: usize,
    generated: Box<[u64]>,
    killed: Box<[u64]>,
}

impl GenKillFacts {
    pub fn new(node_count: usize, definition_count: usize) -> Self {
        let words_per_node = definition_count.div_ceil(DEFINITIONS_PER_WORD);
        let words = node_count
            .checked_mul(words_per_node)
            .expect("dense gen/kill words fit in memory");
        Self {
            node_count,
            definition_count,
            words_per_node,
            generated: vec![0; words].into_boxed_slice(),
            killed: vec![0; words].into_boxed_slice(),
        }
    }

    pub fn record_generated(&mut self, node_index: usize, definition: usize) {
        let (word, bit) = self.locate(node_index, definition);
        self.generated[word] |= bit;
    }

    pub fn record_killed(&mut self, node_index: usize, definition: usize) {
        let (word, bit) = self.locate(node_index, definition);
        self.killed[word] |= bit;
    }

    fn locate(&self, node_index: usize, definition: usize) -> (usize, u64) {
        assert!(
            node_index < self.node_count,
            "node index {node_index} outside {} nodes",
            self.node_count
        );
        assert!(
            definition < self.definition_count,
            "definition {definition} outside {} definitions",
            self.definition_count
        );
        (
            node_index * self.words_per_node + definition / DEFINITIONS_PER_WORD,
            1_u64 << (definition % DEFINITIONS_PER_WORD),
        )
    }
}

/// Complete may-reaching definition sets at every node's entry.
///
/// Only the IN sets are retained: a read at a program point consults the
/// definitions that reach that point, and the OUT set is the caller's own
/// transfer of IN through the node's gen/kill facts. Nodes unreachable from
/// the entry carry the empty set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReachingSets {
    node_count: usize,
    definition_count: usize,
    words_per_node: usize,
    entry_sets: Box<[u64]>,
    work: CfgAlgorithmWork,
}

impl ReachingSets {
    /// Allocator-rounded owned dataflow storage.
    pub fn allocated_heap_bytes(&self) -> usize {
        brokk_bifrost_core::allocation_size::allocation_size(std::mem::size_of_val(
            &*self.entry_sets,
        ))
    }

    pub fn reaches_in(&self, node_index: usize, definition: usize) -> bool {
        assert!(
            node_index < self.node_count,
            "node index {node_index} outside {} nodes",
            self.node_count
        );
        assert!(
            definition < self.definition_count,
            "definition {definition} outside {} definitions",
            self.definition_count
        );
        let word = node_index * self.words_per_node + definition / DEFINITIONS_PER_WORD;
        self.entry_sets[word] & (1_u64 << (definition % DEFINITIONS_PER_WORD)) != 0
    }

    /// Ascending definition identities reaching the node's entry.
    pub fn reaching_in(&self, node_index: usize) -> impl Iterator<Item = usize> + '_ {
        assert!(
            node_index < self.node_count,
            "node index {node_index} outside {} nodes",
            self.node_count
        );
        let start = node_index * self.words_per_node;
        self.entry_sets[start..start + self.words_per_node]
            .iter()
            .copied()
            .enumerate()
            .flat_map(|(word, bits)| {
                (0..DEFINITIONS_PER_WORD)
                    .filter(move |bit| bits & (1_u64 << bit) != 0)
                    .map(move |bit| word * DEFINITIONS_PER_WORD + bit)
            })
    }

    pub const fn work(&self) -> CfgAlgorithmWork {
        self.work
    }
}

/// Classic forward may gen/kill fixed point seeded in reverse postorder.
///
/// The entry's IN set is the empty boundary set even when the entry has
/// predecessors, so a definition never reaches the procedure's own start.
pub fn reaching_definitions<G>(
    graph: &G,
    entry: G::Node,
    facts: &GenKillFacts,
    request: &mut CfgAlgorithmRequest<'_>,
) -> AlgorithmResult<ReachingSets, G::Node>
where
    G: DenseBidirectionalGraph,
{
    request.checkpoint()?;
    let started = request.budget.used();
    assert_eq!(
        facts.node_count,
        graph.node_count(),
        "gen/kill facts must cover exactly the graph's nodes"
    );
    let entry_index = required_index(graph, entry)?;
    let stride = facts.words_per_node;
    let order = reverse_postorder_from(graph, entry, request)?;

    let mut in_sets = vec![0_u64; graph.node_count() * stride];
    let mut out_sets = vec![0_u64; graph.node_count() * stride];
    let mut queued = vec![false; graph.node_count()];
    let mut worklist = VecDeque::with_capacity(order.len());
    for node in order {
        request.checkpoint()?;
        queued[required_index(graph, node)?] = true;
        worklist.push_back(node);
    }
    let mut incoming = vec![0_u64; stride];
    let mut transferred = vec![0_u64; stride];

    while let Some(node) = worklist.pop_front() {
        let index = required_index(graph, node)?;
        request.visit_node()?;
        queued[index] = false;
        let row = index * stride;

        incoming.fill(0);
        if index != entry_index {
            for (_, predecessor) in graph.predecessors(node) {
                request.visit_edge()?;
                let predecessor_row = required_index(graph, predecessor)? * stride;
                for word in 0..stride {
                    incoming[word] |= out_sets[predecessor_row + word];
                }
            }
        }
        in_sets[row..row + stride].copy_from_slice(&incoming);

        let mut changed = false;
        for word in 0..stride {
            let value = (incoming[word] & !facts.killed[row + word]) | facts.generated[row + word];
            transferred[word] = value;
            changed |= value != out_sets[row + word];
        }
        if !changed {
            continue;
        }
        out_sets[row..row + stride].copy_from_slice(&transferred);
        for (_, successor) in graph.successors(node) {
            request.visit_edge()?;
            let successor_index = required_index(graph, successor)?;
            if !queued[successor_index] {
                queued[successor_index] = true;
                worklist.push_back(successor);
            }
        }
    }

    Ok(ReachingSets {
        node_count: facts.node_count,
        definition_count: facts.definition_count,
        words_per_node: stride,
        entry_sets: in_sets.into_boxed_slice(),
        work: request.budget.used().saturating_sub(started),
    })
}

/// Complete may-live value sets at each node's entry. The holder belongs to
/// one solve; exhaustion never publishes a partially computed set.
#[derive(Debug)]
pub struct LiveValueSets(ReachingSets);

impl LiveValueSets {
    /// Allocator-rounded owned dataflow storage.
    pub fn allocated_heap_bytes(&self) -> usize {
        self.0.allocated_heap_bytes()
    }

    pub fn live_in(&self, node_index: usize, value: usize) -> bool {
        self.0.reaches_in(node_index, value)
    }

    pub const fn work(&self) -> CfgAlgorithmWork {
        self.0.work()
    }
}

/// Backward may liveness, including every edge supplied by the graph (notably
/// exceptional edges). Generated facts are upward-exposed uses; killed facts
/// are definitions. All nodes are seeded, including non-terminating loops.
///
/// Nodes are visited from the last index down. That settles an acyclic graph in
/// one pass only when its indices follow its edges; see
/// [`live_values_successors_first`] for a graph of unknown numbering.
pub fn live_values<G>(
    graph: &G,
    facts: &GenKillFacts,
    request: &mut CfgAlgorithmRequest<'_>,
) -> AlgorithmResult<LiveValueSets, G::Node>
where
    G: DenseBidirectionalGraph,
{
    let order = (0..graph.node_count()).rev().collect();
    live_values_in_order(graph, facts, order, request)
}

/// [`live_values`], visiting successors first. That settles an acyclic graph in
/// one pass however its nodes are numbered, for one more traversal.
pub fn live_values_successors_first<G>(
    graph: &G,
    facts: &GenKillFacts,
    request: &mut CfgAlgorithmRequest<'_>,
) -> AlgorithmResult<LiveValueSets, G::Node>
where
    G: DenseBidirectionalGraph,
{
    let order = depth_first_order(graph, request)?
        .postorder
        .into_iter()
        .map(|node| required_index(graph, node))
        .collect::<Result<_, _>>()?;
    live_values_in_order(graph, facts, order, request)
}

/// `worklist` holds every node index once, in the order of the first visits.
fn live_values_in_order<G>(
    graph: &G,
    facts: &GenKillFacts,
    mut worklist: VecDeque<usize>,
    request: &mut CfgAlgorithmRequest<'_>,
) -> AlgorithmResult<LiveValueSets, G::Node>
where
    G: DenseBidirectionalGraph,
{
    request.checkpoint()?;
    let started = request.budget.used();
    assert_eq!(facts.node_count, graph.node_count());
    let stride = facts.words_per_node;
    let mut in_sets = vec![0_u64; graph.node_count() * stride];
    let mut queued = vec![true; graph.node_count()];
    let mut outgoing = vec![0_u64; stride];
    while let Some(index) = worklist.pop_front() {
        request.visit_node()?;
        queued[index] = false;
        let node = required_node(graph, index);
        let row = index * stride;
        outgoing.fill(0);
        for (_, successor) in graph.successors(node) {
            request.visit_edge()?;
            let successor_row = required_index(graph, successor)? * stride;
            for word in 0..stride {
                outgoing[word] |= in_sets[successor_row + word];
            }
        }
        let mut changed = false;
        for word in 0..stride {
            let value = (outgoing[word] & !facts.killed[row + word]) | facts.generated[row + word];
            changed |= value != in_sets[row + word];
            in_sets[row + word] = value;
        }
        if changed {
            for (_, predecessor) in graph.predecessors(node) {
                request.visit_edge()?;
                let predecessor = required_index(graph, predecessor)?;
                if !queued[predecessor] {
                    queued[predecessor] = true;
                    worklist.push_back(predecessor);
                }
            }
        }
    }
    Ok(LiveValueSets(ReachingSets {
        node_count: facts.node_count,
        definition_count: facts.definition_count,
        words_per_node: stride,
        entry_sets: in_sets.into_boxed_slice(),
        work: request.budget.used().saturating_sub(started),
    }))
}

/// Append every structured value a guard predicate reads to `values`.
///
/// The subject is a separate [`GuardFact`](crate::analyzer::semantic::GuardFact)
/// field and is not appended; callers that need the whole read set add it
/// themselves. Predicates that read no value append nothing.
pub fn guard_predicate_values(
    predicate: &crate::analyzer::semantic::GuardPredicate,
    values: &mut Vec<crate::analyzer::semantic::ValueId>,
) {
    use crate::analyzer::semantic::GuardPredicate;
    match predicate {
        GuardPredicate::ConstantEquality { constant, .. }
        | GuardPredicate::OrderedIntegerComparison { constant, .. }
        | GuardPredicate::OrderedFloatComparison { constant, .. } => values.push(*constant),
        GuardPredicate::InstanceOf { value, classes }
        | GuardPredicate::ExactClass { value, classes, .. } => values.extend([*value, *classes]),
        GuardPredicate::HasMember { value, member } => values.extend([*value, *member]),
        GuardPredicate::ValueEquality { left, right, .. }
        | GuardPredicate::ValueOrdering { left, right, .. } => values.extend([*left, *right]),
        GuardPredicate::Truthy { value } => values.push(*value),
        GuardPredicate::ConstantBoolean { .. }
        | GuardPredicate::NullComparison { .. }
        | GuardPredicate::NanComparison { .. }
        | GuardPredicate::Opaque { .. } => {}
    }
}

/// Construct ordered use/def facts from the IR, without consulting source text.
/// New effect variants must specify their operand behavior here.
pub fn value_liveness_facts(
    procedure: &ProcedureSemantics,
    request: &mut CfgAlgorithmRequest<'_>,
) -> AlgorithmResult<GenKillFacts, ProgramPointId> {
    use crate::analyzer::semantic::{
        CallContinuationKind, CaptureSource, SemanticEffect, SynchronizationPayload,
    };
    request.checkpoint()?;
    let mut facts = GenKillFacts::new(procedure.points().len(), procedure.values().len());
    // Keep every IR-described receiver alternative alive at invocation. A
    // callee-value index avoids a whole-procedure selection scan per call;
    // retaining alternatives without dominance filtering is conservative.
    let mut allocation_definitions = HashMap::<_, HashSet<_>>::new();
    for allocation in procedure.allocations() {
        request.visit_node()?;
        allocation_definitions
            .entry(allocation.point)
            .or_default()
            .insert(allocation.result);
    }
    let mut receiver_hints = vec![Vec::new(); procedure.values().len()];
    for point in procedure.points() {
        request.visit_node()?;
        for event in &point.events {
            request.visit_node()?;
            // A call publishes its normal results before its continuation.
            // Remove overlapping allocation definitions in this existing pass
            // so event order does not affect the liveness facts below.
            if let SemanticEffect::CallContinuation {
                call_site,
                kind: CallContinuationKind::Normal,
            } = &event.effect
                && let Some(results) = allocation_definitions.get_mut(&point.id)
            {
                for result in procedure
                    .call_site(*call_site)
                    .expect("validated call")
                    .normal_result_values()
                {
                    request.visit_node()?;
                    results.remove(&result);
                }
            }
            if let SemanticEffect::CallableCreation { result, callable }
            | SemanticEffect::CallableReference { result, callable } = &event.effect
            {
                let hints = &mut receiver_hints[result.index()];
                hints.extend(callable.bound_receiver);
                match callable.kind {
                    crate::analyzer::semantic::CallableReferenceKind::ModuleQualified {
                        qualifier,
                    }
                    | crate::analyzer::semantic::CallableReferenceKind::TypeQualifiedMethod {
                        qualifier,
                    } => hints.push(qualifier),
                    _ => {}
                }
            }
        }
    }
    let mut uses = Vec::new();
    let mut definitions = Vec::new();
    for point in procedure.points() {
        request.visit_node()?;
        let index = point.id.index();
        for event in &point.events {
            request.visit_node()?;
            uses.clear();
            definitions.clear();
            match &event.effect {
                SemanticEffect::Entry
                | SemanticEffect::NormalExit
                | SemanticEffect::ExceptionalExit => {}
                // The taint client prunes only Complete or Refinable snapshots.
                // classify_snapshot_openness permits only call-target gaps in
                // Refinable snapshots, whose receiver/argument uses are lowered
                // independently of target resolution. Other gaps disable pruning.
                SemanticEffect::Gap { .. } | SemanticEffect::MemoryInterference => {}
                SemanticEffect::Assignment { target, value } => {
                    uses.push(*value);
                    definitions.push(*target);
                }
                SemanticEffect::AggregateInitializer {
                    aggregate, value, ..
                } => {
                    uses.extend([*aggregate, *value]);
                }
                SemanticEffect::ValueFlow { source, target, .. } => {
                    uses.push(*source);
                    definitions.push(*target);
                }
                SemanticEffect::ValueUse { value, .. } => uses.push(*value),
                SemanticEffect::Allocation { allocation } => {
                    let result = procedure
                        .allocation(*allocation)
                        .expect("validated allocation")
                        .result;
                    // The first pass resolved the results this point returns
                    // normally. An allocation that repeats one of them does not
                    // define the value again on the continuation; every other
                    // allocation still defines its result.
                    if allocation_definitions[&point.id].contains(&result) {
                        definitions.push(result);
                    }
                }
                SemanticEffect::MemoryLoad {
                    location, result, ..
                } => {
                    location_value_uses(procedure, *location, &mut uses);
                    definitions.push(*result);
                }
                SemanticEffect::MemoryStore {
                    location, value, ..
                } => {
                    location_value_uses(procedure, *location, &mut uses);
                    uses.push(*value);
                }
                SemanticEffect::Synchronization {
                    subject, payload, ..
                } => {
                    uses.push(*subject);
                    match payload {
                        Some(SynchronizationPayload::Send { value, .. }) => uses.push(*value),
                        Some(SynchronizationPayload::Receive { result }) => {
                            definitions.push(*result)
                        }
                        None => {}
                    }
                }
                SemanticEffect::CallableCreation { result, .. }
                | SemanticEffect::CallableReference { result, .. } => {
                    uses.extend(&receiver_hints[result.index()]);
                    definitions.push(*result);
                }
                SemanticEffect::CaptureBind { capture } => {
                    let capture = procedure.capture(*capture).expect("validated capture");
                    uses.push(capture.callable);
                    match capture.captured {
                        CaptureSource::Value(value) => uses.push(value),
                        CaptureSource::Location(location) => {
                            location_value_uses(procedure, location, &mut uses)
                        }
                    }
                }
                SemanticEffect::Invoke { call_site } => {
                    let call = procedure.call_site(*call_site).expect("validated call");
                    uses.push(call.callee);
                    uses.extend(call.receiver);
                    uses.extend(call.arguments.iter().map(|argument| argument.value));
                    uses.extend(&receiver_hints[call.callee.index()]);
                    definitions.extend(call.normal_result_values());
                    definitions.extend(call.thrown);
                }
                // Transfer creates call outputs before entering the continuation.
                // Defining them here would incorrectly kill live-in call results.
                SemanticEffect::CallContinuation { .. } => {}
                SemanticEffect::ProcedureReturn { value } | SemanticEffect::Throw { value } => {
                    uses.extend(value)
                }
                SemanticEffect::AsyncSuspend { awaited, .. } => uses.extend(awaited),
                SemanticEffect::AsyncResume { result, .. } => definitions.extend(result),
            }
            for &value in &uses {
                request.visit_node()?;
                let (word, bit) = facts.locate(index, value.index());
                if facts.killed[word] & bit == 0 {
                    facts.record_generated(index, value.index());
                }
            }
            for &value in &definitions {
                request.visit_node()?;
                facts.record_killed(index, value.index());
            }
        }
    }
    // Guard and switch operands are structured facts, not effect variants.
    for guard in procedure.guard_facts() {
        request.visit_node()?;
        uses.clear();
        uses.extend(guard.subject);
        guard_predicate_values(&guard.predicate, &mut uses);
        for value in &uses {
            request.visit_node()?;
            facts.record_generated(guard.point.index(), value.index());
        }
    }
    for switch in procedure.switch_facts() {
        request.visit_node()?;
        if let Some(value) = switch.selector {
            facts.record_generated(switch.point.index(), value.index());
        }
        for case in &switch.cases {
            request.visit_node()?;
            facts.record_generated(switch.point.index(), case.value.index());
        }
    }
    Ok(facts)
}

/// Append every structured value a memory location's own address computation
/// reads: the field or property base, the index base and index, the
/// dereference address, or the lexical/captured binding.
///
/// The location must be validated; an unresolvable location is the caller's
/// decision, not this helper's.
pub fn location_value_uses(
    procedure: &ProcedureSemantics,
    location: crate::analyzer::semantic::MemoryLocationId,
    uses: &mut Vec<crate::analyzer::semantic::ValueId>,
) {
    use crate::analyzer::semantic::MemoryLocationKind;
    match procedure
        .memory_location(location)
        .expect("validated location")
        .kind
    {
        MemoryLocationKind::Field { base, .. } | MemoryLocationKind::Property { base, .. } => {
            uses.push(base)
        }
        MemoryLocationKind::Index { base, index, .. } => {
            uses.push(base);
            uses.extend(index);
        }
        MemoryLocationKind::Dereference { address } => uses.push(address),
        MemoryLocationKind::LexicalCell { binding } => uses.push(binding),
        MemoryLocationKind::Capture { binding, .. } => uses.extend(binding),
        MemoryLocationKind::Static { .. } => {}
    }
}

#[doc(hidden)]
pub fn required_node<G>(graph: &G, index: usize) -> G::Node
where
    G: DenseBidirectionalGraph,
{
    graph
        .node_at(index)
        .expect("dense graph must map every in-range index to a node")
}

fn visible_immediate_parent<G>(
    graph: &G,
    immediate: &[Option<usize>],
    index: usize,
    hidden_parent: usize,
) -> Option<G::Node>
where
    G: DenseBidirectionalGraph,
{
    let parent = immediate.get(index).copied().flatten()?;
    (parent != hidden_parent).then(|| required_node(graph, parent))
}

fn required_index<G>(graph: &G, node: G::Node) -> Result<usize, CfgAlgorithmError<G::Node>>
where
    G: DenseBidirectionalGraph,
{
    graph
        .node_index(node)
        .filter(|index| *index < graph.node_count())
        .ok_or(CfgAlgorithmError::InvalidNode(node))
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support {

    use crate::analyzer::semantic::cfg_algorithms::DenseBidirectionalGraph;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct SyntheticEdgeId(pub usize);

    #[derive(Debug, Clone)]
    struct SyntheticEdge {
        source: usize,
        target: usize,
        label: u8,
    }

    #[derive(Debug)]
    pub struct SyntheticGraph {
        nodes: usize,
        edges: Box<[SyntheticEdge]>,
        outgoing: Box<[Box<[SyntheticEdgeId]>]>,
        incoming: Box<[Box<[SyntheticEdgeId]>]>,
    }

    impl SyntheticGraph {
        pub fn new(nodes: usize, edges: &[(usize, usize, u8)]) -> Self {
            Self::from_edges(nodes, edges.iter().copied())
        }

        pub fn from_edges(
            nodes: usize,
            edges: impl IntoIterator<Item = (usize, usize, u8)>,
        ) -> Self {
            let mut edges = edges
                .into_iter()
                .map(|(source, target, label)| SyntheticEdge {
                    source,
                    target,
                    label,
                })
                .collect::<Vec<_>>();
            edges.sort_unstable_by_key(|edge| (edge.source, edge.target, edge.label));
            let mut outgoing = vec![Vec::new(); nodes];
            let mut incoming = vec![Vec::new(); nodes];
            for (index, edge) in edges.iter().enumerate() {
                assert!(edge.source < nodes && edge.target < nodes);
                let id = SyntheticEdgeId(index);
                outgoing[edge.source].push(id);
                incoming[edge.target].push(id);
            }
            Self {
                nodes,
                edges: edges.into_boxed_slice(),
                outgoing: outgoing.into_iter().map(Vec::into_boxed_slice).collect(),
                incoming: incoming.into_iter().map(Vec::into_boxed_slice).collect(),
            }
        }

        pub fn edge_count(&self) -> usize {
            self.edges.len()
        }

        pub fn edge_label(&self, edge: SyntheticEdgeId) -> Option<u8> {
            self.edges.get(edge.0).map(|edge| edge.label)
        }
    }

    impl DenseBidirectionalGraph for SyntheticGraph {
        type Node = usize;
        type Edge = SyntheticEdgeId;

        fn node_count(&self) -> usize {
            self.nodes
        }

        fn node_at(&self, index: usize) -> Option<Self::Node> {
            (index < self.nodes).then_some(index)
        }

        fn node_index(&self, node: Self::Node) -> Option<usize> {
            self.node_at(node)
        }

        fn successors(
            &self,
            node: Self::Node,
        ) -> impl DoubleEndedIterator<Item = (Self::Edge, Self::Node)> + ExactSizeIterator + '_
        {
            self.outgoing[node]
                .iter()
                .copied()
                .map(|id| (id, self.edges[id.0].target))
        }

        fn predecessors(
            &self,
            node: Self::Node,
        ) -> impl DoubleEndedIterator<Item = (Self::Edge, Self::Node)> + ExactSizeIterator + '_
        {
            self.incoming[node]
                .iter()
                .copied()
                .map(|id| (id, self.edges[id.0].source))
        }

        fn edge_endpoints(&self, edge: Self::Edge) -> Option<(Self::Node, Self::Node)> {
            self.edges
                .get(edge.0)
                .map(|edge| (edge.source, edge.target))
        }
    }
}

#[cfg(test)]
mod tests {

    use crate::analyzer::semantic::cfg_algorithms::test_support::SyntheticGraph as TestGraph;

    use crate::analyzer::semantic::cfg_algorithms::*;

    fn request<'request>(
        budget: &'request mut CfgAlgorithmBudget,
        cancellation: &'request CancellationToken,
    ) -> CfgAlgorithmRequest<'request> {
        CfgAlgorithmRequest::new(budget, cancellation)
    }

    #[test]
    fn fallible_certain_walk_excludes_barrier_and_unvisited_nodes() {
        let graph = TestGraph::new(4, &[(0, 1, 0), (1, 2, 0), (2, 3, 0)]);
        let cancellation = CancellationToken::default();
        let mut budget = CfgAlgorithmBudget::uniform(100);
        let mut visited = Vec::new();
        let proven = try_forward_reachability_with_filtered_successors(
            &graph,
            0,
            &mut |node| {
                visited.push(node);
                Ok::<_, ()>(node != 1)
            },
            |_| true,
            |_| (&[], &[]),
            &mut request(&mut budget, &cancellation),
        )
        .unwrap();
        assert_eq!(visited, vec![0, 1]);
        assert_eq!(proven.iter(&graph).collect::<Vec<_>>(), vec![0]);
    }

    #[test]
    fn avoiding_reachability_treats_an_avoided_node_as_a_barrier() {
        // 0 branches to 1 and 2; both reach the exit 3. Avoiding 2 still
        // reaches 3 through 1, so the exit is reachable with the barrier.
        let graph = TestGraph::new(4, &[(0, 1, 0), (1, 3, 0), (0, 2, 0), (2, 3, 0)]);
        let cancellation = CancellationToken::default();
        let mut budget = CfgAlgorithmBudget::uniform(100);
        let reachable = forward_reachability_avoiding(
            &graph,
            0,
            |node| node == 2,
            &mut request(&mut budget, &cancellation),
        )
        .expect("avoiding forward reachability");
        assert_eq!(reachable.iter(&graph).collect::<Vec<_>>(), vec![0, 1, 3]);
        assert_eq!(
            reachable.work(),
            CfgAlgorithmWork {
                node_visits: 3,
                edge_visits: 3
            }
        );

        // Avoiding the only path to the exit leaves the exit unreachable, and
        // avoiding the start leaves the whole walk empty.
        let graph = TestGraph::new(3, &[(0, 1, 0), (1, 2, 0)]);
        let mut budget = CfgAlgorithmBudget::uniform(100);
        let reachable = forward_reachability_avoiding(
            &graph,
            0,
            |node| node == 1,
            &mut request(&mut budget, &cancellation),
        )
        .expect("avoiding forward reachability");
        assert_eq!(reachable.iter(&graph).collect::<Vec<_>>(), vec![0]);
        assert!(!reachable.contains(&graph, 2));

        let mut budget = CfgAlgorithmBudget::uniform(100);
        let reachable = forward_reachability_avoiding(
            &graph,
            0,
            |node| node == 0,
            &mut request(&mut budget, &cancellation),
        )
        .expect("avoiding forward reachability");
        assert_eq!(reachable.membership(), &[false, false, false]);
        assert_eq!(reachable.work(), CfgAlgorithmWork::default());
    }

    #[test]
    fn dfs_rpo_and_back_edges_are_deterministic_for_permuted_edges() {
        let first = TestGraph::new(6, &[(3, 1, 0), (0, 2, 0), (2, 3, 0), (0, 1, 0), (1, 3, 0)]);
        let second = TestGraph::new(6, &[(0, 1, 0), (1, 3, 0), (0, 2, 0), (3, 1, 0), (2, 3, 0)]);
        let cancellation = CancellationToken::default();
        let run = |graph: &TestGraph| {
            let mut budget = CfgAlgorithmBudget::uniform(100);
            depth_first_order(graph, &mut request(&mut budget, &cancellation)).unwrap()
        };
        let first_order = run(&first);
        let second_order = run(&second);
        assert_eq!(first_order, second_order);
        assert_eq!(&*first_order.preorder, &[0, 1, 3, 2, 4, 5]);
        assert_eq!(&*first_order.reverse_postorder, &[5, 4, 0, 2, 1, 3]);
        assert_eq!(first_order.back_edges.len(), 1);
        assert_eq!(
            first.edge_endpoints(first_order.back_edges[0]),
            Some((3, 1))
        );
    }

    #[test]
    fn loop_regions_preserve_self_loops_and_irreducible_entries() {
        let graph = TestGraph::new(
            7,
            &[
                (0, 2, 0),
                (1, 3, 0),
                (2, 3, 0),
                (3, 4, 0),
                (4, 2, 0),
                (5, 5, 0),
            ],
        );
        let cancellation = CancellationToken::default();
        let mut budget = CfgAlgorithmBudget::uniform(1_000);
        let loops = loop_regions(&graph, &mut request(&mut budget, &cancellation)).unwrap();
        assert_eq!(loops.regions.len(), 2);
        assert_eq!(&*loops.regions[0].members, &[2, 3, 4]);
        assert_eq!(&*loops.regions[0].entries, &[2, 3]);
        assert_eq!(
            loops.regions[0].entry_structure,
            LoopEntryStructure::Multiple
        );
        assert!(!loops.regions[0].has_self_loop);
        assert!(!loops.regions[0].back_edges.is_empty());
        assert_eq!(&*loops.regions[1].members, &[5]);
        assert!(loops.regions[1].entries.is_empty());
        assert!(loops.regions[1].has_self_loop);
        assert_eq!(loops.regions[1].entry_structure, LoopEntryStructure::None);
    }

    #[test]
    fn loop_region_back_edges_are_partitioned_linearly_across_many_cycles() {
        let cycle_count = 1_000;
        let edges = (0..cycle_count)
            .flat_map(|cycle| {
                let first = cycle * 2;
                [(first, first + 1, 0), (first + 1, first, 0)]
            })
            .collect::<Vec<_>>();
        let graph = TestGraph::new(cycle_count * 2, &edges);
        let cancellation = CancellationToken::default();
        let mut budget = CfgAlgorithmBudget::uniform(edges.len() * 8);
        let loops = loop_regions(&graph, &mut request(&mut budget, &cancellation)).unwrap();

        assert_eq!(loops.regions.len(), cycle_count);
        assert!(
            loops
                .regions
                .iter()
                .all(|region| region.back_edges.len() == 1)
        );
        assert_eq!(
            loops.work,
            CfgAlgorithmWork {
                node_visits: graph.node_count() * 3,
                edge_visits: graph.edge_count() * 3,
            }
        );
    }

    #[test]
    fn shortest_path_uses_canonical_rich_edge_tie_breaking() {
        let graph = TestGraph::new(5, &[(0, 2, 0), (2, 4, 0), (0, 1, 9), (0, 1, 1), (1, 4, 0)]);
        let cancellation = CancellationToken::default();
        let mut budget = CfgAlgorithmBudget::uniform(100);
        let path = shortest_path(&graph, 0, 4, &mut request(&mut budget, &cancellation))
            .unwrap()
            .unwrap();
        assert_eq!(&*path.nodes, &[0, 1, 4]);
        assert_eq!(graph.edge_label(path.edges[0]), Some(1));

        let mut budget = CfgAlgorithmBudget::uniform(100);
        let zero = shortest_path(&graph, 3, 3, &mut request(&mut budget, &cancellation))
            .unwrap()
            .unwrap();
        assert_eq!(&*zero.nodes, &[3]);
        assert!(zero.edges.is_empty());

        let mut budget = CfgAlgorithmBudget::uniform(100);
        assert!(
            shortest_path(&graph, 4, 0, &mut request(&mut budget, &cancellation))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn shortest_path_cancellation_during_reconstruction_returns_no_path() {
        let node_count = 100;
        let edges = (0..node_count - 1)
            .map(|source| (source, source + 1, 0))
            .collect::<Vec<_>>();
        let graph = TestGraph::new(node_count, &edges);
        let cancellation = CancellationToken::cancel_after_checks_for_test(300);
        let mut budget = CfgAlgorithmBudget::uniform(1_000);

        assert!(matches!(
            shortest_path(
                &graph,
                0,
                node_count - 1,
                &mut request(&mut budget, &cancellation)
            ),
            Err(CfgAlgorithmError::Cancelled { .. })
        ));
    }

    #[test]
    fn scc_and_loop_emission_observe_cancellation_after_graph_visits() {
        let node_count = 32;
        let edges = (0..node_count)
            .map(|source| (source, (source + 1) % node_count, 0))
            .collect::<Vec<_>>();
        let graph = TestGraph::new(node_count, &edges);

        let cancellation = CancellationToken::default();
        let mut budget = CfgAlgorithmBudget::uniform(1_000);
        let scc_work =
            strongly_connected_components(&graph, &mut request(&mut budget, &cancellation))
                .unwrap()
                .work;
        let mut cancelled_during_scc_emission = false;
        for checks in 1..1_000 {
            let cancellation = CancellationToken::cancel_after_checks_for_test(checks);
            let mut budget = CfgAlgorithmBudget::uniform(1_000);
            if matches!(
                strongly_connected_components(
                    &graph,
                    &mut request(&mut budget, &cancellation)
                ),
                Err(CfgAlgorithmError::Cancelled { work }) if work == scc_work
            ) {
                cancelled_during_scc_emission = true;
                break;
            }
        }
        assert!(cancelled_during_scc_emission);

        let cancellation = CancellationToken::default();
        let mut budget = CfgAlgorithmBudget::uniform(1_000);
        let loop_work = loop_regions(&graph, &mut request(&mut budget, &cancellation))
            .unwrap()
            .work;
        let mut cancelled_during_loop_emission = false;
        for checks in 1..2_000 {
            let cancellation = CancellationToken::cancel_after_checks_for_test(checks);
            let mut budget = CfgAlgorithmBudget::uniform(1_000);
            if matches!(
                loop_regions(&graph, &mut request(&mut budget, &cancellation)),
                Err(CfgAlgorithmError::Cancelled { work }) if work == loop_work
            ) {
                cancelled_during_loop_emission = true;
                break;
            }
        }
        assert!(cancelled_during_loop_emission);
    }

    #[test]
    fn reaching_definitions_propagate_a_loop_body_definition_back_to_the_header() {
        let graph = TestGraph::new(4, &[(0, 1, 0), (1, 2, 0), (1, 3, 0), (2, 1, 0)]);
        let mut facts = GenKillFacts::new(4, 2);
        for node in [0, 2] {
            for definition in 0..2 {
                facts.record_killed(node, definition);
            }
        }
        facts.record_generated(0, 0);
        facts.record_generated(2, 1);

        let cancellation = CancellationToken::default();
        let mut budget = CfgAlgorithmBudget::uniform(1_000);
        let reaching =
            reaching_definitions(&graph, 0, &facts, &mut request(&mut budget, &cancellation))
                .unwrap();

        assert_eq!(reaching.reaching_in(1).collect::<Vec<_>>(), vec![0, 1]);
        assert_eq!(reaching.reaching_in(2).collect::<Vec<_>>(), vec![0, 1]);
        assert_eq!(reaching.reaching_in(3).collect::<Vec<_>>(), vec![0, 1]);
    }

    #[test]
    fn hundred_thousand_node_chain_is_stack_safe() {
        let node_count = 100_000;
        let edges = (0..node_count - 1)
            .map(|source| (source, source + 1, 0))
            .collect::<Vec<_>>();
        let graph = TestGraph::new(node_count, &edges);
        let cancellation = CancellationToken::default();

        let mut budget = CfgAlgorithmBudget::uniform(node_count * 4);
        let order = depth_first_order(&graph, &mut request(&mut budget, &cancellation)).unwrap();
        assert_eq!(order.preorder.len(), node_count);
        assert_eq!(order.reverse_postorder.len(), node_count);

        let mut budget = CfgAlgorithmBudget::uniform(node_count * 4);
        let components =
            strongly_connected_components(&graph, &mut request(&mut budget, &cancellation))
                .unwrap();
        assert_eq!(components.components.len(), node_count);
    }

    #[test]
    fn postdominators_report_unreachable_and_live_non_exiting_regions() {
        // 0->1->4 exits; 0->2->3->2 is a live non-exiting SCC; 5 is unreachable.
        let graph = TestGraph::new(6, &[(0, 1, 0), (1, 4, 0), (0, 2, 1), (2, 3, 0), (3, 2, 0)]);
        let cancellation = CancellationToken::default();
        let mut budget = CfgAlgorithmBudget::uniform(10_000);
        let postdom =
            postdominators(&graph, 0, 4, 4, &mut request(&mut budget, &cancellation)).unwrap();
        assert_eq!(postdom.unreachable_points, 1);
        assert_eq!(postdom.non_exiting_regions.len(), 1);
        assert_eq!(&*postdom.non_exiting_regions[0].members, &[2, 3]);
        assert_eq!(postdom.immediate_postdominator(&graph, 2), None);
    }

    #[test]
    fn hundred_thousand_node_postdominator_chain_is_stack_safe() {
        let node_count = 100_000;
        let graph = TestGraph::from_edges(
            node_count,
            (0..node_count - 1).map(|source| (source, source + 1, 0)),
        );
        let cancellation = CancellationToken::default();
        let mut budget = CfgAlgorithmBudget::uniform(node_count * 30);
        let postdom = postdominators(
            &graph,
            0,
            node_count - 1,
            node_count - 1,
            &mut request(&mut budget, &cancellation),
        )
        .unwrap();
        assert_eq!(postdom.immediate_postdominator(&graph, 0), Some(1));
        assert!(postdom.postdominates(&graph, node_count - 1, 0));
    }

    fn oracle_paths(graph: &TestGraph, start: usize, exits: [usize; 2]) -> Vec<Vec<usize>> {
        let mut paths = Vec::new();
        let mut stack = vec![(start, vec![start])];
        while let Some((node, path)) = stack.pop() {
            if exits.contains(&node) {
                paths.push(path);
                continue;
            }
            for (_, successor) in graph.successors(node).rev() {
                if !path.contains(&successor) {
                    let mut next = path.clone();
                    next.push(successor);
                    stack.push((successor, next));
                }
            }
        }
        paths
    }

    fn oracle_postdominators(
        graph: &TestGraph,
        exits: [usize; 2],
    ) -> Vec<std::collections::BTreeSet<usize>> {
        (0..graph.node_count())
            .map(|node| {
                let paths = oracle_paths(graph, node, exits);
                let Some(first) = paths.first() else {
                    return std::collections::BTreeSet::new();
                };
                let mut common = first
                    .iter()
                    .copied()
                    .collect::<std::collections::BTreeSet<_>>();
                for path in paths.iter().skip(1) {
                    let members = path
                        .iter()
                        .copied()
                        .collect::<std::collections::BTreeSet<_>>();
                    common.retain(|node| members.contains(node));
                }
                common
            })
            .collect()
    }

    #[test]
    fn exhaustive_four_node_oracle_agrees_with_production() {
        // Enumerate every simple directed topology without self edges. Entry is
        // 0 and the distinct real exits are 2 and 3. Retain exactly graphs in
        // which every entry-live node has a finite path to either exit.
        let candidates = (0..4)
            .flat_map(|source| {
                (0..4)
                    .filter(move |target| *target != source)
                    .map(move |target| (source, target))
            })
            .collect::<Vec<_>>();
        let mut retained = 0;
        for mask in 0_u16..(1_u16 << candidates.len()) {
            let edges = candidates
                .iter()
                .enumerate()
                .filter(|(bit, _)| mask & (1 << bit) != 0)
                .map(|(_, &(source, target))| (source, target, 0))
                .collect::<Vec<_>>();
            let graph = TestGraph::new(4, &edges);
            let oracle = oracle_postdominators(&graph, [2, 3]);
            let live = {
                let cancellation = CancellationToken::default();
                let mut budget = CfgAlgorithmBudget::uniform(10_000);
                forward_reachability(&graph, 0, &mut request(&mut budget, &cancellation)).unwrap()
            };
            if live.iter(&graph).any(|node| oracle[node].is_empty()) {
                continue;
            }
            retained += 1;
            let cancellation = CancellationToken::default();
            let mut budget = CfgAlgorithmBudget::uniform(100_000);
            let production =
                postdominators(&graph, 0, 2, 3, &mut request(&mut budget, &cancellation)).unwrap();
            for node in live.iter(&graph) {
                for candidate in live.iter(&graph) {
                    assert_eq!(
                        production.postdominates(&graph, candidate, node),
                        oracle[node].contains(&candidate),
                        "mask={mask:#x} candidate={candidate} node={node}"
                    );
                }
            }
            let mut expected_rows = std::collections::BTreeSet::new();
            for source in live.iter(&graph) {
                for (edge, target) in graph.successors(source) {
                    for governed in live.iter(&graph) {
                        if oracle[target].contains(&governed)
                            && (governed == source || !oracle[source].contains(&governed))
                        {
                            expected_rows.insert((edge, governed));
                        }
                    }
                }
            }
            let expected_rows = expected_rows.into_iter().collect::<Vec<_>>();
            let mut budget = CfgAlgorithmBudget::uniform(100_000);
            let control =
                control_dependence(&graph, 0, 2, 3, &mut request(&mut budget, &cancellation))
                    .unwrap();
            let actual_rows = control
                .rows
                .iter()
                .map(|row| (row.controlling_edge, row.governed))
                .collect::<Vec<_>>();
            assert_eq!(actual_rows, expected_rows, "control rows mask={mask:#x}");
        }
        assert!(retained > 500, "retained {retained} exhaustive graphs");
    }

    #[test]
    fn kosaraju_canonicalizes_nested_and_disconnected_components() {
        let graph = TestGraph::new(
            9,
            &[
                (0, 1, 0),
                (1, 2, 0),
                (2, 0, 0),
                (2, 3, 0),
                (3, 4, 0),
                (4, 3, 0),
                (6, 6, 0),
                (7, 8, 0),
            ],
        );
        let cancellation = CancellationToken::default();
        let mut budget = CfgAlgorithmBudget::uniform(1_000);
        let components =
            strongly_connected_components(&graph, &mut request(&mut budget, &cancellation))
                .unwrap();
        let members = components
            .components
            .iter()
            .map(|members| members.to_vec())
            .collect::<Vec<_>>();
        assert_eq!(
            members,
            vec![
                vec![0, 1, 2],
                vec![3, 4],
                vec![5],
                vec![6],
                vec![7],
                vec![8]
            ]
        );
        assert_eq!(components.component_of(&graph, 4), Some(1));
        assert_eq!(components.component_of(&graph, 99), None);
    }

    #[test]
    fn shortest_path_reconstruction_is_charged_to_the_visit_budget() {
        let graph = TestGraph::new(4, &[(0, 1, 0), (1, 2, 0), (2, 3, 0)]);
        let cancellation = CancellationToken::default();
        let mut budget = CfgAlgorithmBudget::new(CfgAlgorithmWork {
            node_visits: 4,
            edge_visits: 3,
        });

        assert!(matches!(
            shortest_path(&graph, 0, 3, &mut request(&mut budget, &cancellation)),
            Err(CfgAlgorithmError::ExceededBudget(
                CfgAlgorithmBudgetExceeded {
                    limit_kind: CfgAlgorithmLimit::EdgeVisits,
                    attempted: 4,
                    ..
                }
            ))
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15472: the shared exceptional exit repeated increasingly long dominator parent walks"
    )]
    fn private_dominance_on_an_exceptional_exit_chain_scales() {
        for calls in [325, 650, 1300] {
            let exit = calls + 1;
            let edges = (0..calls)
                .flat_map(|index| [(index, index + 1), (index, exit)])
                .collect::<Vec<_>>();
            let graph = DenseUsizeGraph::new(exit + 1, edges);
            let cancellation = CancellationToken::default();
            let mut baseline_budget = CfgAlgorithmBudget::default();
            let baseline =
                dominators(&graph, 0, &mut request(&mut baseline_budget, &cancellation)).unwrap();
            let actual = unbounded_dominators(&graph, 0).unwrap();
            assert_eq!(actual.immediate, baseline.immediate);
            assert!(
                actual.work().node_visits < 20 * calls,
                "{calls}: {:?}",
                actual.work()
            );
        }
    }

    #[test]
    fn dominance_on_a_loop_puts_the_header_over_the_body() {
        let graph = TestGraph::new(4, &[(0, 1, 0), (1, 2, 0), (1, 3, 0), (2, 1, 0)]);
        let cancellation = CancellationToken::default();
        let mut budget = CfgAlgorithmBudget::uniform(1_000);
        let dominance = dominators(&graph, 0, &mut request(&mut budget, &cancellation)).unwrap();

        assert_eq!(
            unbounded_dominators(&graph, 0).unwrap().immediate,
            dominance.immediate,
        );
        assert_eq!(dominance.immediate_dominator(&graph, 1), Some(0));
        assert_eq!(dominance.immediate_dominator(&graph, 2), Some(1));
        assert_eq!(dominance.immediate_dominator(&graph, 3), Some(1));
        assert!(dominance.dominates(&graph, 1, 2));
        assert!(dominance.dominates(&graph, 1, 3));
        assert!(!dominance.dominates(&graph, 2, 3));
    }

    #[test]
    fn reaching_definitions_report_typed_budget_exhaustion_and_cancellation() {
        let graph = TestGraph::new(4, &[(0, 1, 0), (1, 2, 0), (2, 3, 0)]);
        let facts = GenKillFacts::new(4, 1);
        let cancellation = CancellationToken::default();

        let mut budget = CfgAlgorithmBudget::new(CfgAlgorithmWork {
            node_visits: 3,
            edge_visits: 100,
        });
        assert!(matches!(
            reaching_definitions(&graph, 0, &facts, &mut request(&mut budget, &cancellation)),
            Err(CfgAlgorithmError::ExceededBudget(
                CfgAlgorithmBudgetExceeded {
                    limit_kind: CfgAlgorithmLimit::NodeVisits,
                    limit: 3,
                    ..
                }
            ))
        ));

        let mut budget = CfgAlgorithmBudget::new(CfgAlgorithmWork {
            node_visits: 100,
            edge_visits: 2,
        });
        assert!(matches!(
            reaching_definitions(&graph, 0, &facts, &mut request(&mut budget, &cancellation)),
            Err(CfgAlgorithmError::ExceededBudget(
                CfgAlgorithmBudgetExceeded {
                    limit_kind: CfgAlgorithmLimit::EdgeVisits,
                    ..
                }
            ))
        ));

        let mid_traversal = CancellationToken::cancel_after_checks_for_test(3);
        let mut budget = CfgAlgorithmBudget::uniform(1_000);
        assert!(matches!(
            reaching_definitions(&graph, 0, &facts, &mut request(&mut budget, &mid_traversal)),
            Err(CfgAlgorithmError::Cancelled { .. })
        ));
    }

    #[test]
    fn dominance_and_reaching_definitions_are_deterministic_across_runs() {
        let graph = TestGraph::new(
            7,
            &[
                (0, 1, 0),
                (0, 2, 0),
                (1, 3, 0),
                (2, 3, 0),
                (3, 4, 0),
                (4, 3, 0),
                (4, 5, 0),
            ],
        );
        let mut facts = GenKillFacts::new(7, 4);
        for (node, definition) in [(0_usize, 0_usize), (1, 1), (2, 2), (4, 3)] {
            for killed in 0..4 {
                facts.record_killed(node, killed);
            }
            facts.record_generated(node, definition);
        }
        let cancellation = CancellationToken::default();

        let run = || {
            let mut budget = CfgAlgorithmBudget::uniform(10_000);
            let mut request = CfgAlgorithmRequest::new(&mut budget, &cancellation);
            let dominance = dominators(&graph, 0, &mut request).unwrap();
            let reaching = reaching_definitions(&graph, 0, &facts, &mut request).unwrap();
            (dominance, reaching)
        };
        assert_eq!(run(), run());

        let (dominance, reaching) = run();
        assert_eq!(dominance.immediate_dominator(&graph, 3), Some(0));
        assert_eq!(dominance.immediate_dominator(&graph, 5), Some(4));
        assert!(dominance.dominates(&graph, 3, 5));
        assert_eq!(reaching.reaching_in(3).collect::<Vec<_>>(), vec![1, 2, 3]);
        assert_eq!(
            reaching.reaching_in(6).collect::<Vec<usize>>(),
            Vec::<usize>::new()
        );
    }

    #[test]
    fn postdominators_and_control_dependence_cover_diamond_and_two_exits() {
        // 0 branches to 1/2, joins at 3, then selects normal 4 or exceptional 5.
        let graph = TestGraph::new(
            6,
            &[
                (0, 1, 1),
                (0, 2, 2),
                (1, 3, 0),
                (2, 3, 0),
                (3, 4, 3),
                (3, 5, 4),
            ],
        );
        let cancellation = CancellationToken::default();
        let mut budget = CfgAlgorithmBudget::uniform(10_000);
        let postdom =
            postdominators(&graph, 0, 4, 5, &mut request(&mut budget, &cancellation)).unwrap();
        assert_eq!(postdom.immediate_postdominator(&graph, 0), Some(3));
        assert_eq!(postdom.immediate_postdominator(&graph, 1), Some(3));
        assert_eq!(postdom.immediate_postdominator(&graph, 3), None);
        assert!(postdom.postdominates(&graph, 3, 0));
        assert!(!postdom.postdominates(&graph, 1, 0));

        let mut budget = CfgAlgorithmBudget::uniform(10_000);
        let result =
            control_dependence(&graph, 0, 4, 5, &mut request(&mut budget, &cancellation)).unwrap();
        let rows = result
            .rows
            .iter()
            .map(|row| {
                (
                    graph.edge_label(row.controlling_edge).unwrap(),
                    row.governed,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(rows, vec![(1, 1), (2, 2), (3, 4), (4, 5)]);
        assert!(result.non_exiting_regions.is_empty());
        assert_eq!(result.unreachable_points, 0);
    }
}
#[cfg(test)]
mod liveness_tests {
    use std::sync::Arc;

    use brokk_bifrost_core::cancellation::CancellationToken;

    use crate::analyzer::semantic::*;

    use super::test_support::SyntheticGraph;

    use super::{
        CfgAlgorithmBudget, CfgAlgorithmError, CfgAlgorithmRequest, GenKillFacts, LiveValueSets,
        live_values, value_liveness_facts,
    };

    #[test]
    fn live_values_preserves_loop_back_edge_and_exception_only_uses() {
        // Value 0 is read only before the back edge; value 1 only in the
        // exceptional successor. Neither read may disappear at point 2.
        let graph = SyntheticGraph::new(
            6,
            &[
                (0, 1, 0),
                (1, 2, 0),
                (2, 3, 0),
                (3, 1, 0),
                (2, 4, 1),
                (4, 5, 0),
                (3, 5, 0),
            ],
        );
        let mut facts = GenKillFacts::new(6, 3);
        facts.record_killed(0, 0);
        facts.record_killed(0, 1);
        facts.record_generated(1, 0);
        facts.record_generated(4, 1);
        let mut budget = CfgAlgorithmBudget::default();
        let cancellation = CancellationToken::default();
        let live = live_values(
            &graph,
            &facts,
            &mut CfgAlgorithmRequest::new(&mut budget, &cancellation),
        )
        .unwrap();
        assert!(live.live_in(3, 0), "the next iteration reads value 0");
        assert!(
            live.live_in(2, 1),
            "only the exception handler reads value 1"
        );
        assert!(!live.live_in(2, 2), "an unused temporary is dead");
        assert!(
            !live.live_in(0, 0),
            "the definition kills the incoming value"
        );
    }

    #[test]
    fn live_values_exhaustion_publishes_no_partial_kill_information() {
        let graph = SyntheticGraph::new(2, &[(0, 1, 0)]);
        let mut facts = GenKillFacts::new(2, 1);
        facts.record_generated(1, 0);
        let mut budget = CfgAlgorithmBudget::uniform(0);
        let cancellation = CancellationToken::default();
        assert!(matches!(
            live_values(
                &graph,
                &facts,
                &mut CfgAlgorithmRequest::new(&mut budget, &cancellation)
            ),
            Err(CfgAlgorithmError::ExceededBudget(_))
        ));
    }

    const SOURCE: SourceMappingId = SourceMappingId::new(0);
    const EVIDENCE: EvidenceId = EvidenceId::new(0);

    fn anchor(start: u32) -> SourceAnchor {
        SourceAnchor::new(
            SourceSpan::new(
                SourcePosition::new(start, 0, start),
                SourcePosition::new(start + 1, 0, start + 1),
            )
            .expect("fixture source span"),
            0,
        )
    }

    fn semantic_value(id: u32, kind: SemanticValueKind) -> SemanticValue {
        SemanticValue {
            actual_borrow: Default::default(),
            static_type_origin: None,
            static_type_class: Default::default(),
            id: ValueId::new(id),
            kind,
            source: SOURCE,
            evidence: EVIDENCE,
        }
    }

    fn event(effect: SemanticEffect) -> SemanticEvent {
        SemanticEvent::new(effect, SOURCE, EVIDENCE)
    }

    struct ContinuationFixture {
        artifact: Arc<SemanticArtifact>,
        invoke: ProgramPointId,
        continuation: ProgramPointId,
        normal_exit: ProgramPointId,
    }

    fn fixture_point(id: u32, events: Vec<SemanticEvent>) -> ProgramPoint {
        ProgramPoint {
            id: ProgramPointId::new(id),
            block: BlockId::new(0),
            events: events.into_boxed_slice(),
            source: SOURCE,
            evidence: EVIDENCE,
        }
    }

    fn fixture_allocation(id: u32, point: ProgramPointId, result: ValueId) -> AllocationSite {
        AllocationSite {
            id: AllocationId::new(id),
            point,
            result,
            kind: AllocationKind::Object,
            source: SOURCE,
            evidence: EVIDENCE,
        }
    }

    fn fixture_edge(
        source_point: ProgramPointId,
        target_point: ProgramPointId,
        kind: ControlEdgeKind,
    ) -> ControlEdge {
        ControlEdge {
            source_point,
            target_point,
            kind,
            source: SOURCE,
            evidence: EVIDENCE,
        }
    }

    /// A call whose result is allocated again on its normal continuation,
    /// alongside an unrelated allocation there that the normal exit reads.
    ///
    /// ```text
    /// entry -> invoke -normal-> continuation -normal-> normal exit
    ///             \
    ///              -exceptional-> exceptional exit
    /// ```
    fn continuation_fixture(
        uses_constructed: bool,
        allocation_before_continuation: bool,
    ) -> ContinuationFixture {
        let mount = WorkspaceMountId::hash_bytes(b"continuation-liveness");
        let path = WorkspaceRelativePath::try_from_path(std::path::Path::new("Continuation.java"))
            .expect("fixture path");
        let language =
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Java);
        let key = SemanticArtifactKey::new(
            mount,
            path.clone(),
            language,
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"continuation-liveness"),
            },
            AdapterSemanticsVersion::new(
                "continuation-liveness",
                StableDigest::sha256(b"continuation-liveness"),
            )
            .expect("fixture adapter name"),
            SemanticIrVersion::current(),
            ConfigurationFingerprint::hash_bytes(b"continuation-liveness"),
            DependencyFingerprint::hash_bytes(b"continuation-liveness"),
        );
        let declaration = DeclarationLocator::new(vec![
            DeclarationSegment::named(
                DeclarationSegmentKind::File,
                "Continuation.java",
                anchor(0),
                0,
            )
            .expect("fixture file segment"),
            DeclarationSegment::named(DeclarationSegmentKind::Function, "run", anchor(1), 0)
                .expect("fixture function segment"),
        ])
        .expect("fixture declaration");
        let locator = SemanticLocator::new(
            mount,
            path,
            language,
            declaration,
            SemanticRole::Procedure,
            anchor(1),
        );
        let mut parts = ProcedureSemanticsParts::new(
            ProcedureId::new(0),
            locator.clone(),
            ProcedureKind::Function,
            SOURCE,
            EVIDENCE,
            ProcedureSemanticsParts::may_replace_properties(),
        );
        parts.source_mappings.push(SourceMapping {
            id: SOURCE,
            locator,
            kind: SourceMappingKind::Exact,
            ast_identity: None,
        });
        parts.evidence_rows.push(Evidence {
            id: EVIDENCE,
            proof: ProofStatus::Proven,
            completeness: EvidenceCompleteness::Complete,
            sources: vec![SOURCE].into_boxed_slice(),
        });
        let callable = ValueId::new(0);
        let constructed = ValueId::new(1);
        let ordinary = ValueId::new(2);
        parts.values.extend([
            semantic_value(0, SemanticValueKind::Callable),
            semantic_value(1, SemanticValueKind::Temporary),
            semantic_value(2, SemanticValueKind::Temporary),
        ]);
        let call_site = CallSiteId::new(0);
        let entry = ProgramPointId::new(0);
        let invoke = ProgramPointId::new(1);
        let continuation = ProgramPointId::new(2);
        let normal_exit = ProgramPointId::new(3);
        let exceptional_exit = ProgramPointId::new(4);
        parts.call_sites.push(SemanticCallSite {
            id: call_site,
            point: invoke,
            invocation_mode: CallInvocationMode::Ordinary,
            execution_timing: ExecutionTiming::SameEvaluation,
            callee: callable,
            receiver: None,
            member_selection: None,
            arguments: Box::new([]),
            normal_results: Box::new([]),
            result: Some(constructed),
            thrown: None,
            declared_targets: CallableTargetResolution::Proven(CallableTarget::Local(
                ProcedureId::new(0),
            )),
            target_evidence: EVIDENCE,
            normal_continuation: ControlContinuation::Target(continuation),
            exceptional_continuation: ControlContinuation::Target(exceptional_exit),
            source: SOURCE,
            evidence: EVIDENCE,
        });
        parts.allocations.extend([
            fixture_allocation(0, continuation, constructed),
            fixture_allocation(1, continuation, ordinary),
        ]);
        let continuation_event = event(SemanticEffect::CallContinuation {
            call_site,
            kind: CallContinuationKind::Normal,
        });
        let allocation_events = [
            event(SemanticEffect::Allocation {
                allocation: AllocationId::new(0),
            }),
            event(SemanticEffect::Allocation {
                allocation: AllocationId::new(1),
            }),
        ];
        let continuation_events = if allocation_before_continuation {
            vec![
                allocation_events[0].clone(),
                allocation_events[1].clone(),
                continuation_event,
            ]
        } else {
            vec![
                continuation_event,
                allocation_events[0].clone(),
                allocation_events[1].clone(),
            ]
        };
        let mut normal_exit_events = vec![event(SemanticEffect::ValueUse {
            kind: ValueUseKind::Dereference,
            value: ordinary,
        })];
        if uses_constructed {
            normal_exit_events.push(event(SemanticEffect::ValueUse {
                kind: ValueUseKind::Dereference,
                value: constructed,
            }));
        }
        normal_exit_events.push(event(SemanticEffect::NormalExit));
        parts.points.extend([
            fixture_point(0, vec![event(SemanticEffect::Entry)]),
            fixture_point(1, vec![event(SemanticEffect::Invoke { call_site })]),
            fixture_point(2, continuation_events),
            fixture_point(3, normal_exit_events),
            fixture_point(
                4,
                vec![
                    event(SemanticEffect::CallContinuation {
                        call_site,
                        kind: CallContinuationKind::Exceptional,
                    }),
                    event(SemanticEffect::ExceptionalExit),
                ],
            ),
        ]);
        parts.control_edges.extend([
            fixture_edge(entry, invoke, ControlEdgeKind::Normal),
            fixture_edge(invoke, continuation, ControlEdgeKind::Normal),
            fixture_edge(invoke, exceptional_exit, ControlEdgeKind::Exceptional),
            fixture_edge(continuation, normal_exit, ControlEdgeKind::Normal),
        ]);
        parts.blocks.push(BasicBlock {
            id: BlockId::new(0),
            points: vec![entry, invoke, continuation, normal_exit, exceptional_exit]
                .into_boxed_slice(),
            source: SOURCE,
            evidence: EVIDENCE,
        });
        let capabilities = tree_sitter_adapter_capabilities().build();
        let artifact = Arc::new(
            SemanticArtifact::try_new(key, capabilities, vec![parts]).expect("fixture artifact"),
        );
        ContinuationFixture {
            artifact,
            invoke,
            continuation,
            normal_exit,
        }
    }

    fn live_value_sets(fixture: &ContinuationFixture) -> LiveValueSets {
        let semantics = fixture
            .artifact
            .procedure(ProcedureId::new(0))
            .expect("fixture procedure");
        let cancellation = CancellationToken::default();
        let mut budget = CfgAlgorithmBudget::default();
        let mut request = CfgAlgorithmRequest::new(&mut budget, &cancellation);
        let facts = value_liveness_facts(semantics, &mut request).expect("fixture liveness facts");
        live_values(semantics, &facts, &mut request).expect("fixture live value sets")
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16994: a constructor allocation on the normal continuation killed the call result's liveness"
    )]
    fn allocation_returned_by_the_normal_continuation_keeps_the_result_live() {
        // The continuation's events may be in either order; the exclusion is a
        // point fact, not an ordering accident.
        for allocation_before_continuation in [false, true] {
            let fixture = continuation_fixture(true, allocation_before_continuation);
            let live = live_value_sets(&fixture);
            assert!(
                live.live_in(fixture.continuation.index(), 1),
                "the constructed result is read downstream; allocation_before_continuation={allocation_before_continuation}"
            );
            assert!(
                !live.live_in(fixture.invoke.index(), 1),
                "the invocation defines the result, so it is not live before it"
            );
            assert!(
                !live.live_in(0, 1),
                "the fresh result is not live at procedure entry"
            );
            assert!(
                live.live_in(fixture.normal_exit.index(), 2),
                "the unrelated allocation result is read at the normal exit"
            );
            assert!(
                !live.live_in(fixture.continuation.index(), 2),
                "an allocation whose result is not this call's normal result still kills it"
            );
        }

        let unused = continuation_fixture(false, false);
        let live = live_value_sets(&unused);
        assert!(
            !live.live_in(unused.continuation.index(), 1),
            "an allocation result no continuation path reads is pruned"
        );
    }
}

#[cfg(test)]
mod repeated_reachability_tests {
    use super::*;

    #[test]
    fn repeated_reachability_respects_barriers_epoch_reuse_and_cancellation() {
        let graph = DenseUsizeGraph::new(4, [(0, 1), (1, 2), (2, 0), (0, 3)]);
        let token = CancellationToken::new();
        let mut budget = CfgAlgorithmBudget::default();
        let mut request = CfgAlgorithmRequest::new(&mut budget, &token);
        let mut scratch = ReachabilityScratch::default();
        assert!(
            !scratch
                .reaches_avoiding(&graph, 1, 3, |node| node == 0, &mut request)
                .unwrap()
        );
        assert!(
            scratch
                .reaches_avoiding(&graph, 1, 3, |_| false, &mut request)
                .unwrap()
        );
        assert!(
            !scratch
                .reaches_avoiding(&graph, 1, 3, |node| node == 3, &mut request)
                .unwrap()
        );
        scratch.epoch = u32::MAX;
        assert!(
            scratch
                .reaches_avoiding(&graph, 1, 3, |_| false, &mut request)
                .unwrap()
        );
        token.cancel();
        assert!(matches!(
            scratch.reaches_avoiding(&graph, 1, 3, |_| false, &mut request),
            Err(CfgAlgorithmError::Cancelled { .. })
        ));
    }

    /// One value per node, read only there: every earlier node keeps growing
    /// until all later ones are settled, so the visiting order decides whether
    /// the work is linear or quadratic.
    fn chain_reads(step: usize) -> (DenseUsizeGraph, GenKillFacts, impl Fn(usize) -> usize) {
        let node = move |position: usize| position * step % CHAIN;
        let graph = DenseUsizeGraph::new(
            CHAIN,
            (1..CHAIN).map(|position| (node(position - 1), node(position))),
        );
        let mut facts = GenKillFacts::new(CHAIN, CHAIN);
        for position in 0..CHAIN {
            facts.record_generated(node(position), position);
        }
        (graph, facts, node)
    }

    const CHAIN: usize = 64;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3163: visiting nodes by number took quadratic visits and disabled pruning of large procedures"
    )]
    fn successors_first_liveness_is_linear_whatever_the_numbering() {
        for step in [1, CHAIN - 1, 33] {
            let (graph, facts, node) = chain_reads(step);
            let cancellation = CancellationToken::default();
            let mut budget = CfgAlgorithmBudget::uniform(4 * CHAIN);
            let live = live_values_successors_first(
                &graph,
                &facts,
                &mut CfgAlgorithmRequest::new(&mut budget, &cancellation),
            )
            .expect("a chain needs a constant number of visits per node");
            for position in 0..CHAIN {
                for read in 0..CHAIN {
                    assert_eq!(live.live_in(node(position), read), position <= read);
                }
            }
        }
    }

    /// Clients that pass a graph numbered along its edges pay no ordering pass.
    #[test]
    fn liveness_visits_a_forward_numbered_chain_once() {
        let (graph, facts, _) = chain_reads(1);
        let cancellation = CancellationToken::default();
        let mut budget = CfgAlgorithmBudget::uniform(usize::MAX);
        let live = live_values(
            &graph,
            &facts,
            &mut CfgAlgorithmRequest::new(&mut budget, &cancellation),
        )
        .expect("the budget is unlimited");
        assert_eq!(live.work().node_visits, CHAIN);
    }
}
