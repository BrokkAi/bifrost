//! Backward snapshot contract values: demands, the root-scoped incoming call
//! index, errors, and the retained solve result. The problem trait and the
//! solvers stay in `brokk-bifrost-flow`.

use brokk_bifrost_core::hash::HashMap;

use super::FactId;
use super::budget::{SolverTermination, SolverWork};
use super::input::{DataflowError, IcfgInputStatus};
use super::result::{DataflowCoverage, DataflowResult, ReachedFact};
use brokk_bifrost_analysis::analyzer::semantic::{
    IcfgEdgeId, IcfgEdgeKind, IcfgSnapshot, ProcedureHandle, ProgramPointHandle,
    SemanticProviderError, SemanticWork,
};

/// One semantic point and fact demanded by a backward query.
///
/// A point may occur in more than one bounded call context. The solver seeds
/// every matching context, because a point handle alone intentionally carries
/// no call-stack identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BackwardSnapshotDemand<Fact> {
    point: ProgramPointHandle,
    fact: Fact,
}

impl<Fact> BackwardSnapshotDemand<Fact> {
    pub const fn new(point: ProgramPointHandle, fact: Fact) -> Self {
        Self { point, fact }
    }

    pub const fn point(&self) -> &ProgramPointHandle {
        &self.point
    }

    pub const fn fact(&self) -> &Fact {
        &self.fact
    }
}

/// Root-scoped incoming call index.
///
/// The only source of edges in this index is the provider's snapshot for one
/// solve root. It therefore cannot accidentally admit a caller from another
/// root closure. Edges retain their original IDs and orientation for clients
/// that need to inspect the call/return pairing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackwardCallIndex {
    by_callee: HashMap<ProcedureHandle, Box<[IcfgEdgeId]>>,
}

impl BackwardCallIndex {
    fn from_snapshot(snapshot: &IcfgSnapshot) -> Self {
        let mut by_callee: HashMap<ProcedureHandle, Vec<IcfgEdgeId>> = HashMap::default();
        for (index, edge) in snapshot.edges().iter().enumerate() {
            if !matches!(edge.kind, IcfgEdgeKind::Call) {
                continue;
            }
            let Some(callee) = snapshot
                .node(edge.target)
                .map(|node| node.point().procedure())
            else {
                continue;
            };
            let edge_id = IcfgEdgeId::new(
                u32::try_from(index).expect("validated snapshot edge IDs fit in u32"),
            );
            by_callee.entry(callee.clone()).or_default().push(edge_id);
        }
        let by_callee = by_callee
            .into_iter()
            .map(|(callee, mut edges)| {
                edges.sort_unstable();
                edges.dedup();
                (callee, edges.into_boxed_slice())
            })
            .collect();
        Self { by_callee }
    }

    /// Call edges in this root's bounded closure whose target is in `callee`.
    pub fn incoming_call_edges(&self, callee: &ProcedureHandle) -> &[IcfgEdgeId] {
        self.by_callee.get(callee).map_or(&[], Box::as_ref)
    }

    pub fn call_count(&self) -> usize {
        self.by_callee.values().map(|edges| edges.len()).sum()
    }
}

/// Typed errors for malformed backward snapshot inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackwardSnapshotDataflowError {
    MissingIcfgSnapshot { status: IcfgInputStatus },
    InvalidDemandPoint { point: ProgramPointHandle },
    Dataflow(DataflowError),
    SemanticProvider(SemanticProviderError),
}

impl std::fmt::Display for BackwardSnapshotDataflowError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingIcfgSnapshot { status } => {
                write!(
                    formatter,
                    "backward solve has no ICFG snapshot ({status:?})"
                )
            }
            Self::InvalidDemandPoint { point } => {
                write!(
                    formatter,
                    "backward demand point is outside the root snapshot: {point:?}"
                )
            }
            Self::Dataflow(error) => error.fmt(formatter),
            Self::SemanticProvider(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for BackwardSnapshotDataflowError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Dataflow(error) => Some(error),
            Self::SemanticProvider(error) => Some(error),
            Self::MissingIcfgSnapshot { .. } | Self::InvalidDemandPoint { .. } => None,
        }
    }
}

impl From<DataflowError> for BackwardSnapshotDataflowError {
    fn from(error: DataflowError) -> Self {
        Self::Dataflow(error)
    }
}

impl From<SemanticProviderError> for BackwardSnapshotDataflowError {
    fn from(error: SemanticProviderError) -> Self {
        Self::SemanticProvider(error)
    }
}

/// Result of one non-reusable backward interprocedural solve.
#[derive(Debug, Clone)]
pub struct BackwardSnapshotDataflowResult<Fact> {
    snapshot: IcfgSnapshot,
    reverse_calls: BackwardCallIndex,
    result: DataflowResult<Fact>,
    semantic_work: SemanticWork,
}

impl<Fact> BackwardSnapshotDataflowResult<Fact> {
    /// Derives the incoming call index from `snapshot`, so the index cannot
    /// disagree with the retained graph.
    #[doc(hidden)]
    pub fn new(
        snapshot: IcfgSnapshot,
        result: DataflowResult<Fact>,
        semantic_work: SemanticWork,
    ) -> Self {
        assert!(
            result.reached().iter().all(|reached| {
                snapshot.node(reached.node()).is_some() && result.fact(reached.fact()).is_some()
            }),
            "backward dataflow reached entries must reference nodes in snapshot and facts in result"
        );
        assert!(
            result
                .coverage()
                .unproven_edges()
                .iter()
                .chain(result.coverage().partial_edges())
                .all(|edge| snapshot.edge(*edge).is_some()),
            "backward dataflow coverage edges must belong to snapshot"
        );
        assert!(
            result
                .coverage()
                .boundaries()
                .iter()
                .all(|boundary| snapshot.node(boundary.at).is_some()),
            "backward dataflow coverage boundaries must reference nodes in snapshot"
        );
        let reverse_calls = BackwardCallIndex::from_snapshot(&snapshot);
        Self {
            snapshot,
            reverse_calls,
            result,
            semantic_work,
        }
    }

    pub const fn snapshot(&self) -> &IcfgSnapshot {
        &self.snapshot
    }

    pub const fn reverse_call_index(&self) -> &BackwardCallIndex {
        &self.reverse_calls
    }

    pub fn facts(&self) -> &[Fact] {
        self.result.facts()
    }

    pub fn fact(&self, id: FactId) -> Option<&Fact> {
        self.result.fact(id)
    }

    pub fn reached(&self) -> &[ReachedFact] {
        self.result.reached()
    }

    pub const fn coverage(&self) -> &DataflowCoverage {
        self.result.coverage()
    }

    pub const fn termination(&self) -> SolverTermination {
        self.result.termination()
    }

    pub const fn work(&self) -> SolverWork {
        self.result.work()
    }

    pub const fn semantic_work(&self) -> SemanticWork {
        self.semantic_work
    }

    pub fn is_complete(&self) -> bool {
        self.result.is_complete()
    }

    pub fn reached_at(&self, point: &ProgramPointHandle) -> impl Iterator<Item = &ReachedFact> {
        self.result.reached().iter().filter(move |reached| {
            self.snapshot
                .node(reached.node())
                .is_some_and(|node| node.point() == point)
        })
    }
}
