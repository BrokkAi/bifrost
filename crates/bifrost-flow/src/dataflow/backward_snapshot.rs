//! Root-scoped backward interprocedural snapshot tabulation.
//!
//! The reusable forward-summary backend is deliberately not reused here. A backward
//! query starts with demanded observations, so its entry relation and call
//! index have different invariants. This first implementation materializes a
//! bounded root snapshot through the provider, builds an incoming-call index
//! from that forward discovery, and runs the explicit predecessor relation
//! over the resulting context-expanded graph. The snapshot is query-local and
//! never enters the reusable-summary repository.

use crate::analyzer::semantic::{
    CancellationToken, IcfgNodeId, IcfgProvider, IcfgSnapshot, IcfgSnapshotLimits, ProcedureHandle,
    ProgramPointHandle, SemanticBudget, SemanticOutcome, SemanticRequest, SemanticWork,
};

use super::{
    BackwardDistributiveDataflowProblem, DataflowOutput, DataflowRequest, DataflowResult,
    DataflowSeed, IcfgInputStatus, IcfgSolveInput, SolverBudgetExceeded, SolverTermination,
    SolverWork, solve_backward_on_snapshot,
};
use crate::hash::HashSet;

/// A predecessor problem with semantic point demands rather than dense
/// snapshot node IDs.
pub trait BackwardSnapshotProblem: BackwardDistributiveDataflowProblem {
    fn demands(&self, out: &mut dyn DataflowOutput<BackwardSnapshotDemand<Self::Fact>>);
}

pub use brokk_bifrost_flow_api::dataflow::backward_snapshot::{
    BackwardCallIndex, BackwardSnapshotDataflowError, BackwardSnapshotDataflowResult,
    BackwardSnapshotDemand,
};

struct DemandSeeds<'request, Fact> {
    snapshot: &'request IcfgSnapshot,
    values: HashSet<DataflowSeed<Fact>>,
    budget: &'request super::SolverBudget,
    cancellation: &'request CancellationToken,
    invalid_point: Option<ProgramPointHandle>,
    exceeded: Option<SolverBudgetExceeded>,
}

impl<'request, Fact> DemandSeeds<'request, Fact>
where
    Fact: Copy + Eq + std::hash::Hash,
{
    fn new(
        snapshot: &'request IcfgSnapshot,
        budget: &'request super::SolverBudget,
        cancellation: &'request CancellationToken,
    ) -> Self {
        Self {
            snapshot,
            values: HashSet::default(),
            budget,
            cancellation,
            invalid_point: None,
            exceeded: None,
        }
    }

    fn seed(&mut self, demand: BackwardSnapshotDemand<Fact>) -> bool {
        if self
            .snapshot
            .nodes()
            .iter()
            .all(|node| node.point() != demand.point())
        {
            self.invalid_point = Some(demand.point().clone());
            return true;
        }
        for (index, node) in self.snapshot.nodes().iter().enumerate() {
            if node.point() != demand.point() {
                continue;
            }
            let node = IcfgNodeId::new(
                u32::try_from(index).expect("validated snapshot node IDs fit in u32"),
            );
            let value = DataflowSeed::new(node, *demand.fact());
            if self.values.contains(&value) {
                continue;
            }
            let callback_rows = self.values.len().saturating_add(1);
            if let Err(exceeded) = self.budget.check(SolverWork {
                callback_rows,
                ..SolverWork::default()
            }) {
                self.exceeded = Some(exceeded);
                return false;
            }
            self.values.insert(value);
        }
        true
    }
}

impl<Fact> DataflowOutput<BackwardSnapshotDemand<Fact>> for DemandSeeds<'_, Fact>
where
    Fact: Copy + Eq + std::hash::Hash,
{
    fn should_continue(&self) -> bool {
        super::should_continue(
            self.cancellation,
            self.invalid_point.is_some(),
            self.exceeded.is_some(),
        )
    }

    fn emit(&mut self, demand: BackwardSnapshotDemand<Fact>) -> bool {
        if !self.should_continue() {
            return false;
        }
        self.seed(demand)
    }
}

struct SnapshotBackwardProblem<'problem, P: BackwardSnapshotProblem> {
    problem: &'problem P,
    seeds: Box<[DataflowSeed<P::Fact>]>,
}

impl<P> BackwardDistributiveDataflowProblem for SnapshotBackwardProblem<'_, P>
where
    P: BackwardSnapshotProblem,
{
    type Fact = P::Fact;

    fn zero_fact(&self) -> Self::Fact {
        self.problem.zero_fact()
    }

    fn resolved_call_to_return(&self) -> bool {
        self.problem.resolved_call_to_return()
    }

    fn snapshot_has_closed_calls(&self) -> bool {
        self.problem.snapshot_has_closed_calls()
    }

    fn snapshot_closed_call_eligible(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
        evidence: &crate::analyzer::semantic::IcfgClosedCallEvidence,
    ) -> bool {
        self.problem.snapshot_closed_call_eligible(call, evidence)
    }

    fn snapshot_closed_call_requires_evidence(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
    ) -> bool {
        self.problem.snapshot_closed_call_requires_evidence(call)
    }

    fn withholds_call_entry(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
        callee: &crate::analyzer::semantic::ProcedureHandle,
    ) -> bool {
        self.problem.withholds_call_entry(call, callee)
    }

    fn normal_predecessor_flow(
        &self,
        edge: super::DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.problem.normal_predecessor_flow(edge, output_fact, out);
    }

    fn call_predecessor_flow(
        &self,
        edge: super::DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.problem.call_predecessor_flow(edge, output_fact, out);
    }

    fn return_predecessor_flow(
        &self,
        edge: super::DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.problem.return_predecessor_flow(edge, output_fact, out);
    }

    fn call_to_return_predecessor_flow(
        &self,
        edge: super::DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.problem
            .call_to_return_predecessor_flow(edge, output_fact, out);
    }

    fn exceptional_predecessor_flow(
        &self,
        edge: super::DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.problem
            .exceptional_predecessor_flow(edge, output_fact, out);
    }
}

impl<P> super::BoundedSnapshotBackwardDataflowProblem for SnapshotBackwardProblem<'_, P>
where
    P: BackwardSnapshotProblem,
{
    fn backward_seeds(&self, out: &mut dyn DataflowOutput<DataflowSeed<Self::Fact>>) {
        for &seed in &self.seeds {
            if !out.emit(seed) {
                break;
            }
        }
    }
}

/// Solve one finite predecessor relation from semantic point demands.
///
/// The caller supplies an already materialized snapshot input and the semantic
/// work charged while producing it. This is the shared-snapshot entry point:
/// callers can estimate forward and backward work against the same immutable
/// graph, then run this demand adapter without asking the provider to rebuild
/// the graph or charging semantic work a second time.
pub fn solve_backward_demands_on_snapshot<P>(
    input: IcfgSolveInput<'_>,
    problem: &P,
    semantic_work: SemanticWork,
    request: &mut DataflowRequest<'_>,
) -> Result<BackwardSnapshotDataflowResult<P::Fact>, BackwardSnapshotDataflowError>
where
    P: BackwardSnapshotProblem,
{
    let snapshot = input.snapshot();
    let status = input.status();
    let mut demands = DemandSeeds::new(snapshot, request.budget, request.cancellation);
    problem.demands(&mut demands);
    if request.cancellation.is_cancelled() {
        let result = solve_backward_on_snapshot(
            input,
            &SnapshotBackwardProblem {
                problem,
                seeds: Box::new([]),
            },
            request,
        )?;
        return Ok(BackwardSnapshotDataflowResult::new(
            snapshot.clone(),
            result,
            semantic_work,
        ));
    }
    if let Some(point) = demands.invalid_point {
        return Err(BackwardSnapshotDataflowError::InvalidDemandPoint { point });
    }
    if let Some(exceeded) = demands.exceeded {
        let result = DataflowResult::from_parts(
            vec![problem.zero_fact()],
            Vec::new(),
            super::DataflowCoverage::from_parts(status, Vec::new(), Vec::new(), Vec::new()),
            SolverTermination::ExceededBudget(exceeded),
            SolverWork::default(),
        );
        return Ok(BackwardSnapshotDataflowResult::new(
            snapshot.clone(),
            result,
            semantic_work,
        ));
    }
    let seeds = demands
        .values
        .into_iter()
        .collect::<Vec<_>>()
        .into_boxed_slice();
    let problem = SnapshotBackwardProblem { problem, seeds };
    let result = solve_backward_on_snapshot(input, &problem, request)?;
    Ok(BackwardSnapshotDataflowResult::new(
        snapshot.clone(),
        result,
        semantic_work,
    ))
}

/// Solve one finite predecessor relation from semantic point demands.
///
/// The provider snapshot is the forward-discovered root closure. Its incoming
/// call index is retained in the result for demand-directed clients and makes
/// the root scope explicit. No reusable summary is consulted or published.
pub fn solve_backward_with_snapshot<P, Provider>(
    root: &ProcedureHandle,
    limits: IcfgSnapshotLimits,
    provider: &Provider,
    problem: &P,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<BackwardSnapshotDataflowResult<P::Fact>, BackwardSnapshotDataflowError>
where
    P: BackwardSnapshotProblem,
    Provider: IcfgProvider + ?Sized,
{
    let outcome = acquire_backward_snapshot(
        root,
        limits,
        provider,
        semantic_budget,
        request.cancellation,
    )?;
    let semantic_work = outcome.work();
    let input = IcfgSolveInput::try_from(&outcome).expect("the retained snapshot is available");
    solve_backward_demands_on_snapshot(input, problem, semantic_work, request)
}

pub(crate) fn acquire_backward_snapshot<Provider>(
    root: &ProcedureHandle,
    limits: IcfgSnapshotLimits,
    provider: &Provider,
    semantic_budget: &mut SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<SemanticOutcome<IcfgSnapshot>, BackwardSnapshotDataflowError>
where
    Provider: IcfgProvider + ?Sized,
{
    let mut semantic_request = SemanticRequest::new(semantic_budget, cancellation);
    let outcome = provider.snapshot(root, limits, &mut semantic_request)?;
    let status = IcfgInputStatus::from_outcome(&outcome);
    if outcome.available_value().is_none() {
        return Err(BackwardSnapshotDataflowError::MissingIcfgSnapshot { status });
    }
    Ok(outcome)
}
