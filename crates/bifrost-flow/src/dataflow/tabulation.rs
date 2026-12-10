//! Deterministic worklist tabulation over one bounded ICFG snapshot.

use std::collections::VecDeque;

use crate::analyzer::semantic::{
    EvidenceCompleteness, IcfgEdge, IcfgEdgeId, IcfgEdgeKind, IcfgNodeId, IcfgSnapshot, ProofStatus,
};
use crate::hash::{HashMap, HashSet};

use super::transfer::{
    TransferEvaluation, TransferScratch, evaluate_backward_transfer, evaluate_transfer,
};
use super::{
    BackwardDistributiveDataflowProblem, BoundedSnapshotBackwardDataflowProblem,
    BoundedSnapshotDataflowProblem, DataflowCoverage, DataflowEdge, DataflowError, DataflowOutput,
    DataflowRequest, DataflowResult, DataflowSeed, DistributiveDataflowProblem, FactId,
    IcfgSolveInput, PathQuality, PathQualityFrontier, ReachedFact, SolverBudget,
    SolverBudgetExceeded, SolverTermination, SolverWork,
};

const ZERO_FACT_ID: FactId = FactId::new(0);

/// Whether the kernel must withhold this edge from a problem that did not
/// declare `resolved_call_to_return`.
///
/// The bounded snapshot carries a caller-side continuation for every resolved
/// call (#2782), which is what lets a value the callee neither receives nor
/// returns survive the call. A problem that has not declared it can take that
/// edge would otherwise gain a path around the callee it never modelled, so it
/// keeps seeing a resolved call as call and matched-return edges only.
///
/// A continuation projected for a dispatch *boundary* is a different row: it
/// carries that boundary, and it reaches every problem exactly as before.
fn withheld_call_to_return(edge: &IcfgEdge, resolved_call_to_return: bool) -> bool {
    !resolved_call_to_return
        && edge.boundary.is_none()
        && matches!(
            edge.kind,
            IcfgEdgeKind::CallToNormalContinuation | IcfgEdgeKind::CallToExceptionalContinuation
        )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct ExplodedState {
    node: IcfgNodeId,
    fact: FactId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct QueuedState {
    state: ExplodedState,
    quality: PathQuality,
}

struct BoundedSeedOutputs<'graph, 'request, Fact> {
    snapshot: &'graph IcfgSnapshot,
    values: HashSet<DataflowSeed<Fact>>,
    budget: &'request SolverBudget,
    cancellation: &'request crate::analyzer::semantic::CancellationToken,
    invalid_node: Option<IcfgNodeId>,
    exceeded: Option<SolverBudgetExceeded>,
}

impl<'graph, 'request, Fact> BoundedSeedOutputs<'graph, 'request, Fact>
where
    Fact: Copy + Eq + std::hash::Hash,
{
    fn new(
        snapshot: &'graph IcfgSnapshot,
        budget: &'request SolverBudget,
        cancellation: &'request crate::analyzer::semantic::CancellationToken,
    ) -> Self {
        Self {
            snapshot,
            values: HashSet::default(),
            budget,
            cancellation,
            invalid_node: None,
            exceeded: None,
        }
    }

    const fn invalid_node(&self) -> Option<IcfgNodeId> {
        self.invalid_node
    }

    const fn exceeded(&self) -> Option<SolverBudgetExceeded> {
        self.exceeded
    }

    fn into_values(self) -> HashSet<DataflowSeed<Fact>> {
        self.values
    }
}

impl<Fact> DataflowOutput<DataflowSeed<Fact>> for BoundedSeedOutputs<'_, '_, Fact>
where
    Fact: Copy + Eq + std::hash::Hash,
{
    fn should_continue(&self) -> bool {
        super::should_continue(
            self.cancellation,
            self.invalid_node.is_some(),
            self.exceeded.is_some(),
        )
    }

    fn emit(&mut self, seed: DataflowSeed<Fact>) -> bool {
        if self.cancellation.is_cancelled() {
            return false;
        }
        if self.snapshot.node(seed.node).is_none() {
            self.invalid_node = Some(
                self.invalid_node
                    .map_or(seed.node, |current| current.min(seed.node)),
            );
            return true;
        }
        if self.invalid_node.is_some() {
            return true;
        }
        if self.exceeded.is_some() {
            return false;
        }
        if let Err(exceeded) =
            super::emit_bounded_callback_output(&mut self.values, seed, self.budget)
        {
            self.exceeded = Some(exceeded);
            return false;
        }
        true
    }
}

struct TabulationState<'graph, Fact> {
    snapshot: &'graph IcfgSnapshot,
    facts: Vec<Fact>,
    fact_ids: HashMap<Fact, FactId>,
    reached: HashMap<ExplodedState, PathQualityFrontier>,
    worklist: VecDeque<QueuedState>,
    unproven_edges: HashSet<IcfgEdgeId>,
    partial_edges: HashSet<IcfgEdgeId>,
    transfer_scratch: TransferScratch<Fact>,
    closed_call_nodes:
        HashMap<IcfgNodeId, &'graph crate::analyzer::semantic::IcfgClosedCallEvidence>,
    missing_closed_call_evidence: bool,
    has_closed_call_candidates: bool,
    checked_closed_nodes: HashSet<IcfgNodeId>,
}

impl<'graph, Fact> TabulationState<'graph, Fact>
where
    Fact: Copy + Eq + std::hash::Hash + Ord,
{
    fn new(snapshot: &'graph IcfgSnapshot) -> Self {
        Self {
            snapshot,
            facts: Vec::new(),
            fact_ids: HashMap::default(),
            reached: HashMap::default(),
            worklist: VecDeque::new(),
            unproven_edges: HashSet::default(),
            partial_edges: HashSet::default(),
            transfer_scratch: TransferScratch::new(),
            closed_call_nodes: HashMap::default(),
            missing_closed_call_evidence: false,
            has_closed_call_candidates: false,
            checked_closed_nodes: HashSet::default(),
        }
    }

    /// Prepare only rows captured during this exact graph's materialization.
    /// Empty evidence takes no graph scan or retained allocation.
    fn prepare_closed_calls(
        &mut self,
        input_status: super::IcfgInputStatus,
        request: &mut DataflowRequest<'_>,
        mut eligible: impl FnMut(
            &crate::analyzer::semantic::CallSiteHandle,
            &crate::analyzer::semantic::IcfgClosedCallEvidence,
        ) -> bool,
    ) -> Option<SolverTermination> {
        if matches!(
            input_status,
            super::IcfgInputStatus::Cancelled
                | super::IcfgInputStatus::ExceededBudget { .. }
                | super::IcfgInputStatus::Unsupported { .. }
        ) {
            return None;
        }
        if !self.has_closed_call_candidates || self.snapshot.closed_call_evidence().is_empty() {
            return None;
        }
        let mut limited = HashSet::default();
        for boundary in self.snapshot.boundaries() {
            if let Some(termination) = request.reserve(SolverWork {
                callback_rows: 1,
                ..SolverWork::default()
            }) {
                return Some(termination);
            }
            if matches!(
                boundary.kind,
                crate::analyzer::semantic::IcfgBoundaryKind::Limit(_)
            ) {
                limited.insert(boundary.at);
            }
        }
        for evidence in self.snapshot.closed_call_evidence() {
            if request.cancellation.is_cancelled() {
                return Some(SolverTermination::Cancelled);
            }
            let Some(node) = self.snapshot.node(evidence.node) else {
                continue;
            };
            let Some(site) = node
                .point()
                .procedure()
                .semantics()
                .call_site(evidence.call)
            else {
                continue;
            };
            if site.point != node.point().id() {
                continue;
            }
            let Some(call) = node.point().procedure().call_site_handle(site.id) else {
                continue;
            };
            if let Some(termination) = request.reserve(SolverWork {
                callback_rows: 1,
                ..SolverWork::default()
            }) {
                return Some(termination);
            }
            if !eligible(&call, evidence) {
                continue;
            }
            let mut normal = false;
            let mut exceptional = false;
            let mut compatible = true;
            for (_, edge) in self.snapshot.successor_edges(evidence.node) {
                if let Some(termination) = request.reserve(SolverWork {
                    callback_rows: 1,
                    ..SolverWork::default()
                }) {
                    return Some(termination);
                }
                if edge.origin.as_ref() != Some(&call) {
                    if edge.boundary.is_some() {
                        compatible = false;
                    }
                    continue;
                }
                match edge.kind {
                    IcfgEdgeKind::Call => compatible = false,
                    IcfgEdgeKind::CallToNormalContinuation
                    | IcfgEdgeKind::CallToExceptionalContinuation => {
                        if edge.proof != evidence.proof
                            || edge.completeness != evidence.completeness
                            || !self.matches_closed_call_continuation(evidence, edge)
                        {
                            compatible = false;
                            continue;
                        }
                        match edge.kind {
                            IcfgEdgeKind::CallToNormalContinuation => normal = true,
                            IcfgEdgeKind::CallToExceptionalContinuation => exceptional = true,
                            _ => unreachable!(),
                        }
                    }
                    _ => {}
                }
            }
            if limited.contains(&evidence.node) {
                compatible = false;
            }
            if compatible
                && normal
                && (site.exceptional_continuation.target().is_none() || exceptional)
            {
                self.closed_call_nodes.insert(evidence.node, evidence);
            }
        }
        None
    }

    fn observe_closed_call_node(
        &mut self,
        node: IcfgNodeId,
        request: &mut DataflowRequest<'_>,
        mut requires: impl FnMut(&crate::analyzer::semantic::CallSiteHandle) -> bool,
    ) -> Option<SolverTermination> {
        if !self.has_closed_call_candidates || self.checked_closed_nodes.contains(&node) {
            return None;
        }
        if let Some(termination) = request.reserve(SolverWork {
            callback_rows: 1,
            ..SolverWork::default()
        }) {
            return Some(termination);
        }
        self.checked_closed_nodes.insert(node);
        let point = self
            .snapshot
            .node(node)
            .expect("validated reached node")
            .point();
        let semantic = point
            .procedure()
            .semantics()
            .point(point.id())
            .expect("validated point");
        for event in &semantic.events {
            if let Some(termination) = request.reserve(SolverWork {
                callback_rows: 1,
                ..SolverWork::default()
            }) {
                return Some(termination);
            }
            if let crate::analyzer::semantic::SemanticEffect::Invoke { call_site } = event.effect
                && let Some(call) = point.procedure().call_site_handle(call_site)
                && requires(&call)
                && !self.closed_call_nodes.contains_key(&node)
            {
                self.missing_closed_call_evidence = true;
            }
        }
        None
    }

    fn initialize<P>(
        &mut self,
        problem: &P,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<SolverTermination>, DataflowError>
    where
        P: BoundedSnapshotDataflowProblem<Fact = Fact>,
    {
        self.initialize_with_seeds(
            request,
            || problem.zero_fact(),
            |seeds| problem.seeds(seeds),
        )
    }

    fn initialize_backward<P>(
        &mut self,
        problem: &P,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<SolverTermination>, DataflowError>
    where
        P: BoundedSnapshotBackwardDataflowProblem<Fact = Fact>,
    {
        self.initialize_with_seeds(
            request,
            || problem.zero_fact(),
            |seeds| problem.backward_seeds(seeds),
        )
    }

    fn initialize_with_seeds(
        &mut self,
        request: &mut DataflowRequest<'_>,
        zero_fact: impl FnOnce() -> Fact,
        emit_seeds: impl FnOnce(&mut dyn DataflowOutput<DataflowSeed<Fact>>),
    ) -> Result<Option<SolverTermination>, DataflowError> {
        if request.cancellation.is_cancelled() {
            return Ok(Some(SolverTermination::Cancelled));
        }

        let zero_fact = zero_fact();
        let (invalid_node, sink_exceeded, emitted_seeds) = {
            let mut seed_outputs =
                BoundedSeedOutputs::new(self.snapshot, request.budget, request.cancellation);
            emit_seeds(&mut seed_outputs);
            let invalid_node = seed_outputs.invalid_node();
            let exceeded = seed_outputs.exceeded();
            (invalid_node, exceeded, seed_outputs.into_values())
        };

        if request.cancellation.is_cancelled() {
            return Ok(Some(SolverTermination::Cancelled));
        }
        self.initialize_seed_values(
            zero_fact,
            invalid_node,
            sink_exceeded,
            emitted_seeds,
            request,
        )
    }

    fn initialize_seed_values(
        &mut self,
        zero_fact: Fact,
        invalid_node: Option<IcfgNodeId>,
        sink_exceeded: Option<SolverBudgetExceeded>,
        emitted_seeds: HashSet<DataflowSeed<Fact>>,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<SolverTermination>, DataflowError> {
        if let Some(node) = invalid_node {
            return Err(DataflowError::InvalidSeedNode {
                node,
                node_count: self.snapshot.node_count(),
            });
        }
        if let Some(exceeded) = sink_exceeded {
            return Ok(Some(SolverTermination::ExceededBudget(exceeded)));
        }
        let mut seeds = emitted_seeds.into_iter().collect::<Vec<_>>();
        seeds.sort_unstable();
        let seed_rows = seeds.len();

        let mut staged_facts = vec![zero_fact];
        let mut staged_fact_ids = HashMap::default();
        staged_fact_ids.insert(zero_fact, ZERO_FACT_ID);
        let mut staged_states = Vec::with_capacity(seeds.len());

        for seed in seeds {
            let fact = match staged_fact_ids.get(&seed.fact).copied() {
                Some(fact) => fact,
                None => {
                    let index = staged_facts.len();
                    let fact = FactId::try_from_index(index)
                        .map_err(|_| DataflowError::FactIdOverflow { index })?;
                    staged_facts.push(seed.fact);
                    staged_fact_ids.insert(seed.fact, fact);
                    fact
                }
            };
            staged_states.push(ExplodedState {
                node: seed.node,
                fact,
            });
            staged_states.push(ExplodedState {
                node: seed.node,
                fact: ZERO_FACT_ID,
            });
        }
        staged_states.sort_unstable();
        staged_states.dedup();

        let charge = SolverWork {
            interned_facts: staged_facts.len(),
            reached_states: staged_states.len(),
            callback_rows: seed_rows,
            ..SolverWork::default()
        };
        if let Some(termination) = request.reserve(charge) {
            return Ok(Some(termination));
        }

        self.facts = staged_facts;
        self.fact_ids = staged_fact_ids;
        for state in staged_states {
            let quality = PathQuality::PROVEN_COMPLETE;
            let replaced = self
                .reached
                .insert(state, PathQualityFrontier::singleton(quality));
            debug_assert!(replaced.is_none(), "canonical seeds are unique");
            self.worklist.push_back(QueuedState { state, quality });
        }
        Ok(None)
    }

    fn propagate<P>(
        &mut self,
        problem: &P,
        request: &mut DataflowRequest<'_>,
    ) -> Result<SolverTermination, DataflowError>
    where
        P: DistributiveDataflowProblem<Fact = Fact>,
    {
        while let Some(queued) = self.worklist.pop_front() {
            if request.cancellation.is_cancelled() {
                return Ok(SolverTermination::Cancelled);
            }

            let path_qualities = *self
                .reached
                .get(&queued.state)
                .expect("queued states remain in the reached table");
            if !path_qualities.contains(queued.quality) {
                continue;
            }
            let fact = self.facts[queued.state.fact.index()];
            if self.has_closed_call_candidates
                && let Some(termination) =
                    self.observe_closed_call_node(queued.state.node, request, |call| {
                        problem.snapshot_closed_call_requires_evidence(call)
                    })
            {
                return Ok(termination);
            }

            for (edge_id, edge) in self.snapshot.successor_edges(queued.state.node) {
                if withheld_call_to_return(edge, problem.resolved_call_to_return()) {
                    continue;
                }
                self.observe_edge(edge_id, edge);
                if request.cancellation.is_cancelled() {
                    return Ok(SolverTermination::Cancelled);
                }

                let closed_call_eligible = self.closed_call_edge_eligible(edge);
                let descriptor = DataflowEdge::from_snapshot(self.snapshot, edge_id)
                    .expect("validated ICFG edge remains in its immutable snapshot")
                    .with_closed_call_eligible(closed_call_eligible);
                let canonical_outputs = match evaluate_transfer(
                    problem,
                    descriptor,
                    fact,
                    self.facts[ZERO_FACT_ID.index()],
                    queued.state.fact == ZERO_FACT_ID,
                    &mut self.transfer_scratch,
                    request,
                ) {
                    TransferEvaluation::Outputs(outputs) => outputs,
                    TransferEvaluation::Terminated(termination) => return Ok(termination),
                };
                // Only the certified call boundary is discharged; conjoining
                // preserves any weaker evidence already on the incoming path.
                let output_quality = if closed_call_eligible {
                    queued
                        .quality
                        .conjoin(super::edge_transfer_quality(&descriptor))
                } else {
                    queued.quality.through_edge(edge)
                };
                if let Some(termination) =
                    self.publish_outputs(edge.target, output_quality, &canonical_outputs, request)?
                {
                    return Ok(termination);
                }
            }
        }
        Ok(SolverTermination::FixedPoint)
    }

    fn propagate_backward<P>(
        &mut self,
        problem: &P,
        request: &mut DataflowRequest<'_>,
    ) -> Result<SolverTermination, DataflowError>
    where
        P: BackwardDistributiveDataflowProblem<Fact = Fact>,
    {
        while let Some(queued) = self.worklist.pop_front() {
            if request.cancellation.is_cancelled() {
                return Ok(SolverTermination::Cancelled);
            }

            let path_qualities = *self
                .reached
                .get(&queued.state)
                .expect("queued states remain in the reached table");
            if !path_qualities.contains(queued.quality) {
                continue;
            }
            let output_fact = self.facts[queued.state.fact.index()];
            if self.has_closed_call_candidates
                && let Some(termination) =
                    self.observe_closed_call_node(queued.state.node, request, |call| {
                        problem.snapshot_closed_call_requires_evidence(call)
                    })
            {
                return Ok(termination);
            }

            for (edge_id, edge) in self.snapshot.predecessor_edges(queued.state.node) {
                if withheld_call_to_return(edge, problem.resolved_call_to_return()) {
                    continue;
                }
                self.observe_edge(edge_id, edge);
                if request.cancellation.is_cancelled() {
                    return Ok(SolverTermination::Cancelled);
                }

                // `edge` is still the original source-to-target descriptor;
                // only the adjacency traversal is reversed.
                let closed_call_eligible = self.closed_call_edge_eligible(edge);
                let descriptor = DataflowEdge::from_snapshot(self.snapshot, edge_id)
                    .expect("validated ICFG edge remains in its immutable snapshot")
                    .with_closed_call_eligible(closed_call_eligible);
                let canonical_outputs = match evaluate_backward_transfer(
                    problem,
                    descriptor,
                    output_fact,
                    self.facts[ZERO_FACT_ID.index()],
                    queued.state.fact == ZERO_FACT_ID,
                    &mut self.transfer_scratch,
                    request,
                ) {
                    TransferEvaluation::Outputs(outputs) => outputs,
                    TransferEvaluation::Terminated(termination) => return Ok(termination),
                };
                // Only the certified call boundary is discharged; conjoining
                // preserves any weaker evidence already on the incoming path.
                let output_quality = if closed_call_eligible {
                    queued
                        .quality
                        .conjoin(super::edge_transfer_quality(&descriptor))
                } else {
                    queued.quality.through_edge(edge)
                };
                if let Some(termination) =
                    self.publish_outputs(edge.source, output_quality, &canonical_outputs, request)?
                {
                    return Ok(termination);
                }
            }
        }
        Ok(SolverTermination::FixedPoint)
    }

    // Admission and transfer must agree on the actual continuation of this
    // occurrence; local point IDs alone are not context-qualified identities.
    fn matches_closed_call_continuation(
        &self,
        evidence: &crate::analyzer::semantic::IcfgClosedCallEvidence,
        edge: &IcfgEdge,
    ) -> bool {
        let Some(call) = edge.origin.as_ref() else {
            return false;
        };
        let (Some(source), Some(target)) = (
            self.snapshot.node(edge.source),
            self.snapshot.node(edge.target),
        ) else {
            return false;
        };
        if edge.source != evidence.node
            || call.id() != evidence.call
            || call.procedure() != source.point().procedure()
            || target.point().procedure() != call.procedure()
            || source.call_context() != target.call_context()
            || source.argument_callable() != target.argument_callable()
            || edge.boundary.as_ref() != Some(&evidence.boundary)
        {
            return false;
        }
        let Some(site) = call.procedure().semantics().call_site(call.id()) else {
            return false;
        };
        if site.point != source.point().id() {
            return false;
        }
        let continuation = match edge.kind {
            IcfgEdgeKind::CallToNormalContinuation => site.normal_continuation,
            IcfgEdgeKind::CallToExceptionalContinuation => site.exceptional_continuation,
            _ => return false,
        };
        continuation.target() == Some(target.point().id())
    }

    fn closed_call_edge_eligible(&self, edge: &IcfgEdge) -> bool {
        !self.closed_call_nodes.is_empty()
            && self
                .closed_call_nodes
                .get(&edge.source)
                .is_some_and(|evidence| self.matches_closed_call_continuation(evidence, edge))
    }

    fn observe_edge(&mut self, edge_id: IcfgEdgeId, edge: &crate::analyzer::semantic::IcfgEdge) {
        if !matches!(&edge.proof, ProofStatus::Proven) {
            self.unproven_edges.insert(edge_id);
        }
        if !matches!(&edge.completeness, EvidenceCompleteness::Complete) {
            self.partial_edges.insert(edge_id);
        }
    }

    fn publish_outputs(
        &mut self,
        target: IcfgNodeId,
        quality: PathQuality,
        outputs: &[Fact],
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<SolverTermination>, DataflowError> {
        let propagated_outputs = outputs.len();
        let mut staged_facts = Vec::new();
        let mut staged_states = Vec::with_capacity(propagated_outputs);
        let mut new_reached_states = 0;

        for &output in outputs {
            let fact = match self.fact_ids.get(&output).copied() {
                Some(fact) => fact,
                None => {
                    let index = self.facts.len() + staged_facts.len();
                    let fact = FactId::try_from_index(index)
                        .map_err(|_| DataflowError::FactIdOverflow { index })?;
                    staged_facts.push((output, fact));
                    fact
                }
            };
            let state = ExplodedState { node: target, fact };
            let existing = self.reached.get(&state).copied();
            let mut prospective = existing.unwrap_or_default();
            if prospective.insert(quality) {
                if existing.is_none() {
                    new_reached_states += 1;
                }
                staged_states.push((state, prospective));
            }
        }

        let charge = SolverWork {
            interned_facts: staged_facts.len(),
            reached_states: new_reached_states,
            callback_rows: propagated_outputs,
            propagated_outputs,
            ..SolverWork::default()
        };
        if let Some(termination) = request.reserve(charge) {
            return Ok(Some(termination));
        }

        for (fact, fact_id) in staged_facts {
            let expected = FactId::try_from_index(self.facts.len())
                .expect("prevalidated fact index remains representable");
            debug_assert_eq!(fact_id, expected);
            let replaced = self.fact_ids.insert(fact, fact_id);
            debug_assert!(replaced.is_none(), "staged facts are unique");
            self.facts.push(fact);
        }

        for (state, path_qualities) in staged_states {
            self.reached.insert(state, path_qualities);
            self.worklist.push_back(QueuedState { state, quality });
        }
        Ok(None)
    }

    fn finish(
        self,
        input_status: super::IcfgInputStatus,
        termination: SolverTermination,
        work: SolverWork,
    ) -> DataflowResult<Fact> {
        let reached_nodes = self
            .reached
            .keys()
            .map(|state| state.node)
            .collect::<HashSet<_>>();
        let boundaries = self
            .snapshot
            .boundaries()
            .iter()
            .filter(|boundary| reached_nodes.contains(&boundary.at))
            .cloned()
            .collect::<Vec<_>>();

        let input_status = if self.missing_closed_call_evidence {
            input_status.merge(super::IcfgInputStatus::Unknown)
        } else {
            input_status
        };
        let coverage = DataflowCoverage::from_parts(
            input_status,
            self.unproven_edges.into_iter().collect(),
            self.partial_edges.into_iter().collect(),
            boundaries,
        );
        let mut reached = self
            .reached
            .into_iter()
            .map(|(state, path_qualities)| ReachedFact::new(state.node, state.fact, path_qualities))
            .collect::<Vec<_>>();
        reached.sort_unstable_by_key(|row| (row.node(), row.fact()));

        DataflowResult::from_parts(self.facts, reached, coverage, termination, work)
    }
}

fn solve_with_callbacks<'graph, Fact>(
    input: IcfgSolveInput<'graph>,
    request: &mut DataflowRequest<'_>,
    initialize: impl FnOnce(
        &mut TabulationState<'graph, Fact>,
        &mut DataflowRequest<'_>,
    ) -> Result<Option<SolverTermination>, DataflowError>,
    propagate: impl FnOnce(
        &mut TabulationState<'graph, Fact>,
        &mut DataflowRequest<'_>,
    ) -> Result<SolverTermination, DataflowError>,
) -> Result<DataflowResult<Fact>, DataflowError>
where
    Fact: Copy + Eq + std::hash::Hash + Ord,
{
    let initial_work = request.budget.used();
    let mut state = TabulationState::new(input.snapshot());
    let termination = if let Some(termination) = initialize(&mut state, request)? {
        termination
    } else {
        propagate(&mut state, request)?
    };
    let work = request.budget.used().saturating_sub(initial_work);
    Ok(state.finish(input.status(), termination, work))
}

/// Solve one finite distributive may-data-flow problem over an already
/// materialized bounded ICFG snapshot.
///
/// Snapshot construction is intentionally outside this function. A caller
/// that plans more than one direction can therefore materialize one snapshot,
/// estimate both directions, and invoke only the selected solver without
/// repeating semantic provider work.
pub fn solve_on_snapshot<P>(
    input: IcfgSolveInput<'_>,
    problem: &P,
    request: &mut DataflowRequest<'_>,
) -> Result<DataflowResult<P::Fact>, DataflowError>
where
    P: BoundedSnapshotDataflowProblem,
{
    solve_with_callbacks::<P::Fact>(
        input,
        request,
        |state, request| {
            state.has_closed_call_candidates = problem.snapshot_has_closed_calls();
            if let Some(termination) =
                state.prepare_closed_calls(input.status(), request, |call, evidence| {
                    problem.snapshot_closed_call_eligible(call, evidence)
                })
            {
                return Ok(Some(termination));
            }
            state.initialize(problem, request)
        },
        |state, request| state.propagate(problem, request),
    )
}

/// Solve one finite distributive may-data-flow problem over a bounded ICFG.
///
/// This compatibility wrapper retains the original entry point. Use
/// [`solve_on_snapshot`] when the caller has already materialized the input
/// snapshot as part of a larger query plan.
pub fn solve<P>(
    input: IcfgSolveInput<'_>,
    problem: &P,
    request: &mut DataflowRequest<'_>,
) -> Result<DataflowResult<P::Fact>, DataflowError>
where
    P: BoundedSnapshotDataflowProblem,
{
    solve_on_snapshot(input, problem, request)
}

/// Solve one finite distributive predecessor relation over an already
/// materialized bounded ICFG snapshot.
///
/// Backward callbacks receive each edge in its original source-to-target
/// orientation while the kernel visits incoming edges and publishes outputs at
/// the edge source. This keeps edge-kind and semantic-boundary attribution
/// stable for clients implementing explicit preimage relations. Snapshot
/// construction is intentionally outside this function so forward and
/// backward plans can share one immutable graph.
pub fn solve_backward_on_snapshot<P>(
    input: IcfgSolveInput<'_>,
    problem: &P,
    request: &mut DataflowRequest<'_>,
) -> Result<DataflowResult<P::Fact>, DataflowError>
where
    P: BoundedSnapshotBackwardDataflowProblem,
{
    solve_with_callbacks::<P::Fact>(
        input,
        request,
        |state, request| {
            state.has_closed_call_candidates = problem.snapshot_has_closed_calls();
            if let Some(termination) =
                state.prepare_closed_calls(input.status(), request, |call, evidence| {
                    problem.snapshot_closed_call_eligible(call, evidence)
                })
            {
                return Ok(Some(termination));
            }
            state.initialize_backward(problem, request)
        },
        |state, request| state.propagate_backward(problem, request),
    )
}

/// Solve one finite distributive predecessor relation over a bounded ICFG.
///
/// This compatibility wrapper retains the original entry point. Use
/// [`solve_backward_on_snapshot`] when the caller has already materialized the
/// input snapshot as part of a larger query plan.
pub fn solve_backward<P>(
    input: IcfgSolveInput<'_>,
    problem: &P,
    request: &mut DataflowRequest<'_>,
) -> Result<DataflowResult<P::Fact>, DataflowError>
where
    P: BoundedSnapshotBackwardDataflowProblem,
{
    solve_backward_on_snapshot(input, problem, request)
}
