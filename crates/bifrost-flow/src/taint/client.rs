use std::{cell::RefCell, collections::HashMap};

use crate::analyzer::semantic::{
    EvidenceCompleteness, IcfgEdgeKind, IcfgProvider, IcfgSnapshot, IcfgSnapshotLimits,
    OracleCallContext, OracleLimits, ProcedureHandle, ProofStatus, SemanticBudget, SemanticWork,
};
use crate::dataflow::{
    BackwardDistributiveDataflowProblem, BackwardSnapshotDemand, BackwardSnapshotProblem,
    DataflowDirectionCapabilities, DataflowDirectionPlan, DataflowDirectionPlanningError,
    DataflowDirectionRequirements, DataflowEdge, DataflowOutput, DataflowRequest, IcfgSolveInput,
    IdeDataflowProblem, IdeSummarySolveInput, IdeTransition, ReusableIdeSummaryProvider,
    SnapshotReplayProvider, SolverTermination, SolverWork, SummaryWitnessStep,
    SummaryWitnessStepKind, WitnessRetentionLimits, plan_snapshot_dataflow_direction,
    snapshot_node_ids_for_points, solve_backward_with_snapshot, solve_ide_with_reusable_summaries,
    solve_ide_with_reusable_summaries_with_call_context, solve_ide_with_summaries,
    solve_ide_with_summaries_with_call_context,
};
use crate::value_flow::{
    ValueFlowCarrierId, ValueFlowObservationPhase, ValueFlowSinkId, ValueFlowSourceId,
};

use super::attributed::{AttributedTaintFunction, AttributedTaintValue};
use super::model::TaintClassId;
use super::{SourceClassId, TaintAnalysisPlan, TaintClassSet};

pub use brokk_bifrost_flow_api::taint::edge_function::TaintEdgeFunction;

pub use brokk_bifrost_flow_lib::taint::summary_result::{TaintFact, TaintSummaryResult};
use brokk_bifrost_flow_lib::taint::summary_result::{TaintFactKind, TaintWriteGapId};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ActiveTaint<Evidence = ()> {
    evidence: Evidence,
    carrier: ValueFlowCarrierId,
    uncertain: bool,
    function: AttributedTaintFunction,
}

impl<Evidence> ActiveTaint<Evidence> {
    fn fact(&self) -> TaintFact {
        TaintFact(TaintFactKind::Carrier {
            carrier: self.carrier,
            uncertain: self.uncertain,
        })
    }

    fn through_semantics(mut self, complete: bool) -> Self {
        self.uncertain |= !complete;
        self
    }
}

/// Transfer observations are independent of the taint fact lattice. Discovery
/// uses the empty implementation; request-local refinement supplies the hook.
pub(crate) trait TaintObservationHook {
    type Evidence: Clone + Default + Eq + Ord;
    fn permits(
        &self,
        _point: &crate::analyzer::semantic::ProgramPointHandle,
        _phase: ValueFlowObservationPhase,
        _carrier: ValueFlowCarrierId,
        _function: &TaintEdgeFunction,
        _evidence: &mut Self::Evidence,
    ) -> bool {
        true
    }
    fn phase(
        &self,
        _point: &crate::analyzer::semantic::ProgramPointHandle,
        _phase: ValueFlowObservationPhase,
        _carrier: ValueFlowCarrierId,
        _function: &TaintEdgeFunction,
        _evidence: &mut Self::Evidence,
    ) -> bool {
        true
    }
    fn call_input(
        &self,
        _point: &crate::analyzer::semantic::ProgramPointHandle,
        _call: &crate::analyzer::semantic::CallSiteHandle,
        _carrier: ValueFlowCarrierId,
        _function: &TaintEdgeFunction,
        _evidence: &mut Self::Evidence,
    ) -> bool {
        true
    }
    fn model_input(
        &self,
        _point: &crate::analyzer::semantic::ProgramPointHandle,
        _call: &crate::analyzer::semantic::CallSiteHandle,
        _carrier: ValueFlowCarrierId,
        _function: &TaintEdgeFunction,
        _evidence: &mut Self::Evidence,
    ) -> bool {
        true
    }
    fn emitted(&self, _fact: TaintFact, _function: &TaintEdgeFunction, _evidence: &Self::Evidence) {
    }
    fn source_classes<'a>(
        &'a self,
        _source: ValueFlowSourceId,
        classes: &'a TaintClassSet,
    ) -> &'a TaintClassSet {
        classes
    }
    fn source(&self, _source: ValueFlowSourceId) -> bool {
        true
    }
}

pub struct NoTaintObservations;
impl TaintObservationHook for NoTaintObservations {
    type Evidence = ();
}

#[derive(Debug)]
struct ProcedureValueLiveness {
    live: crate::analyzer::semantic::cfg_algorithms::LiveValueSets,
    retained: Vec<bool>,
}

impl ProcedureValueLiveness {
    fn retains(liveness: Option<&Self>, point: usize, value: usize) -> bool {
        liveness
            .is_none_or(|liveness| liveness.retained[value] || liveness.live.live_in(point, value))
    }
}

struct LiveTaintOutput<'a, Hook> {
    problem: &'a TaintFlowProblem<'a, Hook>,
    target: &'a crate::analyzer::semantic::ProgramPointHandle,
    output: &'a mut dyn DataflowOutput<IdeTransition<TaintFact, AttributedTaintFunction>>,
}

impl<Hook: TaintObservationHook> DataflowOutput<IdeTransition<TaintFact, AttributedTaintFunction>>
    for LiveTaintOutput<'_, Hook>
{
    fn should_continue(&self) -> bool {
        self.output.should_continue()
    }

    fn emit(&mut self, transition: IdeTransition<TaintFact, AttributedTaintFunction>) -> bool {
        if self
            .problem
            .keeps_live_fact(self.target, *transition.fact())
        {
            self.output.emit(transition)
        } else {
            self.output.should_continue()
        }
    }
}

pub struct TaintFlowProblem<'plan, Hook = NoTaintObservations> {
    plan: &'plan TaintAnalysisPlan,
    caller_conversions:
        Option<&'plan crate::hash::HashSet<crate::analyzer::semantic::CallSiteHandle>>,
    closed_call_eligible: Option<
        &'plan crate::hash::HashSet<(crate::analyzer::semantic::CallSiteHandle, OracleCallContext)>,
    >,
    model_receipts: Option<&'plan crate::model_attribution::TaintModelReceiptInputs>,
    observations: Hook,
    cancellation: brokk_bifrost_core::cancellation::CancellationToken,
    liveness: RefCell<HashMap<ProcedureHandle, Option<ProcedureValueLiveness>>>,
}

impl<'plan> TaintFlowProblem<'plan> {
    pub fn new(plan: &'plan TaintAnalysisPlan) -> Self {
        Self {
            plan,
            caller_conversions: None,
            closed_call_eligible: None,
            model_receipts: None,
            observations: NoTaintObservations,
            cancellation: Default::default(),
            liveness: RefCell::new(HashMap::new()),
        }
    }
}

#[allow(private_bounds)]
impl<'plan, Hook: TaintObservationHook> TaintFlowProblem<'plan, Hook> {
    pub(crate) fn with_observations(plan: &'plan TaintAnalysisPlan, observations: Hook) -> Self {
        Self {
            plan,
            caller_conversions: None,
            closed_call_eligible: None,
            model_receipts: None,
            observations,
            cancellation: Default::default(),
            liveness: RefCell::new(HashMap::new()),
        }
    }

    pub(crate) fn with_caller_conversions(
        mut self,
        calls: &'plan crate::hash::HashSet<crate::analyzer::semantic::CallSiteHandle>,
    ) -> Self {
        self.caller_conversions = Some(calls);
        self
    }

    pub(crate) fn with_closed_call_eligible(
        mut self,
        calls: &'plan crate::hash::HashSet<(
            crate::analyzer::semantic::CallSiteHandle,
            OracleCallContext,
        )>,
    ) -> Self {
        self.closed_call_eligible = Some(calls);
        self
    }

    pub(crate) fn with_cancellation(
        mut self,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Self {
        self.cancellation = cancellation.clone();
        self
    }

    pub(crate) fn with_model_receipts(
        mut self,
        receipts: &'plan crate::model_attribution::TaintModelReceiptInputs,
    ) -> Self {
        self.model_receipts = Some(receipts);
        self
    }

    fn source_function(
        &self,
        source: ValueFlowSourceId,
        classes: &TaintClassSet,
    ) -> AttributedTaintFunction {
        let function = AttributedTaintFunction::exact(TaintEdgeFunction::generate(classes));
        if let Some(receipt) = self
            .model_receipts
            .and_then(|inputs| inputs.sources.get(&source))
        {
            function.with_generated_receipt(receipt)
        } else {
            function
        }
    }

    fn keeps_live_fact(
        &self,
        target: &crate::analyzer::semantic::ProgramPointHandle,
        fact: TaintFact,
    ) -> bool {
        use crate::analyzer::semantic::cfg_algorithms::{
            CfgAlgorithmBudget, CfgAlgorithmError, CfgAlgorithmRequest, live_values,
            value_liveness_facts,
        };
        use crate::analyzer::semantic::{CaptureSource, SemanticEffect, SemanticValueKind};
        use crate::value_flow::ValueFlowCarrier;
        let TaintFactKind::Carrier { carrier, .. } = fact.0 else {
            return true;
        };
        let Some(ValueFlowCarrier::Value(value)) = self.plan.value_flow().carrier(carrier) else {
            return true;
        };
        let procedure = target.procedure();
        let semantics = procedure.semantics();
        if value.procedure() != procedure
            || target.id() == semantics.exceptional_exit_point()
            || self.cancellation.is_cancelled()
        {
            return true;
        }
        // live-in(q) is the may-union over all successors, including exceptional
        // edges: drop a value only when no path from q reads it. Summary/open-call
        // transfer runs before this filter, so its result exists at q and is
        // judged by its own liveness; argument temporaries consumed at p can go.
        // Callee exit facts (parameters, receiver, heap, return) are never killable.
        // Unavailable liveness means everything live, including budget/cancellation
        // and incomplete semantics. Location and Port carriers are never killed.
        let mut cache = self.liveness.borrow_mut();
        let liveness = cache.entry(procedure.clone()).or_insert_with(|| {
            if !self.plan.value_flow().procedure_flow_is_complete(procedure) {
                return None;
            }
            // classify_snapshot_openness admits only call-target gaps for
            // Refinable snapshots; Complete snapshots have no remaining gaps.
            // The eligibility predicate above therefore guarantees Gap effects
            // cannot hide local operands. Rely on it instead of rescanning all
            // procedure effects here.
            // A flat per-procedure cap, independent of the request's remaining budget.
            const PROCEDURE_LIVENESS_BUDGET: usize = 1_000_000;
            let mut budget = CfgAlgorithmBudget::uniform(PROCEDURE_LIVENESS_BUDGET);
            let mut request = CfgAlgorithmRequest::new(&mut budget, &self.cancellation);
            let computed = value_liveness_facts(semantics, &mut request).and_then(|mut facts| {
                // A query can read a value at a point where the IR itself does
                // not: an authored transfer may consume an argument at the
                // continuation, and a sink can observe a value at procedure
                // exit. These are uses at their exact query points, not reasons
                // to retain the carrier for the remainder of the procedure.
                let mut record_use = |point: crate::analyzer::semantic::ProgramPointId,
                                      carrier: ValueFlowCarrierId,
                                      request: &mut CfgAlgorithmRequest<'_>|
                 -> Result<
                    (),
                    CfgAlgorithmError<crate::analyzer::semantic::ProgramPointId>,
                > {
                    request.visit_node()?;
                    if let Some(ValueFlowCarrier::Value(value)) =
                        self.plan.value_flow().carrier(carrier)
                        && value.procedure() == procedure
                    {
                        facts.record_generated(point.index(), value.id().index());
                    }
                    Ok(())
                };
                for point in semantics.points() {
                    request.visit_node()?;
                    let handle = procedure.point_handle(point.id).expect("validated point");
                    let uses = self
                        .plan
                        .value_flow()
                        .local_rule_views(&handle)
                        .map(|rule| rule.source)
                        .chain(
                            [
                                ValueFlowObservationPhase::BeforeEffects,
                                ValueFlowObservationPhase::AfterEffects,
                            ]
                            .into_iter()
                            .flat_map(|phase| {
                                self.plan
                                    .value_flow()
                                    .sink_bindings_at(&handle, phase)
                                    .map(|(_, carrier)| carrier)
                            }),
                        )
                        .chain(self.plan.write_gaps_at(&handle).map(|(_, gap)| gap.carrier));
                    for carrier in uses {
                        record_use(point.id, carrier, &mut request)?;
                    }
                }
                for (point, carrier) in self
                    .plan
                    .transforms()
                    .iter()
                    .map(|binding| (binding.point(), binding.carrier()))
                    .chain(
                        self.plan
                            .sanitizers()
                            .iter()
                            .map(|binding| (binding.point(), binding.carrier())),
                    )
                    .filter(|(point, _)| point.procedure() == procedure)
                {
                    record_use(point.id(), carrier, &mut request)?;
                }
                live_values(semantics, &facts, &mut request)
            });
            let live = match computed {
                Ok(live) => live,
                Err(CfgAlgorithmError::ExceededBudget(_) | CfgAlgorithmError::Cancelled { .. }) => {
                    return None;
                }
                Err(CfgAlgorithmError::InvalidNode(node)) => {
                    panic!("validated CFG contains invalid node {node:?}")
                }
            };
            let mut retained = vec![false; semantics.values().len()];
            for value in semantics.values() {
                retained[value.id.index()] = matches!(
                    value.kind,
                    SemanticValueKind::Parameter { .. }
                        | SemanticValueKind::Receiver { .. }
                        | SemanticValueKind::Return
                        | SemanticValueKind::Exception
                );
            }
            for point in semantics.points() {
                for event in &point.events {
                    if let SemanticEffect::ProcedureReturn { value: Some(value) }
                    | SemanticEffect::Throw { value: Some(value) } = event.effect
                    {
                        retained[value.index()] = true;
                    }
                }
            }
            for call in semantics.call_sites() {
                if let Some(thrown) = call.thrown {
                    retained[thrown.index()] = true;
                }
                // A directly awaited lazy call's return lands on its await's
                // resume value at the call's continuation, before the resume
                // point defines that value (#18156).
                if let Some(direct) =
                    crate::analyzer::semantic::partial_flow::ports::DirectAwaits::for_call(
                        procedure, call.id,
                    )
                {
                    retained[direct.result.index()] = true;
                }
            }
            for capture in semantics.captures() {
                retained[capture.callable.index()] = true;
                match capture.captured {
                    CaptureSource::Value(value) => retained[value.index()] = true,
                    CaptureSource::Location(location) => {
                        let location = semantics
                            .memory_location(location)
                            .expect("validated capture location");
                        for value in semantics.values() {
                            retained[value.id.index()] |= location.kind.uses_value(value.id);
                        }
                    }
                }
            }
            Some(ProcedureValueLiveness { live, retained })
        });
        ProcedureValueLiveness::retains(liveness.as_ref(), target.id().index(), value.id().index())
    }

    fn observe(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        phase: ValueFlowObservationPhase,
        active: &mut Vec<ActiveTaint<Hook::Evidence>>,
    ) {
        active.retain_mut(|flow| {
            self.observations.permits(
                point,
                phase,
                flow.carrier,
                &flow.function.base,
                &mut flow.evidence,
            )
        });
    }

    /// Compose a modeled transfer's label function with the labels a pack-shipped
    /// sanitize effect removes on that transfer (#1923). This reuses the single
    /// label-removal primitive, `TaintEdgeFunction::kill`, that a policy-local
    /// sanitizer also composes. A removed label absent from the run universe
    /// cannot appear in any fact, so it is skipped rather than treated as an
    /// error.
    fn sanitized_transfer_function(
        &self,
        base: &AttributedTaintFunction,
        removed_labels: &[Box<str>],
    ) -> AttributedTaintFunction {
        if removed_labels.is_empty() {
            return base.clone();
        }
        let removed = self.plan.removed_boundary_classes(removed_labels);
        base.compose(&AttributedTaintFunction::exact(TaintEdgeFunction::kill(
            &removed,
        )))
    }

    fn apply_sanitizers<'a>(
        &self,
        base: &AttributedTaintFunction,
        sanitizers: impl Iterator<Item = &'a super::TaintSanitizerBinding>,
    ) -> (AttributedTaintFunction, bool) {
        let mut function = base.clone();
        let mut complete = true;
        for sanitizer in sanitizers {
            if sanitizer.is_proven() {
                function = function.compose(&AttributedTaintFunction::exact(
                    TaintEdgeFunction::kill(sanitizer.removed()),
                ));
            }
            if !sanitizer.is_resolved() {
                complete = false;
            }
        }
        (function, complete)
    }

    fn active_sources_at(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        phase: ValueFlowObservationPhase,
    ) -> Vec<ActiveTaint<Hook::Evidence>> {
        self.plan
            .value_flow()
            .source_bindings_at(point, phase)
            .filter_map(|(source, carrier)| {
                if !self.observations.source(source) {
                    return None;
                }
                let binding = self.plan.source(source)?;
                let spec = self.plan.value_flow().source(source)?;
                Some(ActiveTaint {
                    evidence: Default::default(),
                    carrier,
                    uncertain: !matches!(spec.proof(), ProofStatus::Proven)
                        || !matches!(spec.completeness(), EvidenceCompleteness::Complete),
                    function: self.source_function(
                        source,
                        self.observations.source_classes(source, binding.classes()),
                    ),
                })
            })
            .collect()
    }

    fn ordinary_edge_flow(
        &self,
        edge: DataflowEdge<'_, TaintFact>,
        fact: TaintFact,
        out: &mut dyn DataflowOutput<IdeTransition<TaintFact, AttributedTaintFunction>>,
    ) {
        let mut output = Vec::new();
        let active = self.apply_point(
            edge.source(),
            fact,
            edge.summary_entry_fact().copied(),
            &mut output,
        );
        let mut active = active;
        self.apply_edge_kills(&edge, &mut active);
        self.emit(active, output, out);
    }

    /// Apply policy-local sanitizer effects while an input carrier crosses a
    /// call boundary. Keeping this out of the point transfer is important:
    /// the call-to-return edge still carries the caller's original value when
    /// the sanitizer result is unused. Unresolved bindings are deliberately
    /// retained as incomplete instead of removing any labels.
    fn sanitizer_input_transfer(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        carrier: ValueFlowCarrierId,
        base: &AttributedTaintFunction,
    ) -> (AttributedTaintFunction, bool) {
        self.apply_sanitizers(
            base,
            self.plan
                .sanitizers()
                .iter()
                .filter(|sanitizer| sanitizer.point() == point && sanitizer.carrier() == carrier),
        )
    }

    /// Apply a policy-local sanitizer only to its declared output transfer at
    /// an unmodeled call boundary. The preserved caller-side flow is emitted
    /// separately and remains untouched.
    fn sanitizer_boundary_transfer(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        input: ValueFlowCarrierId,
        output: ValueFlowCarrierId,
        base: &AttributedTaintFunction,
    ) -> (AttributedTaintFunction, bool) {
        self.apply_sanitizers(base, self.plan.boundary_sanitizers(point, input, output))
    }

    /// The label function used by both a boundary transition and its
    /// write-gap observer. Barrier-refinement hooks remain path-specific and
    /// are deliberately not used to suppress discovery-phase gaps.
    fn boundary_transfer_function(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        input: ValueFlowCarrierId,
        output: ValueFlowCarrierId,
        base: &AttributedTaintFunction,
        removed_labels: &[Box<str>],
        receipt: Option<&crate::model_attribution::ModelReceipt>,
    ) -> (AttributedTaintFunction, bool) {
        let (function, complete) = self.sanitizer_boundary_transfer(point, input, output, base);
        let function = if let Some(receipt) = receipt {
            function.with_model_receipt(receipt)
        } else {
            function
        };
        (
            self.sanitized_transfer_function(&function, removed_labels),
            complete,
        )
    }

    fn initial_active(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        fact: TaintFact,
    ) -> Vec<ActiveTaint<Hook::Evidence>> {
        match fact.0 {
            TaintFactKind::Zero => {
                self.active_sources_at(point, ValueFlowObservationPhase::BeforeEffects)
            }
            TaintFactKind::Carrier { carrier, uncertain } => vec![ActiveTaint {
                evidence: Default::default(),
                carrier,
                uncertain,
                function: AttributedTaintFunction::exact(self.plan.identity().clone()),
            }],
            TaintFactKind::Meeting { .. } | TaintFactKind::WriteGap { .. } => Vec::new(),
        }
    }

    fn apply_phase(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        phase: ValueFlowObservationPhase,
        active: &mut Vec<ActiveTaint<Hook::Evidence>>,
    ) {
        for flow in active.iter_mut() {
            let (transfer, complete) = self.plan.transfer_function(point, phase, flow.carrier);
            flow.function = flow
                .function
                .compose(&AttributedTaintFunction::exact(transfer.clone()));
            flow.uncertain |= !complete;
        }
        active.retain_mut(|flow| {
            self.observations.phase(
                point,
                phase,
                flow.carrier,
                &flow.function.base,
                &mut flow.evidence,
            )
        });
    }

    fn apply_local_rules(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        active: &mut Vec<ActiveTaint<Hook::Evidence>>,
    ) {
        for rule in self.plan.value_flow().local_rule_views(point) {
            assert!(self.apply_local_rule(point, rule, active, usize::MAX));
        }
    }

    fn apply_local_rule(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        rule: crate::value_flow::LocalRuleView,
        active: &mut Vec<ActiveTaint<Hook::Evidence>>,
        max_generated: usize,
    ) -> bool {
        if crate::value_flow::rule_kills_target(&rule) {
            active.retain(|flow| flow.carrier != rule.target);
        }
        active.retain_mut(|flow| {
            flow.carrier != rule.source
                || self.observations.permits(
                    point,
                    ValueFlowObservationPhase::BeforeEffects,
                    flow.carrier,
                    &flow.function.base,
                    &mut flow.evidence,
                )
        });
        let local_transform = rule.policy_local.then(|| {
            self.plan
                .local_transform_function(point, rule.source, rule.target)
                .unwrap_or_else(|| self.plan.identity())
        });
        // Looked up only when some transform was selected through an
        // approximate record, so an exact-only run pays nothing.
        let local_transform_receipt = if rule.policy_local {
            self.model_receipts
                .filter(|inputs| !inputs.local_transforms.is_empty())
                .and_then(|inputs| {
                    inputs
                        .local_transforms
                        .get(&(point.clone(), rule.source, rule.target))
                })
        } else {
            None
        };
        let mut generated = active
            .iter()
            .filter(|flow| flow.carrier == rule.source)
            .take(max_generated.saturating_add(1))
            .cloned()
            .map(|flow| {
                let mut flow = flow.through_semantics(rule.complete);
                if let Some(function) = local_transform {
                    let mut transform = AttributedTaintFunction::exact(function.clone());
                    if let Some(receipt) = local_transform_receipt {
                        transform = transform.with_model_receipt(receipt);
                    }
                    flow.function = flow.function.compose(&transform);
                }
                ActiveTaint {
                    carrier: rule.target,
                    ..flow
                }
            })
            .collect::<Vec<_>>();
        if crate::value_flow::rule_invalidates_source(&rule) {
            active.retain(|flow| flow.carrier != rule.source);
        }
        self.observe(
            point,
            ValueFlowObservationPhase::AfterEffects,
            &mut generated,
        );
        if generated.len() > max_generated {
            return false;
        }
        active.extend(generated);
        true
    }

    fn append_sources_after(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        fact: TaintFact,
        active: &mut Vec<ActiveTaint<Hook::Evidence>>,
    ) {
        if !matches!(fact.0, TaintFactKind::Zero) {
            return;
        }
        active.extend(self.active_sources_at(point, ValueFlowObservationPhase::AfterEffects));
    }

    /// Apply source-selective value-flow kills after the guard point and before
    /// the selected intraprocedural edge. The taint domain carries source
    /// labels rather than value-flow source IDs, so the killed source IDs are
    /// projected to their declared class sets and composed as one edge-local
    /// kill function.
    fn apply_edge_kills(
        &self,
        edge: &DataflowEdge<'_, TaintFact>,
        active: &mut [ActiveTaint<Hook::Evidence>],
    ) {
        let IcfgEdgeKind::Intraprocedural(kind) = edge.kind() else {
            return;
        };
        let kills = self
            .plan
            .value_flow()
            .edge_kills(edge.source(), edge.target().id(), kind);
        if kills.is_empty() {
            return;
        }
        for flow in active {
            let mut killed = self.plan.universe().empty_set();
            for kill in kills.iter().filter(|kill| kill.carrier == flow.carrier) {
                for source_id in self.plan.value_flow().source_list(kill.sources) {
                    let Some(source) = self.plan.source(*source_id) else {
                        continue;
                    };
                    match &kill.labels {
                        Some(labels) => killed.union_with(&source.classes().intersection(labels)),
                        None => killed.union_with(source.classes()),
                    }
                }
            }
            if !killed.is_empty() {
                flow.function = flow.function.compose(&AttributedTaintFunction::exact(
                    TaintEdgeFunction::kill(&killed),
                ));
            }
        }
    }

    fn append_meetings(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        phase: ValueFlowObservationPhase,
        active: &[ActiveTaint<Hook::Evidence>],
        entry: Option<TaintFact>,
        output: &mut Vec<(TaintFact, AttributedTaintFunction, Hook::Evidence)>,
    ) {
        for (sink, carrier) in self.plan.value_flow().sink_bindings_at(point, phase) {
            if self.plan.sink(sink).is_none() {
                continue;
            }
            for flow in active.iter().filter(|flow| flow.carrier == carrier) {
                let spec = self
                    .plan
                    .value_flow()
                    .sink(sink)
                    .expect("bound sink remains live");
                let uncertain = flow.uncertain
                    || !matches!(spec.proof(), ProofStatus::Proven)
                    || !matches!(spec.completeness(), EvidenceCompleteness::Complete);
                let meeting = entry
                    .and_then(|entry| TaintFact::for_sink_with_entry(sink, uncertain, entry))
                    .unwrap_or_else(|| TaintFact::for_sink(sink, uncertain));
                output.push((meeting, flow.function.clone(), flow.evidence.clone()));
            }
        }
        if phase == ValueFlowObservationPhase::AfterEffects {
            for (gap, binding) in self.plan.write_gaps_at(point) {
                for flow in active.iter().filter(|flow| flow.carrier == binding.carrier) {
                    let function = flow
                        .function
                        .compose(&AttributedTaintFunction::exact(binding.function.clone()));
                    output.push((
                        TaintFact::for_write_gap(gap, flow.uncertain, entry),
                        function,
                        flow.evidence.clone(),
                    ));
                }
            }
        }
    }

    fn apply_point(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        fact: TaintFact,
        entry: Option<TaintFact>,
        output: &mut Vec<(TaintFact, AttributedTaintFunction, Hook::Evidence)>,
    ) -> Vec<ActiveTaint<Hook::Evidence>> {
        let active = self.initial_active(point, fact);
        let mut after = Vec::new();
        self.append_sources_after(point, fact, &mut after);
        self.apply_point_from_active(point, entry, active, after, output)
    }

    fn apply_point_from_active(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        entry: Option<TaintFact>,
        mut active: Vec<ActiveTaint<Hook::Evidence>>,
        after: Vec<ActiveTaint<Hook::Evidence>>,
        output: &mut Vec<(TaintFact, AttributedTaintFunction, Hook::Evidence)>,
    ) -> Vec<ActiveTaint<Hook::Evidence>> {
        self.apply_phase(point, ValueFlowObservationPhase::BeforeEffects, &mut active);

        self.append_meetings(
            point,
            ValueFlowObservationPhase::BeforeEffects,
            &active,
            entry,
            output,
        );
        self.apply_local_rules(point, &mut active);
        active.extend(after);
        self.apply_phase(point, ValueFlowObservationPhase::AfterEffects, &mut active);
        self.append_meetings(
            point,
            ValueFlowObservationPhase::AfterEffects,
            &active,
            entry,
            output,
        );
        active.sort_unstable();
        active.dedup();
        active
    }

    pub(crate) fn observer_candidates(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        fact: TaintFact,
        phase: ValueFlowObservationPhase,
        max_candidates: usize,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Option<Vec<(TaintFact, AttributedTaintFunction)>>, SolverTermination> {
        if request.cancellation.is_cancelled() {
            return Err(SolverTermination::Cancelled);
        }
        let mut active = match fact.0 {
            TaintFactKind::Zero => {
                let mut active = Vec::new();
                for (source, carrier) in self
                    .plan
                    .value_flow()
                    .source_bindings_at(point, ValueFlowObservationPhase::BeforeEffects)
                {
                    if request.cancellation.is_cancelled() {
                        return Err(SolverTermination::Cancelled);
                    }
                    if let Some(termination) = request.reserve(SolverWork {
                        callback_rows: 1,
                        ..SolverWork::default()
                    }) {
                        return Err(termination);
                    }
                    if !self.observations.source(source) {
                        continue;
                    }
                    let Some(binding) = self.plan.source(source) else {
                        continue;
                    };
                    let Some(spec) = self.plan.value_flow().source(source) else {
                        continue;
                    };
                    if active.len() == max_candidates {
                        return Ok(None);
                    }
                    active.push(ActiveTaint {
                        evidence: Default::default(),
                        carrier,
                        uncertain: !matches!(spec.proof(), ProofStatus::Proven)
                            || !matches!(spec.completeness(), EvidenceCompleteness::Complete),
                        function: self.source_function(
                            source,
                            self.observations.source_classes(source, binding.classes()),
                        ),
                    });
                }
                active
            }
            TaintFactKind::Carrier { carrier, uncertain } => vec![ActiveTaint {
                evidence: Default::default(),
                carrier,
                uncertain,
                function: AttributedTaintFunction::exact(self.plan.identity().clone()),
            }],
            TaintFactKind::Meeting { .. } | TaintFactKind::WriteGap { .. } => Vec::new(),
        };
        if let Some(termination) = request.reserve(SolverWork {
            edge_function_operations: active.len(),
            ..SolverWork::default()
        }) {
            return Err(termination);
        }
        self.apply_phase(point, ValueFlowObservationPhase::BeforeEffects, &mut active);
        if phase == ValueFlowObservationPhase::AfterEffects {
            for rule in self.plan.value_flow().local_rule_views(point) {
                if request.cancellation.is_cancelled() {
                    return Err(SolverTermination::Cancelled);
                }
                if let Some(termination) = request.reserve(SolverWork {
                    ide_propagations: active.len(),
                    ..SolverWork::default()
                }) {
                    return Err(termination);
                }
                let invalidated = active
                    .iter()
                    .filter(|flow| {
                        (crate::value_flow::rule_kills_target(&rule) && flow.carrier == rule.target)
                            || (crate::value_flow::rule_invalidates_source(&rule)
                                && flow.carrier == rule.source)
                    })
                    .count();
                let remaining =
                    max_candidates.saturating_sub(active.len().saturating_sub(invalidated));
                if !self.apply_local_rule(point, rule, &mut active, remaining) {
                    return Ok(None);
                }
            }
            if matches!(fact.0, TaintFactKind::Zero) {
                let remaining = max_candidates.saturating_sub(active.len());
                let generated = self
                    .plan
                    .value_flow()
                    .source_bindings_at(point, ValueFlowObservationPhase::AfterEffects)
                    .filter_map(|(source, carrier)| {
                        if !self.observations.source(source) {
                            return None;
                        }
                        let binding = self.plan.source(source)?;
                        let spec = self.plan.value_flow().source(source)?;
                        Some(ActiveTaint {
                            evidence: Default::default(),
                            carrier,
                            uncertain: !matches!(spec.proof(), ProofStatus::Proven)
                                || !matches!(spec.completeness(), EvidenceCompleteness::Complete),
                            function: self.source_function(
                                source,
                                self.observations.source_classes(source, binding.classes()),
                            ),
                        })
                    })
                    .take(remaining.saturating_add(1))
                    .collect::<Vec<_>>();
                if let Some(termination) = request.reserve(SolverWork {
                    callback_rows: generated.len(),
                    ..SolverWork::default()
                }) {
                    return Err(termination);
                }
                if generated.len() > remaining {
                    return Ok(None);
                }
                active.extend(generated);
            }
            if let Some(termination) = request.reserve(SolverWork {
                edge_function_operations: active.len(),
                ..SolverWork::default()
            }) {
                return Err(termination);
            }
            self.apply_phase(point, ValueFlowObservationPhase::AfterEffects, &mut active);
        }
        if request.cancellation.is_cancelled() {
            return Err(SolverTermination::Cancelled);
        }
        if let Some(termination) = request.reserve(SolverWork {
            ide_propagations: active.len(),
            ..SolverWork::default()
        }) {
            return Err(termination);
        }
        active.sort_unstable();
        active.dedup();
        Ok((active.len() <= max_candidates).then(|| {
            active
                .into_iter()
                .map(|flow| (flow.fact(), flow.function))
                .collect()
        }))
    }

    pub(crate) fn source_contribution(
        &self,
        source_id: crate::value_flow::ValueFlowSourceId,
        output_fact: TaintFact,
        context: &OracleCallContext,
        step: &SummaryWitnessStep,
    ) -> TaintClassSet {
        if !self.observations.source(source_id) {
            return self.plan.universe().empty_set();
        }
        let Some(binding) = self.plan.source(source_id) else {
            return self.plan.universe().empty_set();
        };
        let Some(spec) = self.plan.value_flow().source(source_id) else {
            return self.plan.universe().empty_set();
        };
        if spec.point() != step.source() {
            return self.plan.universe().empty_set();
        }
        // A single source event can seed several exact component carriers.
        // Replay every such fact without replacing the original event identity.
        let sources = self
            .plan
            .value_flow()
            .source_bindings_at(spec.point(), spec.phase())
            .filter(|(candidate, _)| *candidate == source_id)
            .map(|(_, carrier)| ActiveTaint {
                evidence: Default::default(),
                carrier,
                uncertain: !matches!(spec.proof(), ProofStatus::Proven)
                    || !matches!(spec.completeness(), EvidenceCompleteness::Complete),
                function: self.source_function(
                    source_id,
                    self.observations
                        .source_classes(source_id, binding.classes()),
                ),
            })
            .collect::<Vec<_>>();
        let (before, after) = match spec.phase() {
            ValueFlowObservationPhase::BeforeEffects => (sources, Vec::new()),
            ValueFlowObservationPhase::AfterEffects => (Vec::new(), sources),
        };
        self.replay_witness_step(output_fact, step, context, before, after)
            .into_iter()
            .fold(self.plan.universe().empty_set(), |mut classes, function| {
                classes.union_with(&function.apply(&self.plan.universe().empty_set()));
                classes
            })
    }

    /// Map demanded output classes back through one exact retained witness
    /// step. Origin reconstruction uses this instead of assuming that class
    /// names are unchanged between a source and a sink.
    pub(crate) fn witness_step_preimages(
        &self,
        input_fact: TaintFact,
        output_fact: TaintFact,
        context: &OracleCallContext,
        step: &SummaryWitnessStep,
        demanded: &[(TaintClassId, TaintClassSet)],
    ) -> Vec<TaintClassSet> {
        let active = match input_fact.0 {
            TaintFactKind::Carrier { carrier, uncertain } => vec![ActiveTaint {
                evidence: Default::default(),
                carrier,
                uncertain,
                function: AttributedTaintFunction::exact(self.plan.identity().clone()),
            }],
            TaintFactKind::Zero
            | TaintFactKind::Meeting { .. }
            | TaintFactKind::WriteGap { .. } => Vec::new(),
        };
        let functions = self.replay_witness_step(output_fact, step, context, active, Vec::new());
        demanded
            .iter()
            .map(|(_, classes)| {
                let mut preimage = self.plan.universe().empty_set();
                for function in &functions {
                    for class in classes.iter_dense() {
                        preimage.union_with(&function.preimage_class(class));
                    }
                }
                preimage
            })
            .collect()
    }

    /// Replay one retained summary witness step from an explicitly selected
    /// set of active inputs. `after` supports a source whose authored phase is
    /// after effects without admitting every other source at the point.
    fn replay_witness_step(
        &self,
        output_fact: TaintFact,
        step: &SummaryWitnessStep,
        context: &OracleCallContext,
        mut active: Vec<ActiveTaint<Hook::Evidence>>,
        mut after: Vec<ActiveTaint<Hook::Evidence>>,
    ) -> Vec<TaintEdgeFunction> {
        let mut output = Vec::new();
        if self.plan.value_flow().has_exact_calls()
            && matches!(
                step.kind(),
                SummaryWitnessStepKind::Edge(IcfgEdgeKind::CallToExceptionalContinuation)
            )
            && let Some(call) = step.origin()
            && self.plan.value_flow().is_certified_call(call)
        {
            after.retain(|flow| {
                !self
                    .plan
                    .value_flow()
                    .is_call_normal_result_carrier(call, flow.carrier)
            });
        }
        active = self.apply_point_from_active(
            step.source(),
            output_fact.meeting_entry_fact(),
            active,
            after,
            &mut output,
        );
        active = match step.kind() {
            SummaryWitnessStepKind::Edge(IcfgEdgeKind::Call) => {
                match (step.origin(), step.target()) {
                    (Some(call), Some(target)) => {
                        self.map_call(step.source(), target, call, Some(context), active)
                    }
                    _ => Vec::new(),
                }
            }
            SummaryWitnessStepKind::Edge(
                kind @ (IcfgEdgeKind::NormalReturn | IcfgEdgeKind::ExceptionalReturn),
            ) => match (step.origin(), step.target()) {
                (Some(call), Some(_target)) => {
                    self.map_return(step.source(), call, kind, Some(context), active)
                }
                _ => Vec::new(),
            },
            SummaryWitnessStepKind::Edge(
                kind @ (IcfgEdgeKind::CallToNormalContinuation
                | IcfgEdgeKind::CallToExceptionalContinuation),
            ) => self.map_boundary(
                step.source(),
                step.origin(),
                step.boundary(),
                kind,
                context,
                active,
            ),
            SummaryWitnessStepKind::Edge(IcfgEdgeKind::Intraprocedural(kind)) => {
                if let Some(target) = step.target() {
                    let kills = self
                        .plan
                        .value_flow()
                        .edge_kills(step.source(), target.id(), kind);
                    for flow in &mut active {
                        let mut killed = self.plan.universe().empty_set();
                        for kill in kills.iter().filter(|kill| kill.carrier == flow.carrier) {
                            for source in self.plan.value_flow().source_list(kill.sources) {
                                if let Some(source) = self.plan.source(*source) {
                                    match &kill.labels {
                                        Some(labels) => killed
                                            .union_with(&source.classes().intersection(labels)),
                                        None => killed.union_with(source.classes()),
                                    }
                                }
                            }
                        }
                        flow.function = flow.function.compose(&AttributedTaintFunction::exact(
                            TaintEdgeFunction::kill(&killed),
                        ));
                    }
                }
                active
            }
            _ => active,
        };
        output.extend(
            active
                .into_iter()
                .map(|flow| (flow.fact(), flow.function, flow.evidence)),
        );
        output
            .into_iter()
            .filter_map(|(fact, function, evidence)| {
                self.observations.emitted(fact, &function.base, &evidence);
                (fact == output_fact
                    && step
                        .target()
                        .is_none_or(|target| self.keeps_live_fact(target, fact)))
                .then_some(function.base)
            })
            .collect()
    }

    fn emit(
        &self,
        active: Vec<ActiveTaint<Hook::Evidence>>,
        mut output: Vec<(TaintFact, AttributedTaintFunction, Hook::Evidence)>,
        out: &mut dyn DataflowOutput<IdeTransition<TaintFact, AttributedTaintFunction>>,
    ) {
        output.extend(
            active
                .into_iter()
                .map(|flow| (flow.fact(), flow.function, flow.evidence)),
        );
        output.sort_unstable();
        output.dedup();
        for (fact, function, evidence) in output {
            self.observations.emitted(fact, &function.base, &evidence);
            if !out.emit(IdeTransition::new(fact, function)) {
                break;
            }
        }
    }

    fn call_flow(
        &self,
        edge: DataflowEdge<'_, TaintFact>,
        fact: TaintFact,
        out: &mut dyn DataflowOutput<IdeTransition<TaintFact, AttributedTaintFunction>>,
    ) {
        let mut output = Vec::new();
        let active = self.apply_point(
            edge.source(),
            fact,
            edge.summary_entry_fact().copied(),
            &mut output,
        );
        let Some(transfer) = edge.call_transfer() else {
            self.emit(Vec::new(), output, out);
            return;
        };
        let mapped = self.map_call(
            edge.source(),
            edge.target(),
            &transfer.origin,
            edge.call_context(),
            active,
        );
        self.emit(mapped, output, out);
    }

    fn map_call(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        target: &crate::analyzer::semantic::ProgramPointHandle,
        call: &crate::analyzer::semantic::CallSiteHandle,
        context: Option<&OracleCallContext>,
        active: Vec<ActiveTaint<Hook::Evidence>>,
    ) -> Vec<ActiveTaint<Hook::Evidence>> {
        let mut mapped = active
            .into_iter()
            .flat_map(|mut flow| {
                let mut targets = self
                    .plan
                    .value_flow()
                    .call_targets_in_context(call, target.procedure(), flow.carrier, context)
                    .peekable();
                let preserves_port = self
                    .plan
                    .value_flow()
                    .is_callee_port(flow.carrier, target.procedure());
                let observed = preserves_port || targets.peek().is_some();
                let permitted = !observed
                    || self.observations.permits(
                        point,
                        ValueFlowObservationPhase::BeforeEffects,
                        flow.carrier,
                        &flow.function.base,
                        &mut flow.evidence,
                    );
                let (mapped_function, mapped_complete) =
                    self.sanitizer_input_transfer(point, flow.carrier, &flow.function);
                let mapped_flow = ActiveTaint {
                    function: mapped_function,
                    ..flow.clone().through_semantics(mapped_complete)
                };
                let preserved = (permitted && preserves_port).then_some(flow.clone());
                preserved
                    .into_iter()
                    .chain(
                        targets
                            .filter(move |_| permitted)
                            .map(move |(target, complete)| ActiveTaint {
                                carrier: target,
                                ..mapped_flow.clone().through_semantics(complete)
                            }),
                    )
            })
            .collect();
        self.observe(
            target,
            ValueFlowObservationPhase::BeforeEffects,
            &mut mapped,
        );
        mapped
    }

    fn return_flow(
        &self,
        edge: DataflowEdge<'_, TaintFact>,
        fact: TaintFact,
        out: &mut dyn DataflowOutput<IdeTransition<TaintFact, AttributedTaintFunction>>,
    ) {
        let mut output = Vec::new();
        let active = self.apply_point(
            edge.source(),
            fact,
            edge.summary_entry_fact().copied(),
            &mut output,
        );
        let Some(call) = edge.origin() else {
            self.emit(Vec::new(), output, out);
            return;
        };
        let mapped = self.map_return(
            edge.source(),
            call,
            edge.kind(),
            edge.call_context(),
            active,
        );
        self.emit(mapped, output, out);
    }

    fn map_return(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        call: &crate::analyzer::semantic::CallSiteHandle,
        kind: IcfgEdgeKind,
        context: Option<&OracleCallContext>,
        active: Vec<ActiveTaint<Hook::Evidence>>,
    ) -> Vec<ActiveTaint<Hook::Evidence>> {
        let callee = point.procedure();
        let mut mapped = active
            .into_iter()
            .flat_map(|mut flow| {
                let mut targets = match kind {
                    IcfgEdgeKind::NormalReturn => self
                        .plan
                        .value_flow()
                        .normal_return_targets_in_context(call, callee, flow.carrier, context)
                        .collect::<Vec<_>>(),
                    IcfgEdgeKind::ExceptionalReturn => self
                        .plan
                        .value_flow()
                        .exceptional_return_targets_in_context(call, callee, flow.carrier, context)
                        .collect::<Vec<_>>(),
                    _ => Vec::new(),
                };
                if !targets.is_empty()
                    && !self.observations.permits(
                        point,
                        ValueFlowObservationPhase::BeforeEffects,
                        flow.carrier,
                        &flow.function.base,
                        &mut flow.evidence,
                    )
                {
                    targets.clear();
                }
                targets
                    .into_iter()
                    .map(move |(target, complete)| ActiveTaint {
                        carrier: target,
                        ..flow.clone().through_semantics(complete)
                    })
            })
            .collect();
        let site = call
            .procedure()
            .semantics()
            .call_site(call.id())
            .expect("a return names a live caller site");
        let call_point = call
            .procedure()
            .point_handle(site.point)
            .expect("a call retains its point");
        self.observe(
            &call_point,
            ValueFlowObservationPhase::AfterEffects,
            &mut mapped,
        );
        mapped
    }

    fn boundary_flow(
        &self,
        edge: DataflowEdge<'_, TaintFact>,
        fact: TaintFact,
        out: &mut dyn DataflowOutput<IdeTransition<TaintFact, AttributedTaintFunction>>,
    ) {
        let mut output = Vec::new();
        let active = if self.plan.value_flow().has_exact_calls()
            && edge.kind() == IcfgEdgeKind::CallToExceptionalContinuation
            && let Some(call) = edge.origin()
            && self.plan.value_flow().is_certified_call(call)
        {
            let active = self.initial_active(edge.source(), fact);
            let mut after = Vec::new();
            self.append_sources_after(edge.source(), fact, &mut after);
            after.retain(|flow| {
                !self
                    .plan
                    .value_flow()
                    .is_call_normal_result_carrier(call, flow.carrier)
            });
            self.apply_point_from_active(
                edge.source(),
                edge.summary_entry_fact().copied(),
                active,
                after,
                &mut output,
            )
        } else {
            self.apply_point(
                edge.source(),
                fact,
                edge.summary_entry_fact().copied(),
                &mut output,
            )
        };
        if edge.origin().is_none() {
            self.emit(active, output, out);
            return;
        }
        output.sort_unstable();
        output.dedup();
        for (fact, function, evidence) in output {
            self.observations.emitted(fact, &function.base, &evidence);
            if !out.emit(IdeTransition::new(fact, function)) {
                return;
            }
        }
        self.visit_boundary(
            edge.source(),
            edge.origin(),
            edge.boundary(),
            edge.kind(),
            edge.caller_conversion_may_run_user_code(),
            edge.closed_call_eligible(),
            active,
            |flow| {
                self.observations
                    .emitted(flow.fact(), &flow.function.base, &flow.evidence);
                out.emit(IdeTransition::new(flow.fact(), flow.function))
            },
        );
    }

    fn map_boundary(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        call: Option<&crate::analyzer::semantic::CallSiteHandle>,
        boundary: Option<&crate::analyzer::semantic::DispatchBoundaryKind>,
        kind: IcfgEdgeKind,
        context: &OracleCallContext,
        active: Vec<ActiveTaint<Hook::Evidence>>,
    ) -> Vec<ActiveTaint<Hook::Evidence>> {
        let mut mapped = Vec::new();
        let conversion = call.is_some_and(|call| {
            self.caller_conversions
                .is_some_and(|calls| calls.contains(call))
        });
        let eligible = call.is_some_and(|call| {
            self.closed_call_eligible.is_some_and(|calls| {
                !calls.is_empty() && calls.contains(&(call.clone(), context.clone()))
            })
        });
        self.visit_boundary(
            point,
            call,
            boundary,
            kind,
            conversion,
            eligible,
            active,
            |flow| {
                mapped.push(flow);
                true
            },
        );
        mapped
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_boundary(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        call: Option<&crate::analyzer::semantic::CallSiteHandle>,
        boundary: Option<&crate::analyzer::semantic::DispatchBoundaryKind>,
        kind: IcfgEdgeKind,
        caller_conversion_may_run_user_code: bool,
        call_eligible: bool,
        mut active: Vec<ActiveTaint<Hook::Evidence>>,
        mut emit: impl FnMut(ActiveTaint<Hook::Evidence>) -> bool,
    ) {
        let Some(call) = call else {
            for flow in active {
                if !emit(flow) {
                    return;
                }
            }
            return;
        };
        active.retain_mut(|flow| {
            self.observations.call_input(
                point,
                call,
                flow.carrier,
                &flow.function.base,
                &mut flow.evidence,
            )
        });
        for mut flow in active {
            let mut input_rejected = false;
            let mut emitting = true;
            let application = self.plan.value_flow().visit_boundary_transfers(
                call,
                boundary,
                kind,
                caller_conversion_may_run_user_code,
                call_eligible,
                flow.carrier,
                |transfer| {
                    if let Some(port) = transfer.output_port.as_ref()
                        && matches!(port.root(), crate::dataflow::SummaryPort::Receiver | crate::dataflow::SummaryPort::Parameter(_))
                    {
                        assert!(self.plan.modeled_write_is_covered(call, port, kind), "modeled output write lacks a proof or gap observer: call {call:?}, port {port:?}, continuation {kind:?}; dispatch receipts must accompany write-bearing external summaries");
                    }
                    let policy_input = transfer.policy_input.unwrap_or(flow.carrier);
                    let policy_output = transfer.policy_output.unwrap_or(transfer.target);
                    if input_rejected
                        || (policy_input != flow.carrier
                            && !self.observations.call_input(
                                point,
                                call,
                                policy_input,
                                &flow.function.base,
                                &mut flow.evidence,
                            ))
                        || !self.observations.model_input(
                            point,
                            call,
                            policy_input,
                            &flow.function.base,
                            &mut flow.evidence,
                        )
                    {
                        input_rejected = true;
                        return true;
                    }
                    let receipt = transfer.model_fingerprint.and_then(|fingerprint| {
                        self.model_receipts
                            .and_then(|inputs| inputs.summaries.get(&fingerprint))
                    });
                    let (function, complete) = self.boundary_transfer_function(
                        point,
                        policy_input,
                        policy_output,
                        &flow.function,
                        &transfer.removed_labels,
                        receipt,
                    );
                    let mut transferred = ActiveTaint {
                        evidence: flow.evidence.clone(),
                        carrier: transfer.target,
                        uncertain: flow.uncertain
                            || !(transfer.proven_complete || transfer.authored_complete)
                            || !complete,
                        function,
                    };
                    if self.observations.permits(
                        point,
                        ValueFlowObservationPhase::AfterEffects,
                        policy_output,
                        &transferred.function.base,
                        &mut transferred.evidence,
                    ) {
                        emitting = emit(transferred);
                    }
                    emitting
                },
            );
            if !emitting {
                return;
            }
            if !input_rejected
                && !self.plan.value_flow().closed_call_overwrites(
                    call,
                    kind,
                    flow.carrier,
                    caller_conversion_may_run_user_code,
                    call_eligible,
                )
                && !emit(ActiveTaint {
                    uncertain: flow.uncertain || application.abstained,
                    ..flow
                })
            {
                return;
            }
        }
    }
}

#[allow(private_bounds)]
impl<Hook: TaintObservationHook> IdeDataflowProblem for TaintFlowProblem<'_, Hook> {
    type Fact = TaintFact;
    type Value = AttributedTaintValue;
    type EdgeFunction = AttributedTaintFunction;

    fn zero_fact(&self) -> Self::Fact {
        TaintFact::zero()
    }

    fn resolved_call_to_return(&self) -> bool {
        true
    }

    fn withholds_call_entry(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
        callee: &crate::analyzer::semantic::ProcedureHandle,
    ) -> bool {
        self.plan
            .value_flow()
            .withholds_callback_entry(call, callee)
    }

    fn enters_unmodeled_callback(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
        callee: &crate::analyzer::semantic::ProcedureHandle,
    ) -> bool {
        self.plan.value_flow().is_callback_entry(call, callee)
    }

    fn call_replaced_by_model(&self, call: &crate::analyzer::semantic::CallSiteHandle) -> bool {
        self.plan
            .value_flow()
            .curated_model_for_call(call)
            .is_some()
    }

    fn call_replaced_by_proven_model(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
    ) -> bool {
        self.plan
            .value_flow()
            .curated_model_is_proven_complete(call)
    }

    fn call_replaced_by_closed_call(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
        transfers: &crate::analyzer::semantic::icfg::CallTransferSet,
    ) -> bool {
        self.plan
            .value_flow()
            .closed_call_eligible_for_transfers(call, transfers)
    }

    fn snapshot_has_closed_calls(&self) -> bool {
        self.plan.value_flow().has_exact_calls()
    }
    fn snapshot_closed_call_eligible(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
        evidence: &crate::analyzer::semantic::IcfgClosedCallEvidence,
    ) -> bool {
        self.plan
            .value_flow()
            .closed_call_eligible_for_snapshot(call, evidence)
    }
    fn snapshot_closed_call_requires_evidence(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
    ) -> bool {
        self.plan
            .value_flow()
            .curated_model_for_call(call)
            .is_none()
            && call
                .procedure()
                .semantics()
                .certified_call(call.id())
                .is_some()
    }

    fn zero_value(&self) -> Self::Value {
        AttributedTaintValue::exact(self.plan.universe().empty_set())
    }

    fn identity_edge_function(&self) -> Self::EdgeFunction {
        AttributedTaintFunction::exact(self.plan.identity().clone())
    }

    fn is_flow_observation(&self, fact: &Self::Fact) -> bool {
        // A sink-meeting fact records that tainted data reached a bound sink
        // on the current path. It is a terminal observation of the calling
        // context, never a value entering a callee (#1917).
        fact.sink().is_some() || fact.write_gap().is_some()
    }

    fn is_terminal_observation_without_witness(&self, fact: &Self::Fact) -> bool {
        fact.write_gap().is_some()
    }

    fn meet_values(&self, left: &Self::Value, right: &Self::Value) -> Self::Value {
        left.meet(right)
    }

    fn compose_edge_functions(
        &self,
        first: &Self::EdgeFunction,
        second: &Self::EdgeFunction,
    ) -> Self::EdgeFunction {
        first.compose(second)
    }

    fn apply_edge_function(
        &self,
        function: &Self::EdgeFunction,
        value: &Self::Value,
    ) -> Self::Value {
        function.apply(value)
    }

    fn meet_edge_functions(
        &self,
        left: &Self::EdgeFunction,
        right: &Self::EdgeFunction,
    ) -> Self::EdgeFunction {
        left.meet(right)
    }

    fn normal_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        fact: Self::Fact,
        out: &mut dyn DataflowOutput<IdeTransition<Self::Fact, Self::EdgeFunction>>,
    ) {
        let mut filtered = LiveTaintOutput {
            problem: self,
            target: edge.target(),
            output: out,
        };
        self.ordinary_edge_flow(edge, fact, &mut filtered);
    }

    fn call_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        fact: Self::Fact,
        out: &mut dyn DataflowOutput<IdeTransition<Self::Fact, Self::EdgeFunction>>,
    ) {
        let mut filtered = LiveTaintOutput {
            problem: self,
            target: edge.target(),
            output: out,
        };
        self.call_flow(edge, fact, &mut filtered);
    }

    fn return_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        fact: Self::Fact,
        out: &mut dyn DataflowOutput<IdeTransition<Self::Fact, Self::EdgeFunction>>,
    ) {
        let mut filtered = LiveTaintOutput {
            problem: self,
            target: edge.target(),
            output: out,
        };
        self.return_flow(edge, fact, &mut filtered);
    }

    fn call_to_return_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        fact: Self::Fact,
        out: &mut dyn DataflowOutput<IdeTransition<Self::Fact, Self::EdgeFunction>>,
    ) {
        let mut filtered = LiveTaintOutput {
            problem: self,
            target: edge.target(),
            output: out,
        };
        self.boundary_flow(edge, fact, &mut filtered);
    }

    fn exceptional_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        fact: Self::Fact,
        out: &mut dyn DataflowOutput<IdeTransition<Self::Fact, Self::EdgeFunction>>,
    ) {
        let mut filtered = LiveTaintOutput {
            problem: self,
            target: edge.target(),
            output: out,
        };
        self.ordinary_edge_flow(edge, fact, &mut filtered);
    }
}

/// One finite backward taint demand.
///
/// Backward tabulation carries the dense class in the fact topology rather
/// than in an IDE value. That makes every preimage explicit and keeps the
/// kernel's backward contract (which is a finite fact relation) honest. A
/// separate `Hit` variant records a source that can satisfy a demand; hits do
/// not continue past their source point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaintBackwardFact(TaintBackwardFactKind);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum TaintBackwardFactKind {
    Zero,
    Demand {
        carrier: ValueFlowCarrierId,
        sink: TaintBackwardObserver,
        class_index: u16,
        sink_class_index: u16,
        phase: TaintBackwardPhase,
        uncertain: bool,
    },
    Hit {
        source: ValueFlowSourceId,
        sink: TaintBackwardObserver,
        class_index: u16,
        sink_class_index: u16,
        uncertain: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum TaintBackwardObserver {
    Sink(ValueFlowSinkId),
    WriteGap(TaintWriteGapId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum TaintBackwardPhase {
    BeforeEffects,
    AfterEffects,
    PointEntry,
}

impl From<ValueFlowObservationPhase> for TaintBackwardPhase {
    fn from(phase: ValueFlowObservationPhase) -> Self {
        match phase {
            ValueFlowObservationPhase::BeforeEffects => Self::BeforeEffects,
            ValueFlowObservationPhase::AfterEffects => Self::AfterEffects,
        }
    }
}

impl TaintBackwardFact {
    const ZERO: Self = Self(TaintBackwardFactKind::Zero);

    pub const fn zero() -> Self {
        Self::ZERO
    }

    const fn demand(
        carrier: ValueFlowCarrierId,
        sink: TaintBackwardObserver,
        class_index: u16,
        phase: TaintBackwardPhase,
        uncertain: bool,
    ) -> Self {
        Self(TaintBackwardFactKind::Demand {
            carrier,
            sink,
            class_index,
            sink_class_index: class_index,
            phase,
            uncertain,
        })
    }

    const fn hit(
        source: ValueFlowSourceId,
        sink: TaintBackwardObserver,
        class_index: u16,
        sink_class_index: u16,
        uncertain: bool,
    ) -> Self {
        Self(TaintBackwardFactKind::Hit {
            source,
            sink,
            class_index,
            sink_class_index,
            uncertain,
        })
    }

    pub const fn carrier(self) -> Option<ValueFlowCarrierId> {
        match self.0 {
            TaintBackwardFactKind::Demand { carrier, .. } => Some(carrier),
            TaintBackwardFactKind::Zero | TaintBackwardFactKind::Hit { .. } => None,
        }
    }

    pub const fn source(self) -> Option<ValueFlowSourceId> {
        match self.0 {
            TaintBackwardFactKind::Hit { source, .. } => Some(source),
            TaintBackwardFactKind::Zero | TaintBackwardFactKind::Demand { .. } => None,
        }
    }

    pub const fn sink(self) -> Option<ValueFlowSinkId> {
        match self.0 {
            TaintBackwardFactKind::Demand {
                sink: TaintBackwardObserver::Sink(sink),
                ..
            }
            | TaintBackwardFactKind::Hit {
                sink: TaintBackwardObserver::Sink(sink),
                ..
            } => Some(sink),
            _ => None,
        }
    }

    pub const fn class_index(self) -> Option<u16> {
        match self.0 {
            TaintBackwardFactKind::Demand { class_index, .. }
            | TaintBackwardFactKind::Hit { class_index, .. } => Some(class_index),
            TaintBackwardFactKind::Zero => None,
        }
    }

    pub const fn is_uncertain(self) -> bool {
        match self.0 {
            TaintBackwardFactKind::Demand { uncertain, .. }
            | TaintBackwardFactKind::Hit { uncertain, .. } => uncertain,
            TaintBackwardFactKind::Zero => false,
        }
    }

    const fn is_demand(self) -> bool {
        matches!(self.0, TaintBackwardFactKind::Demand { .. })
    }

    const fn is_zero(self) -> bool {
        matches!(self.0, TaintBackwardFactKind::Zero)
    }

    const fn demand_parts(
        self,
    ) -> Option<(
        ValueFlowCarrierId,
        TaintBackwardObserver,
        u16,
        TaintBackwardPhase,
        bool,
    )> {
        match self.0 {
            TaintBackwardFactKind::Demand {
                carrier,
                sink,
                class_index,
                phase,
                uncertain,
                ..
            } => Some((carrier, sink, class_index, phase, uncertain)),
            TaintBackwardFactKind::Zero | TaintBackwardFactKind::Hit { .. } => None,
        }
    }
}

/// A source/sink/class witness discovered by the backward solve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaintBackwardHit {
    source: ValueFlowSourceId,
    sink: ValueFlowSinkId,
    class_index: u16,
    sink_class_index: u16,
    uncertain: bool,
}

impl TaintBackwardHit {
    pub const fn source(self) -> ValueFlowSourceId {
        self.source
    }

    pub const fn sink(self) -> ValueFlowSinkId {
        self.sink
    }

    pub const fn class_index(self) -> u16 {
        self.class_index
    }

    /// The original class demanded at the sink, before inverse transfers.
    pub const fn sink_class_index(self) -> u16 {
        self.sink_class_index
    }

    pub const fn is_uncertain(self) -> bool {
        self.uncertain
    }
}

/// Explicit backward taint problem over a root-scoped bounded ICFG.
pub struct TaintBackwardFlowProblem<'plan> {
    plan: &'plan TaintAnalysisPlan,
    demands: Box<[BackwardSnapshotDemand<TaintBackwardFact>]>,
}

impl<'plan> TaintBackwardFlowProblem<'plan> {
    pub fn new(plan: &'plan TaintAnalysisPlan) -> Self {
        let mut demands = Vec::new();
        for (sink, spec) in plan.value_flow().sinks() {
            let Some(binding) = plan.sink(sink) else {
                continue;
            };
            let Some((_, carrier)) = plan
                .value_flow()
                .sink_bindings_at(spec.point(), spec.phase())
                .find(|(candidate, _)| *candidate == sink)
            else {
                continue;
            };
            let uncertain = !matches!(spec.proof(), ProofStatus::Proven)
                || !matches!(spec.completeness(), EvidenceCompleteness::Complete);
            for class in binding.accepted().iter_dense() {
                let class_index = u16::try_from(class.index()).expect("taint universe fits in u16");
                demands.push(BackwardSnapshotDemand::new(
                    spec.point().clone(),
                    TaintBackwardFact::demand(
                        carrier,
                        TaintBackwardObserver::Sink(sink),
                        class_index,
                        spec.phase().into(),
                        uncertain,
                    ),
                ));
            }
        }
        demands.sort_unstable_by(|left, right| {
            left.point()
                .procedure()
                .semantics()
                .locator()
                .cmp(right.point().procedure().semantics().locator())
                .then_with(|| left.point().id().cmp(&right.point().id()))
                .then_with(|| left.fact().cmp(right.fact()))
        });
        demands.dedup();
        Self {
            plan,
            demands: demands.into_boxed_slice(),
        }
    }

    fn class_id(&self, index: u16) -> Option<TaintClassId> {
        TaintClassId::try_from_index(usize::from(index)).ok()
    }

    fn edge_uncertain(edge: DataflowEdge<'_, TaintBackwardFact>) -> bool {
        let quality = crate::dataflow::edge_transfer_quality(&edge);
        !quality.is_proven() || !quality.is_complete()
    }

    fn demand_with(
        demand: TaintBackwardFact,
        carrier: ValueFlowCarrierId,
        class_index: u16,
        uncertain: bool,
    ) -> TaintBackwardFact {
        let (_, sink, _, phase, original_uncertain) = demand
            .demand_parts()
            .expect("backward carrier mapping only handles demand facts");
        let TaintBackwardFactKind::Demand {
            sink_class_index, ..
        } = demand.0
        else {
            unreachable!()
        };
        TaintBackwardFact(TaintBackwardFactKind::Demand {
            carrier,
            sink,
            class_index,
            sink_class_index,
            phase,
            uncertain: original_uncertain || uncertain,
        })
    }

    fn demand_at_phase(demand: TaintBackwardFact, phase: TaintBackwardPhase) -> TaintBackwardFact {
        let (carrier, sink, class_index, _, uncertain) = demand
            .demand_parts()
            .expect("only demand facts carry a point phase");
        let TaintBackwardFactKind::Demand {
            sink_class_index, ..
        } = demand.0
        else {
            unreachable!()
        };
        TaintBackwardFact(TaintBackwardFactKind::Demand {
            carrier,
            sink,
            class_index,
            sink_class_index,
            phase,
            uncertain,
        })
    }

    fn inverse_phase(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        phase: ValueFlowObservationPhase,
        facts: Vec<TaintBackwardFact>,
    ) -> Vec<TaintBackwardFact> {
        let mut output = Vec::new();
        for fact in facts {
            let Some((carrier, _, class_index, _, _)) = fact.demand_parts() else {
                continue;
            };
            let Some(class) = self.class_id(class_index) else {
                continue;
            };
            let (function, complete) = self.plan.transfer_function(point, phase, carrier);
            for predecessor in function.preimage_class(class).iter_dense() {
                let predecessor_index =
                    u16::try_from(predecessor.index()).expect("taint universe fits in u16");
                output.push(Self::demand_with(
                    fact,
                    carrier,
                    predecessor_index,
                    !complete,
                ));
            }
        }
        output.sort_unstable();
        output.dedup();
        output
    }

    fn append_source_hits(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        phase: ValueFlowObservationPhase,
        facts: &[TaintBackwardFact],
        output: &mut Vec<TaintBackwardFact>,
    ) {
        for fact in facts {
            let Some((carrier, sink, class_index, _, uncertain)) = fact.demand_parts() else {
                continue;
            };
            let Some(class) = self.class_id(class_index) else {
                continue;
            };
            for (source, source_carrier) in self.plan.value_flow().source_bindings_at(point, phase)
            {
                let Some(binding) = self.plan.source(source) else {
                    continue;
                };
                let Some(spec) = self.plan.value_flow().source(source) else {
                    continue;
                };
                if source_carrier != carrier || !binding.classes().contains_dense(class) {
                    continue;
                }
                let TaintBackwardFactKind::Demand {
                    sink_class_index, ..
                } = fact.0
                else {
                    unreachable!()
                };
                output.push(TaintBackwardFact::hit(
                    source,
                    sink,
                    class_index,
                    sink_class_index,
                    uncertain
                        || !matches!(spec.proof(), ProofStatus::Proven)
                        || !matches!(spec.completeness(), EvidenceCompleteness::Complete),
                ));
            }
        }
    }

    fn inverse_local_rules(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        mut facts: Vec<TaintBackwardFact>,
    ) -> Vec<TaintBackwardFact> {
        // The point reverse index retains every local rule in reverse event
        // order. A target-only lookup misses chained rules whose source
        // becomes the next demanded carrier.
        let reverse_views = self
            .plan
            .value_flow()
            .local_rule_views_reverse_at(point)
            .collect::<Vec<_>>();
        for view in reverse_views {
            let mut next = Vec::with_capacity(facts.len().saturating_add(1));
            for fact in facts {
                let Some((carrier, _, class_index, _, uncertain)) = fact.demand_parts() else {
                    next.push(fact);
                    continue;
                };
                if crate::value_flow::rule_invalidates_source(&view)
                    && carrier == view.source
                    && carrier != view.target
                {
                    continue;
                }
                if carrier != view.target {
                    next.push(fact);
                    continue;
                }
                if !crate::value_flow::rule_kills_target(&view) {
                    next.push(fact);
                }
                let predecessors = if view.policy_local {
                    self.plan
                        .local_transform_function(point, view.source, view.target)
                        .unwrap_or_else(|| self.plan.identity())
                        .preimage_class(
                            self.class_id(class_index)
                                .expect("a demand class belongs to the plan universe"),
                        )
                } else {
                    let mut identity = self.plan.universe().empty_set();
                    identity.insert_dense(
                        self.class_id(class_index)
                            .expect("a demand class belongs to the plan universe"),
                    );
                    identity
                };
                for predecessor in predecessors.iter_dense() {
                    next.push(Self::demand_with(
                        fact,
                        view.source,
                        u16::try_from(predecessor.index()).expect("taint universe fits in u16"),
                        uncertain || !view.complete,
                    ));
                }
            }
            next.sort_unstable();
            next.dedup();
            facts = next;
        }
        facts
    }

    fn inverse_point(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        fact: TaintBackwardFact,
        suppress_after_result_source: bool,
        out: &mut Vec<TaintBackwardFact>,
    ) {
        let Some((_, _, _, phase, _)) = fact.demand_parts() else {
            return;
        };
        let mut facts = match phase {
            TaintBackwardPhase::AfterEffects => {
                let mut facts =
                    self.inverse_phase(point, ValueFlowObservationPhase::AfterEffects, vec![fact]);
                if !suppress_after_result_source {
                    self.append_source_hits(
                        point,
                        ValueFlowObservationPhase::AfterEffects,
                        &facts,
                        out,
                    );
                }
                facts = self.inverse_local_rules(point, facts);
                self.inverse_phase(point, ValueFlowObservationPhase::BeforeEffects, facts)
            }
            TaintBackwardPhase::BeforeEffects => {
                self.inverse_phase(point, ValueFlowObservationPhase::BeforeEffects, vec![fact])
            }
            TaintBackwardPhase::PointEntry => vec![fact],
        };
        if !matches!(phase, TaintBackwardPhase::PointEntry) {
            self.append_source_hits(point, ValueFlowObservationPhase::BeforeEffects, &facts, out);
        }
        out.extend(
            facts
                .drain(..)
                .map(|fact| Self::demand_at_phase(fact, TaintBackwardPhase::PointEntry)),
        );
    }

    fn inverse_boundary_classes(&self, labels: &[Box<str>], class_index: u16) -> Vec<u16> {
        let mut removed = self.plan.universe().empty_set();
        for label in labels {
            if let Ok(class) = SourceClassId::new(label.as_ref())
                && let Some(id) = self.plan.universe().class_id(&class)
            {
                removed.insert_dense(id);
            }
        }
        let Some(class) = self.class_id(class_index) else {
            return Vec::new();
        };
        let function = TaintEdgeFunction::kill(&removed);
        function
            .preimage_class(class)
            .iter_dense()
            .map(|id| u16::try_from(id.index()).expect("taint universe fits in u16"))
            .collect()
    }

    /// Compute the backward preimage of a class after a policy-local
    /// input-to-output sanitizer transfer. The policy transfer is kept
    /// separate from the semantic boundary labels so unresolved policy
    /// bindings can conservatively preserve the demand while marking it
    /// uncertain.
    fn inverse_policy_sanitizer_classes(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        input: ValueFlowCarrierId,
        output: ValueFlowCarrierId,
        class_index: u16,
    ) -> Vec<(u16, bool)> {
        let Some(class) = self.class_id(class_index) else {
            return Vec::new();
        };
        let mut classes = vec![(class, false)];
        for sanitizer in self.plan.sanitizers().iter().filter(|sanitizer| {
            sanitizer.point() == point
                && sanitizer.carrier() == input
                && sanitizer.output() == output
                && sanitizer.carrier() != sanitizer.output()
        }) {
            if sanitizer.is_proven() {
                let mut predecessors = Vec::new();
                let function = TaintEdgeFunction::kill(sanitizer.removed());
                for (class, uncertain) in classes {
                    predecessors.extend(
                        function
                            .preimage_class(class)
                            .iter_dense()
                            .map(|predecessor| (predecessor, uncertain)),
                    );
                }
                classes = predecessors;
            }
            if !sanitizer.is_resolved() {
                for (_, uncertain) in &mut classes {
                    *uncertain = true;
                }
            }
        }
        classes
            .into_iter()
            .map(|(class, uncertain)| {
                (
                    u16::try_from(class.index()).expect("taint universe fits in u16"),
                    uncertain,
                )
            })
            .collect()
    }

    fn inverse_edge_carriers(
        &self,
        edge: DataflowEdge<'_, TaintBackwardFact>,
        demand: TaintBackwardFact,
    ) -> Vec<(ValueFlowCarrierId, u16, bool)> {
        let Some((output_carrier, _, class_index, _, uncertain)) = demand.demand_parts() else {
            return Vec::new();
        };
        let edge_uncertain = Self::edge_uncertain(edge);
        match edge.kind() {
            IcfgEdgeKind::Intraprocedural(_) => {
                vec![(output_carrier, class_index, uncertain || edge_uncertain)]
            }
            IcfgEdgeKind::Call => {
                let Some(call) = edge.origin() else {
                    return Vec::new();
                };
                let callee = edge.target().procedure();
                let mut output = Vec::new();
                if self
                    .plan
                    .value_flow()
                    .is_callee_port(output_carrier, callee)
                {
                    output.push((output_carrier, class_index, uncertain || edge_uncertain));
                }
                for index in 0..self.plan.value_flow().carriers().len() {
                    let source = ValueFlowCarrierId::try_from_index(index)
                        .expect("carrier count fits dense ID capacity");
                    for (target, complete) in self.plan.value_flow().call_targets_in_context(
                        call,
                        callee,
                        source,
                        edge.call_context(),
                    ) {
                        if target == output_carrier {
                            for (predecessor_class, sanitizer_uncertain) in self
                                .inverse_policy_sanitizer_classes(
                                    edge.source(),
                                    source,
                                    target,
                                    class_index,
                                )
                            {
                                output.push((
                                    source,
                                    predecessor_class,
                                    uncertain || edge_uncertain || !complete || sanitizer_uncertain,
                                ));
                            }
                        }
                    }
                }
                output
            }
            IcfgEdgeKind::NormalReturn | IcfgEdgeKind::ExceptionalReturn => {
                let Some(call) = edge.origin() else {
                    return Vec::new();
                };
                let callee = edge.source().procedure();
                let mut output = Vec::new();
                // Return targets are indexed by the forward source. Enumerate
                // the finite carrier universe to compute their exact inverse.
                for index in 0..self.plan.value_flow().carriers().len() {
                    let source = ValueFlowCarrierId::try_from_index(index)
                        .expect("carrier count fits dense ID capacity");
                    let targets = match edge.kind() {
                        IcfgEdgeKind::NormalReturn => self
                            .plan
                            .value_flow()
                            .normal_return_targets_in_context(
                                call,
                                callee,
                                source,
                                edge.call_context(),
                            )
                            .collect::<Vec<_>>(),
                        IcfgEdgeKind::ExceptionalReturn => self
                            .plan
                            .value_flow()
                            .exceptional_return_targets_in_context(
                                call,
                                callee,
                                source,
                                edge.call_context(),
                            )
                            .collect::<Vec<_>>(),
                        _ => unreachable!(),
                    };
                    for (target, complete) in targets {
                        if target == output_carrier {
                            output.push((
                                source,
                                class_index,
                                uncertain || edge_uncertain || !complete,
                            ));
                        }
                    }
                }
                output
            }
            IcfgEdgeKind::CallToNormalContinuation
            | IcfgEdgeKind::CallToExceptionalContinuation => {
                let Some(call) = edge.origin() else {
                    return Vec::new();
                };
                let mut output = Vec::new();
                for index in 0..self.plan.value_flow().carriers().len() {
                    let source = ValueFlowCarrierId::try_from_index(index)
                        .expect("carrier count fits dense ID capacity");
                    if source == output_carrier
                        && !self.plan.value_flow().closed_call_overwrites(
                            call,
                            edge.kind(),
                            source,
                            edge.caller_conversion_may_run_user_code(),
                            edge.closed_call_eligible(),
                        )
                    {
                        output.push((source, class_index, uncertain || edge_uncertain));
                    }
                    let mut transfers = Vec::new();
                    let application = self.plan.value_flow().visit_boundary_transfers(
                        call,
                        edge.boundary(),
                        edge.kind(),
                        edge.caller_conversion_may_run_user_code(),
                        edge.closed_call_eligible(),
                        source,
                        |transfer| {
                            if let Some(port) = transfer.output_port.as_ref()
                                && matches!(port.root(), crate::dataflow::SummaryPort::Receiver | crate::dataflow::SummaryPort::Parameter(_))
                            {
                                assert!(self.plan.modeled_write_is_covered(call, port, edge.kind()), "modeled output write lacks a proof or gap observer: call {call:?}, port {port:?}, continuation {:?}; dispatch receipts must accompany write-bearing external summaries", edge.kind());
                            }
                            transfers.push(transfer);
                            true
                        },
                    );
                    for transfer in transfers {
                        if transfer.target != output_carrier {
                            continue;
                        }
                        for (policy_class, sanitizer_uncertain) in self
                            .inverse_policy_sanitizer_classes(
                                edge.source(),
                                transfer.policy_input.unwrap_or(source),
                                transfer.policy_output.unwrap_or(transfer.target),
                                class_index,
                            )
                        {
                            for predecessor_class in self
                                .inverse_boundary_classes(&transfer.removed_labels, policy_class)
                            {
                                output.push((
                                    source,
                                    predecessor_class,
                                    uncertain
                                        || edge_uncertain
                                        || !(transfer.proven_complete
                                            || transfer.authored_complete)
                                        || sanitizer_uncertain,
                                ));
                            }
                        }
                    }
                    if source == output_carrier && application.abstained {
                        output.push((source, class_index, true));
                    }
                }
                output
            }
        }
    }

    fn emit_predecessors(
        &self,
        edge: DataflowEdge<'_, TaintBackwardFact>,
        output_fact: TaintBackwardFact,
        out: &mut dyn DataflowOutput<TaintBackwardFact>,
    ) {
        if output_fact.is_zero() || !output_fact.is_demand() {
            return;
        }
        let mut target_demands = Vec::new();
        self.inverse_point(edge.target(), output_fact, false, &mut target_demands);
        let mut predecessors = Vec::new();
        for target_demand in target_demands {
            if !target_demand.is_demand() {
                predecessors.push(target_demand);
                continue;
            }
            for (carrier, class_index, uncertain) in self.inverse_edge_carriers(edge, target_demand)
            {
                let demand = Self::demand_at_phase(
                    Self::demand_with(target_demand, carrier, class_index, uncertain),
                    TaintBackwardPhase::AfterEffects,
                );
                // The exact call's normal result is never produced on its
                // exceptional continuation. Suppress only that after-effects
                // source observation; keep the demand and all earlier phases.
                let suppress_after_result_source = self.plan.value_flow().has_exact_calls()
                    && edge.kind() == IcfgEdgeKind::CallToExceptionalContinuation
                    && edge.origin().is_some_and(|call| {
                        self.plan.value_flow().is_certified_call(call)
                            && self
                                .plan
                                .value_flow()
                                .is_call_normal_result_carrier(call, carrier)
                    });
                self.inverse_point(
                    edge.source(),
                    demand,
                    suppress_after_result_source,
                    &mut predecessors,
                );
            }
        }
        predecessors.sort_unstable();
        predecessors.dedup();
        for predecessor in predecessors {
            if !out.emit(predecessor) {
                break;
            }
        }
    }
}

impl BackwardSnapshotProblem for TaintBackwardFlowProblem<'_> {
    fn demands(&self, out: &mut dyn DataflowOutput<BackwardSnapshotDemand<Self::Fact>>) {
        for demand in &self.demands {
            if !out.should_continue() {
                return;
            }
            let mut initial = Vec::new();
            self.inverse_point(demand.point(), *demand.fact(), false, &mut initial);
            initial.sort_unstable();
            initial.dedup();
            for fact in initial {
                if !out.emit(BackwardSnapshotDemand::new(demand.point().clone(), fact)) {
                    return;
                }
            }
        }
        for (gap, binding) in self.plan.write_gaps() {
            for (index, class) in self.plan.universe().classes().iter().enumerate() {
                if !out.should_continue() {
                    return;
                }
                let Some(id) = self.plan.universe().class_id(class) else {
                    continue;
                };
                if binding.function.output_for(id).is_empty() {
                    continue;
                }
                let demand = TaintBackwardFact::demand(
                    binding.carrier,
                    TaintBackwardObserver::WriteGap(gap),
                    u16::try_from(index).expect("taint universe fits in u16"),
                    TaintBackwardPhase::AfterEffects,
                    false,
                );
                let mut initial = Vec::new();
                self.inverse_point(&binding.point, demand, false, &mut initial);
                initial.sort_unstable();
                initial.dedup();
                for fact in initial {
                    if !out.emit(BackwardSnapshotDemand::new(binding.point.clone(), fact)) {
                        return;
                    }
                }
            }
        }
    }
}

impl BackwardDistributiveDataflowProblem for TaintBackwardFlowProblem<'_> {
    type Fact = TaintBackwardFact;

    fn zero_fact(&self) -> Self::Fact {
        TaintBackwardFact::zero()
    }

    fn withholds_call_entry(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
        callee: &crate::analyzer::semantic::ProcedureHandle,
    ) -> bool {
        self.plan
            .value_flow()
            .withholds_callback_entry(call, callee)
    }

    /// The forward taint client takes the caller-side continuation of a
    /// resolved call, so the preimage relation must take it too, or a class
    /// the callee neither receives nor returns has no backward path past the
    /// call (#2782).
    fn resolved_call_to_return(&self) -> bool {
        true
    }

    fn snapshot_has_closed_calls(&self) -> bool {
        self.plan.value_flow().has_exact_calls()
    }
    fn snapshot_closed_call_eligible(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
        evidence: &crate::analyzer::semantic::IcfgClosedCallEvidence,
    ) -> bool {
        self.plan
            .value_flow()
            .closed_call_eligible_for_snapshot(call, evidence)
    }
    fn snapshot_closed_call_requires_evidence(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
    ) -> bool {
        self.plan
            .value_flow()
            .curated_model_for_call(call)
            .is_none()
            && call
                .procedure()
                .semantics()
                .certified_call(call.id())
                .is_some()
    }

    fn normal_predecessor_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.emit_predecessors(edge, output_fact, out);
    }

    fn call_predecessor_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.emit_predecessors(edge, output_fact, out);
    }

    fn return_predecessor_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.emit_predecessors(edge, output_fact, out);
    }

    fn call_to_return_predecessor_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.emit_predecessors(edge, output_fact, out);
    }

    fn exceptional_predecessor_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.emit_predecessors(edge, output_fact, out);
    }
}

/// One root-scoped backward taint result.
#[derive(Debug, Clone)]
pub struct TaintBackwardResult {
    result: crate::dataflow::BackwardSnapshotDataflowResult<TaintBackwardFact>,
    hits: Box<[TaintBackwardHit]>,
    write_gaps: Box<[TaintWriteGapId]>,
}

impl TaintBackwardResult {
    pub(crate) fn from_result(
        result: crate::dataflow::BackwardSnapshotDataflowResult<TaintBackwardFact>,
    ) -> Self {
        let mut hits = Vec::new();
        let mut write_gaps = Vec::new();
        for reached in result.reached() {
            let Some(fact) = result.fact(reached.fact()) else {
                continue;
            };
            let TaintBackwardFactKind::Hit {
                source,
                sink,
                class_index,
                sink_class_index,
                uncertain,
            } = fact.0
            else {
                continue;
            };
            match sink {
                TaintBackwardObserver::Sink(sink) => hits.push(TaintBackwardHit {
                    source,
                    sink,
                    class_index,
                    sink_class_index,
                    uncertain,
                }),
                TaintBackwardObserver::WriteGap(gap) => write_gaps.push(gap),
            }
        }
        hits.sort_unstable();
        hits.dedup();
        write_gaps.sort_unstable();
        write_gaps.dedup();
        Self {
            result,
            hits: hits.into_boxed_slice(),
            write_gaps: write_gaps.into_boxed_slice(),
        }
    }

    pub fn hits(&self) -> &[TaintBackwardHit] {
        &self.hits
    }

    pub fn write_gaps(&self) -> &[TaintWriteGapId] {
        &self.write_gaps
    }

    pub const fn termination(&self) -> SolverTermination {
        self.result.termination()
    }

    pub const fn work(&self) -> SolverWork {
        self.result.work()
    }

    pub const fn semantic_work(&self) -> SemanticWork {
        self.result.semantic_work()
    }

    pub const fn coverage(&self) -> &crate::dataflow::DataflowCoverage {
        self.result.coverage()
    }

    pub fn is_complete(&self) -> bool {
        self.result.is_complete() && self.write_gaps.is_empty()
    }

    pub const fn snapshot(&self) -> &crate::analyzer::semantic::IcfgSnapshot {
        self.result.snapshot()
    }

    pub const fn reverse_call_index(&self) -> &crate::dataflow::BackwardCallIndex {
        self.result.reverse_call_index()
    }
}

/// Plan one taint query against an already materialized bounded snapshot.
///
/// Source and sink bindings are projected onto every matching context-specific
/// snapshot node. Their logical binding counts remain separate from those
/// dense node IDs, so multiple bindings at one point are still visible to the
/// planner. Directional transfer fan-out comes from the validated taint plan;
/// callers cannot replace the engine-owned cost proxy with a guess.
///
/// This function only selects a direction; it does not run either solver. In
/// particular, the adapter requires complete reverse semantics before selecting
/// a backward result. With the engine's current capabilities, plus taint's
/// finite preimage relation, the bounded reverse route is supported while
/// summary and witness routes remain forward-only.
/// Capabilities are owned by this adapter rather than caller-supplied, so an
/// external caller cannot claim that an unsupported reverse model is complete.
/// An explicit unsupported request remains a typed planning error instead of
/// being silently downgraded. The adapter always adds the bounded-snapshot and
/// complete-reverse-semantics gates; caller requirements can additionally ask
/// for reusable summaries or normalized witnesses.
pub fn plan_taint_batch_direction(
    plan: &TaintAnalysisPlan,
    snapshot: &IcfgSnapshot,
    request: &DataflowRequest<'_>,
    requirements: DataflowDirectionRequirements,
) -> Result<DataflowDirectionPlan, DataflowDirectionPlanningError> {
    let forward_points = plan
        .sources()
        .iter()
        .map(|binding| {
            plan.value_flow()
                .source(binding.source())
                .expect("validated taint source retains its value-flow source")
                .point()
        })
        .collect::<Vec<_>>();
    let backward_points = plan
        .sinks()
        .iter()
        .map(|binding| {
            plan.value_flow()
                .sink(binding.sink())
                .expect("validated taint sink retains its value-flow sink")
                .point()
        })
        .chain(plan.write_gaps().map(|(_, binding)| &binding.point))
        .collect::<Vec<_>>();
    let forward_seed_nodes = snapshot_node_ids_for_points(snapshot, &forward_points);
    let backward_demand_nodes = snapshot_node_ids_for_points(snapshot, &backward_points);
    let (forward_transfer_fanout, backward_transfer_fanout) =
        plan.directional_transfer_fanout_estimates();
    plan_snapshot_dataflow_direction(
        request,
        snapshot,
        &forward_seed_nodes,
        &backward_demand_nodes,
        forward_transfer_fanout,
        backward_transfer_fanout,
        plan.sources().len(),
        plan.sinks().len().saturating_add(plan.write_gaps().count()),
        taint_query_capabilities(plan),
        requirements,
    )
}

fn taint_query_capabilities(plan: &TaintAnalysisPlan) -> DataflowDirectionCapabilities {
    let mut capabilities = DataflowDirectionCapabilities::current();
    // TaintBackwardFlowProblem computes finite preimages for point transfers,
    // local rules, call/return mappings, and call-to-return boundaries. It
    // retains uncertainty for incomplete evidence, so the bounded reverse
    // relation is implemented even when an individual result is not proven.
    capabilities.backward_reverse_semantics_complete = plan.value_type_barriers().is_empty();
    capabilities
}

/// Solve taint from bound sinks toward their possible source events.
pub fn solve_taint_batch_backward<Provider>(
    root: &ProcedureHandle,
    provider: &Provider,
    plan: &TaintAnalysisPlan,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<TaintBackwardResult, TaintSolveError>
where
    Provider: IcfgProvider + ?Sized,
{
    if !plan.value_type_barriers().is_empty() {
        return Err(TaintSolveError::UnsupportedValueTypeBarriers {
            operation: "backward taint",
        });
    }
    if root != plan.value_flow().root() {
        return Err(TaintSolveError::RootMismatch);
    }
    let problem = TaintBackwardFlowProblem::new(plan);
    let result = solve_backward_with_snapshot(
        root,
        IcfgSnapshotLimits::default(),
        provider,
        &problem,
        semantic_budget,
        request,
    )
    .map_err(TaintSolveError::Backward)?;
    Ok(TaintBackwardResult::from_result(result))
}

pub(crate) fn solve_taint_batch_backward_on_input(
    root: &ProcedureHandle,
    plan: &TaintAnalysisPlan,
    input: IcfgSolveInput<'_>,
    snapshot_work: SemanticWork,
    request: &mut DataflowRequest<'_>,
) -> Result<TaintBackwardResult, TaintSolveError> {
    if !plan.value_type_barriers().is_empty() {
        return Err(TaintSolveError::UnsupportedValueTypeBarriers {
            operation: "backward taint",
        });
    }
    if root != plan.value_flow().root() {
        return Err(TaintSolveError::RootMismatch);
    }
    let problem = TaintBackwardFlowProblem::new(plan);
    let result = crate::dataflow::solve_backward_demands_on_snapshot(
        input,
        &problem,
        snapshot_work,
        request,
    )
    .map_err(TaintSolveError::Backward)?;
    Ok(TaintBackwardResult::from_result(result))
}

pub fn solve_taint_batch_with_summaries<Provider>(
    root: &ProcedureHandle,
    provider: &Provider,
    plan: &TaintAnalysisPlan,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<TaintSummaryResult, TaintSolveError>
where
    Provider: IcfgProvider + ?Sized,
{
    solve_taint_batch_with_witnesses(
        root,
        provider,
        plan,
        WitnessRetentionLimits::disabled(),
        semantic_budget,
        request,
    )
}

pub fn solve_taint_batch_with_witnesses<Provider>(
    root: &ProcedureHandle,
    provider: &Provider,
    plan: &TaintAnalysisPlan,
    witness_retention: WitnessRetentionLimits,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<TaintSummaryResult, TaintSolveError>
where
    Provider: IcfgProvider + ?Sized,
{
    solve_taint_batch_with_witnesses_from_provider(
        root,
        provider,
        plan,
        None,
        witness_retention,
        semantic_budget,
        request,
    )
}

pub fn solve_taint_batch_with_model_receipts<Provider>(
    root: &ProcedureHandle,
    provider: &Provider,
    plan: &TaintAnalysisPlan,
    receipts: &crate::model_attribution::TaintModelReceiptInputs,
    witness_retention: WitnessRetentionLimits,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<TaintSummaryResult, TaintSolveError>
where
    Provider: IcfgProvider + ?Sized,
{
    solve_taint_batch_with_witnesses_from_provider(
        root,
        provider,
        plan,
        Some(receipts),
        witness_retention,
        semantic_budget,
        request,
    )
}

pub(crate) fn solve_taint_batch_with_witnesses_on_input<Provider>(
    root: &ProcedureHandle,
    provider: &Provider,
    plan: &TaintAnalysisPlan,
    input: IcfgSolveInput<'_>,
    witness_retention: WitnessRetentionLimits,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<TaintSummaryResult, TaintSolveError>
where
    Provider: IcfgProvider + ?Sized,
{
    let replay = SnapshotReplayProvider::new(provider, input);
    solve_taint_batch_with_witnesses_from_provider(
        root,
        &replay,
        plan,
        None,
        witness_retention,
        semantic_budget,
        request,
    )
}

fn solve_taint_batch_with_witnesses_from_provider<Provider>(
    root: &ProcedureHandle,
    provider: &Provider,
    plan: &TaintAnalysisPlan,
    receipts: Option<&crate::model_attribution::TaintModelReceiptInputs>,
    witness_retention: WitnessRetentionLimits,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<TaintSummaryResult, TaintSolveError>
where
    Provider: IcfgProvider + ?Sized,
{
    if !plan.value_type_barriers().is_empty() {
        return Err(TaintSolveError::UnsupportedValueTypeBarriers {
            operation: "unrefined forward taint",
        });
    }
    if root != plan.value_flow().root() {
        return Err(TaintSolveError::RootMismatch);
    }
    let input = IdeSummarySolveInput::new(root, &[]).with_witness_retention(witness_retention);
    let mut problem = TaintFlowProblem::new(plan).with_cancellation(request.cancellation);
    if let Some(receipts) = receipts {
        problem = problem.with_model_receipts(receipts);
    }
    let result = if plan.value_flow().has_contextual_bindings() {
        solve_ide_with_summaries_with_call_context(
            input,
            provider,
            &problem,
            OracleLimits::default(),
            semantic_budget,
            request,
        )?
    } else {
        solve_ide_with_summaries(input, provider, &problem, semantic_budget, request)?
    };
    Ok(TaintSummaryResult::from_result(plan, result))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn solve_taint_with_reusable_provider_with_model_receipts<Provider, Reusable>(
    root: &ProcedureHandle,
    provider: &Provider,
    reusable: &mut Reusable,
    plan: &TaintAnalysisPlan,
    receipts: Option<&crate::model_attribution::TaintModelReceiptInputs>,
    witness_retention: WitnessRetentionLimits,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<TaintSummaryResult, TaintSolveError>
where
    Provider: IcfgProvider + ?Sized,
    Reusable: ReusableIdeSummaryProvider<TaintFact, AttributedTaintFunction>,
{
    if !plan.value_type_barriers().is_empty() {
        return Err(TaintSolveError::UnsupportedValueTypeBarriers {
            operation: "reusable taint summaries",
        });
    }
    if root != plan.value_flow().root() {
        return Err(TaintSolveError::RootMismatch);
    }
    let input = IdeSummarySolveInput::new(root, &[]).with_witness_retention(witness_retention);
    let mut problem = TaintFlowProblem::new(plan).with_cancellation(request.cancellation);
    if let Some(receipts) = receipts {
        problem = problem.with_model_receipts(receipts);
    }
    let result = if plan.value_flow().has_contextual_bindings() {
        solve_ide_with_reusable_summaries_with_call_context(
            input,
            provider,
            &problem,
            reusable,
            OracleLimits::default(),
            semantic_budget,
            request,
        )?
    } else {
        solve_ide_with_reusable_summaries(
            input,
            provider,
            &problem,
            reusable,
            semantic_budget,
            request,
        )?
    };
    Ok(TaintSummaryResult::from_result(plan, result))
}

pub use brokk_bifrost_flow_api::taint::error::TaintSolveError;

#[cfg(test)]
mod liveness_tests {
    use super::ProcedureValueLiveness;
    use crate::analyzer::semantic::cfg_algorithms::{
        CfgAlgorithmBudget, CfgAlgorithmError, CfgAlgorithmRequest, DenseUsizeGraph, GenKillFacts,
        live_values,
    };
    use brokk_bifrost_core::cancellation::CancellationToken;

    #[test]
    fn exhausted_liveness_budget_keeps_every_value() {
        let graph = DenseUsizeGraph::new(2, [(0, 1)]);
        let mut facts = GenKillFacts::new(2, 2);
        facts.record_generated(1, 0);
        let cancellation = CancellationToken::default();
        let mut budget = CfgAlgorithmBudget::uniform(0);
        let computed = live_values(
            &graph,
            &facts,
            &mut CfgAlgorithmRequest::new(&mut budget, &cancellation),
        );
        assert!(matches!(
            computed,
            Err(CfgAlgorithmError::ExceededBudget(_))
        ));
        let unavailable = match computed {
            Ok(live) => Some(ProcedureValueLiveness {
                live,
                retained: vec![false; 2],
            }),
            Err(CfgAlgorithmError::ExceededBudget(_)) => None,
            other => panic!("expected budget exhaustion: {other:?}"),
        };
        for value in 0..2 {
            assert!(ProcedureValueLiveness::retains(
                unavailable.as_ref(),
                0,
                value
            ));
        }
    }
}

#[cfg(test)]
#[path = "edge_relations.rs"]
mod edge_relations;

#[cfg(test)]
mod closed_call_replay_tests {
    use super::*;

    #[derive(Default)]
    struct CollectedFacts(Vec<TaintBackwardFact>);

    impl DataflowOutput<TaintBackwardFact> for CollectedFacts {
        fn emit(&mut self, fact: TaintBackwardFact) -> bool {
            self.0.push(fact);
            true
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16963: replay must use the certified call's original context-specific decision"
    )]
    fn closed_call_witness_replay_uses_context_and_keeps_exception_heap() {
        use super::*;
        use crate::analyzer::semantic::ir::ClosedCallTransferForm;
        use crate::analyzer::semantic::oracle::value_flow::ClosedCallSlots;
        use crate::analyzer::semantic::{
            CancellationToken, DispatchBoundaryKind, OracleLimits, SemanticRequest,
            ValueFlowEndpoint, ValueFlowOracle,
        };
        use crate::analyzer::{AnalyzerConfig, Language};
        use crate::dataflow::{FactId, SemanticInputStatus};
        use crate::inline_project::InlineTestProject;
        use crate::taint::{SourceEventKey, TaintSourceBinding, TaintUniverse};
        use crate::value_flow::{
            ValueFlowCarrier, ValueFlowEventKey, ValueFlowEventKind, ValueFlowInput, ValueFlowPlan,
            ValueFlowSourceSpec,
        };

        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", "def run(param):\n    values = [param, 'clean']\n    removed = values.pop(0)\n    selected = values[0]\n    return removed\n\ndef ordinary(values):\n    return values.pop(0)\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("app.py"),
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
        let pop_cert = root
            .semantics()
            .certified_calls()
            .iter()
            .find(|cert| {
                matches!(
                    cert.transfer().form(),
                    ClosedCallTransferForm::RemoveSlot { slot: 0, .. }
                )
            })
            .unwrap();
        let pop = root.semantics().call_site(pop_cert.call()).unwrap();
        let call = root.call_site_handle(pop.id).unwrap();
        let point = root.point_handle(pop.point).unwrap();
        let normal = root
            .point_handle(pop.normal_continuation.target().unwrap())
            .unwrap();
        let exceptional = root
            .point_handle(pop.exceptional_continuation.target().unwrap())
            .unwrap();
        let result = ValueFlowCarrier::for_value(root.value_handle(pop.result.unwrap()).unwrap());
        let thrown = ValueFlowCarrier::for_value(root.value_handle(pop.thrown.unwrap()).unwrap());
        let context = OracleCallContext::empty();
        let outcome = workspace
            .semantic_oracle_provider()
            .procedure_relations(
                &root,
                &context,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        let status = SemanticInputStatus::from_outcome(&outcome);
        let snapshot = outcome.available_value().unwrap().clone();
        let Some(ClosedCallSlots::Available(slots)) = snapshot.closed_call_slots(pop.id) else {
            panic!("pop slots must resolve")
        };
        let location = slots.iter().find(|(slot, _)| *slot == 0).unwrap().1.clone();
        let slot = ValueFlowCarrier::from(&ValueFlowEndpoint::Location(Box::new(location)));
        let source = ValueFlowSourceSpec::new(
            ValueFlowEventKey::at_point(&point, 0, ValueFlowEventKind::Source).unwrap(),
            point.clone(),
            ValueFlowObservationPhase::AfterEffects,
            result.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        let slot_source = ValueFlowSourceSpec::new(
            ValueFlowEventKey::at_point(&point, 1, ValueFlowEventKind::Source).unwrap(),
            point.clone(),
            ValueFlowObservationPhase::BeforeEffects,
            slot.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        let thrown_source = ValueFlowSourceSpec::new(
            ValueFlowEventKey::at_point(&point, 2, ValueFlowEventKind::Source).unwrap(),
            point.clone(),
            ValueFlowObservationPhase::AfterEffects,
            thrown.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        let plan = ValueFlowPlan::try_new(
            root.clone(),
            vec![ValueFlowInput::new(snapshot, status)],
            vec![],
            vec![source, slot_source, thrown_source],
            vec![],
        )
        .unwrap();
        let (source_id, spec) = plan
            .sources()
            .find(|(_, s)| s.carrier() == &result)
            .unwrap();
        let key = spec.key().clone();
        let (slot_source_id, slot_spec) = plan
            .sources()
            .find(|(_, spec)| spec.carrier() == &slot)
            .unwrap();
        let slot_key = slot_spec.key().clone();
        let (thrown_source_id, thrown_spec) = plan
            .sources()
            .find(|(_, spec)| spec.carrier() == &thrown)
            .unwrap();
        let thrown_key = thrown_spec.key().clone();
        let result_id = plan.carrier_id(&result).unwrap();
        let slot_id = plan.carrier_id(&slot).unwrap();
        let thrown_id = plan.carrier_id(&thrown).unwrap();
        let class = SourceClassId::new("untrusted").unwrap();
        let universe = TaintUniverse::new(vec![class.clone()]).unwrap();
        let classes = universe.class_set([&class]).unwrap();
        let taint_plan = TaintAnalysisPlan::new(
            plan,
            universe,
            vec![
                TaintSourceBinding::new(source_id, classes.clone(), SourceEventKey::new(key)),
                TaintSourceBinding::new(
                    slot_source_id,
                    classes.clone(),
                    SourceEventKey::new(slot_key),
                ),
                TaintSourceBinding::new(
                    thrown_source_id,
                    classes.clone(),
                    SourceEventKey::new(thrown_key),
                ),
            ],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let mut eligible = crate::hash::HashSet::default();
        eligible.insert((call.clone(), context.clone()));
        let problem = TaintFlowProblem::new(&taint_plan).with_closed_call_eligible(&eligible);
        let step = |kind, target| {
            SummaryWitnessStep::new(
                SummaryWitnessStepKind::Edge(kind),
                point.clone(),
                Some(target),
                Some(call.clone()),
                Some(DispatchBoundaryKind::Unresolved),
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
                FactId::new(0),
                FactId::new(1),
            )
        };
        let normal_step = step(IcfgEdgeKind::CallToNormalContinuation, normal);
        let exceptional_step = step(IcfgEdgeKind::CallToExceptionalContinuation, exceptional);
        let result_fact = TaintFact::for_carrier(result_id, false);
        assert_eq!(
            problem.source_contribution(source_id, result_fact, &context, &normal_step),
            classes
        );
        assert!(
            problem
                .source_contribution(source_id, result_fact, &context, &exceptional_step)
                .is_empty()
        );
        let other_context = context.extended(call.clone(), OracleLimits::default());
        assert_ne!(context, other_context);
        let class_id = classes.iter_dense().next().unwrap();
        // Backward demand facts independently carry uncertainty, so verify the
        // certified boundary discharges only its own raw dispatch weakness.
        let backward = TaintBackwardFlowProblem::new(&taint_plan);
        let proof = ProofStatus::Unproven("dispatch".into());
        let completeness = EvidenceCompleteness::Partial("dispatch".into());
        let boundary = DispatchBoundaryKind::Unresolved;
        let sink = ValueFlowSinkId::try_from_index(0).unwrap();
        let class_index = u16::try_from(class_id.index()).unwrap();
        let demand = |carrier, uncertain| {
            TaintBackwardFact::demand(
                carrier,
                TaintBackwardObserver::Sink(sink),
                class_index,
                TaintBackwardPhase::BeforeEffects,
                uncertain,
            )
        };
        for (kind, target, carrier) in [
            (
                IcfgEdgeKind::CallToNormalContinuation,
                &normal_step,
                result_id,
            ),
            (
                IcfgEdgeKind::CallToExceptionalContinuation,
                &exceptional_step,
                slot_id,
            ),
        ] {
            let target = target.target().unwrap();
            let edge = DataflowEdge::new(kind, Some(&call), &point, target, &proof, &completeness)
                .with_boundary(&boundary)
                .with_closed_call_eligible(true);
            assert_eq!(edge.proof(), &proof);
            assert_eq!(edge.completeness(), &completeness);
            let predecessors = backward.inverse_edge_carriers(edge, demand(carrier, false));
            assert!(
                predecessors
                    .iter()
                    .any(|(candidate, _, uncertain)| { *candidate == slot_id && !uncertain }),
                "{kind:?}: certified demand retains a certain slot predecessor"
            );
            let inherited = backward.inverse_edge_carriers(edge, demand(carrier, true));
            assert!(
                inherited
                    .iter()
                    .filter(|(candidate, _, _)| *candidate == slot_id)
                    .all(|(_, _, uncertain)| *uncertain)
            );
        }
        let exceptional_edge = DataflowEdge::new(
            IcfgEdgeKind::CallToExceptionalContinuation,
            Some(&call),
            &point,
            exceptional_step.target().unwrap(),
            &proof,
            &completeness,
        )
        .with_boundary(&boundary);
        for refused in [
            exceptional_edge,
            exceptional_edge
                .with_closed_call_eligible(true)
                .with_caller_conversion(true),
        ] {
            assert!(
                backward
                    .inverse_edge_carriers(refused, demand(slot_id, false))
                    .iter()
                    .any(|(candidate, _, uncertain)| *candidate == slot_id && *uncertain)
            );
        }
        let unrelated = DataflowEdge::new(
            IcfgEdgeKind::Intraprocedural(crate::analyzer::semantic::ControlEdgeKind::Normal),
            Some(&call),
            &point,
            exceptional_step.target().unwrap(),
            &proof,
            &completeness,
        )
        .with_closed_call_eligible(true);
        assert!(
            backward
                .inverse_edge_carriers(unrelated, demand(slot_id, false))
                .iter()
                .any(|(candidate, _, uncertain)| *candidate == slot_id && *uncertain)
        );
        // Run the actual backward transfer, including source-point inverse
        // phases. A result source is normal-continuation-only even when exact
        // transfer eligibility is refused; a heap source survives exceptions.
        let hit_sources = |edge, carrier| {
            let mut output = CollectedFacts::default();
            backward.emit_predecessors(edge, demand(carrier, false), &mut output);
            output
                .0
                .into_iter()
                .filter_map(TaintBackwardFact::source)
                .collect::<Vec<_>>()
        };
        let normal_edge = DataflowEdge::new(
            IcfgEdgeKind::CallToNormalContinuation,
            Some(&call),
            &point,
            normal_step.target().unwrap(),
            &proof,
            &completeness,
        )
        .with_boundary(&boundary);
        for eligible in [true, false] {
            assert!(
                hit_sources(normal_edge.with_closed_call_eligible(eligible), result_id)
                    .contains(&source_id),
                "normal result observation must remain available"
            );
            assert!(
                !hit_sources(
                    exceptional_edge.with_closed_call_eligible(eligible),
                    result_id
                )
                .contains(&source_id),
                "exception must not observe the normal result"
            );
            assert!(
                hit_sources(
                    exceptional_edge.with_closed_call_eligible(eligible),
                    slot_id
                )
                .contains(&slot_source_id),
                "exception retains the before-call heap"
            );
            assert!(
                hit_sources(
                    exceptional_edge.with_closed_call_eligible(eligible),
                    thrown_id
                )
                .contains(&thrown_source_id),
                "exceptional source observations remain available"
            );
        }
        assert!(
            !hit_sources(exceptional_edge.with_caller_conversion(true), result_id)
                .contains(&source_id),
            "conversion refusal cannot create the normal result"
        );

        // Ordinary calls retain the existing source-observation semantics.
        let ordinary = artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some("ordinary"))
            .unwrap();
        let ordinary_root = artifact.procedure_handle(ordinary.id()).unwrap();
        let ordinary_site = ordinary_root
            .semantics()
            .call_sites()
            .iter()
            .find(|row| ordinary_root.semantics().certified_call(row.id).is_none())
            .unwrap();
        let ordinary_call = ordinary_root.call_site_handle(ordinary_site.id).unwrap();
        let ordinary_point = ordinary_root.point_handle(ordinary_site.point).unwrap();
        let ordinary_exception = ordinary_root
            .point_handle(ordinary_site.exceptional_continuation.target().unwrap())
            .unwrap();
        let ordinary_carrier = ValueFlowCarrier::for_value(
            ordinary_root
                .value_handle(ordinary_site.result.unwrap())
                .unwrap(),
        );
        let relations = workspace
            .semantic_oracle_provider()
            .procedure_relations(
                &ordinary_root,
                &context,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        let ordinary_source = ValueFlowSourceSpec::new(
            ValueFlowEventKey::at_point(&ordinary_point, 0, ValueFlowEventKind::Source).unwrap(),
            ordinary_point.clone(),
            ValueFlowObservationPhase::AfterEffects,
            ordinary_carrier.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        let ordinary_plan = ValueFlowPlan::try_new(
            ordinary_root.clone(),
            vec![ValueFlowInput::new(
                relations.available_value().unwrap().clone(),
                SemanticInputStatus::from_outcome(&relations),
            )],
            vec![],
            vec![ordinary_source],
            vec![],
        )
        .unwrap();
        let (ordinary_source_id, ordinary_spec) = ordinary_plan.sources().next().unwrap();
        let ordinary_key = ordinary_spec.key().clone();
        let ordinary_carrier_id = ordinary_plan.carrier_id(&ordinary_carrier).unwrap();
        let ordinary_universe = TaintUniverse::new(vec![class.clone()]).unwrap();
        let ordinary_classes = ordinary_universe.class_set([&class]).unwrap();
        let ordinary_taint = TaintAnalysisPlan::new(
            ordinary_plan,
            ordinary_universe,
            vec![TaintSourceBinding::new(
                ordinary_source_id,
                ordinary_classes,
                SourceEventKey::new(ordinary_key),
            )],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let ordinary_backward = TaintBackwardFlowProblem::new(&ordinary_taint);
        let ordinary_edge = DataflowEdge::new(
            IcfgEdgeKind::CallToExceptionalContinuation,
            Some(&ordinary_call),
            &ordinary_point,
            &ordinary_exception,
            &proof,
            &completeness,
        )
        .with_boundary(&boundary);
        let mut ordinary_output = CollectedFacts::default();
        ordinary_backward.emit_predecessors(
            ordinary_edge,
            demand(ordinary_carrier_id, false),
            &mut ordinary_output,
        );
        assert!(
            ordinary_output
                .0
                .iter()
                .any(|fact| fact.source() == Some(ordinary_source_id)),
            "ordinary exceptional handling is unchanged"
        );

        let demanded = [(class_id, classes.clone())];
        let slot_fact = TaintFact::for_carrier(slot_id, false);
        assert_eq!(
            problem.witness_step_preimages(
                slot_fact,
                result_fact,
                &context,
                &normal_step,
                &demanded
            ),
            vec![classes.clone()]
        );
        assert!(
            problem.witness_step_preimages(
                slot_fact,
                result_fact,
                &other_context,
                &normal_step,
                &demanded
            )[0]
            .is_empty()
        );
        assert_eq!(
            problem.witness_step_preimages(
                slot_fact,
                slot_fact,
                &context,
                &exceptional_step,
                &demanded
            ),
            vec![classes]
        );
    }
}
