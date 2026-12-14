//! Composition over small hand-built port graphs. The procedures, points and
//! carriers are real (the plan validates them), but every flow, dispatch and
//! caller comes from a hand-written fake provider.

mod chain_tests;

use std::sync::Arc;

use brokk_bifrost_test_macros::hardwon;

use super::*;
use crate::dataflow::{SemanticInputStatus, SolverTermination, UnmodeledCallBehavior};
use crate::inline_project::InlineTestProject;
use crate::taint::compose::provider::ModelOutputRefusal;
use crate::taint::output_product::{
    OutputProductError, OutputReportRow, OutputSanitizerDeclineKind, OutputSanitizerDeclineRow,
};
use crate::taint::{
    SourceClassId, SourceEventKey, TaintAnalysisPlan, TaintClassSet, TaintEdgeFunction,
    TaintFindingReport, TaintSanitizerBinding, TaintSinkBinding, TaintSourceBinding,
    TaintTransformBinding, TaintUniverse,
};
use crate::value_flow::{
    AuthoredArmClosure, DurableCallSiteKey, DurableProcedureKey, ValueFlowCarrier,
    ValueFlowEventKey, ValueFlowEventKind, ValueFlowInput, ValueFlowObservationPhase,
    ValueFlowPlan, ValueFlowSinkSpec, ValueFlowSourceSpec,
};
use brokk_bifrost_analysis::analyzer::semantic::partial_flow::{
    HeapSelector, PartialFlow, PartialFlowOutcome, PartialFlowPort, PortId, ProcedurePartialFlows,
};
use brokk_bifrost_analysis::analyzer::semantic::{
    AbstractObject, AbstractObjectIdentity, AccessPathTail, CallSiteId, CandidateCoverage,
    EvidenceCompleteness, MemoryLocationId, ObjectCardinality, OracleCallContext, ProcedureHandle,
    ProofStatus, SemanticBudget, SemanticCallSite, SemanticRequest, ValueFlowOracle,
    ValueFlowRelation, ValueFlowSnapshot,
};
use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::hash::HashMap;

const SOURCE: &str = r#"fn origin(seed: i32) -> i32 {
    let made = seed;
    made
}

fn helper(input: i32) -> i32 {
    let kept = input;
    kept
}

fn caller(arg: i32) -> i32 {
    let before = arg;
    let cleaned = helper(before);
    cleaned
}

fn target(value: i32) -> i32 {
    let seen = value;
    seen
}

fn other(v: i32) -> i32 {
    let w = v;
    w
}

fn fill(slot: &mut i32, made: i32) {
    let value = made;
    *slot = value;
}

fn show(slot: &i32) -> i32 {
    let seen = *slot;
    seen
}

fn pair(input: i32) -> i32 {
    let mut cell = input;
    fill(&mut cell, 1);
    show(&cell)
}
"#;

const NAMES: [&str; 8] = [
    "origin", "helper", "caller", "target", "other", "fill", "show", "pair",
];

const BUDGET: CompositionBudget = CompositionBudget {
    max_procedures: 64,
    max_hops: 4096,
    max_callers_per_procedure: 16,
};

/// The fixture's procedures with their relation snapshots.
struct Fixture {
    procedures: HashMap<&'static str, ProcedureHandle>,
    inputs: Vec<ValueFlowInput<ValueFlowSnapshot>>,
    first_relation: HashMap<&'static str, ValueFlowRelation>,
}

fn fixture() -> Fixture {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", SOURCE)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("src/lib.rs"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .expect("fixture semantics materialize")
        .available_value()
        .cloned()
        .expect("fixture semantics remain available");
    let oracle = workspace.semantic_oracle_provider();
    let mut procedures = HashMap::default();
    let mut inputs = Vec::new();
    let mut first_relation = HashMap::default();
    for name in NAMES {
        let handle = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some(name)
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("the fixture declares every named procedure");
        let mut budget = SemanticBudget::default();
        let outcome = oracle
            .procedure_relations(
                &handle,
                &OracleCallContext::empty(),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("relations project");
        let status = SemanticInputStatus::from_outcome(&outcome);
        let snapshot = outcome
            .available_value()
            .expect("relations are available")
            .clone();
        first_relation.insert(
            name,
            snapshot
                .relations()
                .first()
                .expect("every fixture procedure has a relation")
                .clone(),
        );
        inputs.push(ValueFlowInput::new(snapshot, status));
        procedures.insert(name, handle);
    }
    Fixture {
        procedures,
        inputs,
        first_relation,
    }
}

fn class(name: &str) -> SourceClassId {
    SourceClassId::new(name).expect("valid class")
}

impl Fixture {
    /// `pair`'s calls of `fill` and `show`, in source order.
    fn pair_calls(&self) -> (CallSiteId, CallSiteId) {
        let calls = self.procedures["pair"]
            .semantics()
            .call_sites()
            .iter()
            .filter(|call| !call.arguments.is_empty())
            .collect::<Vec<_>>();
        let [into_fill, into_show] = calls.as_slice() else {
            panic!("pair calls fill and show: {calls:#?}");
        };
        (into_fill.id, into_show.id)
    }

    /// The fixture's one real call: `helper(before)` in `caller`.
    fn helper_call(&self) -> &SemanticCallSite {
        self.procedures["caller"]
            .semantics()
            .call_sites()
            .iter()
            .find(|call| call.arguments.len() == 1 && call.result.is_some())
            .expect("caller calls helper with one argument")
    }

    /// A plan with a source of class `alpha` in each of `sources` and a sink
    /// accepting `alpha` and `beta` in each of `sinks`. `removed` adds a
    /// sanitizer at `helper(before)` that removes those classes.
    fn plan(
        &self,
        sources: &[&'static str],
        sinks: &[&'static str],
        removed: Option<&[&str]>,
    ) -> TaintAnalysisPlan {
        let source_specs = sources
            .iter()
            .map(|name| {
                let relation = &self.first_relation[name];
                ValueFlowSourceSpec::new(
                    ValueFlowEventKey::at_point(relation.point(), 0, ValueFlowEventKind::Source)
                        .expect("source key"),
                    relation.point().clone(),
                    ValueFlowObservationPhase::BeforeEffects,
                    ValueFlowCarrier::from(&relation.source),
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                )
            })
            .collect::<Vec<_>>();
        let sink_specs = sinks
            .iter()
            .map(|name| {
                let relation = &self.first_relation[name];
                ValueFlowSinkSpec::new(
                    ValueFlowEventKey::at_point(relation.point(), 0, ValueFlowEventKind::Sink)
                        .expect("sink key"),
                    relation.point().clone(),
                    ValueFlowObservationPhase::AfterEffects,
                    ValueFlowCarrier::from(&relation.target),
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                )
            })
            .collect::<Vec<_>>();
        let value_flow = ValueFlowPlan::try_new(
            self.procedures[sinks[0]].clone(),
            self.inputs.clone(),
            Vec::new(),
            source_specs,
            sink_specs,
        )
        .expect("the value-flow plan builds");
        let universe = TaintUniverse::new(vec![class("alpha"), class("beta")]).expect("universe");
        let alpha = universe.class_set([&class("alpha")]).expect("alpha");
        let every = universe.class_set(universe.classes()).expect("every class");
        let sources = value_flow
            .sources()
            .map(|(id, spec)| {
                TaintSourceBinding::new(id, alpha.clone(), SourceEventKey::new(spec.key().clone()))
            })
            .collect();
        let sinks = value_flow
            .sinks()
            .map(|(id, _)| TaintSinkBinding::new(id, every.clone()))
            .collect();
        let sanitizers = removed
            .map(|removed| {
                let caller = &self.procedures["caller"];
                let call = self.helper_call();
                let carrier = |value| {
                    value_flow
                        .carrier_id(&ValueFlowCarrier::Value(
                            caller.value_handle(value).expect("call value"),
                        ))
                        .expect("the call's values are plan carriers")
                };
                let removed = removed.iter().map(|name| class(name)).collect::<Vec<_>>();
                TaintSanitizerBinding::resolved_with_output(
                    caller.point_handle(call.point).expect("call point"),
                    ValueFlowObservationPhase::AfterEffects,
                    0,
                    carrier(call.arguments[0].value),
                    carrier(call.result.expect("helper returns")),
                    universe.class_set(removed.iter()).expect("removed classes"),
                )
            })
            .into_iter()
            .collect();
        TaintAnalysisPlan::new(value_flow, universe, sources, sinks, sanitizers, Vec::new())
            .expect("the taint plan builds")
    }
}

fn seed_of_source(plan: &TaintAnalysisPlan, procedure: &ProcedureHandle) -> InteriorSeed {
    let (_, spec) = plan
        .value_flow()
        .sources()
        .find(|(_, spec)| spec.point().procedure() == procedure)
        .expect("the procedure holds a source");
    InteriorSeed::Source {
        selected_entry: spec.selected_entry().cloned(),
        point: spec.point().id(),
        phase: spec.phase(),
        carrier: spec.carrier().clone(),
    }
}

fn sink_in(plan: &TaintAnalysisPlan, procedure: &ProcedureHandle) -> FakeTarget {
    let (_, spec) = plan
        .value_flow()
        .sinks()
        .find(|(_, spec)| spec.point().procedure() == procedure)
        .expect("the procedure holds a sink");
    FakeTarget::Observe(InteriorObservation::Sink {
        point: spec.point().id(),
        phase: spec.phase(),
        carrier: spec.carrier().clone(),
    })
}

/// Where a fake interior flow arrives.
#[derive(Debug, Clone)]
enum FakeTarget {
    Observe(InteriorObservation),
    Port(PartialFlowPort),
}

/// A hand-written provider over in-memory graphs. Anything not configured is
/// empty and complete; the unmodeled-call behavior is the default, paranoid,
/// and a call has no fallback ports unless they are configured.
#[derive(Default)]
struct FakeGraph {
    static_reads: std::cell::Cell<usize>,
    replay_selected: Option<brokk_bifrost_analysis::analyzer::semantic::ExactProcedureIdentity>,
    static_status: SemanticInputStatus,
    static_cause: Option<IncompleteCause>,
    static_refusal: Option<brokk_bifrost_analysis::analyzer::semantic::CandidateLocatorRefusal>,
    frontier_candidates: Option<HashMap<DurableProcedureKey, Vec<CallSiteId>>>,
    frontier_procedure: Option<DurableProcedureKey>,
    extra_candidate: Option<(DurableProcedureKey, CallSiteId)>,
    frontier_decisions: std::cell::RefCell<Vec<DurableCallSiteKey>>,
    selected_empty_inventory:
        Option<brokk_bifrost_analysis::analyzer::semantic::ExactProcedureIdentity>,
    selected_empty_head: Option<brokk_bifrost_analysis::analyzer::semantic::ExactProcedureIdentity>,
    selected_empty_pair_reads: std::cell::Cell<usize>,
    head_receipt_budget: std::cell::Cell<bool>,
    late_budget_procedure: Option<DurableProcedureKey>,
    late_budget_strict_only: bool,
    late_budget_active: std::cell::Cell<bool>,
    inventory_reads: std::cell::RefCell<Vec<DurableProcedureKey>>,
    inventory_before_entry: std::cell::RefCell<Vec<DurableProcedureKey>>,
    partial_reads: std::cell::RefCell<Vec<DurableProcedureKey>>,
    frontier_projection_reads: std::cell::Cell<usize>,
    interior_reads: std::cell::RefCell<Vec<(DurableProcedureKey, bool)>>,
    candidate_inputs: bool,
    refuse_decision: bool,
    refuse_inventory: bool,
    refuse_frontier_after_filter: bool,
    persistent_frontier_refusal: bool,
    frontier_refusals: std::cell::Cell<usize>,
    track_frontier_reservations: bool,
    frontier_reservations_made: std::cell::Cell<usize>,
    frontier_leases: Arc<std::sync::atomic::AtomicUsize>,
    cancel_on_resolve: Option<usize>,
    error_on_resolve: Option<usize>,
    decision_leases: Arc<std::sync::atomic::AtomicUsize>,
    endpoint_projections: bool,
    handles: HashMap<DurableProcedureKey, ProcedureHandle>,
    flows: HashMap<DurableProcedureKey, Arc<ProcedurePartialFlows>>,
    barriers: bool,
    barrier_proven_match: bool,
    barrier_witness_value: bool,
    barrier_witness_partial: bool,
    partitioned_source: Option<(DurableProcedureKey, InteriorSeed, TaintEdgeFunction)>,
    filtering: std::cell::Cell<bool>,
    strict: std::cell::Cell<bool>,
    undecided: std::collections::HashSet<DurableProcedureKey>,
    strict_alternative: std::collections::HashSet<DurableProcedureKey>,
    check_reads: std::cell::Cell<usize>,
    strict_witnesses: std::cell::RefCell<std::collections::HashSet<SourceEventKey>>,
    blocked: std::collections::HashSet<DurableProcedureKey>,
    filtered_flows: HashMap<DurableProcedureKey, Arc<ProcedurePartialFlows>>,
    filtered_crossed: HashMap<DurableProcedureKey, Box<[CallSiteId]>>,
    proof_reads: std::cell::RefCell<Vec<DurableCallSiteKey>>,
    store_writes: Vec<StoreWriteObservation>,
    store_links: HashMap<(DurableProcedureKey, PartialFlowPort), StoreChannelLinks>,

    interior: HashMap<DurableProcedureKey, Vec<(InteriorSeed, FakeTarget)>>,
    interior_completeness: HashMap<DurableProcedureKey, Completeness>,
    /// Interiors whose witness runs fail with this completeness, while the
    /// search's runs without witnesses still answer.
    witness_run_failures: HashMap<DurableProcedureKey, Completeness>,
    /// Barrier replay failures must also affect runs without witnesses.
    replay_run_failures: HashMap<DurableProcedureKey, Completeness>,
    replayed_interiors: std::cell::RefCell<Vec<DurableProcedureKey>>,
    /// When set, witness runs after the first `n` fail with this completeness,
    /// so a later report pass fails where the main one answered.
    witness_runs_before_failure: Option<(usize, Completeness)>,
    witness_runs_made: std::cell::Cell<usize>,
    openness: HashMap<DurableProcedureKey, Openness>,
    /// `missing_return_openness` answers; absent procedures are closed.
    missing_return: HashMap<DurableProcedureKey, Openness>,
    uncertain_interior: bool,
    dispatches: HashMap<DurableCallSiteKey, Dispatch>,
    object_predecessors: Vec<(ObjectAnchorSite, PartialFlowPort, TaintEdgeFunction)>,
    certified_object_port: Option<PartialFlowPort>,
    selected_origin_target:
        Option<brokk_bifrost_analysis::analyzer::semantic::UnmaterializedExternalTarget>,
    handoffs: HashMap<DurableCallSiteKey, Vec<CallHandoff<TaintEdgeFunction>>>,
    callers: HashMap<DurableProcedureKey, Callers>,
    parents: HashMap<DurableProcedureKey, DurableProcedureKey>,
    models: HashMap<DurableCallSiteKey, CallModel>,
    model_content_cause: Option<IncompleteCause>,
    model_content_consults: std::cell::Cell<usize>,
    behavior: UnmodeledCallBehavior,
    fallbacks: HashMap<DurableCallSiteKey, FallbackPorts>,
    closed_transfers: HashMap<
        DurableCallSiteKey,
        brokk_bifrost_analysis::analyzer::semantic::ClosedCallExitTransfer,
    >,
    closed_candidates: Option<Vec<CallSiteId>>,
    closed_transfer_reads: std::cell::Cell<usize>,
    closed_ordinary: bool,
    endpoints: HashMap<DurableProcedureKey, ProcedureEndpoints>,
    /// Procedures whose endpoints the search asked for, in order.
    entered: std::cell::RefCell<Vec<DurableProcedureKey>>,
    /// The quality `source_evidence` answers for a source with unknown
    /// evidence.
    judgment: Option<HopQuality>,
    /// The sources whose evidence the report stage asked for, in order.
    judged: std::cell::RefCell<Vec<SourceEventKey>>,
}

struct FakeDecisionLease(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for FakeDecisionLease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

fn partial_flows(ports: &[PartialFlowPort], flows: &[(usize, usize)]) -> ProcedurePartialFlows {
    ProcedurePartialFlows::new(
        PartialFlowOutcome::Complete,
        None,
        ports.to_vec(),
        flows
            .iter()
            .map(|&(from, to)| PartialFlow {
                from: PortId::try_from_index(from).expect("port id"),
                to: PortId::try_from_index(to).expect("port id"),
                uncertain: false,
                crossed: vec![Box::default()].into_boxed_slice(),
            })
            .collect(),
        false,
        true,
        Vec::new(),
    )
}

impl FakeGraph {
    fn new(fixture: &Fixture) -> Self {
        Self {
            handles: fixture
                .procedures
                .values()
                .map(|handle| (handle.durable_key(), handle.clone()))
                .collect(),
            ..Self::default()
        }
    }

    /// Stored flows of one procedure over `ports`, as `(from, to)` indexes.
    fn stored(
        &mut self,
        procedure: &ProcedureHandle,
        ports: &[PartialFlowPort],
        flows: &[(usize, usize)],
    ) {
        self.flows.insert(
            procedure.durable_key(),
            Arc::new(partial_flows(ports, flows)),
        );
    }

    fn interior(&mut self, procedure: &ProcedureHandle, seed: InteriorSeed, target: FakeTarget) {
        self.interior
            .entry(procedure.durable_key())
            .or_default()
            .push((seed, target));
    }

    fn route(
        &mut self,
        caller: &ProcedureHandle,
        call: CallSiteId,
        candidates: Vec<DispatchCandidate>,
        completeness: Completeness,
    ) {
        self.dispatches.insert(
            (caller.durable_key(), call),
            Dispatch {
                candidates,
                completeness,
                continuation: HopQuality::CERTAIN,
                external_body_unavailable: None,
            },
        );
    }
}

impl CompositionProvider for FakeGraph {
    fn static_loads(
        &self,
        _: &crate::value_flow::DurableProcedureKey,
        _: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
    ) -> Result<crate::taint::compose::StaticLoadInventory, Self::Error> {
        self.static_reads.set(self.static_reads.get() + 1);
        if self.static_refusal.is_some() {
            return Err("static acquisition refused".into());
        }
        Ok(crate::taint::compose::StaticLoadInventory {
            selected: self.replay_selected,
            locations: Vec::new(),
            status: self.static_status,
            cause: self.static_cause,
        })
    }

    fn replay_static_loads(
        &self,
        procedure: &DurableProcedureKey,
        recorded: Option<&brokk_bifrost_analysis::analyzer::semantic::ExactProcedureIdentity>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<crate::taint::compose::StaticLoadInventory>, Self::Error> {
        if recorded.is_some() && recorded == self.replay_selected.as_ref() {
            Ok(None)
        } else {
            self.static_loads(procedure, request).map(Some)
        }
    }

    fn acquisition_refusal(
        &self,
        error: &Self::Error,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::CandidateLocatorRefusal> {
        (error == "static acquisition refused")
            .then_some(self.static_refusal)
            .flatten()
    }

    fn head_replay_failure(&self, receipt: HeadReplayReceipt) -> Option<HeadReplayFailure> {
        if self.late_budget_active.get() || receipt == HeadReplayReceipt::BUDGET_REFUSED {
            Some(HeadReplayFailure::Budget)
        } else if receipt == HeadReplayReceipt::UNAVAILABLE {
            Some(HeadReplayFailure::Content)
        } else {
            None
        }
    }

    fn candidate_input_support(&self) -> CompositionProviderInputSupport {
        if self.candidate_inputs {
            CompositionProviderInputSupport::PolicyInputs
        } else {
            CompositionProviderInputSupport::Unsupported
        }
    }

    fn closed_call_candidates(
        &self,
        procedure: &DurableProcedureKey,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<super::provider::ClosedCallCandidates, Self::Error> {
        use super::provider::ClosedCallCandidates;
        self.inventory_reads.borrow_mut().push(procedure.clone());
        if !self.entered.borrow().contains(procedure) {
            self.inventory_before_entry
                .borrow_mut()
                .push(procedure.clone());
        }
        if self.frontier_procedure.as_ref() == Some(procedure)
            && let Some(identity) = self.selected_empty_inventory
        {
            return Ok(ClosedCallCandidates::SelectedEmpty(identity));
        }
        if let Some(inventory) = &self.frontier_candidates {
            return Ok(match inventory.get(procedure) {
                Some(calls) if !calls.is_empty() => ClosedCallCandidates::Available {
                    calls: calls.clone().into_boxed_slice(),
                    reservation: Box::new(()),
                },
                _ => ClosedCallCandidates::Empty,
            });
        }
        if self.refuse_inventory && self.frontier_procedure.as_ref() == Some(procedure) {
            return Ok(ClosedCallCandidates::Refused);
        }
        if let Some((owner, call)) = &self.extra_candidate
            && owner == procedure
        {
            return Ok(ClosedCallCandidates::Available {
                calls: vec![*call].into_boxed_slice(),
                reservation: Box::new(()),
            });
        }
        if self
            .frontier_procedure
            .as_ref()
            .is_some_and(|key| key != procedure)
        {
            return Ok(ClosedCallCandidates::Empty);
        }
        Ok(match &self.closed_candidates {
            None => ClosedCallCandidates::Unavailable,
            Some(calls) if calls.is_empty() => ClosedCallCandidates::Empty,
            Some(calls) => ClosedCallCandidates::Available {
                calls: calls.clone().into_boxed_slice(),
                reservation: Box::new(()),
            },
        })
    }

    fn supports_call_frontier(&self) -> bool {
        self.frontier_procedure.is_some() || self.frontier_candidates.is_some()
    }

    fn selected_empty_partial_flows(
        &self,
        procedure: &DurableProcedureKey,
        expected: brokk_bifrost_analysis::analyzer::semantic::ExactProcedureIdentity,
        request: &mut SemanticRequest<'_>,
    ) -> Result<
        Option<(
            Arc<ProcedurePartialFlows>,
            super::provider::ProjectedPartialFlows<Self::Function>,
        )>,
        Self::Error,
    > {
        self.selected_empty_pair_reads
            .set(self.selected_empty_pair_reads.get() + 1);
        if self.selected_empty_head != Some(expected) {
            return Ok(None);
        }
        let head = self.partial_flows(procedure, request)?;
        let partitions = self.projected_partial_flows(procedure, request)?;
        Ok(Some((head, partitions)))
    }

    fn reserve_call_frontier(&self, _: usize) -> Option<Box<dyn std::any::Any + Send + Sync>> {
        if self.refuse_frontier_after_filter
            && self.filtering.get()
            && (self.persistent_frontier_refusal || self.frontier_refusals.get() == 0)
        {
            self.frontier_refusals.set(self.frontier_refusals.get() + 1);
            None
        } else if self.track_frontier_reservations {
            self.frontier_reservations_made
                .set(self.frontier_reservations_made.get() + 1);
            self.frontier_leases
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Some(Box::new(FakeDecisionLease(Arc::clone(
                &self.frontier_leases,
            ))))
        } else {
            Some(Box::new(()))
        }
    }

    fn reserve_call_decision(
        &self,
        _: &ClosedCallDecision<Self::Function>,
        _: usize,
    ) -> Option<Box<dyn std::any::Any + Send + Sync>> {
        if self.refuse_decision {
            return None;
        }
        self.decision_leases
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Some(Box::new(FakeDecisionLease(Arc::clone(
            &self.decision_leases,
        ))))
    }

    fn resolve_closed_call(
        &self,
        call: &DurableCallSiteKey,
        _: &ProcedurePartialFlows,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ClosedCallDecision<Self::Function>, Self::Error> {
        self.frontier_decisions.borrow_mut().push(call.clone());
        let transfer = self.closed_call_transfer(
            call,
            brokk_bifrost_analysis::analyzer::semantic::CallContinuationKind::Normal,
            request,
        )?;
        let (dispatch, model) = self.dispatch(call, request)?;
        if self.error_on_resolve == Some(self.frontier_decisions.borrow().len()) {
            return Err("injected decision acquisition failure".to_owned());
        }
        if self.cancel_on_resolve == Some(self.frontier_decisions.borrow().len()) {
            request.cancellation.cancel();
        }
        Ok(ClosedCallDecision {
            transfer,
            exceptional: None,
            dispatch,
            model,
        })
    }

    fn projected_partial_flows(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<super::provider::ProjectedPartialFlows<Self::Function>, Self::Error> {
        let head = self.partial_flows(procedure, request)?;
        let receipt = if self.head_receipt_budget.get() {
            HeadReplayReceipt::BUDGET_REFUSED
        } else {
            HeadReplayReceipt::LEGACY
        };
        Ok(vec![(None, head, Default::default(), receipt)])
    }

    fn projected_partial_flows_for_calls(
        &self,
        procedure: &DurableProcedureKey,
        _masks: brokk_bifrost_analysis::analyzer::semantic::partial_flow::CallProjectionMasks<'_>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<FrontierProjections<Self::Function>, Self::Error> {
        self.frontier_projection_reads
            .set(self.frontier_projection_reads.get() + 1);
        let head = self.partial_flows(procedure, request)?;
        Ok(FrontierProjections {
            baseline: Some(head.clone()),
            partitions: vec![(
                None,
                head,
                Default::default(),
                if self.head_receipt_budget.get() {
                    HeadReplayReceipt::BUDGET_REFUSED
                } else {
                    HeadReplayReceipt::LEGACY
                },
            )],
            ..FrontierProjections::default()
        })
    }

    fn projected_interior_flows(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Vec<(Option<TaintEdgeFunction>, InteriorFlows)>, Self::Error> {
        let mut plain = self.interior_flows(procedure, seeds, observations, witnesses, request)?;
        let mut partitions = if let Some((_, selected_seed, function)) = self
            .partitioned_source
            .as_ref()
            .filter(|(selected, _, _)| selected == procedure)
        {
            let mut partition = plain.clone();
            partition
                .flows
                .retain(|flow| seeds.get(flow.seed) == Some(selected_seed));
            plain
                .flows
                .retain(|flow| seeds.get(flow.seed) != Some(selected_seed));
            if witnesses {
                let value = self.handles[procedure].semantics().values()[0].id;
                for flow in &mut partition.flows {
                    for step in flow.witness.iter_mut().flat_map(|steps| steps.iter_mut()) {
                        step.target = Some(value);
                    }
                }
            }
            vec![(None, plain), (Some(function.clone()), partition)]
        } else {
            vec![(None, plain)]
        };
        if self.barrier_witness_value && self.filtering.get() {
            // Both scalar and member projections use the same classifier.
            let handle = &self.handles[procedure];
            let observation = brokk_bifrost_analysis::analyzer::semantic::BarrierObservation::new(
                handle
                    .point_handle(handle.semantics().entry_point())
                    .unwrap(),
                handle.semantics().values()[1].id,
                brokk_bifrost_analysis::analyzer::semantic::ObservationPhase::BeforeEffects,
            );
            let checks = self.value_type_barrier_checks(&[observation], request)?;
            if checks.iter().any(|check| {
                matches!(
                check.decision,
                brokk_bifrost_analysis::analyzer::semantic::ValueTypeBarrierDecision::ProvenMatch
            )
            }) {
                for (_, interior) in &mut partitions {
                    interior.flows.clear();
                }
            }
        }
        Ok(partitions)
    }

    fn projected_interior_flows_for_calls(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        _masks: brokk_bifrost_analysis::analyzer::semantic::partial_flow::CallProjectionMasks<'_>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<FrontierInteriors<Self::Function>, Self::Error> {
        self.frontier_projection_reads
            .set(self.frontier_projection_reads.get() + 1);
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
    fn endpoint_projections_enabled(&self) -> bool {
        self.endpoint_projections
    }

    type Error = String;
    type Fact = TaintClassSet;
    type Function = TaintEdgeFunction;

    fn object_relation(
        &self,
        _procedure: &DurableProcedureKey,
        at: &Endpoint,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<ObjectRelation<Self::Fact, Self::Function>, Self::Error> {
        let Endpoint::Object(anchor) = at else {
            return Ok(ObjectRelation::none());
        };
        Ok(ObjectRelation {
            sources: Vec::new(),
            predecessors: self
                .object_predecessors
                .iter()
                .filter(|(site, _, _)| site == &anchor.site)
                .map(|(_, port, function)| ObjectPredecessor {
                    from: Endpoint::Port(port.clone()),
                    function: function.clone(),
                    quality: HopQuality::CERTAIN,
                })
                .collect(),
            complete: true,
            cross_call: true,
        })
    }

    fn certified_object_origin(
        &self,
        _root: &ObjectAnchor,
        _call: &DurableCallSiteKey,
        port: &PartialFlowPort,
        gap: &ExternalBodyUnavailableGap,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<Option<()>, Self::Error> {
        Ok((self.certified_object_port.as_ref() == Some(port)
            && self
                .selected_origin_target
                .as_ref()
                .is_some_and(|target| gap.matches_origin_target(target)))
        .then_some(()))
    }

    fn call_handoffs(
        &self,
        call: &DurableCallSiteKey,
        _candidate: &DispatchCandidate,
        exit: CallHandoffExit,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<CallHandoffInventory<Self::Function>, Self::Error> {
        Ok(CallHandoffInventory {
            handoffs: self
                .handoffs
                .get(call)
                .into_iter()
                .flatten()
                .filter(|handoff| handoff.binding.exit == exit)
                .cloned()
                .collect(),
            complete: false,
        })
    }

    fn store_writes(&self) -> Vec<StoreWriteObservation> {
        self.store_writes.clone()
    }

    fn store_links(
        &self,
        procedure: &DurableProcedureKey,
        output: &PartialFlowPort,
    ) -> StoreChannelLinks {
        self.store_links
            .get(&(procedure.clone(), output.clone()))
            .cloned()
            .unwrap_or_default()
    }

    fn has_value_type_barriers(&self) -> bool {
        self.barriers
    }

    fn filter_value_type_barriers(&self, _chop: &std::collections::HashSet<DurableProcedureKey>) {
        self.filtering.set(true);
        self.strict.set(false);
    }

    fn strict_value_type_barriers(&self, _chop: &std::collections::HashSet<DurableProcedureKey>) {
        self.strict.set(true);
    }

    fn value_type_barrier_checks(
        &self,
        observations: &[brokk_bifrost_analysis::analyzer::semantic::BarrierObservation],
        _request: &mut SemanticRequest<'_>,
    ) -> Result<Vec<ValueTypeBarrierCheck>, Self::Error> {
        self.check_reads
            .set(self.check_reads.get() + observations.len());
        Ok(observations
            .iter()
            .map(|observation| ValueTypeBarrierCheck {
                id: "boolean".into(),
                observation: observation.clone(),
                predicate: brokk_bifrost_analysis::analyzer::semantic::ValueTypePredicate::IntrinsicBool,
                decision: if self.barrier_proven_match {
                    brokk_bifrost_analysis::analyzer::semantic::ValueTypeBarrierDecision::ProvenMatch
                } else if self
                    .undecided
                    .contains(&observation.point().procedure().durable_key())
                    && observation.value()
                        == observation.point().procedure().semantics().values()[1].id
                {
                    brokk_bifrost_analysis::analyzer::semantic::ValueTypeBarrierDecision::Undecided(
                        brokk_bifrost_analysis::analyzer::semantic::ValueTypeBarrierReason::UnknownType,
                    )
                } else {
                    brokk_bifrost_analysis::analyzer::semantic::ValueTypeBarrierDecision::ProvenNonMatch
                },
            })
            .collect())
    }

    fn reset_value_type_witnesses(&self) {
        self.strict_witnesses.borrow_mut().clear();
    }

    fn retain_strict_value_type_witness(
        &self,
        source: &BoundSource,
        _sink: crate::value_flow::ValueFlowSinkId,
    ) {
        self.strict_witnesses
            .borrow_mut()
            .insert(source.origin.clone());
    }

    fn prepare_value_type_witness(
        &self,
        source: &BoundSource,
        _sink: crate::value_flow::ValueFlowSinkId,
    ) {
        let strict = self.strict_witnesses.borrow().contains(&source.origin);
        self.strict.set(strict);
        self.late_budget_active.set(
            (!self.late_budget_strict_only || strict)
                && self
                    .late_budget_procedure
                    .as_ref()
                    .is_some_and(|procedure| source.point.procedure().durable_key() == *procedure),
        );
    }

    fn partial_flows(
        &self,
        procedure: &DurableProcedureKey,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<Arc<ProcedurePartialFlows>, Self::Error> {
        self.partial_reads.borrow_mut().push(procedure.clone());
        if self.filtering.get()
            && let Some(flows) = self.filtered_flows.get(procedure)
        {
            return Ok(Arc::clone(flows));
        }
        Ok(self
            .flows
            .get(procedure)
            .cloned()
            .unwrap_or_else(|| Arc::new(partial_flows(&[], &[]))))
    }

    fn interior_flows(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<InteriorFlows, Self::Error> {
        self.interior_reads
            .borrow_mut()
            .push((procedure.clone(), witnesses));
        let handle = self.handles[procedure].clone();
        if self.filtering.get() && !witnesses {
            self.replayed_interiors.borrow_mut().push(procedure.clone());
            if let Some(failure) = self.replay_run_failures.get(procedure) {
                return Ok(InteriorFlows {
                    procedure: handle,
                    flows: Vec::new(),
                    completeness: failure.clone(),
                });
            }
        }
        if witnesses && let Some(failure) = self.witness_run_failures.get(procedure) {
            return Ok(InteriorFlows {
                procedure: handle,
                flows: Vec::new(),
                completeness: failure.clone(),
            });
        }
        if witnesses && let Some((answered, failure)) = &self.witness_runs_before_failure {
            let made = self.witness_runs_made.get();
            self.witness_runs_made.set(made + 1);
            if made >= *answered {
                return Ok(InteriorFlows {
                    procedure: handle,
                    flows: Vec::new(),
                    completeness: failure.clone(),
                });
            }
        }
        let entry = handle.semantics().entry_point();
        let mut flows = Vec::new();
        for (seed, target) in self.interior.get(procedure).into_iter().flatten() {
            if self.filtering.get() && self.blocked.contains(procedure) {
                continue;
            }
            if self.strict.get()
                && self.undecided.contains(procedure)
                && !self.strict_alternative.contains(procedure)
            {
                continue;
            }
            let Some(seed) = seeds.iter().position(|requested| requested == seed) else {
                continue;
            };
            let target = match target {
                FakeTarget::Observe(observation) => {
                    let Some(index) = observations
                        .iter()
                        .position(|requested| requested == observation)
                    else {
                        continue;
                    };
                    InteriorTarget::Observation(index)
                }
                FakeTarget::Port(port) => InteriorTarget::Port(port.clone()),
            };
            flows.push(InteriorFlow {
                seed,
                target,
                uncertain: self.uncertain_interior,
                crossed: vec![if self.filtering.get() {
                    self.filtered_crossed
                        .get(procedure)
                        .cloned()
                        .unwrap_or_default()
                } else {
                    Box::default()
                }]
                .into_boxed_slice(),
                witness: witnesses.then(|| {
                    vec![InteriorWitnessStep {
                        point: entry,
                        event: 0,
                        source: None,
                        target: (self.barrier_witness_value || self.undecided.contains(procedure)).then(|| {
                            // Strict selection chooses a different value
                            // path; the classifier's answer never depends
                            // on which filter consumes it.
                            let index = if let Some((selected_procedure, selected_seed, _)) = &self.partitioned_source {
                                usize::from(selected_procedure == procedure && seeds.get(seed) == Some(selected_seed))
                            } else {
                                usize::from(!self.strict.get())
                            };
                            handle.semantics().values()[index].id
                        }),
                        phase: brokk_bifrost_analysis::analyzer::semantic::ObservationPhase::BeforeEffects,
                    }]
                    .into_boxed_slice()
                }),
            });
        }
        Ok(InteriorFlows {
            procedure: handle,
            flows,
            completeness: if witnesses && self.barrier_witness_partial {
                Completeness::content("controlled member witness partial")
            } else {
                self.interior_completeness
                    .get(procedure)
                    .cloned()
                    .unwrap_or(Completeness::Complete)
            },
        })
    }

    fn certify_model_content_refusal(&self, _request: &mut SemanticRequest<'_>) -> IncompleteCause {
        self.model_content_consults
            .set(self.model_content_consults.get() + 1);
        self.model_content_cause
            .unwrap_or(IncompleteCause::Operational(OperationalCause::Provider))
    }

    fn dispatch(
        &self,
        call: &DurableCallSiteKey,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<(Dispatch, Option<CallModel>), Self::Error> {
        self.proof_reads.borrow_mut().push(call.clone());
        let dispatch = self.dispatches.get(call).cloned().unwrap_or(Dispatch {
            candidates: Vec::new(),
            completeness: Completeness::Complete,
            continuation: HopQuality::CERTAIN,
            external_body_unavailable: None,
        });
        Ok((dispatch, self.models.get(call).cloned()))
    }

    fn callers(
        &self,
        procedure: &DurableProcedureKey,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<Callers, Self::Error> {
        Ok(self.callers.get(procedure).cloned().unwrap_or(Callers {
            calls: Vec::new(),
            completeness: Completeness::Complete,
        }))
    }

    fn lexical_parent(
        &self,
        procedure: &DurableProcedureKey,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<Option<DurableProcedureKey>, Self::Error> {
        Ok(self.parents.get(procedure).cloned())
    }

    fn authored_models(&self) -> Vec<Box<[AuthoredArmClosure]>> {
        self.models
            .values()
            .filter_map(|model| model.authored.clone())
            .collect()
    }

    fn unmodeled_call_behavior(&self) -> UnmodeledCallBehavior {
        self.behavior
    }

    fn fallback_ports(
        &self,
        call: &DurableCallSiteKey,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<FallbackPorts, Self::Error> {
        Ok(self.fallbacks.get(call).cloned().unwrap_or(FallbackPorts {
            inputs: Box::default(),
            outputs: Box::default(),
        }))
    }

    fn closed_call_transfer(
        &self,
        call: &DurableCallSiteKey,
        exit: brokk_bifrost_analysis::analyzer::semantic::CallContinuationKind,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<ClosedCallTransfer, Self::Error> {
        use brokk_bifrost_analysis::analyzer::semantic::{
            CallContinuationKind, ClosedCallExitTransfer, ClosedCallResult,
        };
        self.closed_transfer_reads
            .set(self.closed_transfer_reads.get() + 1);
        Ok(self.closed_transfers.get(call).map_or(
            if self.closed_ordinary {
                ClosedCallTransfer::Ordinary
            } else {
                ClosedCallTransfer::Unsupported
            },
            |normal| {
                ClosedCallTransfer::Exact(match exit {
                    CallContinuationKind::Normal => normal.clone(),
                    CallContinuationKind::Exceptional => ClosedCallExitTransfer {
                        edges: vec![],
                        overwritten_slots: vec![],
                        result: ClosedCallResult::FreshException,
                    },
                })
            },
        ))
    }

    fn missing_return_openness(
        &self,
        procedure: &DurableProcedureKey,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<Openness, Self::Error> {
        Ok(self
            .missing_return
            .get(procedure)
            .cloned()
            .unwrap_or(Openness::Closed))
    }

    fn openness(
        &self,
        procedure: &DurableProcedureKey,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<Openness, Self::Error> {
        Ok(self
            .openness
            .get(procedure)
            .cloned()
            .unwrap_or(Openness::Closed))
    }

    fn endpoints(
        &self,
        procedure: &DurableProcedureKey,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<ProcedureEndpoints, Self::Error> {
        self.entered.borrow_mut().push(procedure.clone());
        Ok(self
            .endpoints
            .get(procedure)
            .cloned()
            .unwrap_or_else(ProcedureEndpoints::none))
    }

    fn source_evidence(
        &self,
        source: &BoundSource,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<HopQuality, Self::Error> {
        self.judged.borrow_mut().push(source.origin.clone());
        Ok(self
            .judgment
            .expect("a test that leaves evidence unknown configures its judgment"))
    }
}

fn compose(
    plan: &TaintAnalysisPlan,
    graph: &FakeGraph,
    budget: CompositionBudget,
) -> ComposeOutcome {
    let cancellation = CancellationToken::default();
    let mut semantic_budget = SemanticBudget::default();
    compose_taint_batch(
        plan,
        graph,
        budget,
        &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
    )
    .expect("composition runs")
}

#[test]
fn replayed_open_gap_does_not_acquire_after_cancellation() {
    let fixture = fixture();
    let graph = FakeGraph::new(&fixture);
    let gap = Incompleteness::Open {
        procedure: fixture.procedures["pair"].durable_key(),
        static_identity: None,
        static_locations: Box::default(),
        residual: Box::default(),
        residual_causes: Box::default(),
        relation_cause: None,
        cause: IncompleteCause::Content,
        blocked: None,
        status: SemanticInputStatus::Complete,
        reason: "replayed".into(),
    };
    let cancellation = CancellationToken::default();
    cancellation.cancel();
    let mut budget = SemanticBudget::default();
    let result = reacquire_replayed_gap(
        gap,
        &graph,
        &mut SemanticRequest::new(&mut budget, &cancellation),
    )
    .unwrap();
    assert_eq!(result, Incompleteness::Cancelled);
    assert_eq!(graph.static_reads.get(), 0);
}

#[test]
fn replayed_open_gap_classifies_locator_refusal() {
    use brokk_bifrost_analysis::analyzer::semantic::{
        CandidateLocatorRefusal, ProcedureInterpretation,
    };
    let fixture = fixture();
    let procedure = &fixture.procedures["pair"];
    let mut graph = FakeGraph::new(&fixture);
    graph.static_refusal = Some(
        CandidateLocatorRefusal::CandidateAlternateLocatorUntranslated {
            procedure: procedure.id(),
            minted: ProcedureInterpretation::CandidateAlternate,
            selected: ProcedureInterpretation::Base,
        },
    );
    let gap = Incompleteness::Open {
        procedure: procedure.durable_key(),
        static_identity: None,
        static_locations: Box::default(),
        residual: Box::default(),
        residual_causes: Box::default(),
        relation_cause: None,
        cause: IncompleteCause::Content,
        blocked: None,
        status: SemanticInputStatus::Complete,
        reason: "replayed".into(),
    };
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let result = reacquire_replayed_gap(
        gap,
        &graph,
        &mut SemanticRequest::new(&mut budget, &cancellation),
    )
    .unwrap();
    assert!(
        matches!(result, Incompleteness::ExecutionRoots { cause: IncompleteCause::Content, reason }
        if reason.contains("candidate_alternate_locator_untranslated"))
    );
}

#[test]
fn replayed_open_gap_reuses_only_the_selected_body_inventory() {
    let fixture = fixture();
    let selected = fixture.procedures["pair"].exact_identity();
    let mut graph = FakeGraph::new(&fixture);
    graph.replay_selected = Some(selected);
    let gap = Incompleteness::Open {
        procedure: fixture.procedures["pair"].durable_key(),
        static_identity: Some(selected),
        static_locations: Box::default(),
        residual: Box::default(),
        residual_causes: Box::default(),
        relation_cause: None,
        cause: IncompleteCause::Content,
        blocked: None,
        status: SemanticInputStatus::Complete,
        reason: "replayed".into(),
    };
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let mut request = SemanticRequest::new(&mut budget, &cancellation);
    assert_eq!(
        reacquire_replayed_gap(gap.clone(), &graph, &mut request).unwrap(),
        gap
    );
    assert_eq!(graph.static_reads.get(), 0);
    graph.replay_selected = Some(fixture.procedures["caller"].exact_identity());
    let refreshed = reacquire_replayed_gap(gap, &graph, &mut request).unwrap();
    assert_eq!(graph.static_reads.get(), 1);
    assert!(
        matches!(refreshed, Incompleteness::Open { static_identity, .. }
        if static_identity == graph.replay_selected)
    );
}

#[test]
fn replayed_open_gap_keeps_fresh_operational_status() {
    let fixture = fixture();
    let mut graph = FakeGraph::new(&fixture);
    graph.static_status = SemanticInputStatus::Unproven;
    graph.static_cause = Some(IncompleteCause::Operational(OperationalCause::Budget(
        BudgetLane::Semantic,
    )));
    let gap = Incompleteness::Open {
        procedure: fixture.procedures["pair"].durable_key(),
        static_identity: None,
        static_locations: Box::default(),
        residual: Box::default(),
        residual_causes: Box::default(),
        relation_cause: None,
        cause: IncompleteCause::Content,
        blocked: None,
        status: SemanticInputStatus::Complete,
        reason: "replayed".into(),
    };
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let result = reacquire_replayed_gap(
        gap,
        &graph,
        &mut SemanticRequest::new(&mut budget, &cancellation),
    )
    .unwrap();
    assert!(matches!(
        result,
        Incompleteness::Open {
            status: SemanticInputStatus::Unproven,
            cause: IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Semantic)),
            ..
        }
    ));
    assert_eq!(graph.static_reads.get(), 1);
}

#[test]
fn static_inventory_operational_status_survives_openness_sweep() {
    let fixture = fixture();
    let plan = fixture.plan(&["pair"], &["pair"], None);
    let mut graph = FakeGraph::new(&fixture);
    graph.static_status = SemanticInputStatus::Unproven;
    graph.static_cause = Some(IncompleteCause::Operational(OperationalCause::Budget(
        BudgetLane::Semantic,
    )));
    let outcome = compose(&plan, &graph, BUDGET);
    assert!(graph.static_reads.get() > 0);
    assert!(
        outcome.incompleteness.iter().any(|gap| matches!(
            gap,
            Incompleteness::Open {
                cause: IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Semantic)),
                status: SemanticInputStatus::Unproven,
                ..
            }
        )),
        "{:?}",
        outcome.incompleteness
    );
}

fn registry_scratch_for_owner_count(count: usize) -> usize {
    use brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap;
    let owners: Vec<_> = (0..count).map(|_| vec![0u8].into_boxed_slice()).collect();
    let mut reference = RetainedHeap::bounded(usize::MAX);
    for owner in &owners {
        assert!(reference.allocation(owner.as_ptr() as usize, owner.len()));
    }
    reference.scratch_bytes()
}

fn classes(plan: &TaintAnalysisPlan, names: &[&str]) -> TaintClassSet {
    let names = names.iter().map(|name| class(name)).collect::<Vec<_>>();
    plan.universe()
        .class_set(names.iter())
        .expect("classes of the universe")
}

fn result(call: CallSiteId) -> PartialFlowPort {
    PartialFlowPort::CallResult {
        call,
        ordinal: None,
    }
}

fn argument(call: CallSiteId, ordinal: u32) -> PartialFlowPort {
    PartialFlowPort::CallArgument { call, ordinal }
}

fn parameter(ordinal: u32) -> PartialFlowPort {
    PartialFlowPort::Parameter { ordinal }
}

/// A candidate that binds argument 0 to parameter 0 and returns its normal
/// return as the call's result.
fn plain_candidate(procedure: &ProcedureHandle, call: CallSiteId) -> DispatchCandidate {
    DispatchCandidate {
        procedure: procedure.durable_key(),
        binding_cause: IncompleteCause::Content,
        incomplete_ports: Box::default(),
        written_heap_ports: None,
        arguments: vec![(argument(call, 0), parameter(0))].into_boxed_slice(),
        implicit_receiver: false,
        writeback: Box::default(),
        returns: vec![(PartialFlowPort::NormalReturn, result(call))].into_boxed_slice(),
    }
}

#[test]
#[hardwon("0dfc03d1a4b7: dispatch census omitted incomplete port allocations")]
fn dispatch_census_counts_incomplete_ports() {
    use brokk_bifrost_analysis::analyzer::semantic::CallBindingPortIncomplete;
    use brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap;

    let fixture = fixture();
    let mut candidate = plain_candidate(&fixture.procedures["target"], CallSiteId::new(40));
    let census = |candidate: &DispatchCandidate| {
        let mut heap = RetainedHeap::default();
        super::inputs::retained_dispatch_candidate(&mut heap, candidate);
        heap.bytes()
    };
    let before = census(&candidate);
    candidate.incomplete_ports =
        vec![(parameter(0), CallBindingPortIncomplete::OpenBinding)].into_boxed_slice();
    assert_eq!(
        census(&candidate) - before,
        std::mem::size_of_val(&candidate.incomplete_ports[..])
    );
}

/// One finding of class `alpha` at the only sink, from the only source.
fn assert_single_alpha_finding(plan: &TaintAnalysisPlan, report: &TaintFindingReport) {
    assert_eq!(report.findings().len(), 1, "{report:#?}");
    let finding = &report.findings()[0];
    assert_eq!(finding.classes(), &classes(plan, &["alpha"]));
    assert_eq!(finding.origins().origins().len(), 1);
}

#[test]
fn output_v10_sanitizer_decline_is_rejected() {
    let fixture = fixture();
    let plan = fixture.plan(&["origin", "target"], &["target"], None);
    let target = &fixture.procedures["target"];
    let mut graph = callee_return_graph(&fixture, &plan, Completeness::Complete);
    graph.interior(
        target,
        seed_of_source(&plan, target),
        sink_in(&plan, target),
    );
    let report = compose(&plan, &graph, BUDGET).report;
    let mut old =
        OutputReportRow::encode(&plan, report.findings()[0].key().sink().site(), &report).unwrap();
    old["version"] = 10.into();
    let anchor = old["anchor"].clone();
    old["sanitizer_declines"] = serde_json::json!([{ "point": anchor, "point_id": 0, "target_id": null, "location": old["anchor"], "label": "old decline" }]);
    old.as_object_mut()
        .unwrap()
        .remove("unproven_decline_policy_labels");
    old.as_object_mut()
        .unwrap()
        .remove("kill_selector_gap_policies");
    assert_eq!(
        OutputReportRow::decode(old).unwrap_err(),
        OutputProductError::Corrupt
    );
}

#[test]
#[hardwon("#8896: older Output rows could bypass the typed modeled-receiver payload contract")]
fn output_product_round_trips_two_origins_and_a_witness() {
    let fixture = fixture();
    let plan = fixture.plan(&["origin", "target"], &["target"], None);
    let target = &fixture.procedures["target"];
    let mut graph = callee_return_graph(&fixture, &plan, Completeness::Complete);
    graph.interior(
        target,
        seed_of_source(&plan, target),
        sink_in(&plan, target),
    );
    let report = compose(&plan, &graph, BUDGET).report;
    assert_eq!(report.findings().len(), 1, "{report:#?}");
    let finding = &report.findings()[0];
    assert_eq!(finding.origins().evidence().len(), 2, "{finding:#?}");
    assert!(
        finding
            .origins()
            .evidence()
            .iter()
            .flat_map(|origin| origin.witnesses())
            .any(|witness| !witness.steps().is_empty())
    );
    let encoded = OutputReportRow::encode(&plan, finding.key().sink().site(), &report)
        .expect("encode complete composed report");
    let decoded = OutputReportRow::decode_for_plan(&plan, encoded.clone())
        .expect("decode output product for its compile");
    assert!(
        !decoded.report_evidence_complete(),
        "missing witness evidence stays open"
    );
    assert_eq!(serde_json::to_value(decoded).unwrap(), encoded);
    assert_eq!(encoded["version"], 11);
    let mut typed = OutputReportRow::decode(encoded.clone()).unwrap();
    let step = typed
        .witnesses
        .iter()
        .flat_map(|witness| &witness.steps)
        .next()
        .unwrap()
        .clone();
    typed.unproven_decline_policy_labels = vec![("probe".to_owned(), "untrusted".to_owned())];
    typed.kill_selector_gap_policies = vec!["probe".to_owned()];
    typed.unproven_guard_declines.push(
        brokk_bifrost_flow_api::taint::output_product::OutputUnprovenGuardDeclineRow {
            policy: "probe".to_owned(),
            procedure: step.source.clone(),
            removes: vec!["untrusted".to_owned()],
        },
    );
    let mut duplicate = typed.clone();
    duplicate
        .unproven_guard_declines
        .push(duplicate.unproven_guard_declines[0].clone());
    assert_eq!(duplicate.validate(), Err(OutputProductError::Corrupt));
    let mut duplicate = typed.clone();
    duplicate.unproven_guard_declines[0]
        .removes
        .push("untrusted".to_owned());
    assert_eq!(duplicate.validate(), Err(OutputProductError::Corrupt));
    typed.sanitizer_declines.push(OutputSanitizerDeclineRow {
        policies: vec!["probe".to_owned()],
        removes: vec!["untrusted".to_owned()],
        kind: OutputSanitizerDeclineKind::Unproven,
        point: step.source.clone(),
        point_id: step.source_point,
        target_id: step.target_point,
        location: step.source,
        label: "guard declined".to_owned(),
    });
    let mut duplicate = typed.clone();
    duplicate
        .kill_selector_gap_policies
        .push("probe".to_owned());
    assert_eq!(duplicate.validate(), Err(OutputProductError::Corrupt));
    let mut duplicate = typed.clone();
    duplicate.sanitizer_declines[0]
        .removes
        .push("untrusted".to_owned());
    assert_eq!(duplicate.validate(), Err(OutputProductError::Corrupt));
    let mut duplicate = typed.clone();
    duplicate.sanitizer_declines[0]
        .policies
        .push("probe".to_owned());
    assert_eq!(duplicate.validate(), Err(OutputProductError::Corrupt));
    let mut duplicate = typed.clone();
    duplicate
        .unproven_decline_policy_labels
        .push(("probe".to_owned(), "untrusted".to_owned()));
    assert_eq!(duplicate.validate(), Err(OutputProductError::Corrupt));
    let typed_json = serde_json::to_value(&typed).unwrap();
    assert_eq!(OutputReportRow::decode(typed_json.clone()).unwrap(), typed);
    for field in [
        "unproven_guard_declines",
        "unproven_decline_policy_labels",
        "kill_selector_gap_policies",
    ] {
        let mut missing = typed_json.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert_eq!(
            OutputReportRow::decode(missing).unwrap_err(),
            OutputProductError::Corrupt
        );
    }
    let mut missing_procedure = typed_json.clone();
    missing_procedure["witnesses"][0]["steps"][0]
        .as_object_mut()
        .unwrap()
        .remove("source_procedure");
    assert_eq!(
        OutputReportRow::decode(missing_procedure).unwrap_err(),
        OutputProductError::Corrupt
    );
    let mut missing_kind = typed_json;
    missing_kind["sanitizer_declines"][0]
        .as_object_mut()
        .unwrap()
        .remove("kind");
    assert_eq!(
        OutputReportRow::decode(missing_kind).unwrap_err(),
        OutputProductError::Corrupt
    );
    let mut empty = encoded.clone();
    empty["findings"] = serde_json::json!([]);
    empty["witnesses"] = serde_json::json!([]);
    empty["retained_witnesses"] = 0.into();
    empty["retained_witness_steps"] = 0.into();
    assert!(OutputReportRow::decode(empty.clone()).is_ok());
    // The version is an exact fence: every earlier version is rejected too.
    for old_version in [1, 2, 3, 4, 5, 6, 7, 8, 9, 10] {
        let mut old = encoded.clone();
        old["version"] = old_version.into();
        assert_eq!(
            OutputReportRow::decode(old).unwrap_err(),
            OutputProductError::Corrupt
        );

        let mut old_empty = empty.clone();
        old_empty["version"] = old_version.into();
        assert_eq!(
            OutputReportRow::decode(old_empty).unwrap_err(),
            OutputProductError::Corrupt
        );
    }

    assert!(encoded["findings"][0].get("model_receipt").is_none());
    let receipt = brokk_bifrost_flow_api::model_attribution::model_receipt_from_full(
        vec![
            brokk_bifrost_flow_api::model_attribution::ModelContributor {
                role: brokk_bifrost_flow_api::model_attribution::ModelContributorRole::Summary,
                pack_digest: "a".repeat(64),
                record_id: "selected-summary".into(),
                built_from: "0.4.23".into(),
                resolved: "0.4.25".into(),
                direction: "older_artifact".into(),
                mismatch_kinds: vec!["version_nearby".into()],
                selection_rule_id: "cargo-compatible-nearest".into(),
                selection_rule_version: 1,
            },
        ],
        brokk_bifrost_flow_api::model_attribution::SUMMARY_RECEIPT_CAP,
    );
    let mut attributed = encoded.clone();
    attributed["findings"][0]["model_receipt"] = serde_json::to_value(&receipt).unwrap();
    let replayed = OutputReportRow::decode_for_plan(&plan, attributed.clone())
        .expect("persisted attributed output row replays");
    assert_eq!(replayed.findings[0].model_receipt.as_ref(), Some(&receipt));
    assert_eq!(serde_json::to_value(replayed).unwrap(), attributed);
    for (built, resolved, direction) in [
        ("invalid", "0.4.25", "older_artifact"),
        ("0.4.23", "invalid", "older_artifact"),
        ("0.4.23", "0.4.25", "newer_artifact"),
        ("0.4.25", "0.4.23", "older_artifact"),
        ("0.4.23", "0.4.23", "older_artifact"),
    ] {
        let mut malformed = attributed.clone();
        let contributor = &mut malformed["findings"][0]["model_receipt"]["contributors"][0];
        contributor["built_from"] = built.into();
        contributor["resolved"] = resolved.into();
        contributor["direction"] = direction.into();
        assert_eq!(
            OutputReportRow::decode(malformed).unwrap_err(),
            OutputProductError::Corrupt
        );
    }

    let mut modeled = encoded.clone();
    let call = modeled["anchor"].clone();
    let mut operand = call.clone();
    let start = operand["anchor"]["start"]["byte_offset"].as_u64().unwrap();
    let column = operand["anchor"]["start"]["byte_column"].as_u64().unwrap();
    operand["anchor"]["start"]["byte_offset"] = (start + 1).into();
    operand["anchor"]["start"]["byte_column"] = (column + 1).into();
    let step = &mut modeled["witnesses"][0]["steps"][0];
    step["kind"] = "edge:modeled_receiver".into();
    step["origin"] = call.clone();
    step["typed"] = serde_json::json!({"ModeledReceiver": {"operand": operand}});
    let modeled_row = OutputReportRow::decode(modeled.clone()).expect("modeled receiver codec");
    let modeled_again = serde_json::to_value(modeled_row).unwrap();
    assert_eq!(modeled_again["witnesses"][0]["steps"][0]["origin"], call);
    assert_eq!(
        modeled_again["witnesses"][0]["steps"][0]["typed"]["ModeledReceiver"]["operand"],
        operand
    );
    let mut missing_typed = modeled.clone();
    missing_typed["witnesses"][0]["steps"][0]
        .as_object_mut()
        .unwrap()
        .remove("typed");
    assert_eq!(
        OutputReportRow::decode(missing_typed).unwrap_err(),
        OutputProductError::Corrupt
    );
    let mut mismatched = modeled.clone();
    mismatched["witnesses"][0]["steps"][0]["typed"] = "None".into();
    assert_eq!(
        OutputReportRow::decode(mismatched).unwrap_err(),
        OutputProductError::Corrupt
    );
    let mut wrong_call = modeled;
    wrong_call["witnesses"][0]["steps"][0]["origin"] = serde_json::Value::Null;
    assert_eq!(
        OutputReportRow::decode(wrong_call).unwrap_err(),
        OutputProductError::Corrupt
    );

    let mut remounted = encoded.clone();
    let stored_mount = serde_json::to_value(
        brokk_bifrost_analysis::analyzer::semantic::StableDigest::sha256(
            b"stored output report mount",
        ),
    )
    .unwrap();
    let mut pending = vec![&mut remounted];
    while let Some(value) = pending.pop() {
        match value {
            serde_json::Value::Object(fields) => {
                if let Some(mount) = fields.get_mut("mount") {
                    *mount = stored_mount.clone();
                }
                pending.extend(fields.values_mut());
            }
            serde_json::Value::Array(values) => pending.extend(values.iter_mut()),
            _ => {}
        }
    }
    assert_eq!(
        OutputReportRow::decode_for_plan(&plan, remounted).unwrap(),
        OutputReportRow::decode(encoded.clone()).unwrap()
    );
    let mut corrupt = encoded.clone();
    let origins = corrupt["findings"][0]["origins"].as_array_mut().unwrap();
    let witness = origins
        .iter_mut()
        .find(|origin| !origin["witness_paths"].as_array().unwrap().is_empty())
        .expect("at least one retained witness");
    witness["witness_paths"][0] = serde_json::json!(usize::MAX);
    assert!(OutputReportRow::decode(corrupt).is_err());
    let (_, source) = plan.value_flow().sources().next().expect("a bound source");
    let key = source
        .carrier()
        .stable_key()
        .expect("stable source carrier");
    let row = super::super::output_product::OutputCarrierRow::encode(&key);
    assert_eq!(row.decode_key().expect("decode stable carrier"), key);
    let source_event = super::super::output_product::OutputEventRow::encode(source.key());
    assert_eq!(
        source_event.decode_key().expect("decode stable event"),
        source.key().clone()
    );
}

/// `origin`'s source returns into `target`'s sink through call 40.
fn callee_return_graph(
    fixture: &Fixture,
    plan: &TaintAnalysisPlan,
    completeness: Completeness,
) -> FakeGraph {
    let target = &fixture.procedures["target"];
    let origin = &fixture.procedures["origin"];
    let call = CallSiteId::new(40);
    let mut graph = FakeGraph::new(fixture);
    graph.stored(target, &[result(call)], &[]);
    graph.interior(
        target,
        InteriorSeed::Port(result(call)),
        sink_in(plan, target),
    );
    graph.route(
        target,
        call,
        vec![plain_candidate(origin, call)],
        completeness,
    );
    graph.interior(
        origin,
        seed_of_source(plan, origin),
        FakeTarget::Port(PartialFlowPort::NormalReturn),
    );
    graph
}

#[test]
fn later_content_gap_keeps_an_earlier_operational_stop() {
    let stopped = Completeness::operational(
        OperationalCause::Budget(BudgetLane::Semantic),
        "semantic budget stopped",
    );
    let combined =
        Completeness::content("later content gap").preserving_operational_cause(&stopped);
    assert_eq!(
        combined,
        Completeness::operational(
            OperationalCause::Budget(BudgetLane::Semantic),
            "later content gap",
        )
    );
    assert_eq!(
        Completeness::operational(OperationalCause::Provider, "later unknown gap")
            .preserving_operational_cause(&stopped),
        Completeness::operational(
            OperationalCause::Budget(BudgetLane::Semantic),
            "later unknown gap",
        )
    );
}

#[test]
fn a_source_reaches_a_sink_in_the_same_procedure() {
    let fixture = fixture();
    let plan = fixture.plan(&["target"], &["target"], None);
    let target = &fixture.procedures["target"];
    let mut graph = FakeGraph::new(&fixture);
    graph.interior(
        target,
        seed_of_source(&plan, target),
        sink_in(&plan, target),
    );
    // An unrelated call whose dispatch is open: the search never asks for it,
    // because nothing it looks for passes through that call.
    let unrelated = CallSiteId::new(49);
    graph.stored(target, &[argument(unrelated, 0), result(unrelated)], &[]);
    graph.route(
        target,
        unrelated,
        vec![plain_candidate(&fixture.procedures["other"], unrelated)],
        Completeness::content("open dispatch"),
    );
    let ComposeOutcome {
        report,
        incompleteness,
        ..
    } = compose(&plan, &graph, BUDGET);
    assert!(incompleteness.is_empty(), "{incompleteness:#?}");
    assert_single_alpha_finding(&plan, &report);
    let finding = &report.findings()[0];
    assert!(finding.is_proven() && finding.is_complete() && report.is_complete());
    assert_eq!(finding.origins().evidence()[0].witnesses().len(), 1);
    assert!(finding.origins().is_complete());
}

#[test]
#[hardwon("#9947: a witness run's provider failure was typed as answer content")]
fn a_failed_witness_run_reports_its_cause() {
    let fixture = fixture();
    let plan = fixture.plan(&["target"], &["target"], None);
    let target = &fixture.procedures["target"];
    let mut graph = FakeGraph::new(&fixture);
    graph.interior(
        target,
        seed_of_source(&plan, target),
        sink_in(&plan, target),
    );
    let failure = Completeness::operational(
        OperationalCause::Provider,
        "the procedure's value-flow snapshot is unavailable",
    );
    graph
        .witness_run_failures
        .insert(target.durable_key(), failure);
    let ComposeOutcome {
        report,
        incompleteness,
        finding_incompleteness,
        ..
    } = compose(&plan, &graph, BUDGET);
    assert!(incompleteness.is_empty(), "{incompleteness:#?}");
    assert_single_alpha_finding(&plan, &report);
    assert!(report.findings()[0].origins().witness_unavailable());
    assert_eq!(
        finding_incompleteness,
        vec![Incompleteness::Interior {
            procedure: target.durable_key(),
            reason: "the procedure's value-flow snapshot is unavailable".into(),
            cause: IncompleteCause::Operational(OperationalCause::Provider),
        }]
    );
}

#[test]
#[hardwon("#9947: a budget-exceeded snapshot loss was typed Provider and skipped the cold loop")]
fn a_lost_snapshot_keeps_its_budget_or_cancellation_cause() {
    // The slice fallback takes the full cold loop only on a Budget cause.
    let fixture = fixture();
    let target = &fixture.procedures["target"];
    let cause = |status| match crate::composition::unavailable_snapshot_interior(
        target.clone(),
        status,
        "lost",
    )
    .completeness
    {
        Completeness::Incomplete { cause, .. } => cause,
        Completeness::Complete => panic!("a lost snapshot leaves its interior incomplete"),
    };
    assert_eq!(
        cause(SemanticInputStatus::ExceededBudget {
            exceeded: crate::test_support::procedure_budget_error(2, 3),
        }),
        IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Semantic))
    );
    assert_eq!(
        cause(SemanticInputStatus::Cancelled),
        IncompleteCause::Operational(OperationalCause::Cancelled)
    );
    assert_eq!(
        cause(SemanticInputStatus::Unknown),
        IncompleteCause::Operational(OperationalCause::Provider)
    );
}

#[test]
fn report_dispatches_a_sink_call_not_seen_by_search() {
    let fixture = fixture();
    let caller = &fixture.procedures["caller"];
    let call = fixture.helper_call();
    let source = &fixture.first_relation["caller"];
    let source_spec = ValueFlowSourceSpec::new(
        ValueFlowEventKey::at_point(source.point(), 0, ValueFlowEventKind::Source)
            .expect("source key"),
        source.point().clone(),
        ValueFlowObservationPhase::BeforeEffects,
        ValueFlowCarrier::from(&source.source),
        ProofStatus::Proven,
        EvidenceCompleteness::Complete,
    );
    let sink_point = caller.point_handle(call.point).expect("call point");
    let sink_carrier = ValueFlowCarrier::Value(
        caller
            .value_handle(call.result.expect("call result"))
            .expect("result value"),
    );
    let sink_spec = ValueFlowSinkSpec::new(
        ValueFlowEventKey::at_point(&sink_point, 0, ValueFlowEventKind::Sink).expect("sink key"),
        sink_point,
        ValueFlowObservationPhase::AfterEffects,
        sink_carrier,
        ProofStatus::Proven,
        EvidenceCompleteness::Complete,
    );
    let value_flow = ValueFlowPlan::try_new(
        caller.clone(),
        fixture.inputs.clone(),
        Vec::new(),
        vec![source_spec],
        vec![sink_spec],
    )
    .expect("plan");
    let universe = TaintUniverse::new(vec![class("alpha")]).expect("universe");
    let alpha = universe.class_set([&class("alpha")]).expect("class");
    let source_id = value_flow.sources().next().expect("source").0;
    let source_key = value_flow
        .source(source_id)
        .expect("source spec")
        .key()
        .clone();
    let sink_id = value_flow.sinks().next().expect("sink").0;
    let plan = TaintAnalysisPlan::new(
        value_flow,
        universe,
        vec![TaintSourceBinding::new(
            source_id,
            alpha.clone(),
            SourceEventKey::new(source_key),
        )],
        vec![TaintSinkBinding::new(sink_id, alpha)],
        Vec::new(),
        Vec::new(),
    )
    .expect("taint plan");
    let mut graph = FakeGraph::new(&fixture);
    graph.uncertain_interior = true;
    graph.interior(
        caller,
        seed_of_source(&plan, caller),
        sink_in(&plan, caller),
    );
    graph.models.insert(
        (caller.durable_key(), call.id),
        CallModel {
            absent_returned_variants: Box::default(),
            endpoint_projections: false,
            summary: None,
            summary_target: None,
            transfers: Vec::new(),
            writeback: Box::default(),
            receiver_reads: Box::default(),
            proven: true,
            completeness: Completeness::Complete,
            retains_dispatch: false,
            authored: Some(Box::default()),
        },
    );
    let outcome = compose(&plan, &graph, BUDGET);
    assert_single_alpha_finding(&plan, &outcome.report);
    assert_eq!(
        graph.proof_reads.borrow().as_slice(),
        &[(caller.durable_key(), call.id)],
        "the report must dispatch the sink call that search did not encounter"
    );
    assert!(matches!(
        outcome.finding_incompleteness.as_slice(),
        [Incompleteness::Model { call: modeled, .. }] if modeled == &(caller.durable_key(), call.id)
    ));
}

#[test]
fn a_store_read_wakes_only_after_a_source_reaches_a_linked_write() {
    let fixture = fixture();
    let plan = fixture.plan(&["origin"], &["caller"], None);
    let origin = &fixture.procedures["origin"];
    let caller = &fixture.procedures["caller"];
    let call = fixture.helper_call().id;
    let relation = &fixture.first_relation["origin"];
    let write = StoreWriteObservation {
        procedure: origin.durable_key(),
        owner: origin.clone(),
        point: relation.point().id(),
        phase: ValueFlowObservationPhase::AfterEffects,
        carrier: ValueFlowCarrier::from(&relation.target),
    };
    let observation = InteriorObservation::Sink {
        point: write.point,
        phase: write.phase,
        carrier: write.carrier.clone(),
    };
    let mut graph = FakeGraph::new(&fixture);
    graph.store_writes.push(write);
    graph.store_links.insert(
        (caller.durable_key(), result(call)),
        StoreChannelLinks {
            writes: vec![StoreChannelLink {
                write: 0,
                write_call: (origin.durable_key(), CallSiteId::new(77)),
                read_call: (caller.durable_key(), call),
                write_site: plan.sources()[0].origin().value_flow_key().site().clone(),
                read_site: plan.sources()[0].origin().value_flow_key().site().clone(),
                read_origin: plan.sources()[0].origin().clone(),
                read_phase: ValueFlowObservationPhase::AfterEffects,
                read_carrier: ValueFlowCarrier::from(&relation.target),
                uncertain: false,
            }],
            incomplete: None,
        },
    );
    graph.stored(origin, &[], &[]);
    graph.stored(caller, &[result(call)], &[]);
    graph.interior(
        caller,
        InteriorSeed::Port(result(call)),
        sink_in(&plan, caller),
    );
    assert!(compose(&plan, &graph, BUDGET).report.findings().is_empty());
    graph.interior(
        origin,
        seed_of_source(&plan, origin),
        FakeTarget::Observe(observation),
    );
    let outcome = compose(&plan, &graph, BUDGET);
    assert!(
        outcome.incompleteness.is_empty(),
        "{:#?}",
        outcome.incompleteness
    );
    assert_single_alpha_finding(&plan, &outcome.report);
    graph
        .store_links
        .get_mut(&(caller.durable_key(), result(call)))
        .expect("the read has selected store links")
        .incomplete = Some("write selector stopped before inventory closure".into());
    let incomplete = compose(&plan, &graph, BUDGET);
    assert!(!incomplete.report.is_complete());
    assert!(
        incomplete
            .incompleteness
            .iter()
            .any(|reason| matches!(reason, Incompleteness::StoreInventory { .. }))
    );
}

/// The store-read fixture of the test above, with value-type barriers on.
fn barrier_store_graph(fixture: &Fixture, plan: &TaintAnalysisPlan) -> FakeGraph {
    let origin = &fixture.procedures["origin"];
    let caller = &fixture.procedures["caller"];
    let call = fixture.helper_call().id;
    let relation = &fixture.first_relation["origin"];
    let write = StoreWriteObservation {
        procedure: origin.durable_key(),
        owner: origin.clone(),
        point: relation.point().id(),
        phase: ValueFlowObservationPhase::AfterEffects,
        carrier: ValueFlowCarrier::from(&relation.target),
    };
    let observation = InteriorObservation::Sink {
        point: write.point,
        phase: write.phase,
        carrier: write.carrier.clone(),
    };
    let mut graph = FakeGraph::new(fixture);
    graph.barriers = true;
    graph.store_writes.push(write);
    graph.store_links.insert(
        (caller.durable_key(), result(call)),
        StoreChannelLinks {
            writes: vec![StoreChannelLink {
                write: 0,
                write_call: (origin.durable_key(), CallSiteId::new(77)),
                read_call: (caller.durable_key(), call),
                write_site: plan.sources()[0].origin().value_flow_key().site().clone(),
                read_site: plan.sources()[0].origin().value_flow_key().site().clone(),
                read_origin: plan.sources()[0].origin().clone(),
                read_phase: ValueFlowObservationPhase::AfterEffects,
                read_carrier: ValueFlowCarrier::from(&relation.target),
                uncertain: false,
            }],
            incomplete: None,
        },
    );
    graph.stored(origin, &[], &[]);
    graph.stored(caller, &[result(call)], &[]);
    graph.interior(
        caller,
        InteriorSeed::Port(result(call)),
        sink_in(plan, caller),
    );
    graph.interior(
        origin,
        seed_of_source(plan, origin),
        FakeTarget::Observe(observation),
    );
    graph
}

#[test]
#[hardwon("#14275: barrier refinement dropped a Store-write interior path")]
fn a_barrier_that_does_not_cover_a_store_write_path_keeps_the_finding() {
    let fixture = fixture();
    let plan = fixture.plan(&["origin"], &["caller"], None);
    let graph = barrier_store_graph(&fixture, &plan);
    let outcome = compose(&plan, &graph, BUDGET);
    assert!(
        graph
            .replayed_interiors
            .borrow()
            .contains(&fixture.procedures["origin"].durable_key()),
        "barrier replay must query the origin's Store-write interior"
    );
    assert!(
        outcome.incompleteness.is_empty(),
        "{:#?}",
        outcome.incompleteness
    );
    assert_single_alpha_finding(&plan, &outcome.report);
    assert!(outcome.report.is_complete());
}

#[test]
#[hardwon("#14275: barrier refinement dropped a Store-write interior path")]
fn a_barrier_that_covers_a_store_write_path_kills_the_finding() {
    let fixture = fixture();
    let plan = fixture.plan(&["origin"], &["caller"], None);
    let mut graph = barrier_store_graph(&fixture, &plan);
    // Establish that the same Store-write path survives replay before the
    // barrier covers it, so dropping all such paths cannot pass this test.
    assert_single_alpha_finding(&plan, &compose(&plan, &graph, BUDGET).report);
    graph.filtering.set(false);
    graph.replayed_interiors.borrow_mut().clear();
    graph
        .blocked
        .insert(fixture.procedures["origin"].durable_key());
    let outcome = compose(&plan, &graph, BUDGET);
    assert!(
        graph
            .replayed_interiors
            .borrow()
            .contains(&fixture.procedures["origin"].durable_key()),
        "barrier replay must query the origin's Store-write interior"
    );
    assert!(outcome.report.findings().is_empty());
}

#[test]
#[hardwon("#14275: barrier refinement dropped a Store-write interior path")]
fn an_unavailable_store_write_projection_under_barriers_stays_partial() {
    let fixture = fixture();
    let plan = fixture.plan(&["origin"], &["caller"], None);
    let mut graph = barrier_store_graph(&fixture, &plan);
    let available = compose(&plan, &graph, BUDGET);
    assert_single_alpha_finding(&plan, &available.report);
    assert!(available.report.is_complete());
    graph.filtering.set(false);
    graph.replayed_interiors.borrow_mut().clear();
    let origin = fixture.procedures["origin"].durable_key();
    graph.replay_run_failures.insert(
        origin.clone(),
        Completeness::content("projection unavailable"),
    );
    graph.blocked.insert(origin);
    let outcome = compose(&plan, &graph, BUDGET);
    assert!(
        graph
            .replayed_interiors
            .borrow()
            .contains(&fixture.procedures["origin"].durable_key()),
        "barrier replay must query the origin's Store-write interior"
    );
    assert_eq!(outcome.report.findings().len(), 1);
    assert!(!outcome.report.is_complete());
}

#[test]
fn a_source_in_a_callee_returns_into_the_sink_procedure() {
    let fixture = fixture();
    let plan = fixture.plan(&["origin"], &["target"], None);
    let graph = callee_return_graph(&fixture, &plan, Completeness::Complete);
    let ComposeOutcome {
        report,
        incompleteness,
        ..
    } = compose(&plan, &graph, BUDGET);
    assert!(incompleteness.is_empty(), "{incompleteness:#?}");
    assert_single_alpha_finding(&plan, &report);
    assert!(report.findings()[0].is_complete() && report.is_complete());
}

#[test]
#[hardwon("#18624: review r1-r4 found port kinds silently closed on open bindings")]
fn truncated_exceptional_binding_opens_thrown_frontier() {
    use brokk_bifrost_analysis::analyzer::semantic::CallBindingPortIncomplete;
    let fixture = fixture();
    let plan = fixture.plan(&["origin"], &["target"], None);
    let target = &fixture.procedures["target"];
    let origin = &fixture.procedures["origin"];
    let call = CallSiteId::new(40);
    let thrown = PartialFlowPort::CallThrown { call };
    let mut graph = FakeGraph::new(&fixture);
    graph.stored(target, std::slice::from_ref(&thrown), &[]);
    graph.interior(
        target,
        InteriorSeed::Port(thrown.clone()),
        sink_in(&plan, target),
    );
    graph.stored(origin, &[PartialFlowPort::ExceptionalReturn], &[]);
    let mut candidate = plain_candidate(origin, call);
    candidate.returns = Box::default();
    candidate.incomplete_ports =
        vec![(thrown, CallBindingPortIncomplete::TruncatedBinding)].into_boxed_slice();
    graph.route(target, call, vec![candidate], Completeness::Complete);
    let outcome = compose(&plan, &graph, BUDGET);
    assert!(
        outcome.incompleteness.iter().any(|entry| matches!(
            entry,
            Incompleteness::Binding {
                reason: CallBindingPortIncomplete::TruncatedBinding,
                ..
            }
        )),
        "{:#?}",
        outcome.incompleteness
    );
}

#[test]
fn a_source_in_a_caller_is_passed_as_an_argument() {
    let fixture = fixture();
    let plan = fixture.plan(&["origin"], &["target"], None);
    let target = &fixture.procedures["target"];
    let origin = &fixture.procedures["origin"];
    let call = CallSiteId::new(41);
    let mut graph = FakeGraph::new(&fixture);
    graph.stored(target, &[parameter(0)], &[]);
    graph.interior(
        target,
        InteriorSeed::Port(parameter(0)),
        sink_in(&plan, target),
    );
    graph.callers.insert(
        target.durable_key(),
        Callers {
            calls: vec![(origin.durable_key(), call)],
            completeness: Completeness::Complete,
        },
    );
    graph.route(
        origin,
        call,
        vec![plain_candidate(target, call)],
        Completeness::Complete,
    );
    graph.interior(
        origin,
        seed_of_source(&plan, origin),
        FakeTarget::Port(argument(call, 0)),
    );
    let ComposeOutcome {
        report,
        incompleteness,
        ..
    } = compose(&plan, &graph, BUDGET);
    assert!(incompleteness.is_empty(), "{incompleteness:#?}");
    assert_single_alpha_finding(&plan, &report);
}

#[test]
#[hardwon("#18624: review r1-r4 found port kinds silently closed on open bindings")]
fn incomplete_actual_is_reported_when_crossing_mapped_formal() {
    use brokk_bifrost_analysis::analyzer::semantic::CallBindingPortIncomplete;
    let fixture = fixture();
    let plan = fixture.plan(&["origin"], &["target"], None);
    let target = &fixture.procedures["target"];
    let origin = &fixture.procedures["origin"];
    let call = CallSiteId::new(41);
    let mut graph = FakeGraph::new(&fixture);
    graph.stored(target, &[parameter(0)], &[]);
    graph.interior(
        target,
        InteriorSeed::Port(parameter(0)),
        sink_in(&plan, target),
    );
    graph.callers.insert(
        target.durable_key(),
        Callers {
            calls: vec![(origin.durable_key(), call)],
            completeness: Completeness::Complete,
        },
    );
    let mut candidate = plain_candidate(target, call);
    candidate.incomplete_ports =
        vec![(argument(call, 0), CallBindingPortIncomplete::OpenBinding)].into_boxed_slice();
    graph.route(origin, call, vec![candidate], Completeness::Complete);
    graph.interior(
        origin,
        seed_of_source(&plan, origin),
        FakeTarget::Port(argument(call, 0)),
    );
    let outcome = compose(&plan, &graph, BUDGET);
    assert_single_alpha_finding(&plan, &outcome.report);
    assert!(
        outcome.incompleteness.iter().any(|entry| matches!(
            entry,
            Incompleteness::Binding {
                reason: CallBindingPortIncomplete::OpenBinding,
                ..
            }
        )),
        "{:#?}",
        outcome.incompleteness
    );
}

#[test]
fn object_handoff_requires_exact_continuity_and_unique_dispatch() {
    let fixture = fixture();
    let plan = fixture.plan(&["caller"], &["caller"], None);
    let caller = &fixture.procedures["caller"];
    let helper = &fixture.procedures["helper"];
    let call = fixture.helper_call().id;
    let call_key = (caller.durable_key(), call);
    let mut graph = FakeGraph::new(&fixture);
    graph.stored(caller, &[argument(call, 0), result(call)], &[]);
    graph.interior(
        caller,
        seed_of_source(&plan, caller),
        FakeTarget::Port(argument(call, 0)),
    );
    graph.interior(
        caller,
        InteriorSeed::Port(result(call)),
        sink_in(&plan, caller),
    );
    let mut candidate = plain_candidate(helper, call);
    candidate.returns = Box::default();
    graph.route(caller, call, vec![candidate], Completeness::Complete);
    graph.handoffs.insert(
        call_key,
        vec![CallHandoff {
            binding: CallHandoffBinding {
                argument_index: 0,
                exit: CallHandoffExit::Normal,
                continuity: CallObjectContinuity::Reference,
                quality: HopQuality::CERTAIN,
            },
            function: TaintEdgeFunction::identity(plan.universe()),
        }],
    );

    let run = |graph: &FakeGraph| {
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        search::search_pairs(
            taint_query(&plan),
            graph,
            BUDGET,
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .expect("object handoff search")
    };
    let certain = run(&graph);
    let [pair] = certain.pairs.as_slice() else {
        panic!("expected one object path: {:#?}", certain.pairs);
    };
    assert!(pair.paths.iter().any(|(hops, quality)| {
        quality.is_certain()
            && hops
                .iter()
                .any(|hop| matches!(hop, Hop::CallHandoff { .. }))
    }));

    graph.handoffs.values_mut().next().expect("one call")[0]
        .binding
        .continuity = CallObjectContinuity::Unknown;
    let uncertain = run(&graph);
    assert!(
        uncertain.pairs[0]
            .paths
            .iter()
            .all(|(_, quality)| !quality.is_certain())
    );
}

/// A value passed to a helper by one caller does not return from that
/// helper into another caller: a callee root maps formals back only through
/// the call that opened it.
#[test]
fn a_helper_does_not_return_one_callers_argument_to_another() {
    let fixture = fixture();
    let plan = fixture.plan(&["origin"], &["target"], None);
    let target = &fixture.procedures["target"];
    let origin = &fixture.procedures["origin"];
    let helper = &fixture.procedures["helper"];
    let from_origin = CallSiteId::new(42);
    let from_target = CallSiteId::new(43);
    let mut graph = FakeGraph::new(&fixture);
    graph.stored(
        helper,
        &[parameter(0), PartialFlowPort::NormalReturn],
        &[(0, 1)],
    );
    graph.callers.insert(
        helper.durable_key(),
        Callers {
            calls: vec![
                (origin.durable_key(), from_origin),
                (target.durable_key(), from_target),
            ],
            completeness: Completeness::Complete,
        },
    );
    // origin passes its source to helper and drops the result.
    graph.interior(
        origin,
        seed_of_source(&plan, origin),
        FakeTarget::Port(argument(from_origin, 0)),
    );
    graph.route(
        origin,
        from_origin,
        vec![plain_candidate(helper, from_origin)],
        Completeness::Complete,
    );
    // target passes a clean value to helper and logs the result.
    graph.stored(
        target,
        &[argument(from_target, 0), result(from_target)],
        &[],
    );
    graph.interior(
        target,
        InteriorSeed::Port(result(from_target)),
        sink_in(&plan, target),
    );
    graph.route(
        target,
        from_target,
        vec![plain_candidate(helper, from_target)],
        Completeness::Complete,
    );
    let ComposeOutcome {
        report,
        incompleteness,
        ..
    } = compose(&plan, &graph, BUDGET);
    assert!(incompleteness.is_empty(), "{incompleteness:#?}");
    assert!(report.findings().is_empty(), "{report:#?}");
    assert!(report.is_complete());
}

#[test]
fn a_cycle_between_two_procedures_terminates() {
    let fixture = fixture();
    let plan = fixture.plan(&["other"], &["target"], None);
    let target = &fixture.procedures["target"];
    let other = &fixture.procedures["other"];
    let into_other = CallSiteId::new(44);
    let into_target = CallSiteId::new(45);
    let mut graph = FakeGraph::new(&fixture);
    // target logs and returns the result of other(); other returns the
    // result of target() or its own source.
    graph.stored(
        target,
        &[result(into_other), PartialFlowPort::NormalReturn],
        &[(0, 1)],
    );
    graph.interior(
        target,
        InteriorSeed::Port(result(into_other)),
        sink_in(&plan, target),
    );
    graph.route(
        target,
        into_other,
        vec![plain_candidate(other, into_other)],
        Completeness::Complete,
    );
    graph.stored(
        other,
        &[result(into_target), PartialFlowPort::NormalReturn],
        &[(0, 1)],
    );
    graph.route(
        other,
        into_target,
        vec![plain_candidate(target, into_target)],
        Completeness::Complete,
    );
    graph.interior(
        other,
        seed_of_source(&plan, other),
        FakeTarget::Port(PartialFlowPort::NormalReturn),
    );
    let ComposeOutcome {
        report,
        incompleteness,
        ..
    } = compose(&plan, &graph, BUDGET);
    assert!(incompleteness.is_empty(), "{incompleteness:#?}");
    assert_single_alpha_finding(&plan, &report);
    assert!(report.is_complete());
}

/// `caller` passes its source through `helper(before)` to its sink, and a
/// sanitizer at that call removes `removed`. With `direct`, the source also
/// reaches the sink without the call.
fn sanitized_through_helper(
    removed: &[&str],
    direct: bool,
) -> (TaintAnalysisPlan, TaintFindingReport) {
    let fixture = fixture();
    let plan = fixture.plan(&["caller"], &["caller"], Some(removed));
    let caller = &fixture.procedures["caller"];
    let helper = &fixture.procedures["helper"];
    let call = fixture.helper_call().id;
    let mut graph = FakeGraph::new(&fixture);
    graph.stored(caller, &[argument(call, 0), result(call)], &[]);
    graph.interior(
        caller,
        seed_of_source(&plan, caller),
        FakeTarget::Port(argument(call, 0)),
    );
    graph.interior(
        caller,
        InteriorSeed::Port(result(call)),
        sink_in(&plan, caller),
    );
    if direct {
        graph.interior(
            caller,
            seed_of_source(&plan, caller),
            sink_in(&plan, caller),
        );
    }
    graph.route(
        caller,
        call,
        vec![plain_candidate(helper, call)],
        Completeness::Complete,
    );
    graph.stored(
        helper,
        &[parameter(0), PartialFlowPort::NormalReturn],
        &[(0, 1)],
    );
    let ComposeOutcome {
        report,
        incompleteness,
        ..
    } = compose(&plan, &graph, BUDGET);
    assert!(incompleteness.is_empty(), "{incompleteness:#?}");
    (plan, report)
}

#[test]
fn a_sanitizer_that_removes_the_only_label_leaves_no_finding() {
    let (_, report) = sanitized_through_helper(&["alpha"], false);
    assert!(report.findings().is_empty(), "{report:#?}");
}

#[test]
fn a_sanitizer_that_removes_another_label_keeps_the_finding() {
    let (plan, report) = sanitized_through_helper(&["beta"], false);
    assert_single_alpha_finding(&plan, &report);
}

/// Both paths reach the sink in one procedure; the sanitized one must not
/// hide the other, so the search keeps one path per label function.
#[test]
fn a_sanitized_path_does_not_hide_an_unsanitized_one() {
    let (plan, report) = sanitized_through_helper(&["alpha"], true);
    assert_single_alpha_finding(&plan, &report);
}

#[test]
#[hardwon("eeaf43935461: concluded authored-model runs dropped their partial finding causes")]
fn a_model_replaces_the_callee_with_a_receiver_to_result_transfer() {
    let fixture = fixture();
    let plan = fixture.plan(&["target"], &["target"], None);
    let target = &fixture.procedures["target"];
    let modeled = &fixture.procedures["other"];
    let call = CallSiteId::new(46);
    let receiver = PartialFlowPort::CallReceiver { call };
    let mut graph = FakeGraph::new(&fixture);
    graph.stored(target, &[receiver.clone(), result(call)], &[]);
    graph.interior(
        target,
        seed_of_source(&plan, target),
        FakeTarget::Port(receiver.clone()),
    );
    graph.interior(
        target,
        InteriorSeed::Port(result(call)),
        sink_in(&plan, target),
    );
    graph.route(
        target,
        call,
        vec![DispatchCandidate {
            procedure: modeled.durable_key(),
            binding_cause: IncompleteCause::Content,
            incomplete_ports: Box::default(),
            written_heap_ports: None,
            arguments: vec![(receiver.clone(), PartialFlowPort::Receiver)].into_boxed_slice(),
            implicit_receiver: false,
            writeback: Box::default(),
            returns: vec![(PartialFlowPort::NormalReturn, result(call))].into_boxed_slice(),
        }],
        Completeness::Complete,
    );
    // The modeled body has no flows; only the model links the ports.
    graph.models.insert(
        (target.durable_key(), call),
        CallModel {
            absent_returned_variants: Box::default(),
            endpoint_projections: false,
            summary: None,
            summary_target: None,
            transfers: vec![ModelTransfer {
                actual: receiver.clone(),
                output: result(call),
                function: TaintEdgeFunction::identity(plan.universe()),
                proven: true,
                unresolved_output_storage: false,
                preserves_member_contents: false,
            }],
            writeback: Box::default(),
            receiver_reads: Box::default(),
            proven: true,
            completeness: Completeness::Complete,
            retains_dispatch: false,
            authored: None,
        },
    );
    let ComposeOutcome {
        report,
        incompleteness,
        ..
    } = compose(&plan, &graph, BUDGET);
    assert!(incompleteness.is_empty(), "{incompleteness:#?}");
    assert_single_alpha_finding(&plan, &report);
    assert!(report.is_complete());
    // An unreviewed authored claim concludes the run but leaves its finding
    // partial. Keep the external call cause independently of run completion.
    graph
        .models
        .get_mut(&(target.durable_key(), call))
        .unwrap()
        .authored = Some(Box::default());
    let outcome = compose(&plan, &graph, BUDGET);
    assert!(outcome.incompleteness.is_empty());
    assert!(outcome.report.is_proven_by_authored_summaries());
    assert!(!outcome.report.findings()[0].is_complete());
    let [Incompleteness::Model { call: retained, .. }] = outcome.finding_incompleteness.as_slice()
    else {
        panic!(
            "one external finding cause: {:?}",
            outcome.finding_incompleteness
        );
    };
    assert_eq!(retained, &(target.durable_key(), call));
    for cause in [
        IncompleteCause::Content,
        IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Semantic)),
    ] {
        let model = graph.models.get_mut(&(target.durable_key(), call)).unwrap();
        model.authored = None;
        model.completeness = match cause {
            IncompleteCause::Content => Completeness::content("model open"),
            IncompleteCause::Operational(operational) => {
                Completeness::operational(operational, "model open")
            }
        };
        let outcome = compose(&plan, &graph, BUDGET);
        assert!(
            outcome.incompleteness.iter().any(|reason| matches!(
                reason,
                Incompleteness::Model { cause: actual, .. } if *actual == cause
            )),
            "{:#?}",
            outcome.incompleteness
        );
    }
}

/// Two findings in one batch. The sink in `target` is reached through a call
/// with a complete dispatch and the sink in `other` through a call whose
/// dispatch is open, so each finding's completeness follows its own path while
/// the run as a whole stays incomplete.
#[test]
#[hardwon(
    "19e12caa354f: a finding with a complete path was partial because the whole run was incomplete"
)]
fn each_finding_is_complete_only_when_its_own_path_is() {
    let fixture = fixture();
    let plan = fixture.plan(&["origin"], &["target", "other"], None);
    let origin = &fixture.procedures["origin"];
    let target = &fixture.procedures["target"];
    let other = &fixture.procedures["other"];
    let complete_call = CallSiteId::new(40);
    let open_call = CallSiteId::new(41);
    let mut graph = FakeGraph::new(&fixture);
    graph.stored(target, &[result(complete_call)], &[]);
    graph.interior(
        target,
        InteriorSeed::Port(result(complete_call)),
        sink_in(&plan, target),
    );
    graph.route(
        target,
        complete_call,
        vec![plain_candidate(origin, complete_call)],
        Completeness::Complete,
    );
    graph.stored(other, &[result(open_call)], &[]);
    graph.interior(
        other,
        InteriorSeed::Port(result(open_call)),
        sink_in(&plan, other),
    );
    graph.route(
        other,
        open_call,
        vec![plain_candidate(origin, open_call)],
        Completeness::content("open dispatch"),
    );
    graph.interior(
        origin,
        seed_of_source(&plan, origin),
        FakeTarget::Port(PartialFlowPort::NormalReturn),
    );
    let ComposeOutcome {
        report,
        incompleteness,
        ..
    } = compose(&plan, &graph, BUDGET);
    assert_eq!(incompleteness.len(), 1, "{incompleteness:#?}");
    assert_eq!(report.findings().len(), 2, "{report:#?}");
    let finding_at = |sink: &str| {
        let sink = plan
            .value_flow()
            .sinks()
            .find(|(_, spec)| {
                spec.point().procedure().durable_key() == fixture.procedures[sink].durable_key()
            })
            .map(|(id, _)| id)
            .expect("the plan holds the sink");
        report
            .findings()
            .iter()
            .find(|finding| finding.sink() == sink)
            .expect("the sink has a finding")
    };
    let through_complete = finding_at("target");
    assert!(through_complete.is_complete(), "{through_complete:#?}");
    assert!(through_complete.is_proven(), "{through_complete:#?}");
    let through_open = finding_at("other");
    assert!(!through_open.is_complete(), "{through_open:#?}");
    assert!(!through_open.is_proven(), "{through_open:#?}");
    assert!(!report.is_complete());
}

#[test]
fn an_uncertain_dispatch_marks_the_finding_incomplete() {
    let fixture = fixture();
    let plan = fixture.plan(&["origin"], &["target"], None);
    let graph = callee_return_graph(&fixture, &plan, Completeness::content("open dispatch"));
    let ComposeOutcome {
        report,
        incompleteness,
        ..
    } = compose(&plan, &graph, BUDGET);
    assert!(
        matches!(
            incompleteness.as_slice(),
            [Incompleteness::Dispatch { reason, cause, ..}]
                if reason.as_ref() == "open dispatch" && *cause == IncompleteCause::Content
        ),
        "{incompleteness:#?}"
    );
    assert_single_alpha_finding(&plan, &report);
    let finding = &report.findings()[0];
    assert!(!finding.is_complete() && !finding.is_proven());
    assert!(!report.is_complete());
}

#[test]
fn endpoint_inventory_retains_content_and_operational_causes() {
    let fixture = fixture();
    let plan = fixture.plan(&["target"], &["target"], None);
    let target = &fixture.procedures["target"];
    for cause in [
        IncompleteCause::Content,
        IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Semantic)),
    ] {
        let mut graph = FakeGraph::new(&fixture);
        graph.interior(
            target,
            seed_of_source(&plan, target),
            sink_in(&plan, target),
        );
        let mut endpoints = ProcedureEndpoints::none();
        endpoints.completeness = match cause {
            IncompleteCause::Content => Completeness::content("endpoint inventory open"),
            IncompleteCause::Operational(operational) => {
                Completeness::operational(operational, "endpoint inventory open")
            }
        };
        graph.endpoints.insert(target.durable_key(), endpoints);
        let outcome = compose(&plan, &graph, BUDGET);
        assert!(
            outcome.incompleteness.iter().any(|reason| matches!(
                reason,
                Incompleteness::Endpoints { cause: actual, .. } if *actual == cause
            )),
            "{:#?}",
            outcome.incompleteness
        );
    }
}

#[test]
fn caller_inventory_retains_content_and_operational_causes() {
    let fixture = fixture();
    let plan = fixture.plan(&["origin"], &["target"], None);
    let target = &fixture.procedures["target"];
    let origin = &fixture.procedures["origin"];
    let call = CallSiteId::new(41);
    for cause in [
        IncompleteCause::Content,
        IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::CallersPerProcedure)),
    ] {
        let mut graph = FakeGraph::new(&fixture);
        graph.stored(target, &[parameter(0)], &[]);
        graph.interior(
            target,
            InteriorSeed::Port(parameter(0)),
            sink_in(&plan, target),
        );
        graph.callers.insert(
            target.durable_key(),
            Callers {
                calls: vec![(origin.durable_key(), call)],
                completeness: match cause {
                    IncompleteCause::Content => Completeness::content("caller inventory open"),
                    IncompleteCause::Operational(operational) => {
                        Completeness::operational(operational, "caller inventory open")
                    }
                },
            },
        );
        graph.route(
            origin,
            call,
            vec![plain_candidate(target, call)],
            Completeness::Complete,
        );
        graph.interior(
            origin,
            seed_of_source(&plan, origin),
            FakeTarget::Port(argument(call, 0)),
        );
        let outcome = compose(&plan, &graph, BUDGET);
        assert!(
            outcome.incompleteness.iter().any(|reason| matches!(
                reason,
                Incompleteness::Callers { cause: actual, .. } if *actual == cause
            )),
            "{:#?}",
            outcome.incompleteness
        );
    }
}

#[test]
fn interior_run_retains_content_and_operational_causes() {
    let fixture = fixture();
    let plan = fixture.plan(&["target"], &["target"], None);
    let target = &fixture.procedures["target"];
    for cause in [
        IncompleteCause::Content,
        IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Semantic)),
    ] {
        let mut graph = FakeGraph::new(&fixture);
        graph.interior(
            target,
            seed_of_source(&plan, target),
            sink_in(&plan, target),
        );
        graph.interior_completeness.insert(
            target.durable_key(),
            match cause {
                IncompleteCause::Content => Completeness::content("interior open"),
                IncompleteCause::Operational(operational) => {
                    Completeness::operational(operational, "interior open")
                }
            },
        );
        let outcome = compose(&plan, &graph, BUDGET);
        assert!(
            outcome.incompleteness.iter().any(|reason| matches!(
                reason,
                Incompleteness::Interior { cause: actual, .. } if *actual == cause
            )),
            "{:#?}",
            outcome.incompleteness
        );
    }
}

#[test]
fn openness_retains_each_residual_cause() {
    let fixture = fixture();
    let plan = fixture.plan(&["target"], &["target"], None);
    let target = &fixture.procedures["target"];
    let residual = (target.durable_key(), CallSiteId::new(40));
    for cause in [
        IncompleteCause::Content,
        IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Semantic)),
    ] {
        let mut graph = FakeGraph::new(&fixture);
        graph.interior(
            target,
            seed_of_source(&plan, target),
            sink_in(&plan, target),
        );
        graph.openness.insert(
            target.durable_key(),
            Openness::Open {
                residual: vec![residual.clone()].into_boxed_slice(),
                residual_causes: vec![cause].into_boxed_slice(),
                relation_cause: None,
                cause,
                blocked: None,
                status: SemanticInputStatus::Complete,
                reason: "residual call open".into(),
            },
        );
        let outcome = compose(&plan, &graph, BUDGET);
        assert!(
            outcome.incompleteness.iter().any(|reason| matches!(
                reason,
                Incompleteness::Open { cause: actual, residual_causes, .. }
                    if *actual == cause && residual_causes.as_ref() == [cause]
            )),
            "{:#?}",
            outcome.incompleteness
        );
    }
}

#[test]
fn budget_limited_dispatch_retains_operational_cause() {
    let fixture = fixture();
    let plan = fixture.plan(&["origin"], &["target"], None);
    let graph = callee_return_graph(
        &fixture,
        &plan,
        Completeness::operational(
            OperationalCause::Budget(BudgetLane::Semantic),
            "open dispatch",
        ),
    );
    let outcome = compose(&plan, &graph, BUDGET);
    assert_eq!(outcome.effective_budget, BUDGET);
    assert!(
        matches!(
            outcome.incompleteness.as_slice(),
            [Incompleteness::Dispatch {
                cause: IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Semantic)),
                ..
            }]
        ),
        "{:#?}",
        outcome.incompleteness
    );
}

#[test]
fn a_certified_object_requires_the_same_s1_target_and_does_not_suppress_other_cached_uses() {
    use brokk_bifrost_analysis::analyzer::semantic::{
        CandidateCoverage, SemanticLanguage, UnmaterializedExternalTarget,
    };
    let fixture = fixture();
    let plan = fixture.plan(&["origin"], &["target"], None);
    let caller = fixture.procedures["caller"].clone();
    let call = fixture.helper_call().id;
    let call_key = (caller.durable_key(), call);
    let value = caller
        .value_handle(caller.semantics().values()[0].id)
        .expect("fixture value");
    let object = AbstractObject::new(
        AbstractObjectIdentity::Value(value),
        ObjectCardinality::Unknown,
    )
    .expect("object root");
    let root = |site| ObjectAnchor {
        procedure: caller.durable_key(),
        site,
        role: ObjectAnchorRole::CurrentObject,
        object: object.clone(),
    };
    for (sites, selected_owner, expected_dispatch) in [
        (vec![ObjectAnchorSite::NormalExit], "toy.External", false),
        (vec![ObjectAnchorSite::NormalExit], "toy.Other", true),
        (
            vec![
                ObjectAnchorSite::NormalExit,
                ObjectAnchorSite::ExceptionalExit,
            ],
            "toy.External",
            true,
        ),
        (
            vec![
                ObjectAnchorSite::ExceptionalExit,
                ObjectAnchorSite::NormalExit,
            ],
            "toy.External",
            true,
        ),
    ] {
        let mut graph = FakeGraph::new(&fixture);
        graph.dispatches.insert(
            call_key.clone(),
            Dispatch {
                candidates: Vec::new(),
                completeness: Completeness::content("external body unavailable"),
                continuation: HopQuality::UNCERTAIN,
                external_body_unavailable: Some(ExternalBodyUnavailableGap {
                    target: UnmaterializedExternalTarget::new_modeled(
                        "toy.External",
                        "open",
                        SemanticLanguage::Standard(Language::Rust),
                        0,
                        false,
                    )
                    .expect("typed external target"),
                    raw_coverage: CandidateCoverage::Exhaustive,
                }),
            },
        );
        let normal_port = result(call);
        graph.object_predecessors = vec![
            (
                ObjectAnchorSite::NormalExit,
                normal_port.clone(),
                TaintEdgeFunction::identity(plan.universe()),
            ),
            (
                ObjectAnchorSite::ExceptionalExit,
                PartialFlowPort::CallThrown { call },
                TaintEdgeFunction::identity(plan.universe()),
            ),
        ];
        graph.certified_object_port = Some(normal_port);
        // This stands for the selected S1 Fresh origin. The second case
        // deliberately disagrees with the one typed dispatch boundary.
        graph.selected_origin_target = Some(
            UnmaterializedExternalTarget::new_modeled(
                selected_owner,
                "open",
                SemanticLanguage::Standard(Language::Rust),
                0,
                false,
            )
            .expect("selected origin target"),
        );
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let outcome = search_object_roots(
            sites.iter().cloned().map(root).collect(),
            super::labels::TaintLabels::new(plan.universe()),
            &graph,
            BUDGET,
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .expect("object search");
        let has_dispatch_reason = outcome.incomplete.iter().any(|reason| {
            matches!(reason, Incompleteness::Dispatch { call, reason, ..}
                if call == &call_key && reason.as_ref() == "external body unavailable")
        });
        assert_eq!(
            has_dispatch_reason, expected_dispatch,
            "{sites:?}, {selected_owner}: {:?}",
            outcome.incomplete
        );
        assert_eq!(
            graph
                .proof_reads
                .borrow()
                .iter()
                .filter(|read| *read == &call_key)
                .count(),
            1,
            "both items must consume one cached dispatch"
        );
        if selected_owner == "toy.Other" {
            assert!(
                outcome.incomplete.iter().any(|reason| matches!(
                    reason,
                    Incompleteness::Object {
                        cause: IncompleteCause::Content,
                        ..
                    }
                )),
                "a mismatched selected origin must retain Object uncertainty: {:?}",
                outcome.incomplete
            );
            graph.dispatches.get_mut(&call_key).unwrap().completeness = Completeness::operational(
                OperationalCause::Budget(BudgetLane::Semantic),
                "external body unavailable",
            );
            let cancellation = CancellationToken::default();
            let mut budget = SemanticBudget::default();
            let stopped = search_object_roots(
                sites.iter().cloned().map(root).collect(),
                super::labels::TaintLabels::new(plan.universe()),
                &graph,
                BUDGET,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("object search with budgeted dispatch");
            assert!(
                stopped.incomplete.iter().any(|reason| matches!(
                    reason,
                    Incompleteness::Object {
                        cause: IncompleteCause::Operational(OperationalCause::Budget(
                            BudgetLane::Semantic
                        )),
                        ..
                    }
                )),
                "{:?}",
                stopped.incomplete
            );
        }
    }
}

#[test]
#[hardwon("#9196: lexical capture without an admitted invocation was reported complete")]
fn a_closure_capture_without_invocation_is_uncertain() {
    let fixture = fixture();
    let plan = fixture.plan(&["origin"], &["target"], None);
    // `target` plays the closure and `origin` its lexical parent.
    let closure = &fixture.procedures["target"];
    let parent = &fixture.procedures["origin"];
    let slot = MemoryLocationId::new(3);
    let capture = PartialFlowPort::Capture { slot };
    let binding = PartialFlowPort::CaptureOut {
        target: closure.durable_key().1,
        destination: slot,
    };
    let mut graph = FakeGraph::new(&fixture);
    graph.stored(closure, std::slice::from_ref(&capture), &[]);
    graph.interior(
        closure,
        InteriorSeed::Port(capture),
        sink_in(&plan, closure),
    );
    graph
        .parents
        .insert(closure.durable_key(), parent.durable_key());
    graph.stored(parent, std::slice::from_ref(&binding), &[]);
    graph.interior(
        parent,
        seed_of_source(&plan, parent),
        FakeTarget::Port(binding),
    );
    let ComposeOutcome {
        report,
        incompleteness,
        ..
    } = compose(&plan, &graph, BUDGET);
    assert!(
        incompleteness
            .iter()
            .any(|gap| matches!(gap, Incompleteness::Execution { .. })),
        "{incompleteness:#?}"
    );
    assert_single_alpha_finding(&plan, &report);
    assert!(!report.findings()[0].is_complete());
    assert!(!report.is_complete());
}

#[test]
fn an_exhausted_hop_budget_reports_an_incomplete_batch() {
    let fixture = fixture();
    let plan = fixture.plan(&["origin"], &["target"], None);
    let graph = callee_return_graph(&fixture, &plan, Completeness::Complete);
    // The sink's root, the call result and the callee root fit; the source
    // reaching the callee root does not.
    let ComposeOutcome {
        report,
        incompleteness,
        ..
    } = compose(
        &plan,
        &graph,
        CompositionBudget {
            max_hops: 3,
            ..BUDGET
        },
    );
    assert!(report.findings().is_empty(), "{report:#?}");
    assert!(!report.is_complete());
    assert_eq!(incompleteness, [Incompleteness::Budget(BudgetLane::Hops)]);
    assert!(matches!(
        report.result().termination(),
        SolverTermination::ExceededBudget(_)
    ));
}

#[test]
#[hardwon("#8386: a stopped ownership proof could be reported as Failed or Complete")]
fn a_refused_semantic_proof_stops_composition_without_poisoning_the_next_query() {
    let fixture = fixture();
    let plan = fixture.plan(&["origin"], &["target"], None);
    let graph = callee_return_graph(&fixture, &plan, Completeness::Complete);
    let cancellation = CancellationToken::default();
    let mut semantic_budget = SemanticBudget::default();
    let mut over_limit = semantic_budget.limits();
    over_limit.events = over_limit.events.saturating_add(1);
    assert!(semantic_budget.check_admission(over_limit).is_err());
    let stopped = compose_taint_batch(
        &plan,
        &graph,
        BUDGET,
        &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
    )
    .expect("budget refusal is a normal incomplete result");
    assert!(!stopped.report.is_complete());
    assert!(
        stopped
            .incompleteness
            .contains(&Incompleteness::Budget(BudgetLane::Semantic))
    );
    let fresh = compose(&plan, &graph, BUDGET);
    assert!(
        fresh.incompleteness.is_empty(),
        "{:#?}",
        fresh.incompleteness
    );
    assert!(fresh.report.is_complete());
}

/// `show` logs a field of its parameter; `pair` lends a cell whose field
/// holds the source. The demand at the heap input port climbs to the
/// caller-side location rooted at the actual.
#[test]
fn a_callee_reading_a_tainted_field_of_its_parameter_is_a_finding() {
    let fixture = fixture();
    let plan = fixture.plan(&["pair"], &["show"], None);
    let show = &fixture.procedures["show"];
    let pair = &fixture.procedures["pair"];
    let (_, into_show) = fixture.pair_calls();
    let selectors: Box<[HeapSelector]> = vec![HeapSelector::AnyIndex].into_boxed_slice();
    let field = PartialFlowPort::Heap {
        root: Box::new(parameter(0)),
        selectors: selectors.clone(),
        tail: AccessPathTail::Exact,
    };
    let mut graph = FakeGraph::new(&fixture);
    graph.stored(show, &[parameter(0), field.clone()], &[]);
    graph.interior(show, InteriorSeed::Port(field), sink_in(&plan, show));
    graph.callers.insert(
        show.durable_key(),
        Callers {
            calls: vec![(pair.durable_key(), into_show)],
            completeness: Completeness::Complete,
        },
    );
    graph.route(
        pair,
        into_show,
        vec![plain_candidate(show, into_show)],
        Completeness::Complete,
    );
    graph.interior(
        pair,
        seed_of_source(&plan, pair),
        FakeTarget::Observe(InteriorObservation::Location(CallerLocation {
            call: into_show,
            actual: argument(into_show, 0),
            selectors,
            tail: AccessPathTail::Exact,
        })),
    );
    let ComposeOutcome {
        report,
        incompleteness,
        ..
    } = compose(&plan, &graph, BUDGET);
    assert!(incompleteness.is_empty(), "{incompleteness:#?}");
    assert_single_alpha_finding(&plan, &report);
}

#[test]
#[hardwon("#9028: an unmodeled call silently dropped a post-call heap demand")]
fn empty_dispatch_keeps_a_post_call_heap_demand_incomplete() {
    let fixture = fixture();
    let plan = fixture.plan(&["pair"], &["pair"], None);
    let pair = &fixture.procedures["pair"];
    let (call, _) = fixture.pair_calls();
    let heap = PartialFlowPort::Heap {
        root: Box::new(argument(call, 0)),
        selectors: vec![HeapSelector::AnyIndex].into_boxed_slice(),
        tail: AccessPathTail::Exact,
    };
    let mut graph = FakeGraph::new(&fixture);
    graph.stored(pair, &[heap, parameter(0)], &[(0, 1)]);
    graph.interior(pair, InteriorSeed::Port(parameter(0)), sink_in(&plan, pair));
    graph.route(pair, call, Vec::new(), Completeness::Complete);
    let outcome = compose(&plan, &graph, BUDGET);
    assert!(
        outcome.report.findings().is_empty(),
        "{:#?}",
        outcome.report
    );
    assert!(!outcome.report.is_complete(), "{:#?}", outcome.report);
}

/// `target`'s source is the argument of call 47, whose result reaches the
/// sink. The call has no candidate and its dispatch is open, so only the
/// policy's unmodeled-call behavior can link its argument to its result.
fn unmodeled_call_outcome(behavior: UnmodeledCallBehavior) -> (TaintAnalysisPlan, ComposeOutcome) {
    let fixture = fixture();
    let plan = fixture.plan(&["target"], &["target"], None);
    let target = &fixture.procedures["target"];
    let call = CallSiteId::new(47);
    let thrown = PartialFlowPort::CallThrown { call };
    let mut graph = FakeGraph::new(&fixture);
    graph.stored(
        target,
        &[argument(call, 0), result(call), thrown.clone()],
        &[],
    );
    graph.interior(
        target,
        seed_of_source(&plan, target),
        FakeTarget::Port(argument(call, 0)),
    );
    graph.interior(
        target,
        InteriorSeed::Port(result(call)),
        sink_in(&plan, target),
    );
    graph.route(
        target,
        call,
        Vec::new(),
        Completeness::content("open dispatch"),
    );
    graph.fallbacks.insert(
        (target.durable_key(), call),
        FallbackPorts {
            inputs: vec![argument(call, 0)].into_boxed_slice(),
            outputs: vec![result(call), thrown].into_boxed_slice(),
        },
    );
    graph.behavior = behavior;
    let outcome = compose(&plan, &graph, BUDGET);
    assert!(
        matches!(
            outcome.incompleteness.as_slice(),
            [Incompleteness::Dispatch { reason, ..}] if reason.as_ref() == "open dispatch"
        ),
        "the open dispatch is the only reason under {behavior}: {:#?}",
        outcome.incompleteness
    );
    (plan, outcome)
}

#[test]
fn a_paranoid_policy_carries_an_argument_through_an_unmodeled_call() {
    let (plan, outcome) = unmodeled_call_outcome(UnmodeledCallBehavior::Paranoid);
    assert_single_alpha_finding(&plan, &outcome.report);
    let finding = &outcome.report.findings()[0];
    assert!(!finding.is_proven() && !finding.is_complete());
    assert!(outcome.abstained.is_empty(), "{:#?}", outcome.abstained);
}

#[test]
fn missing_exact_slot_coverage_keeps_the_ordinary_fallback_open() {
    use brokk_bifrost_analysis::analyzer::semantic::{
        ClosedCallEdge, ClosedCallExitTransfer, ClosedCallInput, ClosedCallOutput, ClosedCallResult,
    };
    let fixture = fixture();
    let plan = fixture.plan(&["caller"], &["caller"], None);
    let caller = &fixture.procedures["caller"];
    let call = fixture.helper_call().id;
    let key = (caller.durable_key(), call);
    let mut graph = FakeGraph::new(&fixture);
    graph.stored(caller, &[argument(call, 0), result(call)], &[]);
    graph.interior(
        caller,
        seed_of_source(&plan, caller),
        FakeTarget::Port(argument(call, 0)),
    );
    graph.interior(
        caller,
        InteriorSeed::Port(result(call)),
        sink_in(&plan, caller),
    );
    graph.route(
        caller,
        call,
        Vec::new(),
        Completeness::content("unresolved call"),
    );
    graph.fallbacks.insert(
        key.clone(),
        FallbackPorts {
            inputs: vec![argument(call, 0)].into_boxed_slice(),
            outputs: vec![result(call)].into_boxed_slice(),
        },
    );
    graph.closed_transfers.insert(
        key,
        ClosedCallExitTransfer {
            edges: vec![ClosedCallEdge {
                from: ClosedCallInput::Argument(0),
                to: ClosedCallOutput::ReceiverSlot(0),
            }],
            overwritten_slots: vec![0],
            result: ClosedCallResult::NoneValue,
        },
    );
    let outcome = compose(&plan, &graph, BUDGET);
    assert_single_alpha_finding(&plan, &outcome.report);
    assert!(outcome.incompleteness.iter().any(|reason| matches!(reason,
        Incompleteness::Interior { reason, .. } if reason.contains("slot coverage"))));
    assert!(!outcome.report.is_complete());
}

#[test]
fn call_owned_after_slot_requires_supported_transfer_but_exact_empty_is_complete() {
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::CallSlotPhase;
    use brokk_bifrost_analysis::analyzer::semantic::{ClosedCallExitTransfer, ClosedCallResult};
    let fixture = fixture();
    let plan = fixture.plan(&["caller"], &["caller"], None);
    let caller = &fixture.procedures["caller"];
    let call = fixture.helper_call().id;
    let before = PartialFlowPort::CallReceiverSlot {
        call,
        slot: 0,
        phase: CallSlotPhase::Before,
    };
    let after = PartialFlowPort::CallReceiverSlot {
        call,
        slot: 0,
        phase: CallSlotPhase::After,
    };
    let mut graph = FakeGraph::new(&fixture);
    graph.stored(caller, &[before, after.clone()], &[]);
    graph.interior(caller, InteriorSeed::Port(after), sink_in(&plan, caller));
    for ordinary in [false, true] {
        graph.closed_ordinary = ordinary;
        let outcome = compose(&plan, &graph, BUDGET);
        assert!(!outcome.report.is_complete());
        assert!(outcome.incompleteness.iter().any(|reason| matches!(reason,
            Incompleteness::Interior { reason, .. } if reason.contains("no supported transfer"))));
    }
    graph.closed_transfers.insert(
        (caller.durable_key(), call),
        ClosedCallExitTransfer {
            edges: Vec::new(),
            overwritten_slots: vec![0],
            result: ClosedCallResult::NoneValue,
        },
    );
    let outcome = compose(&plan, &graph, BUDGET);
    assert!(
        outcome.report.is_complete(),
        "{:#?}",
        outcome.incompleteness
    );
    assert!(outcome.report.findings().is_empty());
}

#[test]
fn certified_scalar_call_keeps_returned_member_demand_incomplete() {
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::CallSlotPhase;
    use brokk_bifrost_analysis::analyzer::semantic::{
        ClosedCallEdge, ClosedCallExitTransfer, ClosedCallInput, ClosedCallOutput, ClosedCallResult,
    };
    let fixture = fixture();
    let plan = fixture.plan(&["caller"], &["caller"], None);
    let caller = &fixture.procedures["caller"];
    let call = fixture.helper_call().id;
    let before = PartialFlowPort::CallReceiverSlot {
        call,
        slot: 0,
        phase: CallSlotPhase::Before,
    };
    let after = PartialFlowPort::CallReceiverSlot {
        call,
        slot: 0,
        phase: CallSlotPhase::After,
    };
    let member = PartialFlowPort::Heap {
        root: Box::new(result(call)),
        selectors: vec![HeapSelector::AnyIndex].into_boxed_slice(),
        tail: AccessPathTail::Exact,
    };
    let mut graph = FakeGraph::new(&fixture);
    graph.stored(caller, &[before, after, result(call), member.clone()], &[]);
    graph.interior(caller, InteriorSeed::Port(member), sink_in(&plan, caller));
    graph.closed_transfers.insert(
        (caller.durable_key(), call),
        ClosedCallExitTransfer {
            edges: vec![ClosedCallEdge {
                from: ClosedCallInput::ReceiverSlot(0),
                to: ClosedCallOutput::Result,
            }],
            overwritten_slots: vec![0],
            result: ClosedCallResult::FromEdge,
        },
    );
    let outcome = compose(&plan, &graph, BUDGET);
    assert!(!outcome.report.is_complete());
    assert!(outcome.incompleteness.iter().any(|reason| matches!(reason,
        Incompleteness::Interior { reason, .. } if reason.contains("does not cover returned member contents"))));
    graph.frontier_procedure = Some(caller.durable_key());
    graph.closed_candidates = Some(vec![call]);
    let member_lane = compose(&plan, &graph, BUDGET);
    assert!(!member_lane.report.is_complete());
    assert!(member_lane.incompleteness.iter().any(|reason| matches!(reason,
        Incompleteness::Interior { reason, .. } if reason.contains("does not cover returned member contents"))));
}

#[test]
fn certified_slot_transfer_supersedes_selected_coarse_flow_in_search() {
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::CallSlotPhase;
    use brokk_bifrost_analysis::analyzer::semantic::{
        ClosedCallEdge, ClosedCallExitTransfer, ClosedCallInput, ClosedCallOutput, ClosedCallResult,
    };

    let fixture = fixture();
    let plan = fixture.plan(&["caller"], &["caller"], None);
    let caller = &fixture.procedures["caller"];
    let call = fixture.helper_call().id;
    let key = (caller.durable_key(), call);
    let receiver = PartialFlowPort::CallReceiver { call };
    let before = PartialFlowPort::CallReceiverSlot {
        call,
        slot: 0,
        phase: CallSlotPhase::Before,
    };
    let after = PartialFlowPort::CallReceiverSlot {
        call,
        slot: 0,
        phase: CallSlotPhase::After,
    };
    let mut graph = FakeGraph::new(&fixture);
    graph.stored(
        caller,
        &[receiver.clone(), before.clone(), after, result(call)],
        &[],
    );
    graph.interior(
        caller,
        InteriorSeed::Port(result(call)),
        sink_in(&plan, caller),
    );
    graph.models.insert(
        key.clone(),
        CallModel {
            absent_returned_variants: Box::default(),
            endpoint_projections: false,
            summary: None,
            summary_target: None,
            transfers: vec![ModelTransfer {
                actual: receiver.clone(),
                output: result(call),
                function: TaintEdgeFunction::identity(plan.universe()),
                proven: true,
                unresolved_output_storage: false,
                preserves_member_contents: false,
            }],
            writeback: Box::default(),
            receiver_reads: Box::default(),
            proven: true,
            completeness: Completeness::Complete,
            retains_dispatch: false,
            authored: None,
        },
    );
    let seed = seed_of_source(&plan, caller);
    graph.interior(caller, seed.clone(), FakeTarget::Port(receiver));
    graph.closed_candidates = Some(Vec::new());
    let ordinary = compose(&plan, &graph, BUDGET);
    assert_single_alpha_finding(&plan, &ordinary.report);
    assert_eq!(
        graph.closed_transfer_reads.get(),
        0,
        "ordinary calls do not reselect the provider"
    );

    graph.closed_candidates = Some(vec![call]);
    graph.closed_transfers.insert(
        key,
        ClosedCallExitTransfer {
            edges: vec![ClosedCallEdge {
                from: ClosedCallInput::ReceiverSlot(0),
                to: ClosedCallOutput::Result,
            }],
            overwritten_slots: vec![0],
            result: ClosedCallResult::FromEdge,
        },
    );
    let exact = compose(&plan, &graph, BUDGET);
    assert!(exact.report.findings().is_empty(), "{:#?}", exact.report);
    assert_eq!(
        graph.closed_transfer_reads.get(),
        1,
        "normal transfer is read once per search"
    );
    graph
        .interior
        .get_mut(&caller.durable_key())
        .unwrap()
        .retain(|(input, _)| input != &seed);
    graph.interior(caller, seed, FakeTarget::Port(before));
    let slot = compose(&plan, &graph, BUDGET);
    assert_single_alpha_finding(&plan, &slot.report);
}

#[test]
fn exact_argument_to_slot_crosses_the_argument_sanitizer() {
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::CallSlotPhase;
    use brokk_bifrost_analysis::analyzer::semantic::{
        ClosedCallEdge, ClosedCallExitTransfer, ClosedCallInput, ClosedCallOutput, ClosedCallResult,
    };
    let fixture = fixture();
    let plan = fixture.plan(&["caller"], &["caller"], None);
    let caller = &fixture.procedures["caller"];
    let call = fixture.helper_call();
    let after = PartialFlowPort::CallReceiverSlot {
        call: call.id,
        slot: 0,
        phase: CallSlotPhase::After,
    };
    let mut graph = FakeGraph::new(&fixture);
    graph.stored(
        caller,
        &[
            argument(call.id, 0),
            after.clone(),
            PartialFlowPort::CallReceiverSlot {
                call: call.id,
                slot: 0,
                phase: CallSlotPhase::Before,
            },
        ],
        &[],
    );
    graph.interior(
        caller,
        seed_of_source(&plan, caller),
        FakeTarget::Port(argument(call.id, 0)),
    );
    graph.interior(caller, InteriorSeed::Port(after), sink_in(&plan, caller));
    graph.closed_transfers.insert(
        (caller.durable_key(), call.id),
        ClosedCallExitTransfer {
            edges: vec![ClosedCallEdge {
                from: ClosedCallInput::Argument(0),
                to: ClosedCallOutput::ReceiverSlot(0),
            }],
            overwritten_slots: vec![0],
            result: ClosedCallResult::NoneValue,
        },
    );
    let plain = compose(&plan, &graph, BUDGET);
    assert_single_alpha_finding(&plan, &plain.report);
    assert!(plain.report.findings()[0].is_proven());
    assert!(plain.report.findings()[0].is_complete());
    let carrier = ValueFlowCarrier::Value(caller.value_handle(call.arguments[0].value).unwrap());
    let mut endpoints = ProcedureEndpoints::none();
    endpoints.sanitizers.push(BoundSanitizer {
        point: caller.point_handle(call.point).unwrap(),
        input: carrier.clone(),
        output: carrier.clone(),
        function: TaintEdgeFunction::kill(&plan.universe().class_set([&class("alpha")]).unwrap()),
        proven: true,
        resolved: true,
    });
    graph.endpoints.insert(caller.durable_key(), endpoints);
    let sanitized = compose(&plan, &graph, BUDGET);
    assert!(
        sanitized.report.findings().is_empty(),
        "{:#?}",
        sanitized.report
    );

    graph.endpoints.clear();
    let transform = TaintTransformBinding::new(
        caller.point_handle(call.point).unwrap(),
        ValueFlowObservationPhase::AfterEffects,
        0,
        plan.value_flow().carrier_id(&carrier).unwrap(),
        TaintEdgeFunction::kill(&plan.universe().class_set([&class("alpha")]).unwrap()),
    );
    let transformed_plan = TaintAnalysisPlan::new(
        plan.value_flow().clone(),
        plan.universe().clone(),
        plan.sources().to_vec(),
        plan.sinks().to_vec(),
        Vec::new(),
        vec![transform],
    )
    .expect("in-place transform plan");
    let transformed = compose(&transformed_plan, &graph, BUDGET);
    assert!(
        transformed.report.findings().is_empty(),
        "{:#?}",
        transformed.report
    );
}

#[test]
fn exact_empty_result_and_exception_do_not_take_paranoid_fallback() {
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::CallSlotPhase;
    use brokk_bifrost_analysis::analyzer::semantic::{
        ClosedCallEdge, ClosedCallExitTransfer, ClosedCallInput, ClosedCallOutput, ClosedCallResult,
    };
    let fixture = fixture();
    let plan = fixture.plan(&["caller"], &["caller"], None);
    let caller = &fixture.procedures["caller"];
    let call = fixture.helper_call().id;
    let key = (caller.durable_key(), call);
    let after = PartialFlowPort::CallReceiverSlot {
        call,
        slot: 0,
        phase: CallSlotPhase::After,
    };
    let thrown = PartialFlowPort::CallThrown { call };
    let mut graph = FakeGraph::new(&fixture);
    graph.stored(
        caller,
        &[
            argument(call, 0),
            after,
            PartialFlowPort::CallReceiverSlot {
                call,
                slot: 0,
                phase: CallSlotPhase::Before,
            },
            result(call),
            thrown.clone(),
        ],
        &[],
    );
    graph.interior(
        caller,
        seed_of_source(&plan, caller),
        FakeTarget::Port(argument(call, 0)),
    );
    graph.interior(
        caller,
        InteriorSeed::Port(result(call)),
        sink_in(&plan, caller),
    );
    graph.interior(
        caller,
        InteriorSeed::Port(thrown.clone()),
        sink_in(&plan, caller),
    );
    graph.route(
        caller,
        call,
        vec![],
        Completeness::content("unresolved call"),
    );
    graph.fallbacks.insert(
        key.clone(),
        FallbackPorts {
            inputs: vec![argument(call, 0)].into_boxed_slice(),
            outputs: vec![result(call), thrown].into_boxed_slice(),
        },
    );
    graph.closed_transfers.insert(
        key,
        ClosedCallExitTransfer {
            edges: vec![ClosedCallEdge {
                from: ClosedCallInput::Argument(0),
                to: ClosedCallOutput::ReceiverSlot(0),
            }],
            overwritten_slots: vec![0],
            result: ClosedCallResult::NoneValue,
        },
    );
    let outcome = compose(&plan, &graph, BUDGET);
    assert!(
        outcome.report.findings().is_empty(),
        "{:#?}",
        outcome.report
    );
}

#[test]
fn an_optimistic_policy_adds_no_flow_through_an_unmodeled_call() {
    let (_, outcome) = unmodeled_call_outcome(UnmodeledCallBehavior::Optimistic);
    assert!(
        outcome.report.findings().is_empty(),
        "{:#?}",
        outcome.report
    );
    assert!(outcome.abstained.is_empty(), "{:#?}", outcome.abstained);
}

#[test]
fn a_require_model_policy_abstains_at_an_unmodeled_call() {
    let (_, outcome) = unmodeled_call_outcome(UnmodeledCallBehavior::RequireModel);
    assert!(
        outcome.report.findings().is_empty(),
        "{:#?}",
        outcome.report
    );
    assert_eq!(outcome.abstained.len(), 1, "{:#?}", outcome.abstained);
    assert_eq!(outcome.abstained[0].1, CallSiteId::new(47));
}

/// The source the fixture's plan would bind in `name`, as a provider matches
/// it on the frontier instead.
fn frontier_source(fixture: &Fixture, plan: &TaintAnalysisPlan, name: &str) -> BoundSource {
    let relation = &fixture.first_relation[name];
    BoundSource {
        selected_entry: None,
        point: relation.point().clone(),
        phase: ValueFlowObservationPhase::BeforeEffects,
        carrier: ValueFlowCarrier::from(&relation.source),
        classes: classes(plan, &["alpha"]),
        origin: SourceEventKey::new(
            ValueFlowEventKey::at_point(relation.point(), 0, ValueFlowEventKind::Source)
                .expect("source key"),
        ),
        evidence: EndpointEvidence::Known(HopQuality::CERTAIN),
    }
}

/// The plan binds no source. `origin`'s source is known only to the
/// provider, which answers it when the search first enters `origin` from the
/// sink's call result, and the finding names it.
#[test]
fn a_source_matched_on_the_frontier_reaches_the_sink() {
    let fixture = fixture();
    let plan = fixture.plan(&[], &["target"], None);
    assert!(plan.sources().is_empty());
    let target = &fixture.procedures["target"];
    let origin = &fixture.procedures["origin"];
    let source = frontier_source(&fixture, &plan, "origin");
    let call = CallSiteId::new(40);
    let mut graph = FakeGraph::new(&fixture);
    graph.stored(target, &[result(call)], &[]);
    graph.interior(
        target,
        InteriorSeed::Port(result(call)),
        sink_in(&plan, target),
    );
    graph.route(
        target,
        call,
        vec![plain_candidate(origin, call)],
        Completeness::Complete,
    );
    graph.interior(
        origin,
        InteriorSeed::Source {
            selected_entry: source.selected_entry.clone(),
            point: source.point.id(),
            phase: source.phase,
            carrier: source.carrier.clone(),
        },
        FakeTarget::Port(PartialFlowPort::NormalReturn),
    );
    let mut endpoints = ProcedureEndpoints::none();
    endpoints.sources.push(source.clone());
    graph.endpoints.insert(origin.durable_key(), endpoints);
    let ComposeOutcome {
        report,
        incompleteness,
        ..
    } = compose(&plan, &graph, BUDGET);
    assert!(incompleteness.is_empty(), "{incompleteness:#?}");
    assert_single_alpha_finding(&plan, &report);
    let finding = &report.findings()[0];
    assert_eq!(finding.origins().origins(), [source.origin]);
    assert!(finding.is_complete() && report.is_complete());
    assert_eq!(
        *graph.entered.borrow(),
        [target.durable_key(), origin.durable_key()],
        "the search asks for each procedure's endpoints once, when it enters it"
    );
}

/// A frontier source matched without its points-to question carries unknown
/// evidence. The report stage judges it once, for a source on a reported path,
/// and conjoins the judgment into the finding and the run's completion; a
/// source the search reached that reports nothing stays unjudged.
#[test]
#[hardwon(
    "03417980a58f: a frontier matched-value source was reported with evidence the ICFG engine judges incomplete"
)]
fn a_frontier_source_with_unknown_evidence_is_judged_when_it_reaches_a_sink() {
    let fixture = fixture();
    let plan = fixture.plan(&[], &["target"], None);
    let target = &fixture.procedures["target"];
    let origin = &fixture.procedures["origin"];
    let mut source = frontier_source(&fixture, &plan, "origin");
    source.evidence = EndpointEvidence::Unknown;
    let call = CallSiteId::new(40);
    let mut graph = FakeGraph::new(&fixture);
    graph.judgment = Some(HopQuality::new(true, false));
    graph.stored(target, &[result(call)], &[]);
    graph.interior(
        target,
        InteriorSeed::Port(result(call)),
        sink_in(&plan, target),
    );
    graph.route(
        target,
        call,
        vec![plain_candidate(origin, call)],
        Completeness::Complete,
    );
    graph.interior(
        origin,
        InteriorSeed::Source {
            selected_entry: source.selected_entry.clone(),
            point: source.point.id(),
            phase: source.phase,
            carrier: source.carrier.clone(),
        },
        FakeTarget::Port(PartialFlowPort::NormalReturn),
    );
    let mut endpoints = ProcedureEndpoints::none();
    endpoints.sources.push(source.clone());
    graph.endpoints.insert(origin.durable_key(), endpoints);
    let ComposeOutcome {
        report,
        incompleteness,
        ..
    } = compose(&plan, &graph, BUDGET);
    assert_single_alpha_finding(&plan, &report);
    assert_eq!(*graph.judged.borrow(), [source.origin.clone()]);
    assert_eq!(
        incompleteness,
        [Incompleteness::SourceEvidence {
            point: source.point.clone(),
            cause: IncompleteCause::Operational(OperationalCause::Provider),
        }]
    );
    let finding = &report.findings()[0];
    assert!(finding.is_proven() && !finding.is_complete() && !report.is_complete());
}

#[test]
fn a_frontier_source_that_reaches_no_sink_is_not_judged() {
    let fixture = fixture();
    let plan = fixture.plan(&[], &["target"], None);
    let target = &fixture.procedures["target"];
    let origin = &fixture.procedures["origin"];
    let mut source = frontier_source(&fixture, &plan, "origin");
    source.evidence = EndpointEvidence::Unknown;
    let call = CallSiteId::new(40);
    let mut graph = FakeGraph::new(&fixture);
    graph.stored(target, &[result(call)], &[]);
    graph.interior(
        target,
        InteriorSeed::Port(result(call)),
        sink_in(&plan, target),
    );
    graph.route(
        target,
        call,
        vec![plain_candidate(origin, call)],
        Completeness::Complete,
    );
    // The source's value never leaves `origin`.
    let mut endpoints = ProcedureEndpoints::none();
    endpoints.sources.push(source);
    graph.endpoints.insert(origin.durable_key(), endpoints);
    let ComposeOutcome {
        report,
        incompleteness,
        ..
    } = compose(&plan, &graph, BUDGET);
    assert!(report.findings().is_empty(), "{report:#?}");
    assert!(incompleteness.is_empty(), "{incompleteness:#?}");
    assert!(graph.judged.borrow().is_empty());
}

#[test]
fn barriers_keep_a_truncated_baseline_incomplete_without_expanding_new_paths() {
    let fixture = fixture();
    // The same-procedure source is found before the longer callee path has
    // room to reach its source. Filtering the short branch must not buy a
    // second topology budget for that path.
    let plan = fixture.plan(&["origin", "target"], &["target"], None);
    let target = &fixture.procedures["target"];
    let mut graph = callee_return_graph(&fixture, &plan, Completeness::Complete);
    graph.barriers = true;
    graph.blocked.insert(target.durable_key());
    graph
        .blocked
        .insert(fixture.procedures["origin"].durable_key());
    graph.interior(
        target,
        seed_of_source(&plan, target),
        sink_in(&plan, target),
    );
    let mut exercised = false;
    for max_hops in 2..32 {
        graph.filtering.set(false);
        graph.entered.borrow_mut().clear();
        let outcome = compose(&plan, &graph, CompositionBudget { max_hops, ..BUDGET });
        if outcome.stats.chop_procedures > 0
            && outcome
                .incompleteness
                .contains(&Incompleteness::Budget(BudgetLane::Hops))
        {
            assert!(outcome.report.findings().is_empty());
            assert!(
                !outcome.report.is_complete(),
                "filtering every seen candidate cannot prove a truncated baseline clean"
            );
            assert_eq!(
                outcome.incompleteness,
                [Incompleteness::Budget(BudgetLane::Hops)]
            );
            let entered = graph.entered.borrow();
            let unique = entered.iter().collect::<std::collections::HashSet<_>>();
            assert_eq!(
                entered.len(),
                unique.len(),
                "replay never enters a procedure a second time"
            );
            exercised = true;
            break;
        }
    }
    assert!(
        exercised,
        "the fixture must produce a candidate before truncation"
    );
}

#[test]
fn barriers_refresh_a_surviving_edges_crossed_calls_and_drop_its_quality() {
    let fixture = fixture();
    let plan = fixture.plan(&["caller"], &["caller"], None);
    let target = &fixture.procedures["caller"];
    let mut graph = FakeGraph::new(&fixture);
    graph.barriers = true;
    graph.interior(
        target,
        seed_of_source(&plan, target),
        sink_in(&plan, target),
    );
    // The filtered procedure still has the same endpoint edge, but its
    // surviving support crosses D, hidden by [] in the baseline antichain.
    let crossed = target.semantics().call_sites()[0].id;
    graph
        .filtered_crossed
        .insert(target.durable_key(), vec![crossed].into_boxed_slice());
    graph.route(
        target,
        crossed,
        Vec::new(),
        Completeness::content("D is open"),
    );
    graph
        .dispatches
        .get_mut(&(target.durable_key(), crossed))
        .unwrap()
        .continuation = HopQuality::UNCERTAIN;
    let outcome = compose(&plan, &graph, BUDGET);
    assert_eq!(outcome.report.findings().len(), 1);
    assert!(!outcome.report.findings()[0].is_complete());
    assert_eq!(outcome.stats.extra_proof_lookups, 1);
    assert_eq!(outcome.stats.changed_edge_qualities, 1);
    assert_eq!(
        graph.proof_reads.borrow().as_slice(),
        &[(target.durable_key(), crossed)]
    );
    assert_eq!(graph.entered.borrow().as_slice(), &[target.durable_key()]);
}

#[test]
fn barriers_note_only_undecided_witnesses_without_a_strict_alternative() {
    let fixture = fixture();
    let plan = fixture.plan(&["target", "other"], &["target", "other"], None);
    let mut graph = FakeGraph::new(&fixture);
    graph.barriers = true;
    let target = &fixture.procedures["target"];
    graph.undecided.insert(target.durable_key());
    for name in ["target", "other"] {
        let procedure = &fixture.procedures[name];
        graph.interior(
            procedure,
            seed_of_source(&plan, procedure),
            sink_in(&plan, procedure),
        );
    }
    let outcome = compose(&plan, &graph, BUDGET);
    assert_eq!(outcome.report.findings().len(), 2);
    assert_eq!(
        outcome.barrier_notes.len(),
        1,
        "notes never leak to an independent finding"
    );
    assert!(!outcome.barrier_notes[0].checks.is_empty());
    assert!(
        outcome.barrier_notes[0].checks.iter().all(|check| check
            .observation
            .point()
            .procedure()
            .durable_key()
            == target.durable_key())
    );
    graph.strict_alternative.insert(target.durable_key());
    graph.filtering.set(false);
    let outcome = compose(&plan, &graph, BUDGET);
    assert_eq!(outcome.report.findings().len(), 2);
    assert!(
        outcome
            .barrier_pairs
            .iter()
            .all(|pair| pair.strict.is_some()),
        "projection receives strict alternatives for both concrete pairs"
    );
    assert!(!graph.strict_witnesses.borrow().is_empty());
}

#[test]
#[hardwon("#9947: a lenient barrier witness run's failure was dropped from the finding causes")]
fn a_failed_lenient_barrier_witness_run_reports_its_cause() {
    let fixture = fixture();
    let plan = fixture.plan(&["target", "other"], &["target", "other"], None);
    let mut graph = FakeGraph::new(&fixture);
    graph.barriers = true;
    // No undecided check, so no strict witness run: the lenient pass is the
    // only later pass over the main report's paths.
    for name in ["target", "other"] {
        let procedure = &fixture.procedures[name];
        graph.interior(
            procedure,
            seed_of_source(&plan, procedure),
            sink_in(&plan, procedure),
        );
    }
    // The main report makes two witness runs per finding here, and the
    // lenient pass runs after it; the assertion below checks the split.
    graph.witness_runs_before_failure = Some((
        4,
        Completeness::operational(OperationalCause::Provider, "lenient run failed"),
    ));
    let ComposeOutcome {
        report,
        finding_incompleteness,
        barrier_pairs,
        ..
    } = compose(&plan, &graph, BUDGET);
    assert_eq!(report.findings().len(), 2);
    assert!(
        report
            .findings()
            .iter()
            .all(|finding| !finding.origins().witness_unavailable()),
        "the main report's witnesses answered"
    );
    assert!(!barrier_pairs.is_empty(), "the lenient pass ran");
    assert!(
        barrier_pairs.iter().all(|pair| pair.strict.is_some()),
        "an unrelated provider gap retains its existing strict handling"
    );
    assert!(
        finding_incompleteness.iter().any(|reason| matches!(
            reason,
            Incompleteness::Interior {
                cause: IncompleteCause::Operational(OperationalCause::Provider),
                ..
            }
        )),
        "{finding_incompleteness:#?}"
    );
}

#[test]
fn unused_refused_head_receipt_does_not_change_direct_finding_or_strictness() {
    let fixture = fixture();
    let plan = fixture.plan(&["target"], &["target"], None);
    let target = &fixture.procedures["target"];
    let run = |refused| {
        let mut graph = FakeGraph::new(&fixture);
        graph.barriers = true;
        graph.head_receipt_budget.set(refused);
        graph.stored(target, &[], &[]);
        graph.interior(
            target,
            seed_of_source(&plan, target),
            sink_in(&plan, target),
        );
        let outcome = compose(&plan, &graph, BUDGET);
        assert!(
            !graph.partial_reads.borrow().is_empty(),
            "the refused receipt was produced"
        );
        outcome
    };
    let baseline = run(false);
    let refused = run(true);
    assert_single_alpha_finding(&plan, &refused.report);
    assert_eq!(refused.report, baseline.report);
    assert_eq!(refused.incompleteness, baseline.incompleteness);
    assert_eq!(
        refused.finding_incompleteness,
        baseline.finding_incompleteness
    );
    assert!(
        refused
            .barrier_pairs
            .iter()
            .any(|pair| pair.strict.is_some()),
        "an unused receipt cannot remove strict evidence"
    );
}

#[test]
fn late_receipt_budget_refusal_only_removes_affected_pair_strict_evidence() {
    let fixture = fixture();
    let plan = fixture.plan(&["target", "other"], &["target", "other"], None);
    for strict_only in [false, true] {
        let mut graph = FakeGraph::new(&fixture);
        graph.barriers = true;
        graph.barrier_witness_value = true;
        graph.late_budget_procedure = Some(fixture.procedures["target"].durable_key());
        graph.late_budget_strict_only = strict_only;
        if strict_only {
            graph
                .undecided
                .insert(fixture.procedures["target"].durable_key());
            graph
                .strict_alternative
                .insert(fixture.procedures["target"].durable_key());
        }
        for name in ["target", "other"] {
            let procedure = &fixture.procedures[name];
            let observed = PartialFlowPort::Heap {
                root: Box::new(parameter(0)),
                selectors: vec![HeapSelector::Property("observed".into())].into_boxed_slice(),
                tail: brokk_bifrost_analysis::analyzer::semantic::AccessPathTail::Exact,
            };
            graph.stored(procedure, &[parameter(0), observed.clone()], &[(0, 1)]);
            graph.interior(
                procedure,
                seed_of_source(&plan, procedure),
                FakeTarget::Port(parameter(0)),
            );
            graph.interior(
                procedure,
                InteriorSeed::Port(parameter(0)),
                FakeTarget::Port(observed.clone()),
            );
            graph.interior(
                procedure,
                InteriorSeed::Port(observed),
                sink_in(&plan, procedure),
            );
        }
        let outcome = compose(&plan, &graph, BUDGET);
        assert_eq!(
            outcome.report.findings().len(),
            2,
            "both lenient findings survive: strict_only={strict_only} outcome={outcome:#?}"
        );
        assert!(
            !outcome
                .incompleteness
                .iter()
                .any(|reason| matches!(reason, Incompleteness::Budget(BudgetLane::Semantic))),
            "the budget refusal occurs only during pair-local reporting"
        );
        assert!(
            outcome
                .finding_incompleteness
                .iter()
                .any(|reason| matches!(reason, Incompleteness::Budget(BudgetLane::Semantic))),
            "the late refusal is operational: strict_only={strict_only} {outcome:#?}"
        );
        assert_eq!(outcome.barrier_pairs.len(), 2);
        let affected_sink = plan
            .value_flow()
            .sinks()
            .find(|(_, spec)| {
                spec.point().procedure().durable_key() == fixture.procedures["target"].durable_key()
            })
            .unwrap()
            .0;
        for pair in &outcome.barrier_pairs {
            let [finding] = pair.lenient.findings() else {
                panic!("each report holds its own pair")
            };
            if finding.sink() == affected_sink {
                assert_eq!(finding.origins().witness_unavailable(), !strict_only);
                assert!(
                    pair.strict.is_none(),
                    "late refused witness cannot be promoted to strict"
                );
            } else {
                assert!(!finding.origins().witness_unavailable());
                assert!(
                    pair.strict.is_some(),
                    "an independently supported pair keeps strict evidence"
                );
            }
        }
    }
}

#[test]
fn barriers_without_baseline_candidates_make_no_type_queries() {
    let fixture = fixture();
    let plan = fixture.plan(&["origin"], &["target"], None);
    let mut graph = FakeGraph::new(&fixture);
    graph.barriers = true;
    let outcome = compose(&plan, &graph, BUDGET);
    assert!(outcome.report.findings().is_empty());
    assert_eq!(outcome.stats.chop_procedures, 0);
    assert_eq!(graph.check_reads.get(), 0);
    assert!(!graph.filtering.get());
}

/// A closed timing family: SameInvocation is identity, repeated deferred
/// execution is deferred, and a different task absorbs either schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ToyTiming {
    Same,
    Deferred,
    Task,
}

#[derive(Debug, Clone, Copy)]
struct ToyLabels;

impl ComposeLabels for ToyLabels {
    type Fact = bool;
    type Function = ToyTiming;

    fn identity(&self) -> ToyTiming {
        ToyTiming::Same
    }
    fn then(&self, first: &ToyTiming, second: &ToyTiming) -> ToyTiming {
        match (first, second) {
            (ToyTiming::Task, _) | (_, ToyTiming::Task) => ToyTiming::Task,
            (ToyTiming::Deferred, _) | (_, ToyTiming::Deferred) => ToyTiming::Deferred,
            _ => ToyTiming::Same,
        }
    }
    fn apply(&self, _function: &ToyTiming, fact: &bool) -> bool {
        *fact
    }
    fn intersects(&self, left: &bool, right: &bool) -> bool {
        *left && *right
    }
}

#[derive(Default)]
struct ToyGraph {
    static_reads: std::cell::RefCell<Vec<DurableProcedureKey>>,
    static_refusal: Option<brokk_bifrost_analysis::analyzer::semantic::CandidateLocatorRefusal>,
    inventories: HashMap<DurableProcedureKey, Invocations>,
    dispatches: HashMap<DurableCallSiteKey, ExecutionDispatch<ToyTiming>>,
    declarations: HashMap<ExecutionTarget, ExecutionEndpoints<bool>>,
    arm_declarations: HashMap<(DurableCallSiteKey, usize), ExecutionEndpoints<bool>>,
    allow_discharge: bool,
    barriers: bool,
    frontier_enabled: bool,
    frontier_inventory_reads: std::cell::Cell<usize>,
    frontier_reservations: std::cell::Cell<usize>,
}

impl ToyGraph {
    fn invoke(&mut self, procedure: &DurableProcedureKey, call: CallSiteId) {
        self.inventories
            .entry(procedure.clone())
            .or_insert_with(|| Invocations {
                sites: Vec::new(),
                coverage: Completeness::Complete,
            })
            .sites
            .push(InvocationSite {
                call: (procedure.clone(), call),
                source_site: call,
                mode: brokk_bifrost_analysis::analyzer::semantic::CallInvocationMode::Ordinary,
            });
    }

    fn arm(
        target: ExecutionTarget,
        timing: brokk_bifrost_analysis::analyzer::semantic::ExecutionTiming,
        quality: HopQuality,
    ) -> ExecutionArm<ToyTiming> {
        let function = match timing {
            brokk_bifrost_analysis::analyzer::semantic::ExecutionTiming::SameInvocation => {
                ToyTiming::Same
            }
            brokk_bifrost_analysis::analyzer::semantic::ExecutionTiming::AfterSuspension => {
                ToyTiming::Deferred
            }
            brokk_bifrost_analysis::analyzer::semantic::ExecutionTiming::DifferentTask => {
                ToyTiming::Task
            }
            _ => panic!("the toy covers three timings"),
        };
        ExecutionArm {
            target,
            function,
            quality,
            timing,
            instance: None,
            context: brokk_bifrost_analysis::analyzer::semantic::DurableCallContext::of(
                &brokk_bifrost_analysis::analyzer::semantic::OracleCallContext::empty(),
            )
            .expect("an empty oracle context has a durable identity"),
        }
    }

    fn set_dispatch(&mut self, call: DurableCallSiteKey, arms: Vec<ExecutionArm<ToyTiming>>) {
        self.dispatches.insert(
            call,
            ExecutionDispatch {
                arms,
                residuals: Vec::new(),
                coverage: brokk_bifrost_analysis::analyzer::semantic::CandidateCoverage::Exhaustive,
                outcome: ExecutionDispatchOutcome::Complete,
            },
        );
    }

    fn declare(&mut self, target: ExecutionTarget, status: ExecutionEndpointStatus) {
        self.declarations.insert(
            target,
            ExecutionEndpoints {
                sources: vec![ExecutionSource {
                    identity: "declared-effect".into(),
                    fact: true,
                    provenance: "toy".into(),
                    seed_point: None,
                }],
                status,
                covers_overrides: true,
            },
        );
    }
}

impl CompositionProvider for ToyGraph {
    fn has_value_type_barriers(&self) -> bool {
        self.barriers
    }

    fn static_loads(
        &self,
        procedure: &DurableProcedureKey,
        _: &mut SemanticRequest<'_>,
    ) -> Result<crate::taint::compose::StaticLoadInventory, Self::Error> {
        self.static_reads.borrow_mut().push(procedure.clone());
        if self.static_refusal.is_some() {
            return Err("static acquisition refused".into());
        }
        Ok(crate::taint::compose::StaticLoadInventory::default())
    }

    fn acquisition_refusal(
        &self,
        error: &Self::Error,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::CandidateLocatorRefusal> {
        (error == "static acquisition refused")
            .then_some(self.static_refusal)
            .flatten()
    }

    type Error = String;
    type Fact = bool;
    type Function = ToyTiming;

    fn supports_call_frontier(&self) -> bool {
        self.frontier_enabled
    }

    fn closed_call_candidates(
        &self,
        _: &DurableProcedureKey,
        _: &mut SemanticRequest<'_>,
    ) -> Result<super::provider::ClosedCallCandidates, Self::Error> {
        self.frontier_inventory_reads
            .set(self.frontier_inventory_reads.get() + 1);
        Ok(super::provider::ClosedCallCandidates::Empty)
    }

    fn reserve_call_frontier(&self, _: usize) -> Option<Box<dyn std::any::Any + Send + Sync>> {
        self.frontier_reservations
            .set(self.frontier_reservations.get() + 1);
        Some(Box::new(()))
    }

    fn discharge_execution_residual(
        &self,
        _call: &DurableCallSiteKey,
        _dispatch: &ExecutionDispatch<ToyTiming>,
    ) -> bool {
        self.allow_discharge
    }

    fn invocations(
        &self,
        procedure: &DurableProcedureKey,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<Invocations, String> {
        Ok(self
            .inventories
            .get(procedure)
            .cloned()
            .unwrap_or(Invocations {
                sites: Vec::new(),
                coverage: Completeness::Complete,
            }))
    }
    fn execution_dispatch(
        &self,
        call: &DurableCallSiteKey,
        _incoming: Option<&super::ExecutionArmContext>,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<ExecutionDispatch<ToyTiming>, String> {
        Ok(self
            .dispatches
            .get(call)
            .expect("toy dispatch exists")
            .clone())
    }
    fn execution_endpoints(
        &self,
        target: &ExecutionTarget,
        incoming: Option<(&DurableCallSiteKey, usize)>,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<ExecutionEndpoints<bool>, String> {
        Ok(incoming
            .and_then(|(call, ordinal)| self.arm_declarations.get(&(call.clone(), ordinal)))
            .or_else(|| self.declarations.get(target))
            .cloned()
            .unwrap_or(ExecutionEndpoints {
                sources: Vec::new(),
                status: if matches!(target, ExecutionTarget::External(_)) {
                    ExecutionEndpointStatus::Absent
                } else {
                    ExecutionEndpointStatus::Complete
                },
                covers_overrides: true,
            }))
    }
    fn partial_flows(
        &self,
        _: &DurableProcedureKey,
        _: &mut SemanticRequest<'_>,
    ) -> Result<Arc<ProcedurePartialFlows>, String> {
        unimplemented!("execution has no value flows")
    }
    fn interior_flows(
        &self,
        _: &DurableProcedureKey,
        _: &[InteriorSeed],
        _: &[InteriorObservation],
        _: bool,
        _: &mut SemanticRequest<'_>,
    ) -> Result<InteriorFlows, String> {
        unimplemented!("execution has no value flows")
    }
    fn dispatch(
        &self,
        _: &DurableCallSiteKey,
        _: &mut SemanticRequest<'_>,
    ) -> Result<(Dispatch, Option<CallModel<ToyTiming>>), String> {
        unimplemented!("execution has no value dispatch")
    }
    fn callers(
        &self,
        _: &DurableProcedureKey,
        _: &mut SemanticRequest<'_>,
    ) -> Result<Callers, String> {
        unimplemented!("execution has no reverse value search")
    }
    fn lexical_parent(
        &self,
        _: &DurableProcedureKey,
        _: &mut SemanticRequest<'_>,
    ) -> Result<Option<DurableProcedureKey>, String> {
        unimplemented!("execution has no capture binding")
    }
    fn unmodeled_call_behavior(&self) -> UnmodeledCallBehavior {
        unimplemented!("execution has no value fallback")
    }
    fn fallback_ports(
        &self,
        _: &DurableCallSiteKey,
        _: &mut SemanticRequest<'_>,
    ) -> Result<FallbackPorts, String> {
        unimplemented!("execution has no value ports")
    }
    fn authored_models(&self) -> Vec<Box<[AuthoredArmClosure]>> {
        unimplemented!("execution has no value models")
    }
    fn missing_return_openness(
        &self,
        _: &DurableProcedureKey,
        _: &mut SemanticRequest<'_>,
    ) -> Result<Openness, String> {
        Ok(Openness::Closed)
    }

    fn openness(
        &self,
        _: &DurableProcedureKey,
        _: &mut SemanticRequest<'_>,
    ) -> Result<Openness, String> {
        unimplemented!("execution has its own coverage")
    }
    fn endpoints(
        &self,
        _: &DurableProcedureKey,
        _: &mut SemanticRequest<'_>,
    ) -> Result<ProcedureEndpoints<bool, ToyTiming>, String> {
        unimplemented!("execution has no value endpoints")
    }
    fn source_evidence(
        &self,
        _: &BoundSource<bool>,
        _: &mut SemanticRequest<'_>,
    ) -> Result<HopQuality, String> {
        unimplemented!("execution has no value sources")
    }
}

fn toy_execution(root: DurableProcedureKey, graph: &ToyGraph) -> ExecutionOutcome<ToyLabels> {
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    search_execution(
        vec![root],
        ToyLabels,
        graph,
        BUDGET,
        &mut SemanticRequest::new(&mut budget, &cancellation),
    )
    .expect("toy execution search")
}

#[test]
fn execution_certificate_arena_keeps_roots_and_full_paths_distinct() {
    use brokk_bifrost_analysis::analyzer::semantic::{DurableCallContext, OracleCallContext};
    use std::collections::HashSet;

    let fixture = fixture();
    let first = fixture.procedures["pair"].durable_key();
    let second = fixture.procedures["caller"].durable_key();
    let (call, _) = fixture.pair_calls();
    let arena = Arc::new(ExecutionCertificateArena::default());
    let root = arena.root(first.clone());
    assert_eq!(root, arena.root(first.clone()));
    let other_root = arena.root(second.clone());
    assert_ne!(root, other_root);
    let step = ExecutionCertificateStep {
        call: (first.clone(), call),
        ordinal: 0,
        target: ExecutionTarget::Procedure(Box::new(second)),
        instance: None,
        context: DurableCallContext::of(&OracleCallContext::empty()).unwrap(),
    };
    let a = root.extend(step.clone());
    assert_eq!(a, root.extend(step.clone()));
    assert_ne!(a, other_root.extend(step.clone()));
    let b = a.extend(ExecutionCertificateStep { ordinal: 1, ..step });
    assert_ne!(a, b);
    assert_eq!(
        [root, a.clone(), b.clone()]
            .into_iter()
            .collect::<HashSet<_>>()
            .len(),
        3
    );
    arena.seal();
    assert_eq!(b.root(), first);
    assert_eq!(
        b.steps()
            .iter()
            .map(|step| step.ordinal)
            .collect::<Vec<_>>(),
        vec![0, 1]
    );
    let mut reverse = Vec::new();
    b.find_map_reverse::<()>(|step| {
        reverse.push(step.ordinal);
        None
    });
    assert_eq!(reverse, vec![1, 0]);
}

#[test]
#[hardwon("#18724: arena-local certificate IDs compared equal across independent discoveries")]
fn execution_certificates_compare_structurally_across_arenas() {
    use brokk_bifrost_analysis::analyzer::semantic::{DurableCallContext, OracleCallContext};
    use std::collections::HashSet;
    let fixture = fixture();
    let first = fixture.procedures["pair"].durable_key();
    let second = fixture.procedures["caller"].durable_key();
    let (call, _) = fixture.pair_calls();
    let step = ExecutionCertificateStep {
        call: (first.clone(), call),
        ordinal: 0,
        target: ExecutionTarget::Procedure(Box::new(second.clone())),
        instance: None,
        context: DurableCallContext::of(&OracleCallContext::empty()).unwrap(),
    };
    let a = Arc::new(ExecutionCertificateArena::default());
    let b = Arc::new(ExecutionCertificateArena::default());
    let a_root = a.root(first.clone());
    let a_other_root = a.root(second.clone());
    let b_other_root = b.root(second);
    let b_root = b.root(first);
    assert_ne!(a_root, b_other_root);
    assert_eq!(a_other_root, b_other_root);
    assert_eq!(a_root, b_root);
    assert!(a_root.same_root(&b_root));
    assert!(!a_root.same_root(&b_other_root));
    let a_first = a_root.extend(step.clone());
    let a_second = a_first.extend(ExecutionCertificateStep {
        ordinal: 1,
        ..step.clone()
    });
    let _other_child = b_other_root.extend(step.clone());
    let b_first = b_root.extend(step.clone());
    let b_second = b_first.extend(ExecutionCertificateStep { ordinal: 1, ..step });
    assert_eq!(a_second, b_second);
    assert_ne!(a_first, b_second);
    let mut keys = HashSet::new();
    assert!(keys.insert(a_second));
    assert!(!keys.insert(b_second));
}

#[test]
#[hardwon("#18724: stopped wide execution dispatch retained certificates for refused arms")]
fn stopped_wide_execution_dispatch_does_not_intern_refused_arms() {
    use brokk_bifrost_analysis::analyzer::semantic::ExecutionTiming;
    let fixture = fixture();
    let root = fixture.procedures["pair"].durable_key();
    let target = fixture.procedures["caller"].durable_key();
    let (first, second) = fixture.pair_calls();
    let mut graph = ToyGraph::default();
    graph.invoke(&root, first);
    graph.invoke(&root, second);
    let arm = ToyGraph::arm(
        ExecutionTarget::Procedure(Box::new(target)),
        ExecutionTiming::SameInvocation,
        HopQuality::CERTAIN,
    );
    graph.set_dispatch((root.clone(), first), vec![arm; 512]);
    graph.set_dispatch((root.clone(), second), Vec::new());
    let cancellation = CancellationToken::default();
    let mut semantic_budget = SemanticBudget::default();
    let outcome = search_execution(
        vec![root],
        ToyLabels,
        &graph,
        CompositionBudget {
            max_hops: 3,
            ..BUDGET
        },
        &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
    )
    .unwrap();
    assert_eq!(outcome.stats.hops, 3);
    assert_eq!(
        outcome.arena.node_count(),
        2,
        "only the root and admitted arm are interned"
    );
    assert!(
        outcome
            .incomplete
            .iter()
            .any(|reason| matches!(reason, Incompleteness::Budget(BudgetLane::Hops)))
    );
    assert!(outcome.incomplete.iter().any(|reason| matches!(reason, Incompleteness::Execution { reason, .. } if reason.contains("execution dispatch"))), "the later site is still visited");
}

#[test]
#[hardwon("#18724: support-budget refusal retained execution certificate nodes")]
fn support_refused_execution_arms_do_not_grow_the_certificate_arena() {
    use brokk_bifrost_analysis::analyzer::semantic::ExecutionTiming;
    let fixture = fixture();
    let root = fixture.procedures["pair"].durable_key();
    let target = fixture.procedures["caller"].durable_key();
    let (call, _) = fixture.pair_calls();
    let mut graph = ToyGraph {
        barriers: true,
        ..ToyGraph::default()
    };
    graph.invoke(&root, call);
    let arm = ToyGraph::arm(
        ExecutionTarget::Procedure(Box::new(target)),
        ExecutionTiming::SameInvocation,
        HopQuality::CERTAIN,
    );
    graph.set_dispatch((root.clone(), call), vec![arm; 512]);
    let cancellation = CancellationToken::default();
    let mut semantic_budget = SemanticBudget::default();
    let outcome = search_execution(
        vec![root],
        ToyLabels,
        &graph,
        CompositionBudget {
            max_hops: 5,
            ..BUDGET
        },
        &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
    )
    .unwrap();
    assert_eq!(outcome.stats.hops, 4);
    assert_eq!(outcome.stats.recorded_supports, 3);
    assert_eq!(outcome.stats.recorded_edges, 4);
    assert_eq!(outcome.arena.node_count(), 3);
    assert!(
        outcome
            .incomplete
            .iter()
            .any(|reason| matches!(reason, Incompleteness::Budget(BudgetLane::Hops)))
    );
}

#[test]
fn stopped_execution_census_skips_queued_items_and_preserves_reaches_on_refusal() {
    use brokk_bifrost_analysis::analyzer::semantic::{
        CandidateLocatorRefusal, ExecutionTiming, ProcedureInterpretation,
    };
    let fixture = fixture();
    let root_handle = &fixture.procedures["pair"];
    let root = root_handle.durable_key();
    let first = fixture.procedures["caller"].durable_key();
    let second = fixture.procedures["target"].durable_key();
    let (call, _) = fixture.pair_calls();
    let mut graph = ToyGraph {
        static_refusal: Some(
            CandidateLocatorRefusal::CandidateAlternateLocatorUntranslated {
                procedure: root_handle.id(),
                minted: ProcedureInterpretation::CandidateAlternate,
                selected: ProcedureInterpretation::Base,
            },
        ),
        ..ToyGraph::default()
    };
    graph.declare(
        ExecutionTarget::Procedure(Box::new(root.clone())),
        ExecutionEndpointStatus::Complete,
    );
    graph.invoke(&root, call);
    graph.set_dispatch(
        (root.clone(), call),
        vec![
            ToyGraph::arm(
                ExecutionTarget::Procedure(Box::new(first.clone())),
                ExecutionTiming::SameInvocation,
                HopQuality::CERTAIN,
            ),
            ToyGraph::arm(
                ExecutionTarget::Procedure(Box::new(second.clone())),
                ExecutionTiming::SameInvocation,
                HopQuality::CERTAIN,
            ),
        ],
    );
    let mut budget = SemanticBudget::default();
    let cancellation = CancellationToken::default();
    let outcome = search_execution(
        vec![root.clone()],
        ToyLabels,
        &graph,
        CompositionBudget {
            max_procedures: 1,
            ..BUDGET
        },
        &mut SemanticRequest::new(&mut budget, &cancellation),
    )
    .unwrap();
    let reads = graph.static_reads.borrow();
    assert!(reads.contains(&root));
    assert_ne!(
        reads.contains(&first),
        reads.contains(&second),
        "one queued arm must not be acquired: {reads:?}"
    );
    assert!(outcome.incomplete.iter().any(|gap| matches!(gap, Incompleteness::Execution { procedure, cause: IncompleteCause::Content, .. } if procedure == &root)));
    assert!(
        outcome
            .incomplete
            .iter()
            .any(|gap| matches!(gap, Incompleteness::Budget(_)))
    );
    drop(reads);

    // Without the topology stop, a typed census refusal must retain reaches.
    let complete_topology = toy_execution(root.clone(), &graph);
    assert!(
        !complete_topology.reaches.is_empty(),
        "completed reach must survive the census refusal: {complete_topology:?}"
    );
    assert!(complete_topology.incomplete.iter().any(|gap| matches!(gap, Incompleteness::Execution { procedure, cause: IncompleteCause::Content, .. } if procedure == &root)));
}

#[test]
#[hardwon("#9947: replayed Output diagnostic text embedded the workspace mount")]
fn execution_dispatch_reason_omits_durable_artifact_identity() {
    let fixture = fixture();
    let caller = fixture.procedures["caller"].durable_key();
    let call = fixture.helper_call().id;
    let mut graph = ToyGraph::default();
    graph.invoke(&caller, call);
    graph.set_dispatch((caller.clone(), call), Vec::new());
    let dispatch = graph.dispatches.get_mut(&(caller.clone(), call)).unwrap();
    dispatch.outcome = ExecutionDispatchOutcome::Cancelled("interrupted".into());
    let answer = toy_execution(caller, &graph);
    assert!(
        answer.incomplete.iter().any(|incomplete| matches!(
            incomplete,
            Incompleteness::Execution { reason, .. }
                if reason.contains("execution dispatch ")
                    && !reason.contains("SemanticArtifactKey")
                    && !reason.contains("WorkspaceMountId")
        )),
        "{:#?}",
        answer.incomplete
    );
}

#[test]
#[hardwon("#9196: repeated execution instance and context stayed silently closed")]
fn execution_relation_interns_cycles_and_keeps_timing_paths() {
    use brokk_bifrost_analysis::analyzer::semantic::ExecutionTiming;
    let fixture = fixture();
    let caller = fixture.procedures["caller"].durable_key();
    let call = fixture.helper_call().id;
    let target = ExecutionTarget::Procedure(Box::new(caller.clone()));
    let mut graph = ToyGraph::default();
    graph.declare(target.clone(), ExecutionEndpointStatus::Complete);
    graph.invoke(&caller, call);
    let mut arm = ToyGraph::arm(target, ExecutionTiming::SameInvocation, HopQuality::CERTAIN);
    let procedure = &fixture.procedures["caller"];
    arm.instance = Some(ExecutionCallableInstance {
        producer: caller.clone(),
        creation_point: procedure.semantics().points()[0].id,
        creation_event_index: 0,
        creation_value: procedure.semantics().values()[0].id,
        capture_bindings: Box::new([]),
        factory_call: None,
    });
    graph.set_dispatch((caller.clone(), call), vec![arm]);
    let answer = toy_execution(caller.clone(), &graph);
    assert!(
        matches!(answer.incomplete.as_slice(), [Incompleteness::Execution { reason, .. }]
            if reason.contains("repeated instance and context")),
        "{:?}",
        answer.incomplete
    );
    assert!(answer.reaches.iter().any(|reach| reach.root == caller));
    assert!(
        answer
            .reaches
            .iter()
            .any(|reach| matches!(reach.hops().as_slice(), [Hop::Invocation { .. }])),
        "the self invocation must be traversed"
    );
    assert!(
        answer.stats.hops < 12,
        "cycle must intern before the hop budget: {:?}",
        answer.stats
    );

    let pair = fixture.procedures["pair"].durable_key();
    let callee = fixture.procedures["target"].durable_key();
    let (first, second) = fixture.pair_calls();
    let mut graph = ToyGraph::default();
    graph.invoke(&pair, first);
    graph.invoke(&pair, second);
    graph.set_dispatch(
        (pair.clone(), first),
        vec![ToyGraph::arm(
            ExecutionTarget::Procedure(Box::new(callee.clone())),
            ExecutionTiming::AfterSuspension,
            HopQuality::CERTAIN,
        )],
    );
    graph.set_dispatch(
        (pair.clone(), second),
        vec![ToyGraph::arm(
            ExecutionTarget::Procedure(Box::new(callee.clone())),
            ExecutionTiming::DifferentTask,
            HopQuality::CERTAIN,
        )],
    );
    graph.declare(
        ExecutionTarget::Procedure(Box::new(callee)),
        ExecutionEndpointStatus::Complete,
    );
    let answer = toy_execution(pair.clone(), &graph);
    let other_discovery = toy_execution(pair, &graph);
    assert_eq!(answer.reaches, other_discovery.reaches);
    assert_eq!(answer.reaches[0].hops(), other_discovery.reaches[0].hops());
    assert_eq!(answer.reaches.len(), 2);
    let mut timings = answer
        .reaches
        .iter()
        .map(|reach| *answer.functions.function(reach.function))
        .collect::<Vec<_>>();
    timings.sort_by_key(|timing| match timing {
        ToyTiming::Same => 0,
        ToyTiming::Deferred => 1,
        ToyTiming::Task => 2,
    });
    assert_eq!(timings, vec![ToyTiming::Deferred, ToyTiming::Task]);
    assert!(
        answer
            .reaches
            .iter()
            .all(|reach| matches!(reach.hops().as_slice(), [Hop::Invocation { .. }]))
    );
}

#[test]
fn execution_relation_external_closure_and_interruption_are_per_arm() {
    use brokk_bifrost_analysis::analyzer::semantic::{
        CandidateCoverage, ExecutionTiming, SemanticLanguage, UnmaterializedExternalTarget,
    };
    let fixture = fixture();
    let caller = fixture.procedures["caller"].durable_key();
    let call = fixture.helper_call().id;
    let external_target = UnmaterializedExternalTarget::new_modeled(
        "toy.External",
        "run",
        SemanticLanguage::Standard(Language::Rust),
        0,
        false,
    )
    .expect("typed external");
    let external = ExecutionTarget::External(Box::new(ExternalTargetIdentity::Unmaterialized {
        boundary: brokk_bifrost_analysis::analyzer::semantic::DispatchBoundaryKind::Unmaterialized(
            external_target.locator.clone(),
        ),
        target: Box::new(external_target),
    }));
    let mut graph = ToyGraph::default();
    graph.invoke(&caller, call);
    graph.set_dispatch(
        (caller.clone(), call),
        vec![ToyGraph::arm(
            external.clone(),
            ExecutionTiming::SameInvocation,
            HopQuality::CERTAIN,
        )],
    );
    graph.declarations.insert(
        external.clone(),
        ExecutionEndpoints {
            sources: Vec::new(),
            status: ExecutionEndpointStatus::Complete,
            covers_overrides: true,
        },
    );
    let answer = toy_execution(caller.clone(), &graph);
    assert!(
        answer.reaches.is_empty() && answer.incomplete.is_empty(),
        "closed empty external: {answer:?}"
    );
    graph.declare(
        external.clone(),
        ExecutionEndpointStatus::Partial("missing summary".into()),
    );
    let answer = toy_execution(caller.clone(), &graph);
    assert_eq!(answer.reaches.len(), 1);
    assert!(!answer.incomplete.is_empty());

    graph.declarations.remove(&external);
    let answer = toy_execution(caller.clone(), &graph);
    assert!(answer.reaches.is_empty());
    assert!(!answer.incomplete.is_empty(), "absent external is open");

    graph.set_dispatch(
        (caller.clone(), call),
        vec![ToyGraph::arm(
            external.clone(),
            ExecutionTiming::SameInvocation,
            HopQuality::new(true, false),
        )],
    );
    graph.declare(external.clone(), ExecutionEndpointStatus::Complete);
    let answer = toy_execution(caller.clone(), &graph);
    assert!(
        answer.incomplete.is_empty(),
        "covering external summary closes"
    );
    assert_eq!(answer.reaches.len(), 1);
    assert!(
        !answer.reaches[0].quality.complete,
        "raw arm remains partial"
    );
    assert!(matches!(
        answer.reaches[0].hops().as_slice(),
        [Hop::Invocation { quality, .. }] if !quality.complete
    ));

    graph
        .dispatches
        .get_mut(&(caller.clone(), call))
        .unwrap()
        .arms
        .clear();
    let dispatch = graph.dispatches.get_mut(&(caller.clone(), call)).unwrap();
    dispatch.outcome = ExecutionDispatchOutcome::Cancelled("interrupted".into());
    dispatch.residuals.clear();
    dispatch.coverage = CandidateCoverage::Exhaustive;
    let answer = toy_execution(caller.clone(), &graph);
    assert!(
        answer.reaches.is_empty() && !answer.incomplete.is_empty(),
        "interruption with zero residuals is open"
    );
    assert!(answer.incomplete.iter().any(|reason| matches!(
        reason,
        Incompleteness::Execution {
            cause: IncompleteCause::Operational(OperationalCause::Cancelled),
            ..
        }
    )));
    let dispatch = graph.dispatches.get_mut(&(caller.clone(), call)).unwrap();
    dispatch.outcome = ExecutionDispatchOutcome::Complete;
    let answer = toy_execution(caller.clone(), &graph);
    assert!(
        answer.reaches.is_empty() && !answer.incomplete.is_empty(),
        "complete exhaustive armless dispatch is open"
    );
    assert!(answer.incomplete.iter().any(|reason| matches!(
        reason,
        Incompleteness::Execution {
            cause: IncompleteCause::Content,
            ..
        }
    )));

    graph.set_dispatch(
        (caller.clone(), call),
        vec![
            ToyGraph::arm(
                external.clone(),
                ExecutionTiming::SameInvocation,
                HopQuality::CERTAIN,
            ),
            ToyGraph::arm(
                external.clone(),
                ExecutionTiming::SameInvocation,
                HopQuality::new(true, false),
            ),
        ],
    );
    graph.declare(external.clone(), ExecutionEndpointStatus::Complete);
    graph.arm_declarations.insert(
        ((caller.clone(), call), 1),
        ExecutionEndpoints {
            sources: vec![ExecutionSource {
                identity: "partial-arm".into(),
                fact: true,
                provenance: "toy".into(),
                seed_point: None,
            }],
            status: ExecutionEndpointStatus::Partial("partial arm".into()),
            covers_overrides: false,
        },
    );
    let answer = toy_execution(caller.clone(), &graph);
    assert_eq!(
        answer.reaches.len(),
        2,
        "the same target has distinct arm paths"
    );
    assert!(answer.reaches.iter().any(|reach| reach.quality.complete));
    assert!(answer.reaches.iter().any(|reach| !reach.quality.complete));
    assert!(!answer.incomplete.is_empty(), "the partial arm stays open");
    let mut witnessed_arms = answer
        .reaches
        .iter()
        .map(|reach| {
            let hops = reach.hops();
            let [
                Hop::Invocation {
                    call: witnessed_call,
                    ordinal,
                    target,
                    ..
                },
            ] = hops.as_slice()
            else {
                panic!("each external reach has one invocation witness");
            };
            assert_eq!(witnessed_call, &(caller.clone(), call));
            assert_eq!(target.as_ref(), &external);
            assert_eq!(reach.incoming.as_ref().unwrap().ordinal, *ordinal);
            *ordinal
        })
        .collect::<Vec<_>>();
    witnessed_arms.sort_unstable();
    assert_eq!(witnessed_arms, vec![0, 1]);

    graph.arm_declarations.clear();
    graph.allow_discharge = true;
    let dispatch = graph.dispatches.get_mut(&(caller.clone(), call)).unwrap();
    dispatch.coverage = CandidateCoverage::Open;
    assert!(
        !toy_execution(caller.clone(), &graph).incomplete.is_empty(),
        "open coverage with no residual cannot be discharged"
    );
    let dispatch = graph.dispatches.get_mut(&(caller.clone(), call)).unwrap();
    dispatch.coverage = CandidateCoverage::Truncated;
    assert!(
        !toy_execution(caller.clone(), &graph).incomplete.is_empty(),
        "truncation cannot be discharged"
    );
    let dispatch = graph.dispatches.get_mut(&(caller.clone(), call)).unwrap();
    dispatch.coverage = CandidateCoverage::Open;
    dispatch.arms.clear();
    assert!(
        !toy_execution(caller, &graph).incomplete.is_empty(),
        "an armless dispatch cannot be discharged"
    );
}

#[test]
#[hardwon("#9947: truncated execution dispatch was classified as content incomplete")]
fn truncated_execution_dispatch_is_operational() {
    use brokk_bifrost_analysis::analyzer::semantic::ExecutionTiming;
    let fixture = fixture();
    let caller = fixture.procedures["caller"].durable_key();
    let target = fixture.procedures["target"].durable_key();
    let call = fixture.helper_call().id;
    let mut graph = ToyGraph::default();
    graph.declare(
        ExecutionTarget::Procedure(Box::new(caller.clone())),
        ExecutionEndpointStatus::Complete,
    );
    graph.declare(
        ExecutionTarget::Procedure(Box::new(target.clone())),
        ExecutionEndpointStatus::Complete,
    );
    graph.invoke(&caller, call);
    graph.set_dispatch(
        (caller.clone(), call),
        vec![ToyGraph::arm(
            ExecutionTarget::Procedure(Box::new(target)),
            ExecutionTiming::SameInvocation,
            HopQuality::CERTAIN,
        )],
    );
    for (coverage, expected) in [
        (
            CandidateCoverage::Truncated,
            IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Semantic)),
        ),
        (CandidateCoverage::Open, IncompleteCause::Content),
    ] {
        graph
            .dispatches
            .get_mut(&(caller.clone(), call))
            .unwrap()
            .coverage = coverage;
        let answer = toy_execution(caller.clone(), &graph);
        assert!(
            answer.incomplete.iter().any(|reason| matches!(
                reason,
                Incompleteness::Execution { cause, .. } if *cause == expected
            )),
            "{coverage:?}: {:?}",
            answer.incomplete
        );
    }
}

#[test]
#[hardwon("#9947: truncated semantic dispatch coverage was classified as content incomplete")]
fn truncated_semantic_dispatch_is_operational() {
    use brokk_bifrost_analysis::analyzer::semantic::{
        DispatchResult, OracleLimits, SemanticOutcome, SemanticWork,
    };
    let fixture = fixture();
    let procedure = &fixture.procedures["caller"];
    let call = procedure
        .call_site_handle(fixture.helper_call().id)
        .unwrap();
    for (coverage, expected) in [
        (
            CandidateCoverage::Truncated,
            IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Semantic)),
        ),
        (CandidateCoverage::Open, IncompleteCause::Content),
    ] {
        let result =
            DispatchResult::new(&call, vec![], vec![], coverage, OracleLimits::default()).unwrap();
        let answer = SemanticOutcome::Complete {
            value: result.clone(),
            work: SemanticWork::default(),
        };
        assert!(
            matches!(
                crate::composition::dispatch_completeness(&answer, &result),
                Completeness::Incomplete { cause, .. } if cause == expected
            ),
            "{coverage:?}"
        );
    }
}

#[test]
fn execution_relation_declaring_body_still_descends_own_invocations() {
    use brokk_bifrost_analysis::analyzer::semantic::ExecutionTiming;
    let fixture = fixture();
    let caller = fixture.procedures["caller"].durable_key();
    let callee = fixture.procedures["target"].durable_key();
    let call = fixture.helper_call().id;
    let mut graph = ToyGraph::default();
    graph.declare(
        ExecutionTarget::Procedure(Box::new(caller.clone())),
        ExecutionEndpointStatus::Complete,
    );
    graph.declare(
        ExecutionTarget::Procedure(Box::new(callee.clone())),
        ExecutionEndpointStatus::Complete,
    );
    graph.invoke(&caller, call);
    graph.set_dispatch(
        (caller.clone(), call),
        vec![ToyGraph::arm(
            ExecutionTarget::Procedure(Box::new(callee)),
            ExecutionTiming::SameInvocation,
            HopQuality::CERTAIN,
        )],
    );
    let answer = toy_execution(caller, &graph);
    assert_eq!(
        answer.reaches.len(),
        2,
        "own declaration and invoked declaration both reach"
    );
    assert!(answer.reaches.iter().any(|reach| reach.hop_count() == 0));
    assert!(answer.reaches.iter().any(|reach| reach.hop_count() != 0));
}

#[test]
#[hardwon(
    "#12107: a returned-member model gap minted Provider instead of retaining its actual input causes"
)]
fn returned_member_refusal_preserves_all_operational_contributors() {
    let mut budget = SemanticBudget::default();
    let cancellation = CancellationToken::default();
    assert_eq!(
        ToyGraph::default()
            .certify_model_content_refusal(&mut SemanticRequest::new(&mut budget, &cancellation),),
        IncompleteCause::Operational(OperationalCause::Provider),
        "providers without a receipt certificate keep the operational default",
    );
    let fixture = fixture();
    let plan = fixture.plan(&["origin"], &["caller"], None);
    let caller = &fixture.procedures["caller"];
    let call = fixture.helper_call().id;
    let member = PartialFlowPort::Heap {
        root: Box::new(PartialFlowPort::CallResult {
            call,
            ordinal: None,
        }),
        selectors: vec![HeapSelector::AnyIndex].into_boxed_slice(),
        tail: AccessPathTail::Exact,
    };
    let provider = IncompleteCause::Operational(OperationalCause::Provider);
    let cancelled = IncompleteCause::Operational(OperationalCause::Cancelled);
    let budget = IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Semantic));
    let cases = [
        (None, None, None, vec![provider]),
        (
            Some(IncompleteCause::Content),
            None,
            None,
            vec![IncompleteCause::Content],
        ),
        (Some(provider), None, None, vec![provider]),
        (Some(cancelled), None, None, vec![cancelled]),
        (Some(budget), None, None, vec![budget]),
        (
            Some(IncompleteCause::Content),
            Some(provider),
            None,
            vec![provider],
        ),
        (
            Some(IncompleteCause::Content),
            Some(cancelled),
            Some(budget),
            vec![cancelled, budget],
        ),
    ];
    for (certificate, model_cause, dispatch_cause, expected) in cases {
        let mut graph = FakeGraph::new(&fixture);
        graph.model_content_cause = certificate;
        graph.stored(caller, std::slice::from_ref(&member), &[]);
        graph.interior(
            caller,
            InteriorSeed::Port(member.clone()),
            sink_in(&plan, caller),
        );
        let completeness = |cause: Option<IncompleteCause>| match cause {
            None => Completeness::Complete,
            Some(cause) => Completeness::Incomplete {
                cause,
                reason: "upstream model input".into(),
            },
        };
        graph.route(caller, call, vec![], completeness(dispatch_cause));
        graph.models.insert(
            (caller.durable_key(), call),
            CallModel {
                absent_returned_variants: Box::default(),
                transfers: vec![],
                endpoint_projections: false,
                summary: None,
                summary_target: None,
                retains_dispatch: false,
                writeback: Box::default(),
                receiver_reads: Box::default(),
                proven: true,
                completeness: completeness(model_cause),
                authored: None,
            },
        );
        let outcome = compose(&plan, &graph, BUDGET);
        let actual = outcome
            .incompleteness
            .iter()
            .filter_map(|reason| match reason {
                Incompleteness::Model { reason, cause, .. }
                    if reason.as_ref() == "a call model does not describe a returned member" =>
                {
                    Some(*cause)
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            actual, expected,
            "certificate={certificate:?}, model={model_cause:?}, dispatch={dispatch_cause:?}"
        );
        assert_eq!(graph.model_content_consults.get(), 1);
        assert!(outcome.report.findings().is_empty());
    }
}

// #12846: completing exact dispatch must not complete an undescribed member
// read, and that refusal must not poison a scalar crossing of the same call.
#[test]
#[hardwon("#12846: projected hops bypassed returned-member refusal and became certain")]
fn returned_member_hop_quality_is_demand_scoped_and_retained() {
    let fixture = fixture();
    let plan = fixture.plan(&["caller"], &["caller"], None);
    let caller = &fixture.procedures["caller"];
    let call = fixture.helper_call().id;
    let member = PartialFlowPort::Heap {
        root: Box::new(result(call)),
        selectors: vec![HeapSelector::ConstantIndex("0".into())].into_boxed_slice(),
        tail: AccessPathTail::Exact,
    };
    let sibling = PartialFlowPort::Heap {
        root: Box::new(result(call)),
        selectors: vec![HeapSelector::ConstantIndex("1".into())].into_boxed_slice(),
        tail: AccessPathTail::Exact,
    };
    for (demand, modeled_output, preserves_member_contents, expected_certain) in [
        (member.clone(), None, false, false),
        (member.clone(), Some(result(call)), false, false),
        (member.clone(), Some(sibling), true, false),
        (
            member.clone(),
            Some(PartialFlowPort::CallResult {
                call,
                ordinal: Some(1),
            }),
            true,
            false,
        ),
        (member.clone(), Some(result(call)), true, true),
        (member.clone(), Some(member.clone()), false, true),
        (result(call), None, false, true),
    ] {
        let expected_refusal = if !expected_certain
            && !preserves_member_contents
            && modeled_output.as_ref() == Some(&result(call))
        {
            "a modeled transfer has no member-path preservation proof for this component demand"
        } else {
            "a call model does not describe a returned member"
        };
        let mut graph = FakeGraph::new(&fixture);
        graph.endpoint_projections = true;
        graph.model_content_cause = Some(IncompleteCause::Content);
        graph.filtering.set(true);
        graph
            .filtered_crossed
            .insert(caller.durable_key(), vec![call].into_boxed_slice());
        graph.stored(caller, std::slice::from_ref(&demand), &[]);
        graph.interior(
            caller,
            seed_of_source(&plan, caller),
            FakeTarget::Port(demand.clone()),
        );
        graph.interior(
            caller,
            InteriorSeed::Port(demand.clone()),
            sink_in(&plan, caller),
        );
        graph.route(caller, call, vec![], Completeness::Complete);
        graph.models.insert(
            (caller.durable_key(), call),
            CallModel {
                absent_returned_variants: Box::default(),
                transfers: if let Some(output) = modeled_output {
                    vec![ModelTransfer {
                        actual: argument(call, 0),
                        output,
                        function: TaintEdgeFunction::identity(plan.universe()),
                        proven: true,
                        unresolved_output_storage: false,
                        preserves_member_contents,
                    }]
                } else {
                    vec![]
                },
                endpoint_projections: true,
                summary: None,
                summary_target: None,
                retains_dispatch: false,
                writeback: Box::default(),
                receiver_reads: Box::default(),
                proven: true,
                completeness: Completeness::Complete,
                authored: None,
            },
        );
        let outcome = compose(&plan, &graph, BUDGET);
        assert_eq!(
            outcome.report.findings().len(),
            1,
            "{demand:?}: {outcome:#?}"
        );
        let finding = &outcome.report.findings()[0];
        assert_eq!(
            finding.origins().evidence()[0].has_certain_path(),
            expected_certain,
            "{demand:?}: {outcome:#?}"
        );
        let refusal = outcome.incompleteness.iter().any(|cause| {
            matches!(cause,
            Incompleteness::Model { call: owner, reason, .. }
                if owner == &(caller.durable_key(), call)
                    && reason.as_ref() == expected_refusal)
        });
        assert_eq!(
            refusal, !expected_certain,
            "a capped path carries the same-call Model reason"
        );
        let encoded =
            OutputReportRow::encode(&plan, finding.key().sink().site(), &outcome.report).unwrap();
        let decoded = OutputReportRow::decode_for_plan(&plan, encoded.clone()).unwrap();
        assert_eq!(
            decoded.findings[0].origins[0].certain_path,
            expected_certain
        );
        assert_eq!(
            serde_json::to_value(decoded).unwrap(),
            encoded,
            "the cap survives output replay"
        );
    }
}

#[test]
#[hardwon(
    "#12856: of two overlapping transfers, a describing one hid the other's refusal, then the refusal skipped it"
)]
fn returned_member_refusal_checks_every_overlapping_transfer() {
    let fixture = fixture();
    let plan = fixture.plan(&["caller"], &["caller"], None);
    let caller = &fixture.procedures["caller"];
    let call = fixture.helper_call().id;
    let demand = PartialFlowPort::Heap {
        root: Box::new(result(call)),
        selectors: vec![HeapSelector::ConstantIndex("0".into())].into_boxed_slice(),
        tail: AccessPathTail::Exact,
    };
    let transfers = [(result(call), true), (result(call), false)]
        .into_iter()
        .map(|(output, preserves_member_contents)| ModelTransfer {
            actual: argument(call, 0),
            output,
            function: TaintEdgeFunction::identity(plan.universe()),
            proven: true,
            unresolved_output_storage: false,
            preserves_member_contents,
        })
        .collect::<Vec<_>>();
    let model = CallModel {
        absent_returned_variants: Box::default(),
        transfers,
        endpoint_projections: true,
        summary: None,
        summary_target: None,
        retains_dispatch: false,
        writeback: Box::default(),
        receiver_reads: Box::default(),
        proven: true,
        completeness: Completeness::Complete,
        authored: None,
    };
    assert_eq!(
        model.returned_member_refusal(&demand, true),
        Some(ModelOutputRefusal::MissingMemberPreservation)
    );

    let mut graph = FakeGraph::new(&fixture);
    graph.endpoint_projections = true;
    graph.filtering.set(true);
    graph
        .filtered_crossed
        .insert(caller.durable_key(), vec![call].into_boxed_slice());
    graph.stored(caller, std::slice::from_ref(&demand), &[]);
    graph.interior(
        caller,
        seed_of_source(&plan, caller),
        FakeTarget::Port(demand.clone()),
    );
    graph.interior(
        caller,
        InteriorSeed::Port(demand.clone()),
        sink_in(&plan, caller),
    );
    graph.route(caller, call, vec![], Completeness::Complete);
    graph.models.insert((caller.durable_key(), call), model);
    for certificate in [
        IncompleteCause::Content,
        IncompleteCause::Operational(OperationalCause::Cancelled),
    ] {
        graph.model_content_cause = Some(certificate);
        let consults_before = graph.model_content_consults.get();
        let outcome = compose(&plan, &graph, BUDGET);
        assert!(
            !outcome.report.findings().is_empty(),
            "the describing transfer still reaches the source"
        );
        assert!(!outcome.report.findings()[0].origins().evidence()[0].has_certain_path());
        assert!(outcome.incompleteness.iter().any(|note| matches!(note,
        Incompleteness::Model { call: owner, reason, .. }
            if owner == &(caller.durable_key(), call)
                && reason.as_ref() == "a modeled transfer has no member-path preservation proof for this component demand")));
        assert!(graph.model_content_consults.get() > consults_before);
        let refusal_causes = outcome.incompleteness.iter().filter_map(|note| match note {
            Incompleteness::Model { cause, call: owner, reason }
                if owner == &(caller.durable_key(), call)
                    && reason.as_ref() == "a modeled transfer has no member-path preservation proof for this component demand" => Some(*cause),
            _ => None,
        }).collect::<Vec<_>>();
        assert_eq!(refusal_causes, vec![certificate], "{outcome:#?}");
    }
}

#[test]
#[hardwon("#12846: a location-valued sink bypassed the returned-member quality check")]
fn projected_sink_crossing_keeps_returned_member_uncertainty() {
    use brokk_bifrost_analysis::analyzer::semantic::{
        AbstractLocation, AccessPath, AccessPathRoot, AccessSelector, IndexSelector, OracleLimits,
    };
    let fixture = fixture();
    let base = fixture.plan(&["caller"], &["caller"], None);
    let caller = &fixture.procedures["caller"];
    let call = fixture.helper_call();
    let point = caller.point_handle(call.point).unwrap();
    let value = caller.value_handle(call.result.unwrap()).unwrap();
    let root = AccessPathRoot::Value(value);
    let location = AbstractLocation::new(
        AbstractObject::new(root.clone(), ObjectCardinality::Unknown).unwrap(),
        AccessPath::bounded(
            root,
            vec![AccessSelector::Index(IndexSelector::Constant(0))],
            AccessPathTail::Exact,
            OracleLimits::default(),
        )
        .unwrap(),
    )
    .unwrap();
    let sink = ValueFlowSinkSpec::new(
        ValueFlowEventKey::at_point(&point, 0, ValueFlowEventKind::Sink).unwrap(),
        point,
        ValueFlowObservationPhase::AfterEffects,
        ValueFlowCarrier::Location(Box::new(location)),
        ProofStatus::Proven,
        EvidenceCompleteness::Complete,
    );
    let value_flow = ValueFlowPlan::try_new(
        caller.clone(),
        fixture.inputs.clone(),
        Vec::new(),
        base.value_flow()
            .sources()
            .map(|(_, spec)| spec.clone())
            .collect::<Vec<_>>(),
        vec![sink],
    )
    .unwrap();
    let plan = TaintAnalysisPlan::new(
        value_flow,
        base.universe().clone(),
        base.sources().to_vec(),
        base.sinks().to_vec(),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    let mut graph = FakeGraph::new(&fixture);
    graph.endpoint_projections = true;
    graph.model_content_cause = Some(IncompleteCause::Content);
    graph.filtering.set(true);
    graph
        .filtered_crossed
        .insert(caller.durable_key(), vec![call.id].into_boxed_slice());
    graph.stored(caller, &[], &[]);
    graph.interior(
        caller,
        seed_of_source(&plan, caller),
        sink_in(&plan, caller),
    );
    graph.route(caller, call.id, vec![], Completeness::Complete);
    graph.models.insert(
        (caller.durable_key(), call.id),
        CallModel {
            absent_returned_variants: Box::default(),
            transfers: Vec::new(),
            endpoint_projections: true,
            summary: None,
            summary_target: None,
            retains_dispatch: false,
            writeback: Box::default(),
            receiver_reads: Box::default(),
            proven: true,
            completeness: Completeness::Complete,
            authored: None,
        },
    );
    let outcome = compose(&plan, &graph, BUDGET);
    assert_eq!(outcome.report.findings().len(), 1, "{outcome:#?}");
    assert!(!outcome.report.findings()[0].origins().evidence()[0].has_certain_path());
    assert!(outcome.incompleteness.iter().any(|note| matches!(note,
        Incompleteness::Model {call: owner,reason,..}
            if owner == &(caller.durable_key(), call.id)
            && reason.as_ref() == "a call model does not describe a returned member")));
}

#[test]
#[hardwon("#12846: reader-relative selectors lost the returned origin's prefix and alternatives")]
fn returned_member_alias_demands_keep_prefixes_tails_and_each_origin() {
    use super::provider::ModelOutputRefusal;
    use super::search::returned_member_demands;
    use brokk_bifrost_analysis::analyzer::semantic::{
        AbstractLocation, AccessPath, AccessPathRoot, AccessSelector, OracleLimits,
    };
    let fixture = fixture();
    let plan = fixture.plan(&["caller"], &["caller"], None);
    let caller = &fixture.procedures["caller"];
    let producer = fixture.helper_call();
    let root = AccessPathRoot::Value(caller.value_handle(producer.result.unwrap()).unwrap());
    let origin = |name: &str, tail| {
        AbstractLocation::new(
            AbstractObject::new(root.clone(), ObjectCardinality::Unknown).unwrap(),
            AccessPath::bounded(
                root.clone(),
                vec![AccessSelector::Property(name.into())],
                tail,
                OracleLimits::default(),
            )
            .unwrap(),
        )
        .unwrap()
    };
    let relative = [HeapSelector::Property("inner".into())];
    let alias = producer.arguments[0].value;
    let mapped = returned_member_demands(
        caller,
        producer,
        alias,
        &relative,
        AccessPathTail::Exact,
        &[origin("outer", AccessPathTail::Exact)],
    );
    let port = |names: &[&str], tail| PartialFlowPort::Heap {
        root: Box::new(result(producer.id)),
        selectors: names
            .iter()
            .map(|name| HeapSelector::Property((*name).into()))
            .collect(),
        tail,
    };
    assert_eq!(
        mapped,
        vec![port(&["outer", "inner"], AccessPathTail::Exact)]
    );
    let mut model = CallModel {
        absent_returned_variants: Box::default(),
        transfers: vec![ModelTransfer {
            actual: argument(producer.id, 0),
            output: mapped[0].clone(),
            function: TaintEdgeFunction::identity(plan.universe()),
            proven: true,
            unresolved_output_storage: false,
            preserves_member_contents: false,
        }],
        endpoint_projections: true,
        summary: None,
        summary_target: None,
        retains_dispatch: false,
        writeback: Box::default(),
        receiver_reads: Box::default(),
        proven: true,
        completeness: Completeness::Complete,
        authored: None,
    };
    assert_eq!(model.returned_member_refusal(&mapped[0], true), None);
    model.transfers[0].output = port(&["inner"], AccessPathTail::Exact);
    assert_eq!(
        model.returned_member_refusal(&mapped[0], true),
        Some(ModelOutputRefusal::ReturnedMemberNotDescribed),
        "an unrelated sibling cannot certify the alias"
    );

    let alternatives = returned_member_demands(
        caller,
        producer,
        alias,
        &relative,
        AccessPathTail::Exact,
        &[
            origin("outer", AccessPathTail::Exact),
            origin("other", AccessPathTail::Exact),
        ],
    );
    assert_eq!(
        alternatives,
        vec![
            port(&["outer", "inner"], AccessPathTail::Exact),
            port(&["other", "inner"], AccessPathTail::Exact)
        ]
    );
    model.transfers[0].output = mapped[0].clone();
    assert_eq!(
        alternatives
            .iter()
            .map(|demand| model.returned_member_refusal(demand, true))
            .collect::<Vec<_>>(),
        vec![None, Some(ModelOutputRefusal::ReturnedMemberNotDescribed)],
        "every possible origin is checked, including the refused one"
    );

    assert_eq!(
        returned_member_demands(
            caller,
            producer,
            producer.result.unwrap(),
            &relative,
            AccessPathTail::Exact,
            &[]
        ),
        vec![port(&["inner"], AccessPathTail::Exact)],
        "an exact direct value keeps its own relative path"
    );
    assert_eq!(
        returned_member_demands(
            caller,
            producer,
            alias,
            &[],
            AccessPathTail::Exact,
            &[origin("outer", AccessPathTail::Exact)]
        ),
        vec![port(&["outer"], AccessPathTail::Exact)],
        "the alias prefix itself remains a member demand for a whole reader"
    );
    assert!(
        returned_member_demands(
            caller,
            producer,
            producer.result.unwrap(),
            &[],
            AccessPathTail::Exact,
            &[]
        )
        .is_empty(),
        "a scalar crossing has no member demand"
    );
    let summarized_origin = returned_member_demands(
        caller,
        producer,
        alias,
        &relative,
        AccessPathTail::Exact,
        &[origin("outer", AccessPathTail::Summary)],
    );
    assert_eq!(
        summarized_origin,
        vec![port(&["outer"], AccessPathTail::Summary)],
        "never append a reader suffix after the origin's unknown boundary"
    );
    model.transfers[0].output = port(&["outer", "inner"], AccessPathTail::Exact);
    model.transfers[0].preserves_member_contents = true;
    assert_eq!(
        model.returned_member_refusal(&summarized_origin[0], true),
        Some(ModelOutputRefusal::ReturnedMemberNotDescribed),
        "a narrower transfer cannot describe outer.*.inner"
    );
    model.transfers[0].output = port(&["outer"], AccessPathTail::Exact);
    model.transfers[0].preserves_member_contents = false;
    assert_eq!(
        model.returned_member_refusal(&summarized_origin[0], true),
        Some(ModelOutputRefusal::MissingMemberPreservation)
    );
    model.transfers[0].preserves_member_contents = true;
    assert_eq!(
        model.returned_member_refusal(&summarized_origin[0], true),
        None,
        "a whole-prefix-preserving transfer can describe every suffix"
    );
    assert_eq!(
        returned_member_demands(
            caller,
            producer,
            alias,
            &relative,
            AccessPathTail::Summary,
            &[origin("outer", AccessPathTail::Exact)]
        ),
        vec![port(&["outer", "inner"], AccessPathTail::Summary)],
        "a reader's unknown suffix stays after its own known selectors"
    );
}
#[test]
#[hardwon(
    "#16963: selected boundaries duplicated entered endpoints or changed the ordinary witness"
)]
fn selected_frontier_decisions_keep_endpoints_once_and_preserve_report() {
    let fixture = fixture();
    let plan = fixture.plan(&[], &["pair"], None);
    let pair = &fixture.procedures["pair"];
    let (first, second) = fixture.pair_calls();
    let first_site = pair.semantics().call_site(first).unwrap();
    let second_site = pair.semantics().call_site(second).unwrap();
    assert!(first_site.result.is_some() && second_site.result.is_some());

    let mut graph = FakeGraph::new(&fixture);
    graph.stored(
        pair,
        &[
            argument(first, 0),
            result(first),
            argument(second, 0),
            result(second),
        ],
        &[(1, 2)],
    );
    let source = frontier_source(&fixture, &plan, "pair");
    let seed = InteriorSeed::Source {
        selected_entry: source.selected_entry.clone(),
        point: source.point.id(),
        phase: source.phase,
        carrier: source.carrier.clone(),
    };
    graph.interior(pair, seed, FakeTarget::Port(argument(first, 0)));
    graph.interior(
        pair,
        InteriorSeed::Port(result(second)),
        sink_in(&plan, pair),
    );
    for call in [first, second] {
        graph.models.insert(
            (pair.durable_key(), call),
            CallModel {
                absent_returned_variants: Box::default(),
                endpoint_projections: false,
                summary: None,
                summary_target: None,
                transfers: vec![ModelTransfer {
                    actual: argument(call, 0),
                    output: result(call),
                    function: TaintEdgeFunction::identity(plan.universe()),
                    proven: true,
                    unresolved_output_storage: false,
                    preserves_member_contents: false,
                }],
                writeback: Box::default(),
                receiver_reads: Box::default(),
                proven: true,
                completeness: Completeness::Complete,
                retains_dispatch: false,
                authored: None,
            },
        );
    }
    let carrier = |value| ValueFlowCarrier::Value(pair.value_handle(value).unwrap());
    let mut endpoints = ProcedureEndpoints::none();
    endpoints.sources.push(source.clone());
    endpoints.sanitizers.push(BoundSanitizer {
        point: pair.point_handle(first_site.point).unwrap(),
        input: carrier(first_site.arguments[0].value),
        output: carrier(first_site.result.unwrap()),
        function: TaintEdgeFunction::kill(&classes(&plan, &["beta"])),
        proven: true,
        resolved: true,
    });
    endpoints.transforms.push(BoundTransform {
        point: pair.point_handle(second_site.point).unwrap(),
        input: carrier(second_site.arguments[0].value),
        output: carrier(second_site.result.unwrap()),
        function: TaintEdgeFunction::kill(&classes(&plan, &["beta"])),
        uncertain: false,
    });
    graph.endpoints.insert(pair.durable_key(), endpoints);

    // Compare the selected-call search with ordinary modeled composition.
    let ordinary = compose(&plan, &graph, BUDGET);
    assert_single_alpha_finding(&plan, &ordinary.report);
    assert!(
        ordinary.report.is_complete(),
        "{:?}",
        ordinary.incompleteness
    );
    graph.entered.borrow_mut().clear();
    graph.frontier_procedure = Some(pair.durable_key());
    graph.closed_candidates = Some(vec![first, second]);
    graph.closed_ordinary = true;
    let selected = compose(&plan, &graph, BUDGET);
    let reads = graph.frontier_decisions.borrow();
    for call in [first, second] {
        assert_eq!(
            reads
                .iter()
                .filter(|seen| **seen == (pair.durable_key(), call))
                .count(),
            1,
            "each selected ordinary occurrence is resolved once: {reads:?}"
        );
    }
    assert_eq!(reads.len(), 2);
    drop(reads);
    assert_eq!(
        graph
            .entered
            .borrow()
            .iter()
            .filter(|key| **key == pair.durable_key())
            .count(),
        1,
        "selected decisions must not restart the procedure search"
    );
    assert_single_alpha_finding(&plan, &selected.report);
    assert_eq!(
        selected.report.findings()[0].origins().origins(),
        std::slice::from_ref(&source.origin)
    );
    assert!(
        selected.incompleteness.is_empty(),
        "{:?}",
        selected.incompleteness
    );
    assert!(selected.report.is_complete());
    assert_eq!(
        selected.report, ordinary.report,
        "selected boundaries must preserve the ordinary witness"
    );
    graph.candidate_inputs = true;
    let mut semantic_budget = SemanticBudget::default();
    let cancellation = CancellationToken::default();
    let mut heap =
        brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::bounded(usize::MAX);
    let (captured, backing) = compose_taint_candidate_batch(
        &plan,
        &graph,
        BUDGET,
        &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
        &mut heap,
    )
    .expect("retained repeated-frontier search");
    assert_eq!(
        backing.status(),
        ComposedInputStatus::Available,
        "{:?}",
        captured.incompleteness
    );
    assert_eq!(captured.report, ordinary.report);
    let inputs = backing.input_caches().expect("captured inputs");
    assert_eq!(
        inputs
            .sources
            .iter()
            .filter(|row| row.origin == source.origin)
            .count(),
        1
    );
    let data = inputs.procedures[&pair.durable_key()]
        .as_ref()
        .expect("pair inputs");
    let endpoints = data.endpoints.get().expect("provider endpoint inputs");
    assert_eq!(endpoints.sanitizers.len(), 1);
    assert_eq!(endpoints.transforms.len(), 1);
    assert_eq!(
        graph
            .decision_leases
            .load(std::sync::atomic::Ordering::SeqCst),
        2
    );
    drop(backing);
    assert_eq!(
        graph
            .decision_leases
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    graph.refuse_decision = true;
    let refused = compose(&plan, &graph, BUDGET);
    assert!(
        refused
            .incompleteness
            .contains(&Incompleteness::Budget(BudgetLane::Semantic)),
        "decision refusal must report the semantic budget: {:?}",
        refused.incompleteness
    );
    assert!(!refused.report.is_complete());
    assert!(refused.report.findings().is_empty());
    assert_eq!(
        graph
            .decision_leases
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    graph.refuse_decision = false;
    graph.refuse_inventory = true;
    graph.frontier_decisions.borrow_mut().clear();
    let refused_inventory = compose(&plan, &graph, BUDGET);
    assert!(
        refused_inventory
            .incompleteness
            .contains(&Incompleteness::Budget(BudgetLane::Semantic)),
        "inventory refusal must report the semantic budget: {:?}",
        refused_inventory.incompleteness
    );
    assert!(!refused_inventory.report.is_complete());
    assert!(refused_inventory.report.findings().is_empty());
    assert!(graph.frontier_decisions.borrow().is_empty());
    assert_eq!(
        graph
            .decision_leases
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    graph.refuse_inventory = false;
    graph.frontier_decisions.borrow_mut().clear();
    let mut tight_budget = SemanticBudget::default();
    let tight_cancellation = CancellationToken::default();
    let mut tight_heap =
        brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::bounded(0);
    let (tight, backing) = compose_taint_candidate_batch(
        &plan,
        &graph,
        BUDGET,
        &mut SemanticRequest::new(&mut tight_budget, &tight_cancellation),
        &mut tight_heap,
    )
    .expect("optional retention refusal must not fail the selected search");
    assert_eq!(tight.report, ordinary.report);
    assert!(
        tight.incompleteness.is_empty(),
        "{:?}",
        tight.incompleteness
    );
    assert_eq!(backing.status(), ComposedInputStatus::RetentionRefused);
    assert!(tight_heap.is_refused());
    assert_eq!(tight_heap.scratch_bytes(), 0);
    assert_eq!(graph.frontier_decisions.borrow().len(), 2);
    graph.cancel_on_resolve = Some(2);
    graph.frontier_decisions.borrow_mut().clear();
    let cancellation = CancellationToken::default();
    let mut semantic_budget = SemanticBudget::default();
    let mut heap =
        brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::bounded(usize::MAX);
    let prior_owner = vec![9u8; 13].into_boxed_slice();
    assert!(heap.allocation(prior_owner.as_ptr() as usize, prior_owner.len()));
    let prior_record = (prior_owner.as_ptr() as usize, prior_owner.len());
    let caller_scratch = vec![7u8; 11].into_boxed_slice();
    assert!(heap.reserve_scratch(caller_scratch.len()));
    let caller_before = (heap.bytes(), heap.scratch_bytes(), heap.owner_count());
    let (cancelled, backing) = compose_taint_candidate_batch(
        &plan,
        &graph,
        BUDGET,
        &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
        &mut heap,
    )
    .expect("cancelled candidate search is reported");
    assert!(cancellation.is_cancelled());
    assert_eq!(graph.frontier_decisions.borrow().len(), 2);
    assert!(
        cancelled
            .incompleteness
            .contains(&Incompleteness::Cancelled),
        "{:?}",
        cancelled.incompleteness
    );
    assert!(cancelled.report.findings().is_empty());
    assert_eq!(backing.status(), ComposedInputStatus::RetentionRefused);
    assert!(heap.is_refused());
    let registry_scratch = registry_scratch_for_owner_count(heap.owner_count());
    eprintln!(
        "cancel census (payload,scratch,owners): before {caller_before:?}, after {:?}, registry {registry_scratch}",
        (heap.bytes(), heap.scratch_bytes(), heap.owner_count())
    );
    assert_eq!(
        heap.scratch_bytes(),
        registry_scratch + caller_scratch.len(),
        "only the live registry and the caller's prepaid allocation remain"
    );
    assert!(
        heap.shared_allocations()
            .any(|record| record == prior_record)
    );
    drop(caller_scratch);
    heap.release_scratch(11);
    assert_eq!(heap.scratch_bytes(), registry_scratch);
    drop(heap);
    drop(prior_owner);
    assert_eq!(
        graph
            .decision_leases
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    graph.cancel_on_resolve = None;
    graph.error_on_resolve = Some(2);
    graph.frontier_decisions.borrow_mut().clear();
    let mut early_heap =
        brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::bounded(usize::MAX);
    let early_owner = vec![5u8; 13].into_boxed_slice();
    assert!(early_heap.allocation(early_owner.as_ptr() as usize, early_owner.len()));
    let early_record = (early_owner.as_ptr() as usize, early_owner.len());
    let early_scratch = vec![3u8; 11].into_boxed_slice();
    assert!(early_heap.reserve_scratch(early_scratch.len()));
    let early_before = (
        early_heap.bytes(),
        early_heap.scratch_bytes(),
        early_heap.owner_count(),
    );
    let mut early_budget = SemanticBudget::default();
    let early_cancel = CancellationToken::default();
    let error = compose_taint_candidate_batch(
        &plan,
        &graph,
        BUDGET,
        &mut SemanticRequest::new(&mut early_budget, &early_cancel),
        &mut early_heap,
    );
    assert!(
        error.is_err(),
        "a provider acquisition failure must propagate"
    );
    assert!(early_heap.is_refused());
    assert!(
        early_heap
            .shared_allocations()
            .any(|record| record == early_record)
    );
    let early_registry = registry_scratch_for_owner_count(early_heap.owner_count());
    eprintln!(
        "provider-error census (payload,scratch,owners): before {early_before:?}, after {:?}, registry {early_registry}",
        (
            early_heap.bytes(),
            early_heap.scratch_bytes(),
            early_heap.owner_count()
        )
    );
    assert_eq!(
        early_heap.scratch_bytes(),
        early_registry + early_scratch.len()
    );
    drop(early_scratch);
    early_heap.release_scratch(11);
    assert_eq!(early_heap.scratch_bytes(), early_registry);
    drop(early_heap);
    drop(early_owner);
    assert_eq!(
        graph
            .decision_leases
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

fn guarded_frontier_fixture() -> Fixture {
    use brokk_bifrost_analysis::analyzer::semantic::ProcedurePortKind;
    let project = InlineTestProject::with_language(Language::Python)
        .file("frontier.py", "def run(value):\n    if value:\n        noise = []\n        noise.append('clean')\n    else:\n        recorded = value\n    return recorded\n\ndef other(value):\n    noise = []\n    noise.append(value)\n    return value\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("frontier.py"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap()
        .available_value()
        .cloned()
        .expect("fixture semantics");
    let mut procedures = HashMap::default();
    for name in ["run", "other"] {
        let handle = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some(name)
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("fixture procedure");
        procedures.insert(name, handle);
    }
    let run = &procedures["run"];
    let outcome = workspace
        .semantic_oracle_provider()
        .procedure_relations(
            run,
            &OracleCallContext::empty(),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap();
    let status = SemanticInputStatus::from_outcome(&outcome);
    let snapshot = outcome
        .available_value()
        .expect("fixture relations")
        .clone();
    let parameter = snapshot
        .relations()
        .iter()
        .find(|relation| {
            matches!(
                &relation.source,
                brokk_bifrost_analysis::analyzer::semantic::ValueFlowEndpoint::Port(port)
                    if matches!(port.kind(), ProcedurePortKind::Parameter { ordinal: 0 })
            )
        })
        .expect("else-arm assignment from parameter")
        .clone();
    let mut first_relation = HashMap::default();
    first_relation.insert("run", parameter);
    Fixture {
        procedures,
        inputs: vec![ValueFlowInput::new(snapshot, status)],
        first_relation,
    }
}

fn certified_member_barrier_fixture() -> Fixture {
    certified_member_barrier_fixture_with_source(
        "def run(value):\n    items = []\n    items.append(value)\n    selected = items.pop()\n    return selected\n\ndef other(value):\n    noise = []\n    noise.append(value)\n    return value\n",
    )
}

fn certified_member_barrier_fixture_with_source(source: &str) -> Fixture {
    use brokk_bifrost_analysis::analyzer::semantic::ProcedurePortKind;
    let project = InlineTestProject::with_language(Language::Python)
        .file("frontier.py", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("frontier.py"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap()
        .available_value()
        .cloned()
        .expect("fixture semantics");
    let mut procedures = HashMap::default();
    for name in ["run", "other"] {
        let handle = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some(name)
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("fixture procedure");
        procedures.insert(name, handle);
    }
    let run = &procedures["run"];
    let outcome = workspace
        .semantic_oracle_provider()
        .procedure_relations(
            run,
            &OracleCallContext::empty(),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap();
    let status = SemanticInputStatus::from_outcome(&outcome);
    let snapshot = outcome
        .available_value()
        .expect("fixture relations")
        .clone();
    let parameter = snapshot
        .relations()
        .iter()
        .find(|relation| {
            matches!(
                &relation.source,
                brokk_bifrost_analysis::analyzer::semantic::ValueFlowEndpoint::Port(port)
                    if matches!(port.kind(), ProcedurePortKind::Parameter { ordinal: 0 })
            )
        })
        .expect("else-arm assignment from parameter")
        .clone();
    let mut first_relation = HashMap::default();
    first_relation.insert("run", parameter);
    Fixture {
        procedures,
        inputs: vec![ValueFlowInput::new(snapshot, status)],
        first_relation,
    }
}

fn retained_frontier_no_reached_certificate(sibling_candidate: bool) {
    let fixture = if sibling_candidate {
        guarded_frontier_fixture()
    } else {
        fixture()
    };
    let root_name = if sibling_candidate { "run" } else { "pair" };
    let other_name = if sibling_candidate { "other" } else { "caller" };
    let plan = fixture.plan(&[root_name], &[root_name], None);
    let pair = &fixture.procedures[root_name];
    let caller = &fixture.procedures[other_name];
    let sibling = if sibling_candidate {
        let call = pair
            .semantics()
            .call_sites()
            .iter()
            .find(|call| pair.semantics().certified_call(call.id).is_some())
            .expect("the guarded append has a real exact certificate");
        let brokk_bifrost_analysis::analyzer::semantic::ControlContinuation::Target(next) =
            call.normal_continuation
        else {
            panic!(
                "guarded call must have a known normal continuation: {:?}",
                call.normal_continuation
            );
        };
        use brokk_bifrost_analysis::analyzer::semantic::cfg_algorithms::{
            CfgAlgorithmBudget, CfgAlgorithmRequest, reverse_reachability,
        };
        let cancellation = CancellationToken::default();
        let mut budget = CfgAlgorithmBudget::default();
        let reachable = reverse_reachability(
            pair.semantics(),
            fixture.first_relation[root_name].point().id(),
            &mut CfgAlgorithmRequest::new(&mut budget, &cancellation),
        )
        .expect("reverse CFG");
        assert!(
            !reachable.contains(pair.semantics(), next),
            "certified sibling continuation must not reach the else-arm observation"
        );
        call.id
    } else {
        fixture.pair_calls().1
    };
    let other_call = caller.semantics().call_sites()[0].id;
    {
        let mut graph = FakeGraph::new(&fixture);
        graph.candidate_inputs = true;
        graph.interior(pair, seed_of_source(&plan, pair), sink_in(&plan, pair));
        let baseline = compose(&plan, &graph, BUDGET);
        assert!(
            baseline.report.is_complete(),
            "baseline incomplete: {:?}",
            baseline.incompleteness
        );
        graph.entered.borrow_mut().clear();
        graph.frontier_procedure = Some(pair.durable_key());
        graph.extra_candidate = Some((caller.durable_key(), other_call));
        graph.closed_candidates = Some(if sibling_candidate {
            vec![sibling]
        } else {
            vec![]
        });
        let mut budget = SemanticBudget::default();
        let cancellation = CancellationToken::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let mut heap = brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::bounded(
            usize::MAX,
        );
        let (result, backing) =
            compose_taint_candidate_batch(&plan, &graph, BUDGET, &mut request, &mut heap)
                .expect("candidate search");
        assert_eq!(backing.status(), ComposedInputStatus::Available);
        assert!(
            result.report.is_complete(),
            "frontier incomplete: {:?}",
            result.incompleteness
        );
        assert_eq!(result.report.findings().len(), 1);
        assert_eq!(
            result.report, baseline.report,
            "unreached certificates must preserve the conventional answer and quality"
        );
        assert!(graph.frontier_decisions.borrow().is_empty());
        assert_eq!(
            graph
                .entered
                .borrow()
                .iter()
                .filter(|key| **key == pair.durable_key())
                .count(),
            1,
            "an unreached certificate must not trigger another search pass"
        );
        let inputs = backing.input_caches().expect("captured inputs");
        let data = inputs.procedures[&pair.durable_key()]
            .as_ref()
            .expect("captured procedure");
        let rows = data.projections.as_ref().expect("captured projection rows");
        assert!(rows.iter().flatten().all(|row| row.flows == data.flows));
        assert!(
            heap.shared_allocations()
                .any(|(identity, _)| identity == rows.as_ptr() as usize),
            "captured row allocation was adopted into the caller census"
        );
        drop(backing);
        drop(heap);
    }
}

#[test]
fn retained_frontier_no_certified_procedure_in_mixed_workspace_is_single_pass() {
    retained_frontier_no_reached_certificate(false);
}

#[test]
fn retained_frontier_unreached_sibling_certificate_is_single_pass() {
    retained_frontier_no_reached_certificate(true);
}

#[test]
fn optional_capture_refusal_preserves_complete_semantic_report() {
    let fixture = fixture();
    let plan = fixture.plan(&["origin"], &["origin"], None);
    let root = &fixture.procedures["origin"];
    let mut graph = FakeGraph::new(&fixture);
    graph.candidate_inputs = true;
    graph.interior(root, seed_of_source(&plan, root), sink_in(&plan, root));
    let baseline = compose(&plan, &graph, BUDGET);
    assert!(
        baseline.incompleteness.is_empty(),
        "{:?}",
        baseline.incompleteness
    );
    assert!(baseline.report.is_complete());
    assert_single_alpha_finding(&plan, &baseline.report);
    let mut budget = SemanticBudget::default();
    let cancellation = CancellationToken::default();
    let mut heap = brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::bounded(0);
    let (result, backing) = compose_taint_candidate_batch(
        &plan,
        &graph,
        BUDGET,
        &mut SemanticRequest::new(&mut budget, &cancellation),
        &mut heap,
    )
    .expect("optional capture refusal does not fail semantic search");
    assert_eq!(result.report, baseline.report);
    assert!(
        result.incompleteness.is_empty(),
        "{:?}",
        result.incompleteness
    );
    assert_eq!(backing.status(), ComposedInputStatus::RetentionRefused);
    assert!(heap.is_refused());
    assert_eq!(heap.scratch_bytes(), 0);
}

#[test]
fn equal_cut_backings_require_matching_call_receipts_for_collective_correspondence() {
    use brokk_bifrost_analysis::analyzer::semantic::{ClosedCallExitTransfer, ClosedCallResult};
    let fixture = fixture();
    let plan = fixture.plan(&["caller"], &["caller"], None);
    let caller = &fixture.procedures["caller"];
    let call = (caller.durable_key(), fixture.helper_call().id);
    let mut graph = FakeGraph::new(&fixture);
    graph.candidate_inputs = true;
    graph.interior(
        caller,
        seed_of_source(&plan, caller),
        sink_in(&plan, caller),
    );
    let run = |heap: &mut brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap| {
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        compose_taint_candidate_batch(
            &plan,
            &graph,
            BUDGET,
            &mut SemanticRequest::new(&mut budget, &cancellation),
            heap,
        )
        .unwrap()
        .1
    };
    let mut left_heap =
        brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::bounded(usize::MAX);
    let mut right_heap =
        brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::bounded(usize::MAX);
    let mut left = run(&mut left_heap);
    let mut right = run(&mut right_heap);
    assert_eq!(left.status(), ComposedInputStatus::Available);
    assert_eq!(right.status(), ComposedInputStatus::Available);
    let left_cut = &left.input_caches().unwrap().procedures[&caller.durable_key()]
        .as_ref()
        .unwrap()
        .flows;
    let right_cut = &right.input_caches().unwrap().procedures[&caller.durable_key()]
        .as_ref()
        .unwrap()
        .flows;
    assert_eq!(left_cut, right_cut, "the projected cuts are identical");
    assert!(
        left.has_same_nonkill_inputs(&right),
        "identical input domains correspond"
    );

    // This synthetic receipt substitution deliberately changes retained
    // identities, so terminalize both temporary censuses before mutation.
    left_heap.refuse();
    right_heap.refuse();
    use brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin;
    let projection = right.first_projection_for_test(&caller.durable_key());
    let original_origin = projection.origin;
    projection.origin = match original_origin {
        PartialFlowOrigin::FileLocal => PartialFlowOrigin::Workspace,
        PartialFlowOrigin::Workspace => PartialFlowOrigin::FileLocal,
    };
    assert!(
        !left.has_same_nonkill_inputs(&right),
        "equal projected cuts cannot erase file-local versus workspace provenance"
    );
    right
        .first_projection_for_test(&caller.durable_key())
        .origin = original_origin;
    let projection = right.first_projection_for_test(&caller.durable_key());
    projection.partition_restricted = !projection.partition_restricted;
    assert!(
        !left.has_same_nonkill_inputs(&right),
        "an identity restricted partition differs from an unrestricted partition"
    );
    let projection = right.first_projection_for_test(&caller.durable_key());
    projection.partition_restricted = !projection.partition_restricted;
    assert!(left.has_same_nonkill_inputs(&right));
    // Identical local numbers can denote different recipes in two independent
    // providers. Without semantic recipe backing they establish no equality.
    let receipt = HeadReplayReceipt::from_index(0).unwrap();
    left.first_projection_for_test(&caller.durable_key())
        .replay_receipt = receipt;
    right
        .first_projection_for_test(&caller.durable_key())
        .replay_receipt = receipt;
    assert!(
        !left.has_same_nonkill_inputs(&right),
        "matching provider-local receipt numbers are not cross-query proof"
    );
    let other_receipt = HeadReplayReceipt::from_index(1).unwrap();
    right
        .first_projection_for_test(&caller.durable_key())
        .replay_receipt = other_receipt;
    assert!(
        left.has_same_nonkill_inputs_by(&right, |left, right| {
            left == receipt && right == other_receipt
        }),
        "a provider can certify equal semantic backing despite different local indices"
    );
    assert!(
        !left.has_same_nonkill_inputs_by(&right, |_, _| false),
        "a provider must refuse mismatched or unavailable semantic backing"
    );
    left.first_projection_for_test(&caller.durable_key())
        .replay_receipt = HeadReplayReceipt::LEGACY;
    right
        .first_projection_for_test(&caller.durable_key())
        .replay_receipt = HeadReplayReceipt::LEGACY;
    assert!(left.has_same_nonkill_inputs(&right));
    left.set_decision_receipts_for_test(super::search::test_decision_map(
        call.clone(),
        ClosedCallTransfer::Ordinary,
        None,
        false,
    ));
    right.set_decision_receipts_for_test(super::search::test_decision_map(
        call.clone(),
        ClosedCallTransfer::Ordinary,
        None,
        false,
    ));
    assert!(
        left.has_same_nonkill_inputs(&right),
        "matching receipts still correspond"
    );
    let transfer = ClosedCallExitTransfer {
        edges: Vec::new(),
        overwritten_slots: Vec::new(),
        result: ClosedCallResult::NoneValue,
    };
    right.set_decision_receipts_for_test(super::search::test_decision_map(
        call.clone(),
        ClosedCallTransfer::Exact(transfer.clone()),
        None,
        false,
    ));
    assert!(
        !left.has_same_nonkill_inputs(&right),
        "equal cuts cannot erase exact-vs-ordinary differences"
    );
    right.set_decision_receipts_for_test(super::search::test_decision_map(
        call.clone(),
        ClosedCallTransfer::Ordinary,
        Some(transfer),
        false,
    ));
    assert!(
        !left.has_same_nonkill_inputs(&right),
        "exceptional transfer differences refuse correspondence"
    );
    right.set_decision_receipts_for_test(super::search::test_decision_map(
        call,
        ClosedCallTransfer::Ordinary,
        None,
        true,
    ));
    assert!(
        !left.has_same_nonkill_inputs(&right),
        "qualified member-lane model use refuses correspondence"
    );
}

#[test]
fn head_replay_receipt_reserves_budget_sentinel_without_aliasing_indices() {
    assert_eq!(HeadReplayReceipt::BUDGET_REFUSED.index(), None);
    assert_eq!(HeadReplayReceipt::UNAVAILABLE.index(), None);
    assert_eq!(HeadReplayReceipt::LEGACY.index(), None);
    assert!(
        !FakeGraph::default().same_head_replay_receipt(
            HeadReplayReceipt::BUDGET_REFUSED,
            HeadReplayReceipt::BUDGET_REFUSED
        ),
        "matching refusal sentinels are never replay proof"
    );
    assert_eq!(HeadReplayReceipt::from_index((u32::MAX - 2) as usize), None);
    let last = HeadReplayReceipt::from_index((u32::MAX - 3) as usize).expect("last usable receipt");
    assert_eq!(last.index(), Some((u32::MAX - 3) as usize));
}

#[test]
fn certified_member_lane_barrier_keeps_proven_nonmatch_and_removes_match() {
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::CallSlotPhase;
    use brokk_bifrost_analysis::analyzer::semantic::{
        CallContinuationKind, ClosedCallTransferForm, closed_call_transfer,
    };
    let fixture = certified_member_barrier_fixture();
    let plan = fixture.plan(&["run"], &["run"], None);
    let root = &fixture.procedures["run"];
    let pop = root
        .semantics()
        .call_sites()
        .iter()
        .find(|call| {
            matches!(
                root.semantics().certified_call(call.id), Some(cert)
                    if matches!(cert.form(), ClosedCallTransferForm::RemoveSlot { .. })
            )
        })
        .expect("the Python pop has a real exact certificate");
    let call = pop.id;
    let receiver = PartialFlowPort::CallReceiver { call };
    let member = PartialFlowPort::Heap {
        root: Box::new(result(call)),
        selectors: vec![HeapSelector::Property("secret".into())].into_boxed_slice(),
        tail: AccessPathTail::Exact,
    };
    // A second heap port makes the interior stored edge run in the member
    // lane, so its witness failure exercises member replay specifically.
    let member_alias = PartialFlowPort::Heap {
        root: Box::new(parameter(0)),
        selectors: vec![HeapSelector::Property("alias".into())].into_boxed_slice(),
        tail: AccessPathTail::Exact,
    };
    for (matched, witness_failure, witness_partial, no_certificate, member_hop, receipt_budget) in [
        (false, false, false, false, true, false),
        (true, false, false, false, true, false),
        (false, true, false, false, true, false),
        (false, false, true, false, true, false),
        (false, false, true, true, true, false),
        (false, false, false, false, true, true),
        // The modeled heap result is still member provenance even when every
        // recorded local interior hop is scalar.
        (false, true, false, false, false, false),
        (false, false, true, false, false, false),
    ] {
        let mut graph = FakeGraph::new(&fixture);
        graph.head_receipt_budget.set(receipt_budget);
        if no_certificate {
            graph.closed_candidates = Some(Vec::new());
        } else {
            graph.frontier_procedure = Some(root.durable_key());
            graph.closed_candidates = Some(
                root.semantics()
                    .call_sites()
                    .iter()
                    .filter_map(|call| {
                        root.semantics()
                            .certified_call(call.id)
                            .is_some()
                            .then_some(call.id)
                    })
                    .collect(),
            );
            for selected in root.semantics().call_sites() {
                if let Some(transfer) = closed_call_transfer(
                    root.semantics().certified_call(selected.id),
                    CallContinuationKind::Normal,
                ) {
                    graph
                        .closed_transfers
                        .insert((root.durable_key(), selected.id), transfer);
                }
            }
        }
        graph.endpoint_projections = true;
        graph.barriers = !no_certificate;
        graph.barrier_witness_value = true;
        graph.barrier_proven_match = matched;
        graph.barrier_witness_partial = witness_partial;
        if witness_failure {
            graph.witness_run_failures.insert(
                root.durable_key(),
                Completeness::content("controlled member witness unavailable"),
            );
        }
        graph.stored(
            root,
            &[
                receiver.clone(),
                member.clone(),
                result(call),
                PartialFlowPort::CallReceiverSlot {
                    call,
                    slot: 0,
                    phase: CallSlotPhase::Before,
                },
                PartialFlowPort::CallReceiverSlot {
                    call,
                    slot: 0,
                    phase: CallSlotPhase::After,
                },
                member_alias.clone(),
            ],
            if member_hop { &[(1, 5)] } else { &[] },
        );
        graph.interior(
            root,
            seed_of_source(&plan, root),
            FakeTarget::Port(receiver.clone()),
        );
        if member_hop {
            graph.interior(
                root,
                InteriorSeed::Port(member.clone()),
                FakeTarget::Port(member_alias.clone()),
            );
            graph.interior(
                root,
                InteriorSeed::Port(member_alias.clone()),
                sink_in(&plan, root),
            );
        } else {
            graph.interior(
                root,
                InteriorSeed::Port(member.clone()),
                sink_in(&plan, root),
            );
        }
        let replay_seed = crate::composition::projected_return_seed(root, &member)
            .expect("the certified pop result has a projected return seed");
        graph.interior(root, replay_seed, sink_in(&plan, root));
        graph.models.insert(
            (root.durable_key(), call),
            CallModel {
                absent_returned_variants: Box::default(),
                endpoint_projections: true,
                summary: None,
                summary_target: None,
                transfers: vec![ModelTransfer {
                    actual: receiver.clone(),
                    output: member.clone(),
                    function: TaintEdgeFunction::identity(plan.universe()),
                    proven: true,
                    unresolved_output_storage: false,
                    preserves_member_contents: false,
                }],
                writeback: Box::default(),
                receiver_reads: Box::default(),
                proven: true,
                completeness: Completeness::Complete,
                retains_dispatch: false,
                authored: None,
            },
        );
        let baseline = if no_certificate {
            graph.barrier_witness_partial = false;
            let baseline = compose(&plan, &graph, BUDGET);
            graph.barrier_witness_partial = true;
            Some(baseline)
        } else {
            None
        };
        let outcome = compose(&plan, &graph, BUDGET);
        if receipt_budget {
            assert_single_alpha_finding(&plan, &outcome.report);
            assert!(
                outcome
                    .incompleteness
                    .iter()
                    .any(|reason| matches!(reason, Incompleteness::Budget(BudgetLane::Semantic))),
                "refinement must retain the operational budget cause: {outcome:#?}"
            );
            assert!(
                outcome
                    .finding_incompleteness
                    .iter()
                    .any(|reason| matches!(reason, Incompleteness::Budget(BudgetLane::Semantic))),
                "witness rendering must retain the operational budget cause: {outcome:#?}"
            );
            assert!(outcome.report.findings()[0].origins().witness_unavailable());
            assert!(
                outcome
                    .barrier_pairs
                    .iter()
                    .all(|pair| pair.strict.is_none()),
                "receipt refusal cannot prove a strict survivor"
            );
            graph.head_receipt_budget.set(false);
            let retry = compose(&plan, &graph, BUDGET);
            assert_single_alpha_finding(&plan, &retry.report);
            assert!(
                !retry
                    .incompleteness
                    .iter()
                    .chain(&retry.finding_incompleteness)
                    .any(|reason| matches!(reason, Incompleteness::Budget(BudgetLane::Semantic))),
                "a later funded query must not inherit the refused query's budget stop: {retry:#?}"
            );
            assert!(
                retry.barrier_pairs.iter().any(|pair| pair.strict.is_some()),
                "a later funded query can prove the survivor: {retry:#?}"
            );
            assert!(
                retry.report.findings()[0]
                    .origins()
                    .evidence()
                    .iter()
                    .any(|e| !e.witnesses().is_empty()),
                "a later funded query records the real witness"
            );
            continue;
        }
        if no_certificate {
            let baseline = baseline.expect("no-certificate baseline");
            assert_single_alpha_finding(&plan, &baseline.report);
            assert!(
                baseline.report.findings()[0]
                    .origins()
                    .evidence()
                    .iter()
                    .any(|e| !e.witnesses().is_empty())
            );
            assert_eq!(
                outcome.report, baseline.report,
                "a non-certified path retains its baseline witness"
            );
            assert_eq!(outcome.incompleteness, baseline.incompleteness);
            assert_eq!(
                outcome.finding_incompleteness,
                baseline.finding_incompleteness
            );
            assert!(graph.frontier_decisions.borrow().is_empty());
            continue;
        }
        assert!(
            graph
                .frontier_decisions
                .borrow()
                .contains(&(root.durable_key(), call)),
            "the member demand must select the real pop: matched={matched}, witness_failure={witness_failure}, witness_partial={witness_partial}, member_hop={member_hop}, decisions={:?}, outcome={outcome:#?}",
            graph.frontier_decisions.borrow()
        );
        if witness_failure {
            assert_single_alpha_finding(&plan, &outcome.report);
            assert!(outcome.incompleteness.iter().any(|reason| matches!(
                reason,
                Incompleteness::Interior { reason, .. } if reason.contains("controlled member witness unavailable")
            )), "unavailable member witness must remain incomplete: {outcome:#?}");
            assert!(
                outcome
                    .barrier_pairs
                    .iter()
                    .all(|pair| pair.strict.is_none()),
                "an unavailable witness cannot prove a strict survivor: {outcome:#?}"
            );
            assert!(
                outcome.report.findings()[0].origins().witness_unavailable(),
                "an absent recorder result must remain unavailable"
            );
        } else if witness_partial {
            assert_single_alpha_finding(&plan, &outcome.report);
            let witnesses = outcome.report.findings()[0]
                .origins()
                .evidence()
                .iter()
                .flat_map(|evidence| evidence.witnesses())
                .collect::<Vec<_>>();
            assert!(
                !witnesses.is_empty(),
                "recorded partial steps must be retained: {outcome:#?}"
            );
            assert!(
                witnesses.iter().any(|witness| {
                    !witness.quality().is_complete()
                        && witness.steps().iter().any(|step| {
                            matches!(step.completeness(), EvidenceCompleteness::Partial(_))
                        })
                }),
                "the recorded witness and one step must remain partial: {witnesses:#?}"
            );
            assert!(
                outcome.incompleteness.iter().chain(&outcome.finding_incompleteness).any(|reason| matches!(
                    reason,
                    Incompleteness::Interior { reason, .. } if reason.contains("controlled member witness partial")
                )),
                "the typed witness gap must survive: {outcome:#?}"
            );
            assert!(
                outcome
                    .barrier_pairs
                    .iter()
                    .all(|pair| pair.strict.is_none()),
                "partial witness evidence cannot prove a strict survivor: {outcome:#?}"
            );
        } else if matched {
            assert!(
                outcome.report.findings().is_empty(),
                "a proven match removes the witnessed path: {outcome:#?}"
            );
        } else {
            assert_single_alpha_finding(&plan, &outcome.report);
            assert!(
                outcome
                    .barrier_pairs
                    .iter()
                    .any(|pair| pair.strict.is_some()),
                "a proven nonmatch retains a strict survivor: {outcome:#?}"
            );
            let witnesses = outcome.report.findings()[0]
                .origins()
                .evidence()
                .iter()
                .flat_map(|evidence| evidence.witnesses())
                .collect::<Vec<_>>();
            assert!(
                witnesses
                    .iter()
                    .any(|witness| witness.steps().iter().any(|step| {
                        step.origin().is_some_and(|site| {
                            site.id() == call
                                && site.procedure().durable_key() == root.durable_key()
                        }) || (step.source().procedure().durable_key() == root.durable_key()
                            && step.source().id() == pop.point)
                    })),
                "the survivor witness must traverse the certified member call: {witnesses:#?}"
            );
        }
        assert!(
            graph.check_reads.get() > 0,
            "the controlled type classifier was consulted"
        );
    }
}
#[test]
fn member_model_then_scalar_certified_slot_keeps_root_and_changes_lane() {
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::CallSlotPhase;
    use brokk_bifrost_analysis::analyzer::semantic::{
        CallContinuationKind, ClosedCallTransferForm, closed_call_transfer,
    };
    let fixture = certified_member_barrier_fixture();
    let plan = fixture.plan(&["run"], &["run"], None);
    let root = &fixture.procedures["run"];
    let append = root
        .semantics()
        .call_sites()
        .iter()
        .find(|site| {
            matches!(root.semantics().certified_call(site.id), Some(cert)
            if matches!(cert.form(), ClosedCallTransferForm::StoreArgument { .. }))
        })
        .expect("the fixture's append has a real certificate");
    let pop = root
        .semantics()
        .call_sites()
        .iter()
        .find(|site| {
            matches!(root.semantics().certified_call(site.id), Some(cert)
            if matches!(cert.form(), ClosedCallTransferForm::RemoveSlot { .. }))
        })
        .expect("the fixture's pop has a real certificate");
    let ClosedCallTransferForm::StoreArgument { slot: append_slot } = root
        .semantics()
        .certified_call(append.id)
        .expect("append certificate")
        .form()
    else {
        unreachable!()
    };
    let after = PartialFlowPort::CallReceiverSlot {
        call: append.id,
        slot: append_slot,
        phase: CallSlotPhase::After,
    };
    let pop_receiver = PartialFlowPort::CallReceiver { call: pop.id };
    let member = PartialFlowPort::Heap {
        root: Box::new(result(pop.id)),
        selectors: vec![HeapSelector::Property("secret".into())].into_boxed_slice(),
        tail: AccessPathTail::Exact,
    };
    let mut graph = FakeGraph::new(&fixture);
    graph.frontier_procedure = Some(root.durable_key());
    graph.closed_candidates = Some(vec![append.id, pop.id]);
    graph.endpoint_projections = true;
    for call in [append, pop] {
        graph.closed_transfers.insert(
            (root.durable_key(), call.id),
            closed_call_transfer(
                root.semantics().certified_call(call.id),
                CallContinuationKind::Normal,
            )
            .expect("the certified call has an exact normal transfer"),
        );
    }
    graph.stored(
        root,
        &[
            argument(append.id, 0),
            PartialFlowPort::CallReceiverSlot {
                call: append.id,
                slot: append_slot,
                phase: CallSlotPhase::Before,
            },
            after.clone(),
            pop_receiver.clone(),
            result(pop.id),
            PartialFlowPort::CallReceiverSlot {
                call: pop.id,
                slot: 0,
                phase: CallSlotPhase::Before,
            },
            PartialFlowPort::CallReceiverSlot {
                call: pop.id,
                slot: 0,
                phase: CallSlotPhase::After,
            },
            member.clone(),
        ],
        &[(2, 3)],
    );
    graph.interior(
        root,
        seed_of_source(&plan, root),
        FakeTarget::Port(argument(append.id, 0)),
    );
    // Replay the same stored edge when attribution asks for its witness.
    graph.interior(
        root,
        InteriorSeed::Port(after),
        FakeTarget::Port(pop_receiver.clone()),
    );
    graph.interior(
        root,
        InteriorSeed::Port(member.clone()),
        sink_in(&plan, root),
    );
    let replay_seed = crate::composition::projected_return_seed(root, &member)
        .expect("the pop result has a projected return seed");
    graph.interior(root, replay_seed, sink_in(&plan, root));
    graph.models.insert(
        (root.durable_key(), pop.id),
        CallModel {
            absent_returned_variants: Box::default(),
            endpoint_projections: true,
            summary: None,
            summary_target: None,
            transfers: vec![ModelTransfer {
                actual: pop_receiver,
                output: member,
                function: TaintEdgeFunction::identity(plan.universe()),
                proven: true,
                unresolved_output_storage: false,
                preserves_member_contents: false,
            }],
            writeback: Box::default(),
            receiver_reads: Box::default(),
            proven: true,
            completeness: Completeness::Complete,
            retains_dispatch: false,
            authored: None,
        },
    );
    // A certified scalar pop alone cannot prove anything about the contents
    // of a projected returned member. The ordinary model is what supplies it.
    let pop_key = (root.durable_key(), pop.id);
    let model = graph
        .models
        .remove(&pop_key)
        .expect("the controlled member model");
    let unmodeled = compose(&plan, &graph, BUDGET);
    assert!(!unmodeled.report.is_complete());
    assert!(unmodeled.incompleteness.iter().any(|reason| matches!(reason,
        Incompleteness::Interior { reason, .. } if reason.contains("does not cover returned member contents"))));
    graph.models.insert(pop_key, model);
    graph.frontier_decisions.borrow_mut().clear();
    let outcome = compose(&plan, &graph, BUDGET);
    assert_single_alpha_finding(&plan, &outcome.report);
    for call in [append.id, pop.id] {
        assert!(
            graph
                .frontier_decisions
                .borrow()
                .contains(&(root.durable_key(), call)),
            "the mixed path must select both certified sites: {:?}",
            graph.frontier_decisions.borrow()
        );
    }
    assert!(
        outcome.report.findings()[0]
            .origins()
            .evidence()
            .iter()
            .flat_map(|evidence| evidence.witnesses())
            .any(|witness| {
                witness.steps().iter().any(|step| {
                    step.source().procedure().durable_key() == root.durable_key()
                        && step.source().id() == append.point
                }) && witness.steps().iter().any(|step| {
                    step.source().procedure().durable_key() == root.durable_key()
                        && step.source().id() == pop.point
                })
            }),
        "the finding must cross both the exact append and modeled pop: {outcome:#?}"
    );
}

#[test]
fn mixed_lane_barrier_replays_the_selected_scalar_partition() {
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::CallSlotPhase;
    use brokk_bifrost_analysis::analyzer::semantic::{
        CallContinuationKind, ClosedCallTransferForm, closed_call_transfer,
    };
    let fixture = certified_member_barrier_fixture();
    let plan = fixture.plan(&["run"], &["run"], None);
    let root = &fixture.procedures["run"];
    let append = root
        .semantics()
        .call_sites()
        .iter()
        .find(|site| {
            matches!(root.semantics().certified_call(site.id), Some(cert)
            if matches!(cert.form(), ClosedCallTransferForm::StoreArgument { .. }))
        })
        .expect("the fixture's append has a real certificate");
    let pop = root
        .semantics()
        .call_sites()
        .iter()
        .find(|site| {
            matches!(root.semantics().certified_call(site.id), Some(cert)
            if matches!(cert.form(), ClosedCallTransferForm::RemoveSlot { .. }))
        })
        .expect("the fixture's pop has a real certificate");
    let ClosedCallTransferForm::StoreArgument { slot: append_slot } = root
        .semantics()
        .certified_call(append.id)
        .expect("append certificate")
        .form()
    else {
        unreachable!()
    };
    let after = PartialFlowPort::CallReceiverSlot {
        call: append.id,
        slot: append_slot,
        phase: CallSlotPhase::After,
    };
    let pop_receiver = PartialFlowPort::CallReceiver { call: pop.id };
    let member = PartialFlowPort::Heap {
        root: Box::new(result(pop.id)),
        selectors: vec![HeapSelector::Property("secret".into())].into_boxed_slice(),
        tail: AccessPathTail::Exact,
    };
    let mut graph = FakeGraph::new(&fixture);
    graph.frontier_procedure = Some(root.durable_key());
    graph.closed_candidates = Some(vec![append.id, pop.id]);
    graph.endpoint_projections = true;
    for call in [append, pop] {
        graph.closed_transfers.insert(
            (root.durable_key(), call.id),
            closed_call_transfer(
                root.semantics().certified_call(call.id),
                CallContinuationKind::Normal,
            )
            .expect("the certified call has an exact normal transfer"),
        );
    }
    graph.stored(
        root,
        &[
            argument(append.id, 0),
            PartialFlowPort::CallReceiverSlot {
                call: append.id,
                slot: append_slot,
                phase: CallSlotPhase::Before,
            },
            after.clone(),
            pop_receiver.clone(),
            result(pop.id),
            PartialFlowPort::CallReceiverSlot {
                call: pop.id,
                slot: 0,
                phase: CallSlotPhase::Before,
            },
            PartialFlowPort::CallReceiverSlot {
                call: pop.id,
                slot: 0,
                phase: CallSlotPhase::After,
            },
            member.clone(),
        ],
        &[(2, 3)],
    );
    graph.interior(
        root,
        seed_of_source(&plan, root),
        FakeTarget::Port(argument(append.id, 0)),
    );
    // Replay the same stored edge when attribution asks for its witness.
    graph.interior(
        root,
        InteriorSeed::Port(after),
        FakeTarget::Port(pop_receiver.clone()),
    );
    graph.interior(
        root,
        InteriorSeed::Port(member.clone()),
        sink_in(&plan, root),
    );
    let replay_seed = crate::composition::projected_return_seed(root, &member)
        .expect("the pop result has a projected return seed");
    graph.interior(root, replay_seed, sink_in(&plan, root));
    graph.models.insert(
        (root.durable_key(), pop.id),
        CallModel {
            absent_returned_variants: Box::default(),
            endpoint_projections: true,
            summary: None,
            summary_target: None,
            transfers: vec![ModelTransfer {
                actual: pop_receiver,
                output: member,
                function: TaintEdgeFunction::identity(plan.universe()),
                proven: true,
                unresolved_output_storage: false,
                preserves_member_contents: false,
            }],
            writeback: Box::default(),
            receiver_reads: Box::default(),
            proven: true,
            completeness: Completeness::Complete,
            retains_dispatch: false,
            authored: None,
        },
    );
    // Raw recording follows an undecided value; the exact scalar label
    // partition records a different, proven-nonmatching value.
    graph.barriers = true;
    graph.undecided.insert(root.durable_key());
    graph.partitioned_source = Some((
        root.durable_key(),
        seed_of_source(&plan, root),
        TaintEdgeFunction::kill(&classes(&plan, &["beta"])),
    ));
    let outcome = compose(&plan, &graph, BUDGET);
    assert_single_alpha_finding(&plan, &outcome.report);
    assert!(
        outcome.barrier_notes.is_empty(),
        "raw undecided evidence is not the selected scalar partition: {outcome:#?}"
    );
    assert!(
        outcome
            .barrier_pairs
            .iter()
            .any(|pair| pair.strict.is_some()),
        "the selected nonmatching partition must retain a strict survivor: {outcome:#?}"
    );
}

#[test]
fn mixed_member_and_scalar_callee_summaries_remain_bound_to_each_waiter() {
    let fixture = fixture();
    let plan = fixture.plan(&["pair"], &["pair"], None);
    let pair = &fixture.procedures["pair"];
    let helper = &fixture.procedures["helper"];
    let (scalar_call, member_call) = fixture.pair_calls();
    let selectors: Box<[HeapSelector]> = vec![HeapSelector::AnyIndex].into_boxed_slice();
    let member = |root| PartialFlowPort::Heap {
        root: Box::new(root),
        selectors: selectors.clone(),
        tail: AccessPathTail::Exact,
    };
    for (scalar_source, member_source, scalar_sink, member_sink, expected) in [
        (true, false, true, false, true),
        (false, true, false, true, true),
        (true, false, false, true, false),
        (false, true, true, false, false),
    ] {
        let mut graph = FakeGraph::new(&fixture);
        // Enable member-lane routing without selecting either ordinary call.
        graph.frontier_procedure = Some(pair.durable_key());
        graph.closed_candidates = Some(Vec::new());
        graph.endpoint_projections = true;
        graph.stored(
            pair,
            &[
                argument(scalar_call, 0),
                argument(member_call, 0),
                member(result(scalar_call)),
                member(result(member_call)),
            ],
            &[],
        );
        graph.stored(
            helper,
            &[
                parameter(0),
                member(parameter(0)),
                member(PartialFlowPort::NormalReturn),
            ],
            &[(0, 2), (1, 2)],
        );
        for call in [scalar_call, member_call] {
            graph.route(
                pair,
                call,
                vec![plain_candidate(helper, call)],
                Completeness::Complete,
            );
        }
        if scalar_source {
            graph.interior(
                pair,
                seed_of_source(&plan, pair),
                FakeTarget::Port(argument(scalar_call, 0)),
            );
        }
        if member_source {
            graph.interior(
                pair,
                seed_of_source(&plan, pair),
                FakeTarget::Observe(InteriorObservation::Location(CallerLocation {
                    call: member_call,
                    actual: argument(member_call, 0),
                    selectors: selectors.clone(),
                    tail: AccessPathTail::Exact,
                })),
            );
        }
        if scalar_sink {
            graph.interior(
                pair,
                InteriorSeed::Port(member(result(scalar_call))),
                sink_in(&plan, pair),
            );
        }
        if member_sink {
            graph.interior(
                pair,
                InteriorSeed::Port(member(result(member_call))),
                sink_in(&plan, pair),
            );
        }
        let outcome = compose(&plan, &graph, BUDGET);
        if expected {
            assert_single_alpha_finding(&plan, &outcome.report);
        } else {
            assert!(
                outcome.report.findings().is_empty(),
                "the helper's summary cannot be applied to the other call's waiter: {outcome:#?}"
            );
        }
    }
}

#[test]
fn member_demand_crosses_recursive_summary_and_finds_scalar_exit() {
    let fixture = fixture();
    let plan = fixture.plan(&["pair"], &["pair"], None);
    let pair = &fixture.procedures["pair"];
    let helper = &fixture.procedures["helper"];
    let (call, _) = fixture.pair_calls();
    let recursive = CallSiteId::new(88);
    let member = |root| PartialFlowPort::Heap {
        root: Box::new(root),
        selectors: vec![HeapSelector::AnyIndex].into_boxed_slice(),
        tail: AccessPathTail::Exact,
    };
    let mut graph = FakeGraph::new(&fixture);
    graph.frontier_procedure = Some(pair.durable_key());
    graph.closed_candidates = Some(Vec::new());
    graph.endpoint_projections = true;
    graph.stored(pair, &[argument(call, 0), member(result(call))], &[]);
    graph.stored(
        helper,
        &[
            parameter(0),
            member(PartialFlowPort::NormalReturn),
            member(result(recursive)),
        ],
        &[(0, 1), (2, 1)],
    );
    graph.route(
        pair,
        call,
        vec![plain_candidate(helper, call)],
        Completeness::Complete,
    );
    graph.route(
        helper,
        recursive,
        vec![plain_candidate(helper, recursive)],
        Completeness::Complete,
    );
    graph.interior(
        pair,
        seed_of_source(&plan, pair),
        FakeTarget::Port(argument(call, 0)),
    );
    graph.interior(
        pair,
        InteriorSeed::Port(member(result(call))),
        sink_in(&plan, pair),
    );
    graph.interior(
        helper,
        InteriorSeed::Port(parameter(0)),
        FakeTarget::Port(member(PartialFlowPort::NormalReturn)),
    );
    let outcome = compose(&plan, &graph, BUDGET);
    assert_single_alpha_finding(&plan, &outcome.report);
    assert!(
        graph
            .proof_reads
            .borrow()
            .contains(&(helper.durable_key(), recursive)),
        "the same member suffix must reach the recursive call"
    );
    assert!(
        outcome.stats.hops < BUDGET.max_hops,
        "the recursive member root must converge: {outcome:#?}"
    );
}

/// A member demand on a call result whose callee binds the scalar result but
/// publishes no matching member port opens no callee root, so the callee is
/// never visited for openness. Its return-flow gap must still be consulted;
/// a published member port instead opens the callee and needs no consult.
#[test]
#[hardwon(
    "#17633: a member demand on a bound call result with no callee member port skipped the callee's return-flow gap and could certify absence"
)]
fn member_demand_without_callee_member_port_consults_missing_return_openness() {
    let fixture = fixture();
    let plan = fixture.plan(&["pair"], &["pair"], None);
    let pair = &fixture.procedures["pair"];
    let helper = &fixture.procedures["helper"];
    let (call, _) = fixture.pair_calls();
    let member = |root| PartialFlowPort::Heap {
        root: Box::new(root),
        selectors: vec![HeapSelector::AnyIndex].into_boxed_slice(),
        tail: AccessPathTail::Exact,
    };
    let return_gap = Openness::Open {
        residual: Box::default(),
        residual_causes: Box::default(),
        relation_cause: None,
        cause: IncompleteCause::Content,
        blocked: None,
        status: SemanticInputStatus::Complete,
        reason: "a demanded return has an unproven return-flow gap".into(),
    };
    for (publishes_member, missing_return, expect_open) in [
        (false, return_gap.clone(), true),
        (false, Openness::Closed, false),
        (true, return_gap, false),
    ] {
        let mut graph = FakeGraph::new(&fixture);
        graph.frontier_procedure = Some(pair.durable_key());
        graph.closed_candidates = Some(Vec::new());
        graph.endpoint_projections = true;
        graph.stored(pair, &[argument(call, 0), member(result(call))], &[]);
        let mut ports = vec![parameter(0), PartialFlowPort::NormalReturn];
        if publishes_member {
            ports.push(member(PartialFlowPort::NormalReturn));
        }
        // The callee's rows may omit a flow: some return path is a gap.
        graph.flows.insert(
            helper.durable_key(),
            Arc::new(ProcedurePartialFlows::new(
                PartialFlowOutcome::Complete,
                None,
                ports,
                Vec::new(),
                true,
                true,
                Vec::new(),
            )),
        );
        graph
            .missing_return
            .insert(helper.durable_key(), missing_return);
        graph.route(
            pair,
            call,
            vec![plain_candidate(helper, call)],
            Completeness::Complete,
        );
        graph.interior(
            pair,
            seed_of_source(&plan, pair),
            FakeTarget::Port(argument(call, 0)),
        );
        graph.interior(
            pair,
            InteriorSeed::Port(member(result(call))),
            sink_in(&plan, pair),
        );
        let outcome = compose(&plan, &graph, BUDGET);
        assert!(
            outcome.report.findings().is_empty(),
            "no callee flow reaches the member: {outcome:#?}"
        );
        let helper_open = outcome.incompleteness.iter().any(|reason| {
            matches!(
                reason,
                Incompleteness::Open { procedure, .. } if *procedure == helper.durable_key()
            )
        });
        assert_eq!(
            helper_open, expect_open,
            "publishes_member={publishes_member}: {:#?}",
            outcome.incompleteness
        );
    }
}

#[test]
fn member_model_provenance_can_span_distinct_certified_and_ordinary_calls() {
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::CallSlotPhase;
    use brokk_bifrost_analysis::analyzer::semantic::{
        CallContinuationKind, ClosedCallTransferForm, closed_call_transfer,
    };
    let fixture = certified_member_barrier_fixture_with_source(
        "def run(value):\n    items = []\n    items.append(value)\n    selected = items.pop()\n    wrapped = wrap(selected)\n    return wrapped\n\ndef other(value):\n    noise = []\n    noise.append(value)\n    return value\n",
    );
    let plan = fixture.plan(&["run"], &["run"], None);
    let root = &fixture.procedures["run"];
    let pop = root
        .semantics()
        .call_sites()
        .iter()
        .find(|call| {
            matches!(root.semantics().certified_call(call.id), Some(cert)
            if matches!(cert.form(), ClosedCallTransferForm::RemoveSlot { .. }))
        })
        .expect("real certified pop");
    let wrap = root
        .semantics()
        .call_sites()
        .iter()
        .find(|call| {
            root.semantics().certified_call(call.id).is_none()
                && call.arguments.len() == 1
                && call.result.is_some()
        })
        .expect("ordinary wrapper call");
    let before = PartialFlowPort::CallReceiverSlot {
        call: pop.id,
        slot: 0,
        phase: CallSlotPhase::Before,
    };
    let after = PartialFlowPort::CallReceiverSlot {
        call: pop.id,
        slot: 0,
        phase: CallSlotPhase::After,
    };
    let member = PartialFlowPort::Heap {
        root: Box::new(result(wrap.id)),
        selectors: vec![HeapSelector::Property("secret".into())].into_boxed_slice(),
        tail: AccessPathTail::Exact,
    };
    for certified_path in [true, false] {
        let mut graph = FakeGraph::new(&fixture);
        graph.frontier_procedure = Some(root.durable_key());
        graph.closed_candidates = Some(vec![pop.id]);
        graph.endpoint_projections = true;
        graph.closed_transfers.insert(
            (root.durable_key(), pop.id),
            closed_call_transfer(
                root.semantics().certified_call(pop.id),
                CallContinuationKind::Normal,
            )
            .unwrap(),
        );
        graph.stored(
            root,
            &[
                before.clone(),
                after.clone(),
                result(pop.id),
                argument(wrap.id, 0),
                member.clone(),
            ],
            if certified_path { &[(2, 3)] } else { &[] },
        );
        graph.interior(
            root,
            seed_of_source(&plan, root),
            FakeTarget::Port(if certified_path {
                before.clone()
            } else {
                argument(wrap.id, 0)
            }),
        );
        if certified_path {
            graph.interior(
                root,
                InteriorSeed::Port(result(pop.id)),
                FakeTarget::Port(argument(wrap.id, 0)),
            );
        }
        graph.interior(
            root,
            InteriorSeed::Port(member.clone()),
            sink_in(&plan, root),
        );
        graph.models.insert(
            (root.durable_key(), wrap.id),
            CallModel {
                absent_returned_variants: Box::default(),
                endpoint_projections: true,
                summary: None,
                summary_target: None,
                transfers: vec![ModelTransfer {
                    actual: argument(wrap.id, 0),
                    output: member.clone(),
                    function: TaintEdgeFunction::identity(plan.universe()),
                    proven: true,
                    unresolved_output_storage: false,
                    preserves_member_contents: false,
                }],
                writeback: Box::default(),
                receiver_reads: Box::default(),
                proven: true,
                completeness: Completeness::Complete,
                retains_dispatch: false,
                authored: None,
            },
        );
        let baseline = compose(&plan, &graph, BUDGET);
        assert_eq!(
            baseline.report.findings().len(),
            1,
            "baseline certified_path={certified_path}: {:#?}",
            baseline
        );
        assert_single_alpha_finding(&plan, &baseline.report);
        // A consulted decision can be irrelevant to the winning path. Check
        // the recorded path itself, rather than using consultation as proof.
        let cancellation = CancellationToken::default();
        let mut semantic_budget = SemanticBudget::default();
        let paths = search::search_pairs(
            taint_query(&plan),
            &graph,
            BUDGET,
            &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
        )
        .expect("controlled provenance search");
        let uses_pop = paths
            .pairs
            .iter()
            .flat_map(|pair| &pair.paths)
            .any(|(hops, _)| {
                hops.iter().any(|hop| {
                    matches!(hop, Hop::ClosedCall { call, .. }
                if *call == (root.durable_key(), pop.id))
                })
            });
        assert_eq!(
            uses_pop, certified_path,
            "only the intended path consumes the pop transfer: {paths:#?}"
        );
        if certified_path {
            graph.track_frontier_reservations = true;
            let cancellation = CancellationToken::default();
            let mut semantic_budget = SemanticBudget::default();
            let owner = search::search_pairs(
                taint_query(&plan),
                &graph,
                BUDGET,
                &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
            )
            .expect("tracked owner search");
            assert!(
                graph
                    .frontier_leases
                    .load(std::sync::atomic::Ordering::SeqCst)
                    > 0,
                "the published search owns funded frontier data"
            );
            let clone = owner.clone();
            drop(owner);
            assert!(
                graph
                    .frontier_leases
                    .load(std::sync::atomic::Ordering::SeqCst)
                    > 0,
                "cloned outcome retains the admitted owners"
            );
            drop(clone);
            assert_eq!(
                graph
                    .frontier_leases
                    .load(std::sync::atomic::Ordering::SeqCst),
                0,
                "the final outcome drop refunds all frontier owners"
            );
            graph.track_frontier_reservations = false;
        }
        // Refuse only witness-time projection reservations, after the
        // independently completed lenient search has found its pair.
        graph.barriers = true;
        graph.refuse_frontier_after_filter = true;
        graph.filtering.set(false);
        let reservation_refusal = compose(&plan, &graph, BUDGET);
        assert_eq!(
            reservation_refusal.report.findings().len(),
            1,
            "reservation_refusal certified_path={certified_path}: {:#?}",
            reservation_refusal
        );
        assert_single_alpha_finding(&plan, &reservation_refusal.report);
        if certified_path {
            assert_eq!(
                graph.frontier_refusals.get(),
                1,
                "only the witness reservation is refused"
            );
            assert!(
                reservation_refusal
                    .incompleteness
                    .iter()
                    .chain(&reservation_refusal.finding_incompleteness)
                    .any(|reason| matches!(reason, Incompleteness::Budget(BudgetLane::Semantic))),
                "witness-only refusal must report the typed semantic budget: {reservation_refusal:#?}"
            );
            assert!(
                reservation_refusal
                    .barrier_pairs
                    .iter()
                    .all(|pair| pair.strict.is_none()),
                "a refused witness cannot prove a strict survivor"
            );
        } else {
            assert_eq!(
                graph.frontier_refusals.get(),
                0,
                "unrelated provenance needs no mixed witness reservation"
            );
            graph.refuse_frontier_after_filter = false;
            graph.filtering.set(false);
            let unrefused = compose(&plan, &graph, BUDGET);
            assert_eq!(
                reservation_refusal.report, unrefused.report,
                "an unrelated certificate leaves the original report unchanged"
            );
            assert_eq!(reservation_refusal.incompleteness, unrefused.incompleteness);
            assert_eq!(
                reservation_refusal.finding_incompleteness,
                unrefused.finding_incompleteness
            );
        }
        if certified_path {
            // Persistent refusal after witness refinement must not deny a
            // second, avoidable owner allocation at search publication.
            graph.filtering.set(false);
            graph.frontier_refusals.set(0);
            graph.persistent_frontier_refusal = true;
            graph.track_frontier_reservations = true;
            let persistent = compose(&plan, &graph, BUDGET);
            assert_single_alpha_finding(&plan, &persistent.report);
            assert!(
                persistent
                    .incompleteness
                    .iter()
                    .chain(&persistent.finding_incompleteness)
                    .any(|reason| matches!(reason, Incompleteness::Budget(BudgetLane::Semantic))),
                "persistent witness-time refusal must remain a typed budget gap: {persistent:#?}"
            );
            assert!(
                persistent
                    .barrier_pairs
                    .iter()
                    .all(|pair| pair.strict.is_none())
            );
            assert!(
                persistent.report.findings()[0]
                    .origins()
                    .witness_unavailable()
            );
            assert!(graph.frontier_refusals.get() > 0);
            assert!(
                graph.frontier_reservations_made.get() > 0,
                "the query must have held real frontier reservations"
            );
            assert_eq!(
                graph
                    .frontier_leases
                    .load(std::sync::atomic::Ordering::SeqCst),
                0,
                "every query-local frontier owner must refund on drop"
            );
            graph.track_frontier_reservations = false;
            graph.persistent_frontier_refusal = false;
        }
        graph.filtering.set(false);
        graph.refuse_frontier_after_filter = false;
        graph.barriers = false;
        graph.witness_run_failures.insert(
            root.durable_key(),
            Completeness::content("distinct model witness unavailable"),
        );
        let failure = compose(&plan, &graph, BUDGET);
        assert_eq!(
            failure.report.findings().len(),
            1,
            "failure certified_path={certified_path}: {:#?}",
            failure
        );
        assert_single_alpha_finding(&plan, &failure.report);
        if certified_path {
            assert!(failure.finding_incompleteness.iter().chain(&failure.incompleteness).any(|reason| matches!(reason,
                Incompleteness::Interior { reason, .. } if reason.contains("distinct model witness unavailable"))),
                "a distinct ordinary model cannot erase certified provenance: {failure:#?}");
        } else {
            graph.closed_candidates = Some(Vec::new());
            let no_certificate = compose(&plan, &graph, BUDGET);
            assert_eq!(
                failure.report, no_certificate.report,
                "an unrelated candidate cannot alter the old witness result"
            );
            assert_eq!(
                failure.finding_incompleteness,
                no_certificate.finding_incompleteness
            );
            assert_eq!(failure.incompleteness, no_certificate.incompleteness);
        }
    }
}

#[test]
fn scalar_certified_witness_needs_no_mixed_path_reservation() {
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::CallSlotPhase;
    use brokk_bifrost_analysis::analyzer::semantic::{
        CallContinuationKind, ClosedCallTransferForm, closed_call_transfer,
    };
    let fixture = certified_member_barrier_fixture();
    let plan = fixture.plan(&["run"], &["run"], None);
    let root = &fixture.procedures["run"];
    let pop = root
        .semantics()
        .call_sites()
        .iter()
        .find(|call| {
            matches!(root.semantics().certified_call(call.id), Some(cert)
            if matches!(cert.form(), ClosedCallTransferForm::RemoveSlot { .. }))
        })
        .expect("the Python pop has a real exact certificate");
    let before = PartialFlowPort::CallReceiverSlot {
        call: pop.id,
        slot: 0,
        phase: CallSlotPhase::Before,
    };
    let after = PartialFlowPort::CallReceiverSlot {
        call: pop.id,
        slot: 0,
        phase: CallSlotPhase::After,
    };
    let mut graph = FakeGraph::new(&fixture);
    graph.frontier_procedure = Some(root.durable_key());
    graph.closed_candidates = Some(vec![pop.id]);
    graph.closed_transfers.insert(
        (root.durable_key(), pop.id),
        closed_call_transfer(
            root.semantics().certified_call(pop.id),
            CallContinuationKind::Normal,
        )
        .unwrap(),
    );
    graph.stored(root, &[before.clone(), after, result(pop.id)], &[]);
    graph.interior(root, seed_of_source(&plan, root), FakeTarget::Port(before));
    graph.interior(
        root,
        InteriorSeed::Port(result(pop.id)),
        sink_in(&plan, root),
    );
    graph.barriers = true;
    let baseline = compose(&plan, &graph, BUDGET);
    assert_single_alpha_finding(&plan, &baseline.report);
    assert!(baseline.incompleteness.is_empty(), "{baseline:#?}");
    assert!(
        baseline
            .barrier_pairs
            .iter()
            .any(|pair| pair.strict.is_some())
    );
    graph.filtering.set(false);
    graph.refuse_frontier_after_filter = true;
    graph.persistent_frontier_refusal = true;
    let denied = compose(&plan, &graph, BUDGET);
    assert_eq!(
        graph.frontier_refusals.get(),
        0,
        "a scalar-only certified witness needs no mixed-path reservation"
    );
    assert_eq!(denied.report, baseline.report);
    assert_eq!(denied.incompleteness, baseline.incompleteness);
    assert_eq!(
        denied.finding_incompleteness,
        baseline.finding_incompleteness
    );
    assert!(baseline.barrier_notes.is_empty() && denied.barrier_notes.is_empty());
}

#[test]
fn empty_frontier_reuses_scalar_and_member_products_without_candidate_reservations() {
    let fixture = fixture();
    let plan = fixture.plan(&["caller"], &["caller"], None);
    let caller = &fixture.procedures["caller"];
    let call = fixture.helper_call().id;
    let member = PartialFlowPort::Heap {
        root: Box::new(result(call)),
        selectors: vec![HeapSelector::AnyIndex].into_boxed_slice(),
        tail: AccessPathTail::Exact,
    };
    let mut graph = FakeGraph::new(&fixture);
    graph.frontier_procedure = Some(caller.durable_key());
    graph.closed_candidates = Some(Vec::new());
    graph.selected_empty_inventory = Some(caller.exact_identity());
    graph.selected_empty_head = Some(caller.exact_identity());
    graph.endpoint_projections = true;
    graph.track_frontier_reservations = true;
    graph.stored(
        caller,
        &[argument(call, 0), result(call), member.clone()],
        &[],
    );
    graph.interior(
        caller,
        seed_of_source(&plan, caller),
        FakeTarget::Port(argument(call, 0)),
    );
    graph.interior(
        caller,
        InteriorSeed::Port(member.clone()),
        sink_in(&plan, caller),
    );
    let replay_seed = crate::composition::projected_return_seed(caller, &member)
        .expect("the returned member can be replayed");
    graph.interior(caller, replay_seed, sink_in(&plan, caller));
    graph.models.insert(
        (caller.durable_key(), call),
        CallModel {
            absent_returned_variants: Box::default(),
            endpoint_projections: true,
            summary: None,
            summary_target: None,
            transfers: vec![ModelTransfer {
                actual: argument(call, 0),
                output: member,
                function: TaintEdgeFunction::identity(plan.universe()),
                proven: true,
                unresolved_output_storage: false,
                preserves_member_contents: false,
            }],
            writeback: Box::default(),
            receiver_reads: Box::default(),
            proven: true,
            completeness: Completeness::Complete,
            retains_dispatch: false,
            authored: None,
        },
    );
    let cancellation = CancellationToken::default();
    let mut semantic_budget = SemanticBudget::default();
    let mut heap =
        brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::bounded(usize::MAX);
    let retained = search::search_pairs_retaining(
        taint_query(&plan),
        &graph,
        BUDGET,
        &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
        &mut heap,
    )
    .expect("empty-frontier search");
    assert_eq!(retained.outcome.pairs.len(), 1, "{:#?}", retained.outcome);
    assert!(
        retained.outcome.incomplete.is_empty(),
        "{:?}",
        retained.outcome.incomplete
    );
    assert!(
        retained.outcome.call_ordinary.is_none(),
        "empty inventories allocate no candidate owner"
    );
    assert!(retained.outcome.decision_receipts.is_none());
    assert_eq!(
        graph
            .inventory_reads
            .borrow()
            .iter()
            .filter(|key| **key == caller.durable_key())
            .count(),
        1,
        "a loaded procedure does not repeat its authoritative empty inventory"
    );
    assert_eq!(
        graph.frontier_reservations_made.get(),
        0,
        "empty candidate and shared products need no frontier reservations"
    );
    assert_eq!(graph.frontier_projection_reads.get(), 0);
    assert_eq!(
        graph.selected_empty_pair_reads.get(),
        1,
        "the exact selected head and projections are acquired once"
    );
    let scalar = retained.inputs.procedures[&caller.durable_key()]
        .as_ref()
        .expect("scalar product");
    let member = retained.inputs.member_procedures[&caller.durable_key()]
        .as_ref()
        .expect("member product");
    assert!(
        Arc::ptr_eq(scalar, member),
        "the two lanes share one admitted procedure product"
    );
    let scalar = retained.inputs.interiors[&caller.durable_key()]
        .as_ref()
        .expect("scalar interior");
    let member = retained.inputs.member_interiors[&caller.durable_key()]
        .as_ref()
        .expect("member interior");
    assert!(
        Arc::ptr_eq(scalar, member),
        "the two lanes share one interior index"
    );
    assert_eq!(
        graph
            .interior_reads
            .borrow()
            .iter()
            .filter(|(key, witnesses)| *key == caller.durable_key() && !witnesses)
            .count(),
        1,
        "no-certificate lane transition must not rebuild the interior"
    );
}

#[test]
fn frontier_empty_unavailable_and_refused_remain_distinct() {
    let fixture = fixture();
    let plan = fixture.plan(&["caller"], &["caller"], None);
    let caller = &fixture.procedures["caller"];
    for (inventory, refused) in [(Some(Vec::new()), false), (None, false), (None, true)] {
        let mut graph = FakeGraph::new(&fixture);
        graph.frontier_procedure = Some(caller.durable_key());
        graph.closed_candidates = inventory.clone();
        graph.refuse_inventory = refused;
        graph.track_frontier_reservations = true;
        graph.stored(caller, &[], &[]);
        graph.interior(
            caller,
            seed_of_source(&plan, caller),
            sink_in(&plan, caller),
        );
        let outcome = compose(&plan, &graph, BUDGET);
        if inventory.is_some() {
            assert_single_alpha_finding(&plan, &outcome.report);
            assert!(outcome.incompleteness.is_empty(), "{outcome:#?}");
            assert_eq!(graph.frontier_reservations_made.get(), 0);
        } else if refused {
            assert!(outcome.report.findings().is_empty());
            assert!(
                outcome
                    .incompleteness
                    .contains(&Incompleteness::Budget(BudgetLane::Semantic)),
                "{outcome:#?}"
            );
        } else {
            assert!(outcome.report.findings().is_empty());
            assert!(
                outcome.incompleteness.iter().any(|reason| matches!(
                    reason,
                    Incompleteness::ExecutionRoots {
                        cause: IncompleteCause::Operational(OperationalCause::Provider),
                        ..
                    }
                )),
                "{outcome:#?}"
            );
        }
    }
}

#[test]
fn empty_frontier_pre_entry_reverse_caller_preserves_source_and_sink() {
    let fixture = fixture();
    let plan = fixture.plan(&["caller"], &["helper"], None);
    let caller = &fixture.procedures["caller"];
    let helper = &fixture.procedures["helper"];
    let call = fixture.helper_call().id;
    let mut graph = FakeGraph::new(&fixture);
    graph.frontier_candidates = Some(HashMap::default());
    graph.track_frontier_reservations = true;
    graph.stored(helper, &[parameter(0)], &[]);
    graph.stored(caller, &[argument(call, 0)], &[]);
    graph.interior(
        helper,
        InteriorSeed::Port(parameter(0)),
        sink_in(&plan, helper),
    );
    graph.interior(
        caller,
        seed_of_source(&plan, caller),
        FakeTarget::Port(argument(call, 0)),
    );
    graph.callers.insert(
        helper.durable_key(),
        Callers {
            calls: vec![(caller.durable_key(), call)],
            completeness: Completeness::Complete,
        },
    );
    graph.route(
        caller,
        call,
        vec![plain_candidate(helper, call)],
        Completeness::Complete,
    );
    let outcome = compose(&plan, &graph, BUDGET);
    assert_single_alpha_finding(&plan, &outcome.report);
    assert!(outcome.incompleteness.is_empty(), "{outcome:#?}");
    assert!(
        graph
            .inventory_before_entry
            .borrow()
            .contains(&caller.durable_key()),
        "the reverse caller is inventoried before its body enters"
    );
    assert_eq!(
        graph
            .entered
            .borrow()
            .iter()
            .filter(|key| **key == caller.durable_key())
            .count(),
        1
    );
    assert_eq!(
        graph.frontier_reservations_made.get(),
        0,
        "an empty pre-entry inventory must not allocate a candidate table"
    );
}

#[test]
fn execution_only_search_does_not_open_value_frontier() {
    let fixture = fixture();
    let root = fixture.procedures["caller"].durable_key();
    let mut graph = ToyGraph {
        frontier_enabled: true,
        ..ToyGraph::default()
    };
    graph.declare(
        ExecutionTarget::Procedure(Box::new(root.clone())),
        ExecutionEndpointStatus::Complete,
    );
    let outcome = toy_execution(root, &graph);
    assert_eq!(outcome.reaches.len(), 1, "{outcome:#?}");
    assert!(outcome.incomplete.is_empty(), "{:?}", outcome.incomplete);
    assert_eq!(graph.frontier_inventory_reads.get(), 0);
    assert_eq!(graph.frontier_reservations.get(), 0);
}

#[test]
fn certified_frontier_keeps_scalar_and_member_products_separate() {
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::CallSlotPhase;
    use brokk_bifrost_analysis::analyzer::semantic::{
        CallContinuationKind, ClosedCallTransferForm, closed_call_transfer,
    };
    let fixture = certified_member_barrier_fixture();
    let plan = fixture.plan(&["run"], &["run"], None);
    let root = &fixture.procedures["run"];
    let pop = root
        .semantics()
        .call_sites()
        .iter()
        .find(|call| {
            root.semantics()
                .certified_call(call.id)
                .is_some_and(|cert| {
                    matches!(cert.form(), ClosedCallTransferForm::RemoveSlot { .. })
                })
        })
        .expect("real pop certificate");
    let receiver = PartialFlowPort::CallReceiver { call: pop.id };
    let member = PartialFlowPort::Heap {
        root: Box::new(result(pop.id)),
        selectors: vec![HeapSelector::Property("secret".into())].into_boxed_slice(),
        tail: AccessPathTail::Exact,
    };
    let mut graph = FakeGraph::new(&fixture);
    graph.frontier_procedure = Some(root.durable_key());
    graph.closed_candidates = Some(vec![pop.id]);
    graph.endpoint_projections = true;
    graph.track_frontier_reservations = true;
    graph.closed_transfers.insert(
        (root.durable_key(), pop.id),
        closed_call_transfer(
            root.semantics().certified_call(pop.id),
            CallContinuationKind::Normal,
        )
        .unwrap(),
    );
    graph.stored(
        root,
        &[
            receiver.clone(),
            result(pop.id),
            member.clone(),
            PartialFlowPort::CallReceiverSlot {
                call: pop.id,
                slot: 0,
                phase: CallSlotPhase::Before,
            },
            PartialFlowPort::CallReceiverSlot {
                call: pop.id,
                slot: 0,
                phase: CallSlotPhase::After,
            },
        ],
        &[],
    );
    graph.interior(
        root,
        seed_of_source(&plan, root),
        FakeTarget::Port(receiver.clone()),
    );
    graph.interior(
        root,
        InteriorSeed::Port(member.clone()),
        sink_in(&plan, root),
    );
    graph.models.insert(
        (root.durable_key(), pop.id),
        CallModel {
            absent_returned_variants: Box::default(),
            endpoint_projections: true,
            summary: None,
            summary_target: None,
            transfers: vec![ModelTransfer {
                actual: receiver,
                output: member,
                function: TaintEdgeFunction::identity(plan.universe()),
                proven: true,
                unresolved_output_storage: false,
                preserves_member_contents: false,
            }],
            writeback: Box::default(),
            receiver_reads: Box::default(),
            proven: true,
            completeness: Completeness::Complete,
            retains_dispatch: false,
            authored: None,
        },
    );
    let cancellation = CancellationToken::default();
    let mut semantic_budget = SemanticBudget::default();
    let mut heap =
        brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::bounded(usize::MAX);
    let retained = search::search_pairs_retaining(
        taint_query(&plan),
        &graph,
        BUDGET,
        &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
        &mut heap,
    )
    .expect("certified mixed-lane search");
    assert_eq!(retained.outcome.pairs.len(), 1, "{:#?}", retained.outcome);
    let scalar = retained.inputs.procedures[&root.durable_key()]
        .as_ref()
        .expect("scalar product");
    let member = retained.inputs.member_procedures[&root.durable_key()]
        .as_ref()
        .expect("member product");
    assert!(
        !Arc::ptr_eq(scalar, member),
        "a reached certificate forbids sharing ordinary member and exact scalar products"
    );
    assert!(graph.frontier_projection_reads.get() > 0);
    assert_eq!(
        graph
            .inventory_reads
            .borrow()
            .iter()
            .filter(|key| **key == root.durable_key())
            .count(),
        1
    );
    assert!(graph.frontier_reservations_made.get() > 0);
}

#[test]
fn selected_empty_inventory_requires_the_exact_paired_body() {
    let fixture = fixture();
    let plan = fixture.plan(&["caller"], &["caller"], None);
    let caller = &fixture.procedures["caller"];
    let alternate = caller
        .artifact()
        .candidate_alternate_handle(caller.id())
        .expect("a candidate alternate interpretation can be named");
    assert_eq!(caller.durable_key().0, alternate.durable_key().0);
    assert_eq!(caller.id(), alternate.id());
    assert_ne!(caller.exact_identity(), alternate.exact_identity());
    for (head, matches) in [
        (Some(caller.exact_identity()), true),
        (Some(alternate.exact_identity()), false),
        (None, false),
    ] {
        let mut graph = FakeGraph::new(&fixture);
        graph.frontier_procedure = Some(caller.durable_key());
        graph.closed_candidates = Some(Vec::new());
        graph.selected_empty_inventory = Some(caller.exact_identity());
        graph.selected_empty_head = head;
        graph.track_frontier_reservations = true;
        graph.stored(caller, &[], &[]);
        graph.interior(
            caller,
            seed_of_source(&plan, caller),
            sink_in(&plan, caller),
        );
        let outcome = compose(&plan, &graph, BUDGET);
        assert_eq!(graph.selected_empty_pair_reads.get(), 1);
        assert_eq!(graph.frontier_reservations_made.get(), 0);
        if matches {
            assert_single_alpha_finding(&plan, &outcome.report);
            assert!(outcome.incompleteness.is_empty(), "{outcome:#?}");
            assert!(
                !graph.partial_reads.borrow().is_empty(),
                "matching products were acquired"
            );
        } else {
            assert!(outcome.report.findings().is_empty(), "{outcome:#?}");
            assert!(outcome.incompleteness.iter().any(|reason| matches!(reason,
                Incompleteness::ExecutionRoots { reason, cause: IncompleteCause::Operational(OperationalCause::Provider) }
                    if reason.contains("could not be paired"))), "{outcome:#?}");
            assert!(
                graph.partial_reads.borrow().is_empty(),
                "mismatched or missing identity never adopts an unrelated body"
            );
        }
    }
}

#[test]
fn exclusive_variant_discharge_requires_the_exact_returned_head() {
    let fixture = fixture();
    let plan = fixture.plan(&["caller"], &["caller"], None);
    let call = fixture.helper_call().id;
    let port = |root, names: &[&str], tail| PartialFlowPort::Heap {
        root: Box::new(root),
        selectors: names
            .iter()
            .map(|name| HeapSelector::Property((*name).into()))
            .collect(),
        tail,
    };
    let absent = port(result(call), &["ok", "0"], AccessPathTail::Exact);
    let mut model = CallModel {
        absent_returned_variants: vec![absent].into_boxed_slice(),
        transfers: Vec::new(),
        endpoint_projections: true,
        summary: None,
        summary_target: None,
        retains_dispatch: false,
        writeback: Box::default(),
        receiver_reads: Box::default(),
        proven: true,
        completeness: Completeness::Complete,
        authored: None,
    };
    for tail in [AccessPathTail::Exact, AccessPathTail::Summary] {
        for names in [&["ok"][..], &["ok", "0", "field"][..]] {
            assert_eq!(
                model.returned_member_refusal(&port(result(call), names, tail), true),
                None
            );
        }
    }
    for demand in [
        port(result(call), &[], AccessPathTail::Summary),
        port(result(call), &["err", "1"], AccessPathTail::Exact),
        port(result(call), &["foreign"], AccessPathTail::Exact),
    ] {
        assert_eq!(
            model.returned_member_refusal(&demand, true),
            Some(ModelOutputRefusal::ReturnedMemberNotDescribed)
        );
    }
    assert_eq!(model.returned_member_refusal(&result(call), true), None);
    assert_eq!(
        model.returned_member_refusal(&port(result(call), &["ok"], AccessPathTail::Exact), false),
        Some(ModelOutputRefusal::ReturnedMemberNotDescribed)
    );
    model.transfers.push(ModelTransfer {
        actual: argument(call, 0),
        output: result(call),
        function: TaintEdgeFunction::identity(plan.universe()),
        proven: true,
        unresolved_output_storage: false,
        preserves_member_contents: false,
    });
    assert_eq!(
        model.returned_member_refusal(&port(result(call), &["ok"], AccessPathTail::Exact), true),
        Some(ModelOutputRefusal::MissingMemberPreservation)
    );
}

#[test]
fn crossed_sink_absence_witness_preserves_quality_on_same_graph() {
    use brokk_bifrost_analysis::analyzer::semantic::{
        AbstractLocation, AccessPath, AccessPathRoot, AccessSelector, IndexSelector, OracleLimits,
    };
    let fixture = fixture();
    let base = fixture.plan(&["caller"], &["caller"], None);
    let caller = &fixture.procedures["caller"];
    let call = fixture.helper_call();
    let point = caller.point_handle(call.point).unwrap();
    let value = caller.value_handle(call.result.unwrap()).unwrap();
    let root = AccessPathRoot::Value(value);
    let location = AbstractLocation::new(
        AbstractObject::new(root.clone(), ObjectCardinality::Unknown).unwrap(),
        AccessPath::bounded(
            root,
            vec![AccessSelector::Index(IndexSelector::Constant(0))],
            AccessPathTail::Exact,
            OracleLimits::default(),
        )
        .unwrap(),
    )
    .unwrap();
    let sink = ValueFlowSinkSpec::new(
        ValueFlowEventKey::at_point(&point, 0, ValueFlowEventKind::Sink).unwrap(),
        point,
        ValueFlowObservationPhase::AfterEffects,
        ValueFlowCarrier::Location(Box::new(location)),
        ProofStatus::Proven,
        EvidenceCompleteness::Complete,
    );
    let value_flow = ValueFlowPlan::try_new(
        caller.clone(),
        fixture.inputs.clone(),
        Vec::new(),
        base.value_flow()
            .sources()
            .map(|(_, spec)| spec.clone())
            .collect::<Vec<_>>(),
        vec![sink],
    )
    .unwrap();
    let plan = TaintAnalysisPlan::new(
        value_flow,
        base.universe().clone(),
        base.sources().to_vec(),
        base.sinks().to_vec(),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    let mut graph = FakeGraph::new(&fixture);
    graph.endpoint_projections = true;
    graph.model_content_cause = Some(IncompleteCause::Content);
    graph.filtering.set(true);
    graph
        .filtered_crossed
        .insert(caller.durable_key(), vec![call.id].into_boxed_slice());
    graph.stored(caller, &[], &[]);
    graph.interior(
        caller,
        seed_of_source(&plan, caller),
        sink_in(&plan, caller),
    );
    graph.route(caller, call.id, vec![], Completeness::Complete);
    graph.models.insert(
        (caller.durable_key(), call.id),
        CallModel {
            absent_returned_variants: Box::default(),
            transfers: Vec::new(),
            endpoint_projections: true,
            summary: None,
            summary_target: None,
            retains_dispatch: false,
            writeback: Box::default(),
            receiver_reads: Box::default(),
            proven: true,
            completeness: Completeness::Complete,
            authored: None,
        },
    );
    let outcome = compose(&plan, &graph, BUDGET);
    assert_eq!(outcome.report.findings().len(), 1, "{outcome:#?}");
    assert!(!outcome.report.findings()[0].origins().evidence()[0].has_certain_path());
    assert!(outcome.incompleteness.iter().any(|note| matches!(note,
        Incompleteness::Model {call: owner,reason,..}
            if owner == &(caller.durable_key(), call.id)
            && reason.as_ref() == "a call model does not describe a returned member")));

    let model = graph
        .models
        .get_mut(&(caller.durable_key(), call.id))
        .unwrap();
    model.absent_returned_variants = vec![PartialFlowPort::Heap {
        root: Box::new(result(call.id)),
        selectors: vec![HeapSelector::ConstantIndex("0".into())].into_boxed_slice(),
        tail: AccessPathTail::Exact,
    }]
    .into_boxed_slice();
    let proven_absent = compose(&plan, &graph, BUDGET);
    assert_eq!(
        proven_absent.report.findings().len(),
        1,
        "{proven_absent:#?}"
    );
    assert!(proven_absent.report.findings()[0].origins().evidence()[0].has_certain_path());
    assert!(
        !proven_absent
            .incompleteness
            .iter()
            .any(|note| matches!(note,
        Incompleteness::Model {call: owner, reason,..}
            if owner == &(caller.durable_key(), call.id)
            && reason.as_ref() == "a call model does not describe a returned member")),
        "{proven_absent:#?}"
    );
}
