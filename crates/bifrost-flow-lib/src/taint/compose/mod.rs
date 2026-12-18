//! Taint composition over per-procedure partial flows.
//!
//! A backward search from each bound sink over a port graph whose nodes are
//! `(procedure durable key, port)` finds the sources that can reach it
//! (stage 1). Labels are then evaluated forward along each retained path
//! (stage 2), and pairs whose reached classes meet the sink's accepted classes
//! become findings (stage 3). Every answer from outside the plan comes from a
//! [`CompositionProvider`].

mod graph;
mod inputs;
mod labels;
mod provider;
mod report;
mod search;
#[cfg(test)]
mod tests;

/// Observe the actual accepted paths of one test query, before witness
/// rendering. This does not change selection or the returned report.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod test_path_observer {
    use super::Hop;
    use std::cell::RefCell;
    use std::rc::Rc;

    type Paths = Rc<RefCell<Vec<Vec<Hop>>>>;
    thread_local! {
        static OBSERVER: RefCell<Option<Paths>> = const { RefCell::new(None) };
    }

    pub fn observe<R>(f: impl FnOnce() -> R) -> (R, Vec<Vec<Hop>>) {
        struct Restore(Option<Paths>);
        impl Drop for Restore {
            fn drop(&mut self) {
                OBSERVER.with(|slot| *slot.borrow_mut() = self.0.take());
            }
        }
        let paths = Rc::new(RefCell::new(Vec::new()));
        let previous = OBSERVER.with(|slot| slot.borrow_mut().replace(Rc::clone(&paths)));
        let restore = Restore(previous);
        let result = f();
        drop(restore);
        let recorded = std::mem::take(&mut *paths.borrow_mut());
        (result, recorded)
    }

    pub(super) fn record(hops: &[Hop]) {
        OBSERVER.with(|slot| {
            if let Some(paths) = slot.borrow().as_ref() {
                paths.borrow_mut().push(hops.to_vec());
            }
        });
    }
}

use brokk_bifrost_analysis::analyzer::semantic::partial_flow::PartialFlowPort;
use std::fmt;

pub use graph::{
    ComposedSourceId, Endpoint, ExecutionTarget, ExternalTargetIdentity, Hop, HopQuality,
    ObjectAnchor, ObjectAnchorRole, ObjectAnchorSite, PortNode,
};
pub use inputs::{ComposedInputBacking, ComposedInputStatus, retained_port};
pub use labels::{ComposeLabels, LabelFunctionId, LabelFunctions};
pub use provider::{
    BlockedGap, BoundSanitizer, BoundSource, BoundTransform, CallHandoff, CallHandoffBinding,
    CallHandoffExit, CallHandoffInventory, CallModel, CallObjectContinuity, CallerLocation,
    Callers, ClosedCallCandidates, ClosedCallDecision, ClosedCallTransfer, Completeness,
    CompositionProvider, CompositionProviderInputSupport, Dispatch, DispatchCandidate,
    EndpointEvidence, ExecutionArm, ExecutionArmContext, ExecutionCallableInstance,
    ExecutionCertificate, ExecutionCertificateArena, ExecutionCertificateStep, ExecutionDispatch,
    ExecutionDispatchOutcome, ExecutionEndpointStatus, ExecutionEndpoints, ExecutionRootInventory,
    ExecutionSource, ExternalBodyUnavailableGap, FallbackPorts, FrontierInteriors,
    FrontierProjections, HeadReplayFailure, HeadReplayReceipt, IncompleteCause, InteriorFlow,
    InteriorFlows, InteriorObservation, InteriorSeed, InteriorTarget, InteriorWitnessStep,
    InvocationSite, Invocations, ModelTransfer, ObjectPredecessor, ObjectRelation, Openness,
    OperationalCause, ProcedureEndpointAnswer, ProcedureEndpoints, ProjectedPartialFlows,
    StaticLoadInventory, StoreChannelLink, StoreChannelLinks, StoreWriteObservation,
    ValueTypeBarrierCheck, ValueTypeBarrierFindingNotes, WritebackBinding,
    bound_return_member_matches, bound_return_selector_matches, closed_call_ports_covered,
    is_returned_member,
};
pub use report::ComposedStoreCrossing;
#[doc(hidden)]
pub use report::path_quality as composed_path_quality;
#[doc(hidden)]
pub use report::step as composed_witness_step;
pub use search::{
    Annotation, BudgetLane, CallerInput, DispatchAnswer, ExecutionDiscovery, ExecutionHopArena,
    ExecutionOutcome, ExecutionReach, ExecutionReachTarget, InPlaceTransform, Incompleteness,
    Inflow, InteriorIndex, InteriorInput, InteriorObservations, InteriorPartitionInput, Link,
    LocationInteriorInput, ObjectReach, ProcedureData, ProcedureEndpointInputs,
    ProcedureHandleInput, ProjectedProcedureInput, SearchDemand, SearchInputs, SearchOutcome,
    SearchStats, SourceSinkPair,
};
#[doc(hidden)]
pub use search::{FrontierGuard, grow_frontier_map_with};

/// Search and witness reconstruction use one immutable capability decision.
fn endpoint_projections_enabled(
    value_flow: Option<&crate::value_flow::ValueFlowPlan>,
    provider: &impl CompositionProvider,
) -> bool {
    value_flow.is_some_and(crate::value_flow::ValueFlowPlan::endpoint_projections_enabled)
        || provider.endpoint_projections_enabled()
}

/// Reachability labels for RQL's value-flow question.
#[derive(Debug, Clone, Copy)]
pub struct ValueFlowLabels;

impl ComposeLabels for ValueFlowLabels {
    type Fact = ();
    type Function = ();

    fn identity(&self) {}
    fn then(&self, _: &(), _: &()) {}
    fn apply(&self, _: &(), _: &()) {}
    fn intersects(&self, _: &(), _: &()) -> bool {
        true
    }
}

/// Search one registered value-flow plan without policy labels.
pub fn search_value_flow<Provider>(
    plan: &crate::value_flow::ValueFlowPlan,
    provider: &Provider,
    budget: CompositionBudget,
    request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
) -> Result<search::SearchOutcome<ValueFlowLabels>, ComposeError>
where
    Provider: CompositionProvider<Fact = (), Function = ()>,
{
    search_value_flow_with_demand(plan, provider, budget, request, SearchDemand::Exhaustive)
}

/// Search a value flow with an optional client pair-existence demand.
pub fn search_value_flow_with_demand<Provider>(
    plan: &crate::value_flow::ValueFlowPlan,
    provider: &Provider,
    budget: CompositionBudget,
    request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
    demand: SearchDemand,
) -> Result<search::SearchOutcome<ValueFlowLabels>, ComposeError>
where
    Provider: CompositionProvider<Fact = (), Function = ()>,
{
    search_value_pairs_with_demand(
        plan,
        ValueFlowLabels,
        plan.sinks().map(|(id, _)| (id, ())).collect(),
        plan.sources()
            .map(|(_, source)| BoundSource {
                selected_entry: source.selected_entry().cloned(),
                point: source.point().clone(),
                phase: source.phase(),
                carrier: source.carrier().clone(),
                classes: (),
                origin: crate::taint::SourceEventKey::new(source.key().clone()),
                evidence: EndpointEvidence::Known(search::evidence_quality(
                    source.proof(),
                    source.completeness(),
                )),
            })
            .collect(),
        Vec::new(),
        Vec::new(),
        provider,
        budget,
        request,
        demand,
    )
}

/// Search value pairs with one client's facts and path functions. Endpoint
/// ordering and the result shape are the shared search's existing contract.
#[allow(clippy::too_many_arguments)]
pub fn search_typed_value_pairs<L, Provider>(
    plan: &crate::value_flow::ValueFlowPlan,
    labels: L,
    sinks: Vec<(crate::value_flow::ValueFlowSinkId, L::Fact)>,
    sources: Vec<BoundSource<L::Fact>>,
    sanitizers: Vec<BoundSanitizer<L::Function>>,
    transforms: Vec<InPlaceTransform<L::Function>>,
    provider: &Provider,
    budget: CompositionBudget,
    request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
) -> Result<SearchOutcome<L>, ComposeError>
where
    Provider: CompositionProvider,
    L: ComposeLabels<Fact = Provider::Fact, Function = Provider::Function>,
{
    search_value_pairs_with_demand(
        plan,
        labels,
        sinks,
        sources,
        sanitizers,
        transforms,
        provider,
        budget,
        request,
        SearchDemand::Exhaustive,
    )
}

#[allow(clippy::too_many_arguments)]
fn search_value_pairs_with_demand<L, Provider>(
    plan: &crate::value_flow::ValueFlowPlan,
    labels: L,
    sinks: Vec<(crate::value_flow::ValueFlowSinkId, L::Fact)>,
    sources: Vec<BoundSource<L::Fact>>,
    sanitizers: Vec<BoundSanitizer<L::Function>>,
    transforms: Vec<InPlaceTransform<L::Function>>,
    provider: &Provider,
    budget: CompositionBudget,
    request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
    demand: SearchDemand,
) -> Result<SearchOutcome<L>, ComposeError>
where
    Provider: CompositionProvider,
    L: ComposeLabels<Fact = Provider::Fact, Function = Provider::Function>,
{
    search::search_pairs_with_demand(
        search::ComposeQuery {
            execution_roots: Vec::new(),
            object_roots: Vec::new(),
            certified_procedure_reaches: None,
            certificate_arena: None,
            execution_hop_arena: None,
            value_flow: Some(plan),
            labels,
            sinks,
            sources,
            sanitizers,
            transforms,
        },
        demand,
        provider,
        budget,
        request,
    )
}

/// The taint client's function for a model that removes named classes.
pub fn taint_model_kill(
    universe: &super::TaintUniverse,
    removed: &[Box<str>],
) -> super::TaintEdgeFunction {
    super::TaintEdgeFunction::kill(&labels::label_classes(universe, removed))
}

use crate::value_flow::{DurableCallSiteKey, DurableProcedureKey, ValueFlowSinkId};
use brokk_bifrost_analysis::analyzer::semantic::SemanticRequest;

/// Search declared execution facts through body-owned invocation edges.
pub fn search_execution<L, Provider>(
    roots: Vec<DurableProcedureKey>,
    labels: L,
    provider: &Provider,
    budget: CompositionBudget,
    request: &mut SemanticRequest<'_>,
) -> Result<ExecutionOutcome<L>, ComposeError>
where
    Provider: CompositionProvider,
    L: ComposeLabels<Fact = Provider::Fact, Function = Provider::Function>,
{
    let outcome = search::search_pairs(
        search::ComposeQuery {
            execution_roots: roots,
            object_roots: Vec::new(),
            certified_procedure_reaches: None,
            certificate_arena: None,
            execution_hop_arena: None,
            value_flow: None,
            labels,
            sinks: Vec::new(),
            sources: Vec::new(),
            sanitizers: Vec::new(),
            transforms: Vec::new(),
        },
        provider,
        budget,
        request,
    )?;
    Ok(ExecutionOutcome {
        hop_arena: outcome.hop_arena,
        arena: outcome.arena,
        sources: outcome.execution_sources,
        reaches: outcome.execution_reaches,
        procedure_reaches: outcome.execution_procedure_reaches,
        functions: outcome.functions,
        incomplete: outcome.incomplete,
        stats: outcome.stats,
    })
}

/// Search object terminals without inventing a value-flow carrier at an exit.
pub fn search_object_roots<L, Provider>(
    roots: Vec<ObjectAnchor>,
    labels: L,
    provider: &Provider,
    budget: CompositionBudget,
    request: &mut SemanticRequest<'_>,
) -> Result<SearchOutcome<L>, ComposeError>
where
    Provider: CompositionProvider,
    L: ComposeLabels<Fact = Provider::Fact, Function = Provider::Function>,
{
    search::search_pairs(
        search::ComposeQuery {
            execution_roots: Vec::new(),
            object_roots: roots,
            // Object items stay in their procedure and use typed handoffs;
            // they never traverse the capture or lexical-parent value path.
            certified_procedure_reaches: None,
            certificate_arena: None,
            execution_hop_arena: None,
            value_flow: None,
            labels,
            sinks: Vec::new(),
            sources: Vec::new(),
            sanitizers: Vec::new(),
            transforms: Vec::new(),
        },
        provider,
        budget,
        request,
    )
}

use super::{
    TaintAnalysisPlan, TaintClassSet, TaintEdgeFunction, TaintFindingError, TaintFindingReport,
};

/// Bounds on one composition. Exhausting a lane marks the batch incomplete
/// with the lane named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompositionBudget {
    /// Distinct procedures whose flows the search reads.
    pub max_procedures: usize,
    /// Hops the search expands.
    pub max_hops: usize,
    /// Incoming calls enumerated for one procedure.
    pub max_callers_per_procedure: usize,
}

/// Why a composition produced no report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComposeError {
    AcquisitionRefused(brokk_bifrost_analysis::analyzer::semantic::CandidateLocatorRefusal),
    /// The provider failed; its message is kept.
    Provider(Box<str>),
    SemanticProvider(brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError),
    /// The report could not be assembled.
    Report(TaintFindingError),
}

impl fmt::Display for ComposeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AcquisitionRefused(refusal) => write!(formatter, "{refusal}"),
            Self::Provider(message) => write!(formatter, "composition provider failed: {message}"),
            Self::SemanticProvider(error) => {
                write!(formatter, "composition provider failed: {error}")
            }
            Self::Report(error) => write!(formatter, "composed taint report failed: {error}"),
        }
    }
}

impl std::error::Error for ComposeError {}

/// Evidence for one concrete source/sink pair, before public finding grouping.
/// A note-free lenient witness is also its strict witness without another run.
#[derive(Debug, Clone)]
pub struct ValueTypeBarrierPairEvidence {
    pub lenient: TaintFindingReport,
    /// None means that the concrete source/sink pair did not survive strict.
    pub strict: Option<TaintFindingReport>,
}

/// A composed report and every reason the composition may have missed a
/// flow, in the order they were found. The report is incomplete exactly when
/// `incompleteness` is non-empty or a sanitizer was unresolved.
///
/// `abstained` lists the calls at which a require-model policy declined to
/// carry a demand, in the order they were found. An abstention is not a
/// reason of its own: the ICFG engine's abstention changes neither the
/// completion nor the diagnostics of a run, which come from the call's
/// dispatch.
#[derive(Debug, Clone)]
pub struct ComposeOutcome {
    pub effective_budget: CompositionBudget,
    /// Lenient composition evidence; public barrier selection uses `barrier_pairs`.
    pub report: TaintFindingReport,
    pub incompleteness: Vec<Incompleteness>,
    /// Causes retained on partial findings, separate from run completion.
    pub finding_incompleteness: Vec<Incompleteness>,
    pub abstained: Vec<DurableCallSiteKey>,
    pub stats: SearchStats,
    pub barrier_notes: Vec<ValueTypeBarrierFindingNotes>,
    pub barrier_pairs: Vec<ValueTypeBarrierPairEvidence>,
    pub store_crossings: Vec<ComposedStoreCrossing>,
}

/// Judge the evidence of every source with `Unknown` evidence that a reported
/// path starts at, once per source. The judgment
/// conjoins into the quality of each path from that source, and a source
/// whose evidence is not proven and complete leaves the run incomplete with
/// [`Incompleteness::SourceEvidence`], as the ICFG engine's plan does for a
/// bound source.
///
/// This is the one difference from the ICFG engine, which checks every
/// source of every region for completion: a source the search reached that
/// lies on no reported path keeps `Unknown` evidence, is not judged and
/// leaves the run's completion alone.
fn judge_reported_sources<Provider>(
    provider: &Provider,
    outcome: &mut search::SearchOutcome<labels::TaintLabels<'_>>,
    labeled: &mut [labels::LabeledPath],
    request: &mut SemanticRequest<'_>,
) -> Result<(), ComposeError>
where
    Provider: CompositionProvider<Fact = TaintClassSet, Function = TaintEdgeFunction>,
{
    let mut judged: Vec<(ComposedSourceId, HopQuality)> = Vec::new();
    for path in labeled.iter_mut() {
        let source = &outcome.sources[path.source.index()];
        if source.evidence != EndpointEvidence::Unknown {
            continue;
        }
        let quality = match judged.iter().find(|(id, _)| *id == path.source) {
            Some((_, quality)) => *quality,
            None => {
                let quality = provider
                    .source_evidence(source, request)
                    .map_err(search::provider_error)?;
                judged.push((path.source, quality));
                quality
            }
        };
        path.quality = path.quality.conjoin(quality);
    }
    for (id, quality) in judged {
        let source = &mut outcome.sources[id.index()];
        source.evidence = EndpointEvidence::Known(quality);
        if !quality.is_certain() {
            let reason = Incompleteness::SourceEvidence {
                point: source.point.clone(),
                cause: IncompleteCause::Operational(OperationalCause::Provider),
            };
            if !outcome.incomplete.contains(&reason) {
                outcome.incomplete.push(reason);
            }
        }
    }
    Ok(())
}

/// The composition question of a taint plan: its bound sinks with their
/// accepted classes, its sources with their selector evidence, and its
/// sanitizers and in-place transforms, in the plan's labels.
fn taint_query(plan: &TaintAnalysisPlan) -> search::ComposeQuery<'_, labels::TaintLabels<'_>> {
    let value_flow = plan.value_flow();
    let carrier = |id| {
        value_flow
            .carrier(id)
            .expect("a bound carrier is a carrier of its plan")
            .clone()
    };
    search::ComposeQuery {
        execution_roots: Vec::new(),
        object_roots: Vec::new(),
        certified_procedure_reaches: None,
        certificate_arena: None,
        execution_hop_arena: None,
        value_flow: Some(value_flow),
        labels: labels::TaintLabels::new(plan.universe()),
        sinks: plan
            .sinks()
            .iter()
            .map(|binding| (binding.sink(), binding.accepted().clone()))
            .collect(),
        sources: plan
            .sources()
            .iter()
            .map(|binding| {
                let spec = value_flow
                    .source(binding.source())
                    .expect("a source binding names a source of its plan");
                BoundSource {
                    selected_entry: spec.selected_entry().cloned(),
                    point: spec.point().clone(),
                    phase: spec.phase(),
                    carrier: spec.carrier().clone(),
                    classes: binding.classes().clone(),
                    origin: binding.origin().clone(),
                    evidence: EndpointEvidence::Known(search::evidence_quality(
                        spec.proof(),
                        spec.completeness(),
                    )),
                }
            })
            .collect(),
        sanitizers: plan
            .sanitizers()
            .iter()
            .map(|sanitizer| BoundSanitizer {
                point: sanitizer.point().clone(),
                input: carrier(sanitizer.carrier()),
                output: carrier(sanitizer.output()),
                function: TaintEdgeFunction::kill(sanitizer.removed()),
                proven: sanitizer.is_proven(),
                resolved: sanitizer.is_resolved(),
            })
            .collect(),
        transforms: plan
            .transforms()
            .iter()
            .map(|transform| search::InPlaceTransform {
                point: transform.point().clone(),
                carrier: carrier(transform.carrier()),
                function: transform.function().clone(),
            })
            .collect(),
    }
}

/// Compose the plan's sinks with the plan's sources and the sources the
/// provider matches on the frontier, over the provider's port graph: stage 1
/// finds the source-sink pairs and their paths, stage 2 evaluates labels
/// along each path, and stage 3 reports the pairs that reach an accepted
/// class.
pub fn compose_taint_batch(
    plan: &TaintAnalysisPlan,
    provider: &impl CompositionProvider<Fact = TaintClassSet, Function = TaintEdgeFunction>,
    budget: CompositionBudget,
    request: &mut SemanticRequest<'_>,
) -> Result<ComposeOutcome, ComposeError> {
    compose_taint_query(plan, taint_query(plan), provider, budget, request)
}

/// Compose only the bound sink events at one reported output site. The
/// selected events share the plan's source universe; frontier origins remain
/// unrestricted as the backward search enters other procedures.
pub fn compose_taint_batch_for_sinks(
    plan: &TaintAnalysisPlan,
    selected_sinks: &[ValueFlowSinkId],
    provider: &impl CompositionProvider<Fact = TaintClassSet, Function = TaintEdgeFunction>,
    budget: CompositionBudget,
    request: &mut SemanticRequest<'_>,
) -> Result<ComposeOutcome, ComposeError> {
    let mut query = taint_query(plan);
    query
        .sinks
        .retain(|(sink, _)| selected_sinks.contains(sink));
    assert!(
        selected_sinks
            .iter()
            .all(|sink| query.sinks.iter().any(|(bound, _)| bound == sink)),
        "selected sinks belong to the bound plan"
    );
    compose_taint_query(plan, query, provider, budget, request)
}

fn compose_taint_query<'a>(
    plan: &'a TaintAnalysisPlan,
    query: search::ComposeQuery<'a, labels::TaintLabels<'a>>,
    provider: &impl CompositionProvider<Fact = TaintClassSet, Function = TaintEdgeFunction>,
    budget: CompositionBudget,
    request: &mut SemanticRequest<'_>,
) -> Result<ComposeOutcome, ComposeError> {
    let (query, execution_incomplete, _) =
        prepare_taint_query(plan, query, provider, budget, request)?;
    let mut outcome = {
        let _timing = brokk_bifrost_analysis::profiling::scope("taint.compose.search");
        search::search_pairs(query, provider, budget, request)?
    };
    finish_taint_query(
        plan,
        &mut outcome,
        execution_incomplete,
        provider,
        budget,
        request,
    )
}

/// Retain actual search inputs for a candidate question. The root plan remains
/// owned by the caller; this backing contains no borrowed label algebra.
pub fn compose_taint_candidate_batch(
    plan: &TaintAnalysisPlan,
    provider: &impl CompositionProvider<Fact = TaintClassSet, Function = TaintEdgeFunction>,
    budget: CompositionBudget,
    request: &mut SemanticRequest<'_>,
    heap: &mut brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap,
) -> Result<(ComposeOutcome, ComposedInputBacking), ComposeError> {
    compose_taint_candidate_query(plan, taint_query(plan), provider, budget, request, heap)
}

pub fn compose_taint_candidate_batch_for_sinks(
    plan: &TaintAnalysisPlan,
    selected_sinks: &[ValueFlowSinkId],
    provider: &impl CompositionProvider<Fact = TaintClassSet, Function = TaintEdgeFunction>,
    budget: CompositionBudget,
    request: &mut SemanticRequest<'_>,
    heap: &mut brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap,
) -> Result<(ComposeOutcome, ComposedInputBacking), ComposeError> {
    let mut query = taint_query(plan);
    query
        .sinks
        .retain(|(sink, _)| selected_sinks.contains(sink));
    assert!(
        selected_sinks
            .iter()
            .all(|sink| query.sinks.iter().any(|(bound, _)| bound == sink)),
        "selected sinks belong to the bound plan"
    );
    compose_taint_candidate_query(plan, query, provider, budget, request, heap)
}

fn compose_taint_candidate_query<'a>(
    plan: &'a TaintAnalysisPlan,
    query: search::ComposeQuery<'a, labels::TaintLabels<'a>>,
    provider: &impl CompositionProvider<Fact = TaintClassSet, Function = TaintEdgeFunction>,
    budget: CompositionBudget,
    request: &mut SemanticRequest<'_>,
    heap: &mut brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap,
) -> Result<(ComposeOutcome, ComposedInputBacking), ComposeError> {
    let (query, execution_incomplete, status) =
        prepare_taint_query(plan, query, provider, budget, request)?;
    let status = if status == ComposedInputStatus::Available
        && provider.candidate_input_support() != CompositionProviderInputSupport::PolicyInputs
    {
        ComposedInputStatus::ProviderInputsUnavailable
    } else if status == ComposedInputStatus::Available && provider.has_value_type_barriers() {
        ComposedInputStatus::BarrierReplayInputsUnavailable
    } else {
        status
    };
    if status != ComposedInputStatus::Available {
        let mut outcome = {
            let _timing = brokk_bifrost_analysis::profiling::scope("taint.compose.search");
            search::search_pairs(query, provider, budget, request)?
        };
        let report = finish_taint_query(
            plan,
            &mut outcome,
            execution_incomplete,
            provider,
            budget,
            request,
        )?;
        return Ok((report, ComposedInputBacking::unavailable(status)));
    }
    let search::RetainedSearch {
        mut outcome,
        mut inputs,
    } = {
        let _timing = brokk_bifrost_analysis::profiling::scope("taint.compose.search");
        search::search_pairs_retaining(query, provider, budget, request, heap)?
    };
    let original_source_evidence = inputs::capture_source_evidence(&outcome.sources, heap);
    let report = match finish_taint_query(
        plan,
        &mut outcome,
        execution_incomplete,
        provider,
        budget,
        request,
    ) {
        Ok(report) => report,
        Err(error) => {
            heap.refuse();
            return Err(error);
        }
    };
    inputs.sources = outcome.sources;
    inputs.dispatched_models = outcome.call_models;
    inputs.sanitizers_resolved = outcome.sanitizers_resolved;
    let backing = ComposedInputBacking::new(
        inputs,
        outcome.functions.into_functions(),
        original_source_evidence,
        heap,
    );
    Ok((report, backing))
}

fn prepare_taint_query<'a>(
    plan: &'a TaintAnalysisPlan,
    mut query: search::ComposeQuery<'a, labels::TaintLabels<'a>>,
    provider: &impl CompositionProvider<Fact = TaintClassSet, Function = TaintEdgeFunction>,
    budget: CompositionBudget,
    request: &mut SemanticRequest<'_>,
) -> Result<
    (
        search::ComposeQuery<'a, labels::TaintLabels<'a>>,
        Vec<Incompleteness>,
        ComposedInputStatus,
    ),
    ComposeError,
> {
    provider.reset_value_type_witnesses();
    let nested_sink = query.sinks.iter().any(|(sink, _)| {
        plan.value_flow()
            .sink(*sink)
            .expect("a bound sink names a sink of its plan")
            .point()
            .procedure()
            .semantics()
            .lexical_parent()
            .is_some()
    });
    let discovery = if !nested_sink {
        ExecutionDiscovery::default()
    } else {
        provider.execution_discovery(budget, request, |request| {
            let inventory = provider
                .admitted_execution_roots(budget.max_hops, request)
                .map_err(search::provider_error)?;
            let execution = search_execution(
                inventory.roots,
                labels::TaintLabels::new(plan.universe()),
                provider,
                budget,
                request,
            )?;
            let mut incomplete = execution.incomplete;
            if let Completeness::Incomplete { reason, cause } = inventory.coverage {
                incomplete.push(Incompleteness::ExecutionRoots { reason, cause });
            }
            if request.cancellation.is_cancelled()
                && !incomplete.contains(&Incompleteness::Cancelled)
            {
                incomplete.push(Incompleteness::Cancelled);
            }
            Ok(ExecutionDiscovery {
                hop_arena: execution.hop_arena,
                arena: execution.arena,
                procedure_reaches: execution.procedure_reaches,
                incomplete,
            })
        })?
    };
    query.certificate_arena = Some(discovery.arena);
    query.execution_hop_arena = Some(discovery.hop_arena);
    query.certified_procedure_reaches = Some(discovery.procedure_reaches);
    let status = if nested_sink {
        ComposedInputStatus::NestedExecutionInputsUnavailable
    } else {
        ComposedInputStatus::Available
    };
    Ok((query, discovery.incomplete, status))
}

// Replayed Open gaps require this provider to serve the procedure. A stop or
// typed refusal cannot retain an Open gap whose procedure was not served.
fn reacquire_replayed_gap<P: CompositionProvider>(
    gap: Incompleteness,
    provider: &P,
    request: &mut SemanticRequest<'_>,
) -> Result<Incompleteness, ComposeError> {
    let Incompleteness::Open {
        procedure,
        static_identity,
        ..
    } = &gap
    else {
        return Ok(gap);
    };
    let stopped = |request: &SemanticRequest<'_>| {
        if request.cancellation.is_cancelled() {
            Some(Incompleteness::Cancelled)
        } else if request.stop_observed() {
            Some(Incompleteness::Budget(BudgetLane::Semantic))
        } else {
            None
        }
    };
    if let Some(stop) = stopped(request) {
        return Ok(stop);
    }
    let result = provider.replay_static_loads(procedure, static_identity.as_ref(), request);
    if let Some(stop) = stopped(request) {
        return Ok(stop);
    }
    match result.map_err(|error| search::classified_provider_error(provider, error)) {
        Ok(None) => Ok(gap),
        Ok(Some(inventory)) => {
            let Incompleteness::Open {
                procedure,
                static_identity: _,
                residual,
                static_locations,
                residual_causes,
                relation_cause,
                cause,
                blocked,
                status,
                reason,
            } = gap
            else {
                unreachable!("only Open gaps are reacquired")
            };
            let mut locations = static_locations.into_vec();
            locations.extend(inventory.locations);
            locations.sort();
            locations.dedup();
            Ok(Incompleteness::Open {
                procedure,
                static_identity: inventory.selected,
                residual,
                static_locations: locations.into_boxed_slice(),
                residual_causes,
                relation_cause,
                cause: match (cause, inventory.cause) {
                    (
                        IncompleteCause::Content,
                        Some(operational @ IncompleteCause::Operational(_)),
                    ) => operational,
                    (existing, _) => existing,
                },
                blocked,
                status: status.merge(inventory.status),
                reason,
            })
        }
        Err(ComposeError::AcquisitionRefused(refusal)) => Ok(Incompleteness::ExecutionRoots {
            reason: refusal.to_string().into_boxed_str(),
            cause: IncompleteCause::Content,
        }),
        Err(error) => Err(error),
    }
}

fn finish_taint_query(
    plan: &TaintAnalysisPlan,
    outcome: &mut search::SearchOutcome<labels::TaintLabels<'_>>,
    execution_incomplete: Vec<Incompleteness>,
    provider: &impl CompositionProvider<Fact = TaintClassSet, Function = TaintEdgeFunction>,
    budget: CompositionBudget,
    request: &mut SemanticRequest<'_>,
) -> Result<ComposeOutcome, ComposeError> {
    for gap in execution_incomplete {
        let gap = reacquire_replayed_gap(gap, provider, request)?;
        if !outcome.incomplete.contains(&gap) {
            outcome.incomplete.push(gap);
        }
    }
    let mut labeled = {
        let _timing = brokk_bifrost_analysis::profiling::scope("taint.compose.labels");
        labels::evaluate_pairs(plan, &outcome.functions, &outcome.sources, &outcome.pairs)
    };
    let unresolved_output_call = |hops: &[Hop]| {
        hops.iter().find_map(|hop| {
            let Hop::Model {
                call,
                actual,
                result,
                ..
            } = hop
            else {
                return None;
            };
            outcome
                .call_models
                .get(call)
                .expect("a model hop's call was dispatched")
                .as_ref()
                .and_then(|model| {
                    model
                        .transfers
                        .iter()
                        .any(|transfer| {
                            transfer.unresolved_output_storage
                                && &transfer.actual == actual
                                && (&transfer.output == result
                                    || matches!(result, PartialFlowPort::Heap { root, .. }
                                if root.as_ref() == &transfer.output))
                        })
                        .then(|| call.clone())
                })
        })
    };
    // An override closure covers the call, but a receiver/argument output
    // with unproven concrete storage cannot yield a finding. Record the
    // refusal only when an accepted source/sink path consumes that output.
    labeled.retain(|path| {
        let Some(call) = unresolved_output_call(&path.hops) else {
            return true;
        };
        let source = &outcome.sources[path.source.index()];
        let source_call =
            brokk_bifrost_analysis::analyzer::semantic::icfg::invoked_call_at(&source.point)
                .expect("a bound source point remains live")
                .or_else(|| {
                    let crate::value_flow::ValueFlowCarrier::Value(value) = &source.carrier else {
                        return None;
                    };
                    source
                        .point
                        .procedure()
                        .semantics()
                        .call_sites()
                        .iter()
                        .find_map(|site| {
                            (site.result == Some(value.id())
                                || site.normal_results.contains(&value.id()))
                            .then_some(site.id)
                        })
                })
                .map(|id| (source.point.procedure().durable_key(), id));
        let reason = search::Incompleteness::ModelOutputStorage { call, source_call };
        if !outcome.incomplete.contains(&reason) {
            outcome.incomplete.push(reason);
        }
        false
    });
    for pair in outcome.pairs.iter_mut().chain(&mut outcome.strict_pairs) {
        pair.paths
            .retain(|(hops, _)| unresolved_output_call(hops).is_none());
    }
    {
        let _timing = brokk_bifrost_analysis::profiling::scope("taint.compose.source_evidence");
        judge_reported_sources(provider, outcome, &mut labeled, request)?;
    }
    #[cfg(feature = "test-support")]
    for path in &labeled {
        test_path_observer::record(&path.hops);
    }
    let (report, mut finding_incompleteness, store_crossings, _) = {
        let _timing = brokk_bifrost_analysis::profiling::scope("taint.compose.report");
        report::build_report(plan, provider, budget, outcome, labeled, request)?
    };
    let mut barrier_pairs = Vec::new();
    if provider.has_value_type_barriers() {
        for pair in &outcome.pairs {
            let mut labeled = labels::evaluate_pairs(
                plan,
                &outcome.functions,
                &outcome.sources,
                std::slice::from_ref(pair),
            );
            for path in &mut labeled {
                if let EndpointEvidence::Known(quality) =
                    outcome.sources[path.source.index()].evidence
                {
                    path.quality = path.quality.conjoin(quality);
                }
            }
            // Source judgments were already installed by the main report pass.
            // A lenient witness run can stop or fail where the main one did
            // not, so its reasons join the finding causes as the strict run's
            // do (#9947).
            let (lenient, reasons, _, replay_budget_refused) =
                report::build_report(plan, provider, budget, outcome, labeled, request)?;
            // This report contains only this pair's paths; the separate flag
            // names a consumed receipt's budget failure, not a query-wide gap.
            for reason in reasons {
                if !finding_incompleteness.contains(&reason) {
                    finding_incompleteness.push(reason);
                }
            }
            if lenient.findings().is_empty() {
                continue;
            }
            let strict = if replay_budget_refused {
                None
            } else if let Some(strict) = outcome.strict_pairs.iter().find(|strict| {
                strict.source == pair.source
                    && strict.sink == pair.sink
                    && strict.certificate == pair.certificate
            }) {
                let has_undecided = outcome.barrier_notes.iter().any(|notes| {
                    notes.source == outcome.sources[pair.source.index()].origin
                        && plan
                            .value_flow()
                            .sink(pair.sink)
                            .expect("a pair sink is live")
                            .key()
                            == &notes.sink
                });
                if !has_undecided {
                    // This witness already passed strict: do not recompute it.
                    Some(lenient.clone())
                } else {
                    provider.retain_strict_value_type_witness(
                        &outcome.sources[pair.source.index()],
                        pair.sink,
                    );
                    let mut labeled = labels::evaluate_pairs(
                        plan,
                        &outcome.functions,
                        &outcome.sources,
                        std::slice::from_ref(strict),
                    );
                    for path in &mut labeled {
                        if let EndpointEvidence::Known(quality) =
                            outcome.sources[path.source.index()].evidence
                        {
                            path.quality = path.quality.conjoin(quality);
                        }
                    }
                    let (strict_report, reasons, _, strict_receipt_budget_refused) =
                        report::build_report(plan, provider, budget, outcome, labeled, request)?;
                    for reason in reasons {
                        if !finding_incompleteness.contains(&reason) {
                            finding_incompleteness.push(reason);
                        }
                    }
                    (!strict_receipt_budget_refused).then_some(strict_report)
                }
            } else {
                None
            };
            barrier_pairs.push(ValueTypeBarrierPairEvidence { lenient, strict });
        }
    }
    Ok(ComposeOutcome {
        effective_budget: outcome.effective_budget,
        report,
        finding_incompleteness,
        incompleteness: std::mem::take(&mut outcome.incomplete),
        abstained: std::mem::take(&mut outcome.abstained),
        stats: outcome.stats,
        barrier_notes: std::mem::take(&mut outcome.barrier_notes),
        barrier_pairs,
        store_crossings,
    })
}
