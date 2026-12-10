//! Stage 3 of the composition: turn labeled paths into the
//! [`TaintFindingReport`] the policy layer already projects. Witnesses are
//! rebuilt per procedure by the provider's witness-recording interior runs.

use std::sync::Arc;

use crate::dataflow::{
    FactId, PathQuality, PathQualityFrontier, SolverBudgetDimension, SolverBudgetExceeded,
    SolverTermination, SummaryWitness, SummaryWitnessStep, SummaryWitnessStepKind,
    WitnessReconstructionWork,
};
use crate::taint::{
    TaintAnalysisPlan, TaintClassSet, TaintEdgeFunction, TaintFact, TaintFinding,
    TaintFindingReport, TaintOriginFindingEvidence, TaintOriginStatus, TaintSummaryResult,
};
use crate::value_flow::{
    AuthoredArmClosure, DurableCallSiteKey, DurableProcedureKey, ValueFlowSinkId,
};
use brokk_bifrost_analysis::analyzer::semantic::icfg::invoked_call_at;
use brokk_bifrost_analysis::analyzer::semantic::partial_flow::{
    CallProjectionMasks, PartialFlowPort,
};
use brokk_bifrost_analysis::analyzer::semantic::{
    ControlEdgeKind, EvidenceCompleteness, IcfgEdgeKind, ProcedureHandle, ProofStatus,
    SemanticRequest,
};
use brokk_bifrost_core::hash::HashMap;

use super::graph::{ComposedSourceId, Endpoint, Hop, HopQuality};
use super::labels::LabeledPath;
use super::provider::{
    BoundSource, CallModel, Completeness, CompositionProvider, InteriorObservation, InteriorSeed,
    InteriorTarget, StoreWriteObservation,
};
use super::search::{BudgetLane, Incompleteness, SearchOutcome, provider_error};
use super::{ComposeError, CompositionBudget};

/// The fact every composed witness step names: a composition tracks no
/// per-carrier facts.
const ZERO_FACT: usize = 0;

/// One crossing's position in a retained composed witness. The prefix ends
/// after the write observation and before the read continuation.
#[derive(Debug, Clone)]
pub(super) struct StoreWitnessBoundary {
    pub write_call: DurableCallSiteKey,
    pub read_call: DurableCallSiteKey,
    pub write_site: brokk_bifrost_analysis::analyzer::semantic::SemanticLocator,
    pub read_site: brokk_bifrost_analysis::analyzer::semantic::SemanticLocator,
    pub prefix_steps: usize,
}

#[derive(Debug, Clone)]
pub struct ComposedStoreCrossing {
    pub source: crate::taint::SourceEventKey,
    pub original_source: crate::taint::SourceEventKey,
    pub sink: crate::value_flow::ValueFlowEventKey,
    pub witness: Arc<SummaryWitness>,
    pub write_call: DurableCallSiteKey,
    pub read_call: DurableCallSiteKey,
    pub write_site: brokk_bifrost_analysis::analyzer::semantic::SemanticLocator,
    pub read_site: brokk_bifrost_analysis::analyzer::semantic::SemanticLocator,
    pub prefix_steps: usize,
}

pub(super) fn build_report<
    Provider: CompositionProvider<Fact = TaintClassSet, Function = TaintEdgeFunction>,
>(
    plan: &TaintAnalysisPlan,
    provider: &Provider,
    budget: CompositionBudget,
    outcome: &SearchOutcome<super::labels::TaintLabels<'_>>,
    labeled: Vec<LabeledPath>,
    request: &mut SemanticRequest<'_>,
) -> Result<
    (
        TaintFindingReport,
        Vec<Incompleteness>,
        Vec<ComposedStoreCrossing>,
        bool,
    ),
    ComposeError,
> {
    let termination = termination(budget, &outcome.incomplete);
    let complete = outcome.incomplete.is_empty() && outcome.sanitizers_resolved;
    // A composition that rests on an authored external summary is not
    // derived-complete. When it is otherwise complete it is proven only by
    // authored summaries, with the closures that decided it (#1916, #2342),
    // as the ICFG engine's run is.
    let mut authored_models = provider.authored_models();
    if let Some(receipts) = &outcome.decision_receipts {
        for decision in receipts.calls.values() {
            if decision.member_model_used
                && matches!(decision.transfer, super::ClosedCallTransfer::Exact(_))
                && let Some(authored) = decision
                    .model
                    .as_ref()
                    .and_then(|model| model.authored.clone())
            {
                authored_models.push(authored);
            }
        }
    }
    let derived_complete = complete && authored_models.is_empty();
    let authored = (complete && !authored_models.is_empty()).then(|| {
        let mut closures = Vec::new();
        for closure in authored_models.into_iter().flatten() {
            if !closures.contains(&closure) {
                closures.push(closure);
            }
        }
        closures
    });
    let mut witnesses = WitnessBuilder {
        plan,
        sources: &outcome.sources,
        provider,
        functions: &outcome.functions,
        call_ordinary: outcome.call_ordinary.as_deref(),
        endpoint_projections: super::endpoint_projections_enabled(
            Some(plan.value_flow()),
            provider,
        ),
        handles: HashMap::default(),
        gaps: Vec::new(),
        receipt_budget_refused: false,
    };
    let mut by_sink: Vec<(ValueFlowSinkId, Vec<LabeledPath>)> = Vec::new();
    for path in labeled {
        match by_sink.iter_mut().find(|(sink, _)| *sink == path.sink) {
            Some((_, paths)) => paths.push(path),
            None => by_sink.push((path.sink, vec![path])),
        }
    }
    by_sink.sort_by_key(|(sink, _)| *sink);
    let mut findings = Vec::new();
    let mut finding_incompleteness = Vec::new();
    let mut store_crossings = Vec::new();
    for (sink, paths) in by_sink {
        let mut classes = plan.universe().empty_set();
        let mut qualities = PathQualityFrontier::default();
        let mut by_source: Vec<(
            ComposedSourceId,
            crate::taint::SourceEventKey,
            Vec<&LabeledPath>,
        )> = Vec::new();
        for path in &paths {
            classes = classes.union(&path.reached);
            if path.quality.proven && path.quality.complete && !path.quality.is_certain() {
                qualities.insert(PathQuality::PROVEN_PARTIAL);
                qualities.insert(PathQuality::UNPROVEN_COMPLETE);
            } else {
                qualities.insert(path_quality(path.quality));
            }
            let source_origin = path
                .hops
                .iter()
                .rev()
                .find_map(|hop| match hop {
                    Hop::Store { read_origin, .. } => Some(read_origin.clone()),
                    _ => None,
                })
                .unwrap_or_else(|| outcome.sources[path.source.index()].origin.clone());
            match by_source
                .iter_mut()
                .find(|(source, origin, _)| *source == path.source && *origin == source_origin)
            {
                Some((_, _, grouped)) => grouped.push(path),
                None => by_source.push((path.source, source_origin, vec![path])),
            }
        }
        let mut witness_unavailable = false;
        let mut evidence = Vec::new();
        for (source, source_origin, grouped) in by_source {
            let binding = &outcome.sources[source.index()];
            let mut contributed = plan.universe().empty_set();
            let mut reached = plan.universe().empty_set();
            let mut retained = Vec::new();
            let mut closures = Vec::new();
            for path in &grouped {
                contributed = contributed.union(&path.contributed);
                reached = reached.union(&path.reached);
                match witnesses.witness(path, request)? {
                    Some((witness, boundaries)) => {
                        let witness = Arc::new(witness);
                        for boundary in boundaries {
                            store_crossings.push(ComposedStoreCrossing {
                                source: source_origin.clone(),
                                original_source: binding.origin.clone(),
                                sink: plan
                                    .value_flow()
                                    .sink(sink)
                                    .expect("a report sink is live")
                                    .key()
                                    .clone(),
                                witness: Arc::clone(&witness),
                                write_call: boundary.write_call,
                                read_call: boundary.read_call,
                                write_site: boundary.write_site,
                                read_site: boundary.read_site,
                                prefix_steps: boundary.prefix_steps,
                            });
                        }
                        retained.push(witness);
                    }
                    None => witness_unavailable = true,
                }
                for closure in path_closures(
                    plan,
                    provider,
                    &outcome.call_models,
                    outcome.decision_receipts.as_deref(),
                    path,
                    request,
                )? {
                    if !closures.contains(&closure) {
                        closures.push(closure);
                    }
                }
            }
            // The search's table holds the plan's sources first; a source
            // after them was matched on the frontier, and the plan cannot
            // answer its specification.
            let read_source = grouped.iter().find_map(|path| {
                path.hops.iter().rev().find_map(|hop| match hop {
                    Hop::Store {
                        read_phase,
                        read_carrier,
                        ..
                    } => Some((*read_phase, read_carrier.clone())),
                    _ => None,
                })
            });
            let frontier_source = read_source.or_else(|| {
                (source.index() >= plan.sources().len())
                    .then(|| (binding.phase, binding.carrier.clone()))
            });
            evidence.push(TaintOriginFindingEvidence::composed(
                source_origin,
                contributed,
                reached,
                retained,
                grouped.iter().any(|path| path.quality.is_certain()),
                closures,
                frontier_source,
            ));
        }
        evidence.sort_by(|left, right| left.origin().cmp(right.origin()));
        let proven = qualities.has_proven_path() && termination.is_fixed_point();
        // A finding is complete when the run is derived-complete and one of
        // its paths is complete, or when every origin has a certain path:
        // one proven and complete at every hop, where a complete, exactly
        // bound authored model closes its call (#5218). This is the
        // ICFG engine's rule in `collect_taint_findings_with_limits`; an
        // incomplete run keeps a finding complete only through a certain
        // path. The ICFG engine checks certainty on retained witnesses, so it
        // also needs them; the composition checks it on the paths themselves.
        let certain = termination.is_fixed_point()
            && !evidence.is_empty()
            && evidence
                .iter()
                .all(TaintOriginFindingEvidence::has_certain_path);
        let finding_complete = (derived_complete && qualities.has_complete_path()) || certain;
        if !finding_complete {
            for path in &paths {
                for (call, ordinary) in path_calls(plan, path)? {
                    if let Some(model) = call_model(
                        provider,
                        &outcome.call_models,
                        outcome.decision_receipts.as_deref(),
                        &call,
                        ordinary,
                        request,
                    )? && (model.authored.is_some() || !model.quality().complete)
                    {
                        // Dispatch can be exact while the model's continuation
                        // remains partial; preserve that cause distinction.
                        let cause = Incompleteness::Model {
                            call,
                            reason: "reported path crosses an authored or partial external model"
                                .into(),
                            cause: match &model.completeness {
                                Completeness::Incomplete { cause, .. } => *cause,
                                Completeness::Complete => super::IncompleteCause::Content,
                            },
                        };
                        if !finding_incompleteness.contains(&cause) {
                            finding_incompleteness.push(cause);
                        }
                    }
                }
            }
        }
        findings.push(
            TaintFinding::composed(
                plan,
                sink,
                classes,
                qualities,
                proven,
                finding_complete,
                TaintOriginStatus::composed_merged(evidence, witness_unavailable)
                    .map_err(ComposeError::Report)?,
            )
            .map_err(ComposeError::Report)?,
        );
    }
    let receipt_budget_refused = witnesses.receipt_budget_refused;
    for gap in witnesses.gaps {
        if !finding_incompleteness.contains(&gap) {
            finding_incompleteness.push(gap);
        }
    }
    let result = TaintSummaryResult::composed(
        plan,
        vec![TaintFact::zero()],
        termination,
        derived_complete,
        authored,
    );
    Ok((
        TaintFindingReport::composed(result, findings),
        finding_incompleteness,
        store_crossings,
        receipt_budget_refused,
    ))
}

/// Calls whose ordinary dispatch/model can contribute to this path. Scalar
/// exact call hops do not consume the raw ordinary model retained for a
/// different member path at the same occurrence.
fn path_calls(
    plan: &TaintAnalysisPlan,
    path: &LabeledPath,
) -> Result<Vec<(DurableCallSiteKey, bool)>, ComposeError> {
    let sink = plan
        .value_flow()
        .sink(path.sink)
        .expect("a path names a sink of its plan");
    // The path may cross from a member lane back to a scalar sink. Only
    // the interior hop that actually reaches this sink determines its lane.
    let ordinary_sink = path
        .hops
        .iter()
        .rev()
        .find_map(|hop| match hop {
            Hop::Interior {
                to: Endpoint::Sink(sink),
                ordinary,
                ..
            } if *sink == path.sink => Some(*ordinary),
            _ => None,
        })
        .unwrap_or(false);
    let sink_call = invoked_call_at(sink.point())
        .map_err(provider_error)?
        .map(|call| {
            (
                (sink.point().procedure().durable_key(), call),
                ordinary_sink,
            )
        });
    Ok(path
        .hops
        .iter()
        .flat_map(|hop| match hop {
            Hop::Model { call, .. } | Hop::OrdinaryCallSlot { call, .. } => {
                vec![(call.clone(), true)]
            }
            Hop::ClosedCall { .. } => Vec::new(),
            Hop::Store {
                write_call,
                read_call,
                ..
            } => vec![(write_call.clone(), true), (read_call.clone(), true)],
            Hop::Interior {
                procedure,
                crossed,
                ordinary,
                ..
            }
            | Hop::Stored {
                procedure,
                crossed,
                ordinary,
                ..
            } => crossed
                .iter()
                .map(|&call| ((procedure.clone(), call), *ordinary))
                .collect(),
            _ => Vec::new(),
        })
        .chain(sink_call)
        .collect())
}

fn call_model<Provider: CompositionProvider<Fact = TaintClassSet, Function = TaintEdgeFunction>>(
    provider: &Provider,
    call_models: &HashMap<DurableCallSiteKey, Option<Arc<CallModel<TaintEdgeFunction>>>>,
    decisions: Option<&super::search::DecisionMapOwner<TaintEdgeFunction>>,
    call: &DurableCallSiteKey,
    ordinary: bool,
    request: &mut SemanticRequest<'_>,
) -> Result<Option<Arc<CallModel<TaintEdgeFunction>>>, ComposeError> {
    if let Some(decision) = decisions.and_then(|decisions| decisions.calls.get(call)) {
        if matches!(decision.transfer, super::ClosedCallTransfer::Exact(_))
            && (!ordinary || !decision.member_model_used)
        {
            return Ok(None);
        }
        return Ok(decision.model.clone());
    }
    if let Some(model) = call_models.get(call) {
        return Ok(model.clone());
    }
    let (_, model) = provider.dispatch(call, request).map_err(provider_error)?;
    Ok(model.map(Arc::new))
}

fn path_closures<
    Provider: CompositionProvider<Fact = TaintClassSet, Function = TaintEdgeFunction>,
>(
    plan: &TaintAnalysisPlan,
    provider: &Provider,
    call_models: &HashMap<DurableCallSiteKey, Option<Arc<CallModel<TaintEdgeFunction>>>>,
    decisions: Option<&super::search::DecisionMapOwner<TaintEdgeFunction>>,
    path: &LabeledPath,
    request: &mut SemanticRequest<'_>,
) -> Result<Vec<AuthoredArmClosure>, ComposeError> {
    let mut closures = Vec::new();
    for (call, ordinary) in path_calls(plan, path)? {
        let authored = call_model(provider, call_models, decisions, &call, ordinary, request)?
            .and_then(|model| model.authored.clone());
        for closure in authored.into_iter().flatten() {
            if !closures.contains(&closure) {
                closures.push(closure);
            }
        }
    }
    Ok(closures)
}

/// The solver termination a composition reports: cancelled, a budget lane
/// exhausted, or a fixed point.
fn termination(budget: CompositionBudget, incomplete: &[Incompleteness]) -> SolverTermination {
    if incomplete.contains(&Incompleteness::Cancelled) {
        return SolverTermination::Cancelled;
    }
    let exhausted = incomplete.iter().find_map(|reason| match reason {
        Incompleteness::Budget(lane) => Some(*lane),
        _ => None,
    });
    match exhausted {
        // The semantic request owns this budget and reports its own refusal.
        // Do not invent a solver-budget dimension for it.
        Some(BudgetLane::Semantic) => SolverTermination::FixedPoint,
        // The remaining lanes are configured caps the search compares
        // against counts of its own content, with no refusal: Content.
        Some(BudgetLane::Procedures) => {
            SolverTermination::ExceededBudget(SolverBudgetExceeded::new(
                SolverBudgetDimension::ProviderMaterializations,
                budget.max_procedures,
                budget.max_procedures.saturating_add(1),
                brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::Content,
            ))
        }
        Some(BudgetLane::Hops) => SolverTermination::ExceededBudget(SolverBudgetExceeded::new(
            SolverBudgetDimension::PropagatedOutputs,
            budget.max_hops,
            budget.max_hops.saturating_add(1),
            brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::Content,
        )),
        Some(BudgetLane::CallersPerProcedure) => {
            SolverTermination::ExceededBudget(SolverBudgetExceeded::new(
                SolverBudgetDimension::IncomingCalls,
                budget.max_callers_per_procedure,
                budget.max_callers_per_procedure.saturating_add(1),
                brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::Content,
            ))
        }
        None => SolverTermination::FixedPoint,
    }
}

type WitnessReservations = Vec<Box<dyn std::any::Any + Send + Sync>>;
type WitnessInteriors = (
    Vec<(Option<TaintEdgeFunction>, super::InteriorFlows)>,
    WitnessReservations,
    Option<Box<dyn std::any::Any + Send + Sync>>,
);

struct WitnessRun {
    witnesses: bool,
    stored: bool,
    ordinary: bool,
}

struct HopMode {
    ordinary: bool,
    mixed: bool,
}

struct WitnessBuilder<'a, 'u, Provider> {
    plan: &'a TaintAnalysisPlan,
    /// The search's source table.
    sources: &'a [BoundSource],
    provider: &'a Provider,
    functions: &'a super::labels::LabelFunctions<super::labels::TaintLabels<'u>>,
    call_ordinary: Option<&'a super::search::CandidateMapOwner>,
    endpoint_projections: bool,
    /// Live handles of procedures a witness run has served.
    handles: HashMap<DurableProcedureKey, ProcedureHandle>,
    /// Why witness runs that recorded no witness were incomplete. The search
    /// ran the same interiors without witnesses, so these causes are new.
    gaps: Vec<Incompleteness>,
    /// Whether this report's paths consumed a budget-refused head receipt.
    receipt_budget_refused: bool,
}

impl<Provider: CompositionProvider<Fact = TaintClassSet, Function = TaintEdgeFunction>>
    WitnessBuilder<'_, '_, Provider>
{
    fn witness_interiors(
        &mut self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        mode: WitnessRun,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<WitnessInteriors>, ComposeError> {
        let WitnessRun {
            witnesses,
            stored,
            ordinary,
        } = mode;
        if let Some(ordinary) = ordinary
            .then(|| {
                self.call_ordinary
                    .and_then(|owner| owner.get_nonempty(procedure))
            })
            .flatten()
        {
            let masks = CallProjectionMasks {
                ordinary: Some(ordinary),
            };
            let mut products = if stored {
                self.provider.projected_stored_interior_flows_for_calls(
                    procedure,
                    seeds,
                    observations,
                    witnesses,
                    masks,
                    request,
                )
            } else {
                self.provider.projected_interior_flows_for_calls(
                    procedure,
                    seeds,
                    observations,
                    witnesses,
                    masks,
                    request,
                )
            }
            .map_err(provider_error)?;
            if products.refused {
                self.gaps.push(Incompleteness::Budget(BudgetLane::Semantic));
                return Ok(None);
            }
            Ok(Some((
                std::mem::take(&mut products.partitions),
                std::mem::take(&mut products.reservations),
                products.metadata_reservation.take(),
            )))
        } else {
            let products = if stored {
                self.provider.projected_stored_interior_flows(
                    procedure,
                    seeds,
                    observations,
                    witnesses,
                    request,
                )
            } else {
                self.provider.projected_interior_flows(
                    procedure,
                    seeds,
                    observations,
                    witnesses,
                    request,
                )
            }
            .map_err(provider_error)?;
            Ok(Some((products, Vec::new(), None)))
        }
    }
    /// The witness of one path: the recorded steps of every interior and
    /// stored hop, and a call, return, or modeled receiver step at crossings.
    /// `None` when a hop's steps cannot be recorded.
    fn witness(
        &mut self,
        path: &LabeledPath,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<(SummaryWitness, Vec<StoreWitnessBoundary>)>, ComposeError> {
        self.provider
            .prepare_value_type_witness(&self.sources[path.source.index()], path.sink);
        // Record the interior runs first: they also give the live handles
        // that the call and return steps of the second pass name.
        let mut recorded = Vec::with_capacity(path.hops.len());
        let mut recorded_quality = HopQuality::CERTAIN;
        let mixed = if self.call_ordinary.is_none() {
            None
        } else {
            match super::graph::certified_mixed_path(
                &path.hops,
                self.provider,
                |procedure, call| {
                    self.call_ordinary
                        .and_then(|owner| owner.get_nonempty(procedure))
                        .is_some_and(|calls| calls.contains(&call))
                },
            ) {
                Ok(mixed) => mixed,
                Err(()) => {
                    self.gaps.push(Incompleteness::Budget(BudgetLane::Semantic));
                    return Ok(None);
                }
            }
        };
        for hop in &path.hops {
            let steps = match hop {
                Hop::Interior {
                    procedure,
                    from,
                    to,
                    function,
                    ordinary,
                    ..
                } => self.interior_steps(
                    procedure,
                    from,
                    to,
                    *function,
                    HopMode {
                        ordinary: *ordinary,
                        mixed: mixed.as_ref().is_some_and(|path| path.contains(procedure)),
                    },
                    request,
                )?,
                Hop::Stored {
                    procedure,
                    origin,
                    partition_ordinal,
                    replay_receipt,
                    partition_function,
                    partition_restricted,
                    from,
                    to,
                    function,
                    ordinary,
                    ..
                } => self.stored_steps(
                    procedure,
                    from,
                    to,
                    *function,
                    *origin,
                    *partition_ordinal,
                    *replay_receipt,
                    *partition_function,
                    *partition_restricted,
                    HopMode {
                        ordinary: *ordinary,
                        mixed: mixed.as_ref().is_some_and(|path| path.contains(procedure)),
                    },
                    request,
                )?,
                _ => Some((Vec::new(), HopQuality::CERTAIN)),
            };
            let Some((steps, quality)) = steps else {
                return Ok(None);
            };
            recorded_quality = recorded_quality.conjoin(quality);
            recorded.push(steps);
        }
        let mut steps = Vec::new();
        let mut store_boundaries = Vec::new();
        for (hop, recorded) in path.hops.iter().zip(recorded) {
            steps.extend(recorded);
            if let Hop::Store {
                write_call,
                read_call,
                write_site,
                read_site,
                ..
            } = hop
            {
                store_boundaries.push(StoreWitnessBoundary {
                    write_call: write_call.clone(),
                    read_call: read_call.clone(),
                    write_site: write_site.as_ref().clone(),
                    read_site: read_site.as_ref().clone(),
                    prefix_steps: steps.len(),
                });
            }
            // An open partial summary needs its own step to carry provenance.
            // Closed models retain their established witness step shape.
            if matches!(hop, Hop::Model { retains_dispatch: false, actual, .. } if !matches!(actual, PartialFlowPort::CallReceiver { .. }))
            {
                continue;
            }
            let (Hop::Caller { call, .. }
            | Hop::Callee { call, .. }
            | Hop::Model { call, .. }
            | Hop::ClosedCall { call, .. }
            | Hop::OrdinaryCallSlot { call, .. }) = hop
            else {
                continue;
            };
            let Some(handle) = self.handles.get(&call.0) else {
                return Ok(None);
            };
            debug_assert!(handle.validate_durable_locator(&call.0).is_ok());
            let (Some(site), Some(call_handle)) = (
                handle.semantics().call_site(call.1),
                handle.call_site_handle(call.1),
            ) else {
                return Ok(None);
            };
            let Some(point) = handle.point_handle(site.point) else {
                return Ok(None);
            };
            let kind = if matches!(hop, Hop::Caller { .. }) {
                SummaryWitnessStepKind::Edge(IcfgEdgeKind::Call)
            } else if matches!(hop, Hop::OrdinaryCallSlot { .. }) {
                SummaryWitnessStepKind::Edge(IcfgEdgeKind::CallToNormalContinuation)
            } else if matches!(
                hop,
                Hop::Callee {
                    from:
                        brokk_bifrost_analysis::analyzer::semantic::partial_flow::PartialFlowPort::ExceptionalReturn,
                    ..
                }
            ) {
                SummaryWitnessStepKind::Edge(IcfgEdgeKind::ExceptionalReturn)
            } else if matches!(
                hop,
                Hop::Model {
                    actual: PartialFlowPort::CallReceiver { .. },
                    ..
                }
            ) {
                SummaryWitnessStepKind::ModeledReceiver
            } else {
                SummaryWitnessStepKind::Edge(IcfgEdgeKind::NormalReturn)
            };
            let mut witness_step = step(kind, point, Some(call_handle), hop.quality());
            if let Hop::Model {
                summary: Some(summary),
                ..
            } = hop
            {
                witness_step = witness_step.with_summary((**summary).clone());
            }
            let witness_step = if kind == SummaryWitnessStepKind::ModeledReceiver {
                let Some(receiver) = site
                    .receiver
                    .and_then(|value| handle.semantics().value(value))
                else {
                    return Ok(None);
                };
                let Some(mapping) = handle.semantics().source_mapping(receiver.source) else {
                    return Ok(None);
                };
                witness_step.with_receiver_operand(mapping.locator.clone())
            } else {
                witness_step
            };
            steps.push(witness_step);
        }
        // Reconstruction follows the proven derivation when there is one.
        // Completeness supplied only by another alternative does not make
        // that retained path certain.
        let witness_quality = path.quality.conjoin(recorded_quality);
        let quality = if witness_quality.proven && !witness_quality.is_certain() {
            PathQuality::PROVEN_PARTIAL
        } else {
            path_quality(witness_quality)
        };
        let retained_bytes = std::mem::size_of::<SummaryWitness>()
            .saturating_add(std::mem::size_of_val(steps.as_slice()));
        let emitted = steps.len();
        Ok(Some((
            SummaryWitness::from_parts(
                steps,
                quality,
                None,
                0,
                false,
                retained_bytes,
                WitnessReconstructionWork::new(0, emitted),
                brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::Content,
            ),
            store_boundaries,
        )))
    }

    #[allow(clippy::too_many_arguments)] // The stored witness inputs are distinct proof dimensions.
    fn stored_steps(
        &mut self,
        procedure: &DurableProcedureKey,
        from: &brokk_bifrost_analysis::analyzer::semantic::partial_flow::PartialFlowPort,
        to: &brokk_bifrost_analysis::analyzer::semantic::partial_flow::PartialFlowPort,
        _function: super::labels::LabelFunctionId,
        origin: brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin,
        partition_ordinal: u32,
        replay_receipt: super::HeadReplayReceipt,
        partition_function: super::labels::LabelFunctionId,
        partition_restricted: bool,
        mode: HopMode,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<(Vec<SummaryWitnessStep>, HopQuality)>, ComposeError> {
        let HopMode { ordinary, mixed } = mode;
        if let Some(failure) = self.provider.head_replay_failure(replay_receipt) {
            self.receipt_budget_refused |= matches!(failure, super::HeadReplayFailure::Budget);
            self.gaps.push(
                failure.incompleteness(procedure, "selected head witness partition is unavailable"),
            );
            return Ok(None);
        }
        // procedure() uses a masked head only for the member lane when the
        // certified inventory is nonempty; its mask is exactly that inventory.
        // Consequently this cannot replace a published Some(empty) mask.
        let masks = ordinary
            .then(|| {
                self.call_ordinary
                    .and_then(|owner| owner.get_nonempty(procedure))
            })
            .flatten()
            .map(|calls| CallProjectionMasks {
                ordinary: Some(calls),
            });
        let restriction = partition_restricted.then(|| self.functions.function(partition_function));
        let Some(mut products) = self
            .provider
            .projected_head_witness_flows(
                procedure,
                &[InteriorSeed::Port(from.clone())],
                &[],
                origin,
                replay_receipt,
                partition_ordinal as usize,
                restriction,
                masks,
                request,
            )
            .map_err(provider_error)?
        else {
            let failure = self
                .provider
                .head_replay_failure(replay_receipt)
                .unwrap_or(super::HeadReplayFailure::Content);
            self.receipt_budget_refused |= matches!(failure, super::HeadReplayFailure::Budget);
            self.gaps.push(
                failure.incompleteness(procedure, "selected head witness partition is unavailable"),
            );
            return Ok(None);
        };
        if products.refused {
            self.receipt_budget_refused |= matches!(
                self.provider.head_replay_failure(replay_receipt),
                Some(super::HeadReplayFailure::Budget)
            );
            self.gaps.push(Incompleteness::Budget(BudgetLane::Semantic));
            return Ok(None);
        }
        let Some((_, flows)) = products.partitions.pop() else {
            let failure = self
                .provider
                .head_replay_failure(replay_receipt)
                .unwrap_or(super::HeadReplayFailure::Content);
            self.receipt_budget_refused |= matches!(failure, super::HeadReplayFailure::Budget);
            self.gaps.push(
                failure.incompleteness(procedure, "selected head witness partition is unavailable"),
            );
            return Ok(None);
        };
        self.recorded_steps(
            procedure,
            flows,
            &InteriorTarget::Port(to.clone()),
            ordinary,
            mixed,
        )
    }

    fn recorded_steps(
        &mut self,
        procedure: &DurableProcedureKey,
        flows: super::InteriorFlows,
        target: &InteriorTarget,
        ordinary: bool,
        mixed: bool,
    ) -> Result<Option<(Vec<SummaryWitnessStep>, HopQuality)>, ComposeError> {
        let certified_member = (ordinary || mixed)
            && self
                .call_ordinary
                .is_some_and(|owner| owner.get_nonempty(procedure).is_some());
        let flow = flows
            .flows
            .iter()
            .find(|flow| flow.seed == 0 && &flow.target == target);
        let recorded = flow.and_then(|flow| flow.witness.as_deref());
        if (certified_member || recorded.is_none())
            && let Completeness::Incomplete { reason, cause } = &flows.completeness
        {
            let gap = Incompleteness::Interior {
                procedure: procedure.clone(),
                reason: reason.clone(),
                cause: *cause,
            };
            if !self.gaps.contains(&gap) {
                self.gaps.push(gap);
            }
        }
        self.handles
            .insert(procedure.clone(), flows.procedure.clone());
        let Some(recorded) = recorded else {
            return Ok(None);
        };
        // A real recorded path remains useful when its projection was only
        // partial, but neither its steps nor the enclosing witness may claim
        // more certainty than that recording supplies.
        let quality = if certified_member {
            HopQuality::from_uncertain(flow.expect("recorded flow").uncertain).conjoin(
                HopQuality::new(true, matches!(&flows.completeness, Completeness::Complete)),
            )
        } else {
            HopQuality::CERTAIN
        };
        let mut steps = Vec::new();
        for (index, recorded) in recorded.iter().enumerate() {
            let Some(point) = flows.procedure.point_handle(recorded.point) else {
                return Ok(None);
            };
            let kind = if index == 0 {
                SummaryWitnessStepKind::Seed
            } else {
                SummaryWitnessStepKind::Edge(IcfgEdgeKind::Intraprocedural(ControlEdgeKind::Normal))
            };
            steps.push(step(kind, point, None, quality));
        }
        Ok(Some((steps, quality)))
    }

    /// The recorded steps of one interior run of `procedure` from `from` to
    /// `to`.
    fn interior_steps(
        &mut self,
        procedure: &DurableProcedureKey,
        from: &Endpoint,
        to: &Endpoint,
        function: super::labels::LabelFunctionId,
        mode: HopMode,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<(Vec<SummaryWitnessStep>, HopQuality)>, ComposeError> {
        let HopMode { ordinary, mixed } = mode;
        let projected = if self.endpoint_projections
            && let Endpoint::Port(port @ PartialFlowPort::Heap { root, .. }) = from
            && matches!(root.as_ref(), PartialFlowPort::CallResult { .. })
        {
            if !self.handles.contains_key(procedure) {
                let Some((projections, _reservations, _metadata)) = self.witness_interiors(
                    procedure,
                    &[],
                    &[],
                    WitnessRun {
                        witnesses: false,
                        stored: false,
                        ordinary,
                    },
                    request,
                )?
                else {
                    return Ok(None);
                };
                for (_, flows) in projections {
                    self.handles.insert(procedure.clone(), flows.procedure);
                }
            }
            self.handles
                .get(procedure)
                .and_then(|handle| crate::composition::projected_return_seed(handle, port))
        } else {
            None
        };
        let Some(seed) = projected.or_else(|| interior_seed(self.sources, from)) else {
            return Ok(None);
        };
        let Some((observations, target)) =
            interior_endpoint_observation(Some(self.plan.value_flow()), to, |write| {
                self.provider.store_writes().swap_remove(write)
            })
        else {
            return Ok(None);
        };
        let Some((projections, _reservations, _metadata)) = self.witness_interiors(
            procedure,
            &[seed],
            &observations,
            WitnessRun {
                witnesses: true,
                stored: false,
                ordinary,
            },
            request,
        )?
        else {
            return Ok(None);
        };
        let selected = self.functions.function(function);
        let flows = projections
            .into_iter()
            .find_map(|(restriction, flows)| {
                (restriction.as_ref().map_or(
                    function == super::labels::LabelFunctionId::IDENTITY,
                    |restriction| restriction == selected,
                ))
                .then_some(flows)
            })
            .expect("a witness hop's label partition is stable");
        self.recorded_steps(procedure, flows, &target, ordinary, mixed)
    }
}

/// The seed of an interior run that starts at `from`.
pub(super) fn interior_seed<Fact>(
    sources: &[BoundSource<Fact>],
    from: &Endpoint,
) -> Option<InteriorSeed> {
    match from {
        Endpoint::Port(port) => Some(InteriorSeed::Port(port.clone())),
        Endpoint::Writeback {
            call,
            heap,
            storage,
            ..
        } => {
            let PartialFlowPort::Heap {
                selectors, tail, ..
            } = heap
            else {
                unreachable!("a writeback names a heap output");
            };
            Some(InteriorSeed::Writeback {
                call: *call,
                storage: storage.clone(),
                selectors: selectors.clone(),
                tail: *tail,
            })
        }
        Endpoint::Source(source) => {
            let source = &sources[source.index()];
            Some(InteriorSeed::Source {
                selected_entry: source.selected_entry.clone(),
                point: source.point.id(),
                phase: source.phase,
                carrier: source.carrier.clone(),
            })
        }
        Endpoint::CallHandoff { .. }
        | Endpoint::Sink(_)
        | Endpoint::StoreWrite(_)
        | Endpoint::Location(_)
        | Endpoint::Execution(_) => None,
        Endpoint::Object(_) => None,
    }
}

/// The one correspondence between the destination of an interior hop and the
/// observations asked of the provider, with the target its flows carry.
/// Construction and lookup both go through here, so a destination kind that
/// is observed is also found. `None` for an endpoint that is not an interior
/// output. `store_write` is asked only for a Store-write destination, so a
/// caller without a retained inventory pays for one only on that path.
pub(super) fn interior_endpoint_observation(
    value_flow: Option<&crate::value_flow::ValueFlowPlan>,
    to: &Endpoint,
    store_write: impl FnOnce(usize) -> StoreWriteObservation,
) -> Option<(Vec<InteriorObservation>, InteriorTarget)> {
    Some(match to {
        Endpoint::StoreWrite(write) => {
            let write = store_write(*write);
            (
                vec![InteriorObservation::Sink {
                    point: write.point,
                    phase: write.phase,
                    carrier: write.carrier,
                }],
                InteriorTarget::Observation(0),
            )
        }
        Endpoint::Sink(sink) => (
            vec![interior_observation(
                value_flow.expect("a recorded sink has a value plan"),
                *sink,
            )],
            InteriorTarget::Observation(0),
        ),
        Endpoint::Location(location) => (
            vec![InteriorObservation::Location(location.clone())],
            InteriorTarget::Observation(0),
        ),
        Endpoint::Port(port) => (Vec::new(), InteriorTarget::Port(port.clone())),
        Endpoint::Source(_)
        | Endpoint::Execution(_)
        | Endpoint::Object(_)
        | Endpoint::Writeback { .. }
        | Endpoint::CallHandoff { .. } => return None,
    })
}

pub(super) fn interior_observation(
    value_flow: &crate::value_flow::ValueFlowPlan,
    sink: ValueFlowSinkId,
) -> InteriorObservation {
    let spec = value_flow
        .sink(sink)
        .expect("a path names a sink of its plan");
    InteriorObservation::Sink {
        point: spec.point().id(),
        phase: spec.phase(),
        carrier: spec.carrier().clone(),
    }
}

/// The quality a finding's path-quality frontier records for a composed
/// path. A composed path's quality is axis by axis (see [`HopQuality`]), and
/// a finding reads the frontier's axes separately, so the mapping keeps both
/// answers.
pub fn path_quality(quality: HopQuality) -> PathQuality {
    match (quality.proven, quality.complete) {
        (true, true) => PathQuality::PROVEN_COMPLETE,
        (true, false) => PathQuality::PROVEN_PARTIAL,
        (false, true) => PathQuality::UNPROVEN_COMPLETE,
        (false, false) => PathQuality::UNPROVEN_PARTIAL,
    }
}

pub fn step(
    kind: SummaryWitnessStepKind,
    point: brokk_bifrost_analysis::analyzer::semantic::ProgramPointHandle,
    origin: Option<brokk_bifrost_analysis::analyzer::semantic::CallSiteHandle>,
    quality: HopQuality,
) -> SummaryWitnessStep {
    let fact = FactId::new(u32::try_from(ZERO_FACT).expect("the zero fact id fits u32"));
    SummaryWitnessStep::new(
        kind,
        point,
        None,
        origin,
        None,
        if quality.proven {
            ProofStatus::Proven
        } else {
            ProofStatus::Unproven("composed path crosses an unproven hop".into())
        },
        if quality.complete {
            EvidenceCompleteness::Complete
        } else {
            EvidenceCompleteness::Partial("composed path crosses a partial hop".into())
        },
        fact,
        fact,
    )
}
