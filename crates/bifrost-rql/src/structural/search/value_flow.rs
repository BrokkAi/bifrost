use super::{DerivationExecutionCause, EXECUTION_DEPENDENT, Incompleteness};
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
use brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict;
use std::sync::Arc;

use super::witness_projection::{
    call_site_locator, hash_public_locator, locator_file, locator_range, map_witness_step_kind,
    program_point_locator, public_call_site, public_evidence, public_flow_fact_symbol,
    public_flow_witness_step, public_program_point_site, record_omitted_witnesses,
    retain_prefix_by_bytes, saturating_u64,
};
use super::{
    CodeQueryDiagnostic, CodeQueryDiagnosticCode, CodeQueryFlowCarrierSymbol,
    CodeQueryFlowCertainty, CodeQueryFlowDeclarationSegment, CodeQueryFlowEndpoint,
    CodeQueryFlowEvent, CodeQueryFlowFactSymbol, CodeQueryFlowPortSymbol,
    CodeQueryFlowReachability, CodeQueryFlowSelectorSymbol, CodeQueryFlowStatus,
    CodeQueryFlowSymbolSite, CodeQueryFlowWitness, CodeQueryFlowWitnessStep,
    CodeQueryFlowWitnessStepKind, CodeQuerySemanticCompleteness, CodeQuerySemanticEvidence,
    CodeQueryValueFlowLimits, CodeQueryValueFlowWork, SemanticProcedureValue,
    push_deduplicated_diagnostic, replay_solver_diagnostics,
};
use crate::analyzer::semantic::{
    IcfgProvider, IcfgProviderBehaviorIdentity, LengthDelimitedDigest, ProcedureHandle,
    ProgramPointHandle, SemanticBudget, SemanticExecutionBudget, SemanticLocator, SemanticRequest,
    WorkspaceIcfgProvider,
};
use crate::analyzer::workspace::CompositionReadiness;
use crate::analyzer::{ProjectFile, WorkspaceAnalyzer};
use crate::cancellation::CancellationToken;
use crate::hash::HashMap;
use crate::structural::analysis_context::{
    QueryAnalysisContext, QueryAnalysisContextError, ValueFlowPlanRef,
};
use brokk_bifrost_flow_api::dataflow::FactId;
use brokk_bifrost_flow_api::dataflow::budget::DataflowRequest;
use brokk_bifrost_flow_api::dataflow::budget::SolverBudget;
use brokk_bifrost_flow_api::dataflow::budget::SolverTermination;
use brokk_bifrost_flow_api::dataflow::input::SemanticInputStatus;
use brokk_bifrost_flow_api::dataflow::quality::PathQuality;
use brokk_bifrost_flow_api::dataflow::witness::WitnessReconstructionLimits;
use brokk_bifrost_flow_api::dataflow::witness::WitnessRetentionLimits;
use brokk_bifrost_flow_api::value_flow::model::ValueFlowCarrierKey;
use brokk_bifrost_flow_api::value_flow::model::ValueFlowObservationPhase;
use brokk_bifrost_flow_api::value_flow::model::ValueFlowPortKey;
use brokk_bifrost_flow_api::value_flow::model::ValueFlowScopedRootKind;
use brokk_bifrost_flow_api::value_flow::model::ValueFlowSelectorKey;
use brokk_bifrost_flow_api::value_flow::model::ValueFlowSourceSpec;
use brokk_bifrost_flow_api::value_flow::result::ValueFlowMayStatus;
use brokk_bifrost_flow_api::value_flow::result::ValueFlowMeeting;
use brokk_bifrost_flow_lib::composition::UnitCompositionProvider;
use brokk_bifrost_flow_lib::taint::compose::CompositionBudget;
use brokk_bifrost_flow_lib::taint::compose::search_value_flow;
use brokk_bifrost_flow_lib::value_flow::plan::ValueFlowPlan;
use brokk_bifrost_flow_lib::value_flow::provider::ValueFlowCache;
use brokk_bifrost_flow_lib::value_flow::result::ValueFlowSummaryResult;
use brokk_bifrost_rql::WitnessTraversal;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ValueFlowCacheKey {
    root: ProcedureHandle,
    plan_allocation: usize,
    /// Separates results if this cache is ever reused across provider builds.
    provider_behavior: IcfgProviderBehaviorIdentity,
}

#[derive(Debug)]
struct ValueFlowAnalysisResult {
    plan: Arc<ValueFlowPlan>,
    plan_digest: String,
    result: Arc<ValueFlowSummaryResult>,
}

#[derive(Debug, Clone)]
struct CachedValueFlowAnalysis {
    analysis: Option<Arc<ValueFlowAnalysisResult>>,
    diagnostics: Arc<[CodeQueryDiagnostic]>,
}

#[derive(Default)]
pub(super) struct ValueFlowQueryState {
    pub(super) witness_requested: bool,
    cache: HashMap<ValueFlowCacheKey, CachedValueFlowAnalysis>,
    diagnostics: Vec<CodeQueryDiagnostic>,
    work: CodeQueryValueFlowWork,
    semantic_budget_exhausted: bool,
    query_budget_exhausted: bool,
    witness_reconstruction_steps: usize,
    /// The execution dependences these endpoints and witnesses marked.
    pub(super) reuse: ReuseVerdict,
}

#[derive(Debug, Clone)]
struct FlowAlternative {
    analysis: Arc<ValueFlowAnalysisResult>,
    meeting: ValueFlowMeeting,
}

#[derive(Debug)]
enum ValueFlowEngine {
    Icfg { reason: String },
    Composition,
}

#[cfg(test)]
thread_local! { pub(super) static DISABLE_WITNESS_RETENTION_13525: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

thread_local! { static FORCE_ICFG_FOR_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
thread_local! { static FRESH_ICFG_RESULTS_FOR_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

#[cfg(any(test, feature = "test-support"))]
pub fn with_icfg_value_flow_engine_for_test<T>(run: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            FORCE_ICFG_FOR_TEST.set(self.0);
        }
    }
    let restore = Restore(FORCE_ICFG_FOR_TEST.replace(true));
    let result = run();
    drop(restore);
    result
}

/// Exercise a set merge with independently owned solver results for one plan.
#[cfg(any(test, feature = "test-support"))]
pub fn with_fresh_icfg_value_flow_results_for_test<T>(run: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            FRESH_ICFG_RESULTS_FOR_TEST.set(self.0);
        }
    }
    let restore = Restore(FRESH_ICFG_RESULTS_FOR_TEST.replace(true));
    let result = with_icfg_value_flow_engine_for_test(run);
    drop(restore);
    result
}

fn select_value_flow_engine(
    workspace: &WorkspaceAnalyzer,
    plan: &ValueFlowPlan,
    witnesses: bool,
) -> Result<ValueFlowEngine, crate::analyzer::semantic::SemanticProviderError> {
    if FORCE_ICFG_FOR_TEST.get() {
        return Ok(ValueFlowEngine::Icfg {
            reason: "test override".into(),
        });
    }
    if witnesses {
        return Ok(ValueFlowEngine::Icfg {
            reason: "witness projection".into(),
        });
    }
    if let Some(reason) = plan.composition_exclusion() {
        return Ok(ValueFlowEngine::Icfg {
            reason: format!("{reason:?}"),
        });
    }
    Ok(
        match workspace.composition_readiness(plan.root().artifact().key())? {
            CompositionReadiness::Ready => ValueFlowEngine::Composition,
            CompositionReadiness::Language => ValueFlowEngine::Icfg {
                reason: "language admission".into(),
            },
            CompositionReadiness::NoRows => ValueFlowEngine::Icfg {
                reason: "no rows".into(),
            },
        },
    )
}

#[cfg(any(test, feature = "test-support"))]
pub fn selected_value_flow_engine_for_test(
    workspace: &WorkspaceAnalyzer,
    plan: &ValueFlowPlan,
    witnesses: bool,
) -> Result<String, crate::analyzer::semantic::SemanticProviderError> {
    Ok(
        match select_value_flow_engine(workspace, plan, witnesses)? {
            ValueFlowEngine::Composition => "composition".into(),
            ValueFlowEngine::Icfg { reason } => format!("icfg:{reason}"),
        },
    )
}

#[derive(Debug, Clone)]
pub(super) struct SemanticFlowEndpointValue {
    pub(super) public: CodeQueryFlowEndpoint,
    plan_ref: ValueFlowPlanRef,
    alternatives: Vec<FlowAlternative>,
    file: ProjectFile,
    byte_span: std::ops::Range<usize>,
}

#[derive(Debug, Clone)]
pub(super) struct SemanticFlowWitnessValue {
    pub(super) public: CodeQueryFlowWitness,
    file: ProjectFile,
    byte_span: std::ops::Range<usize>,
}

impl ValueFlowQueryState {
    pub(super) fn release_file_window(&mut self) {
        self.cache.clear();
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn endpoints(
        &mut self,
        workspace: &WorkspaceAnalyzer,
        workspace_generation: u64,
        analysis_context: Option<&QueryAnalysisContext>,
        procedure: &SemanticProcedureValue,
        plan_ref: &ValueFlowPlanRef,
        semantic_budget: &mut SemanticBudget,
        limits: CodeQueryValueFlowLimits,
        max_materialized_files: usize,
        max_endpoints: usize,
        cancellation: &CancellationToken,
        semantic_model_input: SemanticModelInput,
    ) -> Vec<SemanticFlowEndpointValue> {
        let Some(analysis_context) = analysis_context else {
            push_deduplicated_diagnostic(
                &mut self.diagnostics,
                CodeQueryDiagnosticCode::UnresolvedValueFlowPlanReference,
                Incompleteness::Operational(DerivationExecutionCause::Provider),
                brokk_bifrost_core::bounded_prose!(
                    "value-flow plan reference `{plan_ref}` was not supplied by the host"
                ),
            );
            return Vec::new();
        };
        let Some(handle) = analysis_context.value_flow_handle(workspace.analyzer(), plan_ref)
        else {
            push_deduplicated_diagnostic(
                &mut self.diagnostics,
                CodeQueryDiagnosticCode::UnresolvedValueFlowPlanReference,
                Incompleteness::Operational(DerivationExecutionCause::Provider),
                brokk_bifrost_core::bounded_prose!(
                    "value-flow plan reference `{plan_ref}` is not registered"
                ),
            );
            return Vec::new();
        };
        let registration = match analysis_context.resolve_value_flow(
            workspace_generation,
            &procedure.handle,
            handle,
        ) {
            Ok(registration) => registration,
            Err(error) => {
                brokk_bifrost_core::profiling::note_with(|| {
                    format!(
                        "policy.units unbounded origin={}:{} cause=session:value_flow detail={error:?}",
                        file!(),
                        line!()
                    )
                });
                workspace.analyzer().mark_execution_dependent();
                self.reuse.join_in(EXECUTION_DEPENDENT);
                self.push_context_error(error);
                return Vec::new();
            }
        };
        let plan = Arc::clone(registration.plan());
        let plan_digest = plan.public_fingerprint().to_string();
        let root = plan.root().clone();
        let provider =
            WorkspaceIcfgProvider::with_semantic_model_input(workspace, semantic_model_input);
        let engine = match select_value_flow_engine(workspace, &plan, self.witness_requested) {
            Ok(engine) => engine,
            Err(error) => {
                self.work.failed_solves = self.work.failed_solves.saturating_add(1);
                push_deduplicated_diagnostic(
                    &mut self.diagnostics,
                    CodeQueryDiagnosticCode::ValueFlowProviderFailed,
                    Incompleteness::Operational(DerivationExecutionCause::Provider),
                    brokk_bifrost_core::bounded_prose!("value-flow readiness failed: {error}"),
                );
                return Vec::new();
            }
        };
        match engine {
            ValueFlowEngine::Composition => {
                return self.composed_endpoints(
                    workspace,
                    plan_ref,
                    &plan,
                    &plan_digest,
                    &provider,
                    semantic_budget,
                    limits,
                    max_materialized_files,
                    max_endpoints.min(limits.max_endpoints),
                    cancellation,
                );
            }
            ValueFlowEngine::Icfg { reason } => brokk_bifrost_core::profiling::note_with(|| {
                format!("rql.value_flow engine=icfg reason={reason}")
            }),
        }
        let cache_key = ValueFlowCacheKey {
            root: root.clone(),
            plan_allocation: Arc::as_ptr(&plan) as usize,
            provider_behavior: provider.behavior_identity(),
        };
        let analysis = match (!FRESH_ICFG_RESULTS_FOR_TEST.get()
            && cache_key.provider_behavior.is_reusable())
        .then(|| self.cache.get(&cache_key).cloned())
        .flatten()
        {
            Some(cached) => {
                self.work.cache_hits = self.work.cache_hits.saturating_add(1);
                replay_solver_diagnostics(&mut self.diagnostics, &cached.diagnostics);
                let Some(analysis) = cached.analysis else {
                    return Vec::new();
                };
                analysis
            }
            None => {
                let mut solve_diagnostics = Vec::new();
                self.work.solves = self.work.solves.saturating_add(1);
                let retention = WitnessRetentionLimits::best_effort(
                    1,
                    limits.max_retained_relations,
                    limits.max_retained_bytes,
                )
                .expect("validated CodeQuery value-flow retention limits are positive");
                #[cfg(test)]
                let retention = if DISABLE_WITNESS_RETENTION_13525.get() {
                    WitnessRetentionLimits::disabled()
                } else {
                    retention
                };
                let mut solver_budget = SolverBudget::new(limits.solver_work);
                let mut request = DataflowRequest::new(&mut solver_budget, cancellation);
                let solved = match brokk_bifrost_flow_lib::engine::engine()
                    .solve_value_flow_with_witnesses(
                        &root,
                        &provider,
                        &plan,
                        retention,
                        semantic_budget,
                        &mut request,
                    ) {
                    Ok(solved) => solved,
                    Err(error) => {
                        self.work.failed_solves = self.work.failed_solves.saturating_add(1);
                        brokk_bifrost_core::profiling::note_with(|| {
                            format!(
                                "policy.units unbounded origin={}:{} cause=provider:value_flow_solver detail={error:?}",
                                file!(),
                                line!()
                            )
                        });
                        workspace.analyzer().mark_execution_dependent();
                        self.reuse.join_in(EXECUTION_DEPENDENT);
                        push_deduplicated_diagnostic(
                            &mut solve_diagnostics,
                            CodeQueryDiagnosticCode::ValueFlowProviderFailed,
                            Incompleteness::Operational(DerivationExecutionCause::Provider),
                            brokk_bifrost_core::bounded_prose!(
                                "value-flow analysis failed: {error}"
                            ),
                        );
                        replay_solver_diagnostics(&mut self.diagnostics, &solve_diagnostics);
                        if cache_key.provider_behavior.is_reusable() {
                            self.cache.insert(
                                cache_key,
                                CachedValueFlowAnalysis {
                                    analysis: None,
                                    diagnostics: solve_diagnostics.into(),
                                },
                            );
                        }
                        return Vec::new();
                    }
                };
                self.work.reached_rows = self
                    .work
                    .reached_rows
                    .saturating_add(saturating_u64(solved.result().reached().len()));
                self.work.meetings = self
                    .work
                    .meetings
                    .saturating_add(saturating_u64(solved.meetings().len()));
                match solved.result().termination() {
                    SolverTermination::FixedPoint => {
                        self.work.fixed_point_solves =
                            self.work.fixed_point_solves.saturating_add(1)
                    }
                    SolverTermination::Cancelled => {
                        self.work.cancelled_solves = self.work.cancelled_solves.saturating_add(1);
                        push_deduplicated_diagnostic(
                            &mut solve_diagnostics,
                            CodeQueryDiagnosticCode::Cancelled,
                            Incompleteness::Operational(DerivationExecutionCause::Provider),
                            brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                                "value-flow solver was cancelled",
                            ),
                        );
                    }
                    SolverTermination::ExceededBudget(exceeded) => {
                        self.work.budget_exhausted_solves =
                            self.work.budget_exhausted_solves.saturating_add(1);
                        brokk_bifrost_core::profiling::note_with(|| {
                            format!(
                                "policy.units unbounded origin={}:{} cause=budget:solver",
                                file!(),
                                line!()
                            )
                        });
                        workspace.analyzer().mark_execution_dependent();
                        self.reuse.join_in(EXECUTION_DEPENDENT);
                        push_deduplicated_diagnostic(
                            &mut solve_diagnostics,
                            CodeQueryDiagnosticCode::ValueFlowSolverBudgetExhausted,
                            Incompleteness::Operational(DerivationExecutionCause::Budget),
                            brokk_bifrost_core::bounded_prose!("{exceeded}"),
                        );
                    }
                }
                Self::record_semantic_status(
                    plan.discovery_status()
                        .merge(plan.public_semantic_status(solved.result())),
                    &mut self.semantic_budget_exhausted,
                    &mut solve_diagnostics,
                );
                if !solved.is_complete() {
                    push_deduplicated_diagnostic(
                        &mut solve_diagnostics,
                        CodeQueryDiagnosticCode::ValueFlowAnalysisPartial,
                        Incompleteness::Operational(DerivationExecutionCause::Provider),
                        brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                            "value-flow analysis retained incomplete semantic evidence",
                        ),
                    );
                }
                let analysis = Arc::new(ValueFlowAnalysisResult {
                    plan,
                    plan_digest,
                    result: Arc::new(solved),
                });
                replay_solver_diagnostics(&mut self.diagnostics, &solve_diagnostics);
                if cache_key.provider_behavior.is_reusable() {
                    self.cache.insert(
                        cache_key,
                        CachedValueFlowAnalysis {
                            analysis: Some(Arc::clone(&analysis)),
                            diagnostics: solve_diagnostics.into(),
                        },
                    );
                }
                analysis
            }
        };
        self.project_endpoints(
            workspace,
            plan_ref,
            analysis,
            max_endpoints.min(limits.max_endpoints),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn composed_endpoints(
        &mut self,
        workspace: &WorkspaceAnalyzer,
        plan_ref: &ValueFlowPlanRef,
        plan: &ValueFlowPlan,
        plan_digest: &str,
        icfg: &WorkspaceIcfgProvider<'_>,
        semantic_budget: &mut SemanticBudget,
        limits: CodeQueryValueFlowLimits,
        max_materialized_files: usize,
        max_endpoints: usize,
        cancellation: &CancellationToken,
    ) -> Vec<SemanticFlowEndpointValue> {
        let provider =
            brokk_bifrost_flow_lib::value_flow::provider::WorkspaceValueFlowProvider::with_oracle(
                icfg.oracle().clone(),
                icfg.behavior_identity(),
                ValueFlowCache::new(limits.max_retained_bytes as u64),
            );
        let composition = UnitCompositionProvider::new(
            workspace,
            provider,
            plan,
            SemanticExecutionBudget::new(max_materialized_files),
            limits.max_endpoints,
            limits.max_retained_bytes,
        );
        let budget = CompositionBudget {
            max_procedures: semantic_budget.remaining().procedures,
            max_hops: limits.max_retained_relations,
            max_callers_per_procedure: limits.max_endpoints,
        };
        let mut request = SemanticRequest::new(semantic_budget, cancellation);
        let outcome = match search_value_flow(plan, &composition, budget, &mut request) {
            Ok(outcome) => outcome,
            Err(error) => {
                self.work.failed_solves = self.work.failed_solves.saturating_add(1);
                push_deduplicated_diagnostic(
                    &mut self.diagnostics,
                    CodeQueryDiagnosticCode::ValueFlowProviderFailed,
                    Incompleteness::Operational(DerivationExecutionCause::Provider),
                    brokk_bifrost_core::bounded_prose!("value-flow composition failed: {error}"),
                );
                return Vec::new();
            }
        };
        self.work.solves = self.work.solves.saturating_add(1);
        let complete = plan.discovery_complete() && outcome.incomplete.is_empty();
        if complete {
            self.work.fixed_point_solves = self.work.fixed_point_solves.saturating_add(1);
        } else if plan.discovery_status() == SemanticInputStatus::Complete {
            push_deduplicated_diagnostic(
                &mut self.diagnostics,
                CodeQueryDiagnosticCode::ValueFlowAnalysisPartial,
                Incompleteness::Operational(DerivationExecutionCause::Provider),
                brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                    format_args!(
                        "value-flow composition retained incomplete evidence: {:?}",
                        outcome.incomplete
                    ),
                    format_args!("value-flow composition retained incomplete evidence"),
                    outcome.incomplete.iter(),
                ),
            );
        }
        Self::record_semantic_status(
            plan.discovery_status(),
            &mut self.semantic_budget_exhausted,
            &mut self.diagnostics,
        );
        let (status, reason) = public_semantic_status(plan.discovery_status(), complete);
        let mut projected = Vec::new();
        for (sink_id, sink) in plan.sinks() {
            let sink_public = public_event(workspace, plan_ref, "sink", sink);
            let mut reached = outcome
                .pairs
                .iter()
                .filter(|pair| pair.sink == sink_id)
                .collect::<Vec<_>>();
            reached.sort_unstable_by_key(|pair| pair.source.index());
            for pair in &reached {
                if projected.len() >= max_endpoints {
                    self.record_endpoint_budget(1);
                    return projected;
                }
                let source = plan
                    .sources()
                    .nth(pair.source.index())
                    .map(|(_, source)| source)
                    .expect("composition's source index belongs to the registered plan");
                let mut qualities = pair
                    .paths
                    .iter()
                    .map(|(_, quality)| {
                        super::results::public_semantic_evidence(
                            quality.proven,
                            quality.complete,
                            None,
                            None,
                        )
                    })
                    .collect::<Vec<_>>();
                qualities.sort_unstable_by_key(|quality| {
                    (quality.proof.label(), quality.completeness.label())
                });
                qualities.dedup();
                let locator = sink.key().site();
                projected.push(SemanticFlowEndpointValue {
                    public: CodeQueryFlowEndpoint {
                        id: endpoint_id(plan_ref, plan_digest, source, sink),
                        plan_ref: plan_ref.to_string(),
                        source: Some(public_event(workspace, plan_ref, "source", source)),
                        sink: sink_public.clone(),
                        reachability: CodeQueryFlowReachability::Reached,
                        certainty: Some(
                            if pair.paths.iter().any(|(_, quality)| quality.is_certain()) {
                                CodeQueryFlowCertainty::Exact
                            } else {
                                CodeQueryFlowCertainty::May
                            },
                        ),
                        ambiguous: plan.has_ambiguous_dispatch(),
                        status,
                        reason: reason.clone(),
                        path: locator.path().as_str().to_string(),
                        language: locator.language().config_label(),
                        range: locator_range(workspace, locator),
                        path_qualities: qualities,
                        retained_witnesses: 0,
                        omitted_witnesses: 0,
                    },
                    plan_ref: plan_ref.clone(),
                    alternatives: Vec::new(),
                    file: locator_file(workspace, locator),
                    byte_span: locator_span(locator),
                });
            }
            if reached.is_empty() {
                if projected.len() >= max_endpoints {
                    self.record_endpoint_budget(1);
                    return projected;
                }
                let reachability = if complete {
                    CodeQueryFlowReachability::NotReached
                } else {
                    CodeQueryFlowReachability::Inconclusive
                };
                let locator = sink.key().site();
                projected.push(SemanticFlowEndpointValue {
                    public: CodeQueryFlowEndpoint {
                        id: negative_endpoint_id(plan_ref, &sink_public.id, reachability),
                        plan_ref: plan_ref.to_string(),
                        source: None,
                        sink: sink_public,
                        reachability,
                        certainty: None,
                        ambiguous: plan.has_ambiguous_dispatch(),
                        status,
                        reason: reason.clone(),
                        path: locator.path().as_str().to_string(),
                        language: locator.language().config_label(),
                        range: locator_range(workspace, locator),
                        path_qualities: Vec::new(),
                        retained_witnesses: 0,
                        omitted_witnesses: 0,
                    },
                    plan_ref: plan_ref.clone(),
                    alternatives: Vec::new(),
                    file: locator_file(workspace, locator),
                    byte_span: locator_span(locator),
                });
            }
            self.work.sink_outcomes = self.work.sink_outcomes.saturating_add(1);
        }
        projected
    }

    fn project_endpoints(
        &mut self,
        workspace: &WorkspaceAnalyzer,
        plan_ref: &ValueFlowPlanRef,
        analysis: Arc<ValueFlowAnalysisResult>,
        max_endpoints: usize,
    ) -> Vec<SemanticFlowEndpointValue> {
        let semantic_status = analysis_semantic_status(&analysis);
        let (status, reason) = public_status(semantic_status, &analysis.result);
        let ambiguous = analysis.plan.has_ambiguous_dispatch()
            || matches!(
                analysis.plan.discovery_status(),
                SemanticInputStatus::Ambiguous
            )
            || matches!(
                analysis
                    .plan
                    .public_semantic_status(analysis.result.result()),
                SemanticInputStatus::Ambiguous
            );
        let mut meetings_by_sink = HashMap::default();
        for meeting in analysis.result.meetings() {
            meetings_by_sink
                .entry(meeting.sink())
                .or_insert_with(Vec::new)
                .push(meeting);
        }
        let mut projected = Vec::new();
        'sinks: for (sink_id, sink) in analysis.plan.sinks() {
            if projected.len() >= max_endpoints {
                self.record_endpoint_budget(1);
                break;
            }
            let sink_public = public_event(workspace, plan_ref, "sink", sink);
            match meetings_by_sink.remove(&sink_id) {
                Some(meetings) => {
                    // Summary entries and contexts are alternative derivations
                    // of one existential answer for each source/sink pair.
                    // Keep every original meeting for its own witnesses.
                    let mut groups: Vec<(
                        brokk_bifrost_flow_lib::value_flow::ValueFlowSourceId,
                        Vec<ValueFlowMeeting>,
                    )> = Vec::new();
                    for meeting in meetings {
                        if let Some((_, alternatives)) = groups
                            .iter_mut()
                            .find(|(source, _)| *source == meeting.source())
                        {
                            alternatives.push(meeting.clone());
                        } else {
                            groups.push((meeting.source(), vec![meeting.clone()]));
                        }
                    }
                    for (source_id, alternatives) in groups {
                        if projected.len() >= max_endpoints {
                            self.record_endpoint_budget(1);
                            break 'sinks;
                        }
                        let source = analysis
                            .plan
                            .source(source_id)
                            .expect("validated meeting source resolves");
                        let source_public = public_event(workspace, plan_ref, "source", source);
                        let locator = sink.key().site();
                        let mut path_qualities = Vec::new();
                        let mut retained_witnesses = 0usize;
                        let mut exact = false;
                        for meeting in &alternatives {
                            exact |= meeting.may_status() == ValueFlowMayStatus::Proven;
                            retained_witnesses = retained_witnesses
                                .saturating_add(meeting.path_qualities().iter().count());
                            for quality in meeting.path_qualities().iter().map(public_path_quality)
                            {
                                if !path_qualities.contains(&quality) {
                                    path_qualities.push(quality);
                                }
                            }
                        }
                        path_qualities.sort_unstable_by(|left, right| {
                            (left.proof.label(), left.completeness.label(), &left.reason).cmp(&(
                                right.proof.label(),
                                right.completeness.label(),
                                &right.reason,
                            ))
                        });
                        projected.push(SemanticFlowEndpointValue {
                            public: CodeQueryFlowEndpoint {
                                id: endpoint_id(plan_ref, &analysis.plan_digest, source, sink),
                                plan_ref: plan_ref.to_string(),
                                source: Some(source_public),
                                sink: sink_public.clone(),
                                reachability: CodeQueryFlowReachability::Reached,
                                certainty: Some(if exact {
                                    CodeQueryFlowCertainty::Exact
                                } else {
                                    CodeQueryFlowCertainty::May
                                }),
                                ambiguous,
                                status,
                                reason: reason.clone(),
                                path: locator.path().as_str().to_string(),
                                language: locator.language().config_label(),
                                range: locator_range(workspace, locator),
                                path_qualities,
                                // Endpoint-only queries cannot retrieve witnesses. Keep
                                // the public count independent of the selected engine.
                                retained_witnesses: if self.witness_requested {
                                    retained_witnesses
                                } else {
                                    0
                                },
                                omitted_witnesses: 0,
                            },
                            plan_ref: plan_ref.clone(),
                            alternatives: if self.witness_requested {
                                alternatives
                                    .into_iter()
                                    .map(|meeting| FlowAlternative {
                                        analysis: Arc::clone(&analysis),
                                        meeting,
                                    })
                                    .collect()
                            } else {
                                Vec::new()
                            },
                            file: locator_file(workspace, locator),
                            byte_span: locator_span(locator),
                        });
                    }
                }
                None => {
                    let reachability = if analysis.result.is_complete() {
                        CodeQueryFlowReachability::NotReached
                    } else {
                        CodeQueryFlowReachability::Inconclusive
                    };
                    let locator = sink.key().site();
                    projected.push(SemanticFlowEndpointValue {
                        public: CodeQueryFlowEndpoint {
                            id: negative_endpoint_id(plan_ref, &sink_public.id, reachability),
                            plan_ref: plan_ref.to_string(),
                            source: None,
                            sink: sink_public,
                            reachability,
                            certainty: None,
                            ambiguous,
                            status,
                            reason: reason.clone(),
                            path: locator.path().as_str().to_string(),
                            language: locator.language().config_label(),
                            range: locator_range(workspace, locator),
                            path_qualities: Vec::new(),
                            retained_witnesses: 0,
                            omitted_witnesses: 0,
                        },
                        plan_ref: plan_ref.clone(),
                        alternatives: Vec::new(),
                        file: locator_file(workspace, locator),
                        byte_span: locator_span(locator),
                    });
                }
            }
            self.work.sink_outcomes = self.work.sink_outcomes.saturating_add(1);
        }
        projected
    }

    pub(super) fn witnesses(
        &mut self,
        workspace: &WorkspaceAnalyzer,
        endpoint: &SemanticFlowEndpointValue,
        traversal: &WitnessTraversal,
        limits: CodeQueryValueFlowLimits,
    ) -> Vec<SemanticFlowWitnessValue> {
        if endpoint.alternatives.is_empty() {
            return Vec::new();
        }
        let query_max_steps = traversal
            .max_steps
            .unwrap_or(limits.max_witness_steps)
            .min(limits.max_witness_steps);
        let query_max_bytes = traversal
            .max_bytes
            .unwrap_or(limits.max_witness_bytes)
            .min(limits.max_witness_bytes);
        let mut values = Vec::new();
        let mut alternatives = endpoint.alternatives.iter().collect::<Vec<_>>();
        alternatives.sort_by_cached_key(|alternative| {
            (
                format!("{:?}", alternative.meeting.entry()),
                format!("{:?}", alternative.meeting.point()),
                alternative.meeting.reached_index(),
            )
        });
        for (witness_index, (alternative, quality)) in alternatives
            .into_iter()
            .flat_map(|alternative| {
                alternative
                    .meeting
                    .path_qualities()
                    .iter()
                    .map(move |quality| (alternative, quality))
            })
            .enumerate()
        {
            let remaining_witnesses = limits
                .max_witnesses
                .saturating_sub(usize::try_from(self.work.witnesses).unwrap_or(usize::MAX));
            let remaining_steps = limits
                .max_total_witness_steps
                .saturating_sub(self.witness_reconstruction_steps);
            let remaining_expansions = limits.max_total_witness_expansions.saturating_sub(
                usize::try_from(self.work.witness_expansions).unwrap_or(usize::MAX),
            );
            let remaining_bytes = limits
                .max_total_witness_bytes
                .saturating_sub(usize::try_from(self.work.witness_bytes).unwrap_or(usize::MAX));
            if remaining_witnesses == 0
                || remaining_steps == 0
                || remaining_expansions == 0
                || remaining_bytes == 0
            {
                self.record_witness_budget(1);
                break;
            }
            let reconstruction = WitnessReconstructionLimits::new(
                limits.max_witness_steps.min(remaining_steps),
                limits.max_witness_expansions.min(remaining_expansions),
            )
            .expect("positive remaining CodeQuery value-flow witness budget");
            // Every error here is an invariant breach (#13525), never input: RQL always
            // enables retention (RetentionDisabled); the meeting comes from this result
            // (TargetNotInResult); `quality` comes from the meeting's own path_qualities,
            // so the result retained it (QualityNotRetained); and InvalidEvidence checks
            // internal topology. Byte-capped retention returns Ok with a truncation
            // marker. If this ever asks for a quality the meeting did not retain,
            // QualityNotRetained becomes a typed truncation instead, as in the taint
            // engine (bifrost-flow taint/finding.rs).
            let witness = alternative
                .analysis
                .result
                .witness_for_meeting(&alternative.meeting, quality, reconstruction)
                .unwrap_or_else(|error| {
                    panic!("value-flow witness reconstruction invariant failed: {error:?}")
                });
            self.work.witness_expansions = self
                .work
                .witness_expansions
                .saturating_add(saturating_u64(witness.work().evidence_expansions()));
            self.witness_reconstruction_steps = self
                .witness_reconstruction_steps
                .saturating_add(witness.work().emitted_steps());
            let (steps, retained_bytes, removed_steps) = retain_prefix_by_bytes(
                witness.steps().iter().map(|step| {
                    public_flow_witness_step(workspace, step, |fact_id| {
                        public_fact_symbol(
                            workspace,
                            &endpoint.plan_ref,
                            &alternative.analysis.plan,
                            &alternative.analysis.result,
                            fact_id,
                        )
                    })
                }),
                query_max_steps.min(remaining_steps),
                query_max_bytes.min(remaining_bytes),
                |step| serde_json::to_vec(step).map_or(usize::MAX, |bytes| bytes.len()),
            );
            let truncated = witness.truncated() || removed_steps > 0;
            if truncated {
                self.work.witness_truncated = true;
            }
            if removed_steps > 0 {
                brokk_bifrost_core::profiling::note_with(|| {
                    format!(
                        "policy.units unbounded origin={}:{} cause=budget:witness_steps",
                        file!(),
                        line!()
                    )
                });
                workspace.analyzer().mark_execution_dependent();
                self.reuse.join_in(EXECUTION_DEPENDENT);
                push_deduplicated_diagnostic(
                    &mut self.diagnostics,
                    CodeQueryDiagnosticCode::ValueFlowWitnessTruncated,
                    Incompleteness::Operational(DerivationExecutionCause::Budget),
                    brokk_bifrost_core::bounded_prose!(
                        "value-flow witness projection omitted at least {removed_steps} step(s)"
                    ),
                );
            } else if witness.truncated() {
                brokk_bifrost_core::profiling::note_with(|| {
                    format!(
                        "policy.units unbounded origin={}:{} cause=budget:witness",
                        file!(),
                        line!()
                    )
                });
                workspace.analyzer().mark_execution_dependent();
                self.reuse.join_in(EXECUTION_DEPENDENT);
                push_deduplicated_diagnostic(
                    &mut self.diagnostics,
                    CodeQueryDiagnosticCode::ValueFlowWitnessTruncated,
                    Incompleteness::Operational(DerivationExecutionCause::Budget),
                    brokk_bifrost_core::bounded_prose!(
                        "value-flow witness reconstruction or retention omitted at least {} step(s)",
                        witness.omitted_steps_lower_bound()
                    ),
                );
            }
            self.work.witnesses = self.work.witnesses.saturating_add(1);
            self.work.witness_steps = self
                .work
                .witness_steps
                .saturating_add(saturating_u64(steps.len()));
            self.work.witness_bytes = self
                .work
                .witness_bytes
                .saturating_add(saturating_u64(retained_bytes));
            let id = witness_id(&endpoint.public.id, witness_index, quality);
            let mut public_evidence = public_path_quality(quality);
            if truncated {
                public_evidence.completeness = CodeQuerySemanticCompleteness::Partial;
                public_evidence.reason = Some(if removed_steps > 0 {
                    format!("query witness limits omitted at least {removed_steps} step(s)")
                } else if witness.retention_truncated() {
                    "retained witness evidence was exhausted during the solver run".to_string()
                } else {
                    format!(
                        "witness reconstruction omitted at least {} step(s)",
                        witness.omitted_steps_lower_bound()
                    )
                });
            }
            values.push(SemanticFlowWitnessValue {
                public: CodeQueryFlowWitness {
                    id,
                    endpoint_id: endpoint.public.id.clone(),
                    plan_ref: endpoint.public.plan_ref.clone(),
                    witness_index,
                    path: endpoint.public.path.clone(),
                    language: endpoint.public.language,
                    range: endpoint.public.range,
                    evidence: public_evidence,
                    steps,
                    retained_bytes,
                    truncated,
                    omitted_steps_lower_bound: witness
                        .omitted_steps_lower_bound()
                        .saturating_add(removed_steps),
                    alternatives_truncated: witness.alternatives_truncated(),
                    retention_truncated: witness.retention_truncated(),
                },
                file: endpoint.file.clone(),
                byte_span: endpoint.byte_span.clone(),
            });
        }
        values
    }

    fn record_endpoint_budget(&mut self, omitted_lower_bound: usize) {
        self.query_budget_exhausted = true;
        self.work.endpoint_truncated = true;
        self.work.omitted_endpoints = self
            .work
            .omitted_endpoints
            .saturating_add(saturating_u64(omitted_lower_bound));
        push_deduplicated_diagnostic(
            &mut self.diagnostics,
            CodeQueryDiagnosticCode::PipelineBudgetExhausted,
            Incompleteness::Operational(DerivationExecutionCause::Budget),
            brokk_bifrost_core::bounded_prose!(
                "value-flow endpoint projection omitted at least {omitted_lower_bound} endpoint(s)"
            ),
        );
    }

    fn record_witness_budget(&mut self, omitted_lower_bound: usize) {
        self.query_budget_exhausted = true;
        record_omitted_witnesses(
            &mut self.work.witness_truncated,
            &mut self.work.omitted_witnesses,
            omitted_lower_bound,
        );
        push_deduplicated_diagnostic(
            &mut self.diagnostics,
            CodeQueryDiagnosticCode::ValueFlowWitnessTruncated,
            Incompleteness::Operational(DerivationExecutionCause::Budget),
            brokk_bifrost_core::bounded_prose!(
                "value-flow request witness budget omitted at least {omitted_lower_bound} witness(es)"
            ),
        );
    }

    fn record_semantic_status(
        status: SemanticInputStatus,
        semantic_budget_exhausted: &mut bool,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) {
        match status {
            SemanticInputStatus::Unsupported { capability } => push_deduplicated_diagnostic(
                diagnostics,
                CodeQueryDiagnosticCode::ValueFlowCapabilityUnsupported,
                Incompleteness::Operational(DerivationExecutionCause::Provider),
                brokk_bifrost_core::bounded_prose!(
                    "value-flow analysis requires unsupported semantic capability `{}`",
                    capability.label()
                ),
            ),
            SemanticInputStatus::ExceededBudget { exceeded } => {
                *semantic_budget_exhausted = true;
                push_deduplicated_diagnostic(
                    diagnostics,
                    CodeQueryDiagnosticCode::SemanticBudgetExhausted,
                    Incompleteness::Operational(DerivationExecutionCause::Budget),
                    brokk_bifrost_core::bounded_output::BoundedProse::format_reserving(
                        brokk_bifrost_core::bounded_output::BUDGET_ANNOTATION_RESERVE,
                        format_args!("value-flow semantic input exceeded its budget: {exceeded}"),
                    ),
                );
            }
            SemanticInputStatus::Cancelled => push_deduplicated_diagnostic(
                diagnostics,
                CodeQueryDiagnosticCode::Cancelled,
                Incompleteness::Operational(DerivationExecutionCause::Provider),
                brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                    "value-flow semantic input materialization was cancelled",
                ),
            ),
            SemanticInputStatus::Ambiguous
            | SemanticInputStatus::Unknown
            | SemanticInputStatus::Unproven => push_deduplicated_diagnostic(
                diagnostics,
                CodeQueryDiagnosticCode::ValueFlowAnalysisPartial,
                Incompleteness::Operational(DerivationExecutionCause::Provider),
                brokk_bifrost_core::bounded_prose!(
                    "value-flow semantic input is {}",
                    status.label()
                ),
            ),
            SemanticInputStatus::Complete => {}
        }
    }

    fn push_context_error(&mut self, error: QueryAnalysisContextError) {
        if matches!(
            error,
            QueryAnalysisContextError::ValidationBudgetExceeded { .. }
        ) {
            self.semantic_budget_exhausted = true;
        }
        let code = match error {
            QueryAnalysisContextError::UnresolvedValueFlowPlanReference { .. } => {
                CodeQueryDiagnosticCode::UnresolvedValueFlowPlanReference
            }
            QueryAnalysisContextError::ValueFlowRootMismatch => {
                CodeQueryDiagnosticCode::ValueFlowRootMismatch
            }
            QueryAnalysisContextError::StaleValueFlowPlanHandle => {
                CodeQueryDiagnosticCode::ValueFlowHandleStale
            }
            QueryAnalysisContextError::Cancelled => CodeQueryDiagnosticCode::Cancelled,
            QueryAnalysisContextError::ValidationBudgetExceeded { .. } => {
                CodeQueryDiagnosticCode::SemanticBudgetExhausted
            }
            _ => CodeQueryDiagnosticCode::ValueFlowRegistrationStale,
        };
        push_deduplicated_diagnostic(
            &mut self.diagnostics,
            code,
            super::context_error_incompleteness(&error),
            brokk_bifrost_core::bounded_output::BoundedProse::format_reserving(
                if code == CodeQueryDiagnosticCode::SemanticBudgetExhausted {
                    brokk_bifrost_core::bounded_output::BUDGET_ANNOTATION_RESERVE
                } else {
                    0
                },
                format_args!("{error}"),
            ),
        );
    }

    pub(super) fn take_diagnostics(&mut self) -> Vec<CodeQueryDiagnostic> {
        std::mem::take(&mut self.diagnostics)
    }

    pub(super) const fn work(&self) -> CodeQueryValueFlowWork {
        self.work
    }

    pub(super) const fn semantic_budget_exhausted(&self) -> bool {
        self.semantic_budget_exhausted
    }

    pub(super) const fn query_budget_exhausted(&self) -> bool {
        self.query_budget_exhausted
    }
}

impl SemanticFlowEndpointValue {
    /// Witness alternatives retain their analysis plan's artifact handles.
    pub(super) fn retains_semantic_artifact(&self) -> bool {
        !self.alternatives.is_empty()
    }

    /// Equal IDs denote one source/sink proposition. Retain every distinct
    /// derivation with its own analysis owner for later witness reconstruction.
    pub(super) fn merge_evidence(&mut self, other: Self) {
        debug_assert_eq!(self.public.id, other.public.id);
        debug_assert_eq!(self.public.source, other.public.source);
        debug_assert_eq!(self.public.sink, other.public.sink);
        if other.public.certainty == Some(CodeQueryFlowCertainty::Exact) {
            self.public.certainty = other.public.certainty;
        }
        self.public.ambiguous |= other.public.ambiguous;
        if flow_status_rank(other.public.status) > flow_status_rank(self.public.status)
            || (self.public.status == other.public.status
                && other.public.reason < self.public.reason)
        {
            self.public.status = other.public.status;
            self.public.reason = other.public.reason;
        }
        self.public.omitted_witnesses = self
            .public
            .omitted_witnesses
            .max(other.public.omitted_witnesses);
        for quality in other.public.path_qualities {
            if !self.public.path_qualities.contains(&quality) {
                self.public.path_qualities.push(quality);
            }
        }
        self.public.path_qualities.sort_unstable_by(|left, right| {
            (left.proof.label(), left.completeness.label(), &left.reason).cmp(&(
                right.proof.label(),
                right.completeness.label(),
                &right.reason,
            ))
        });
        for alternative in other.alternatives {
            if self.alternatives.iter().any(|kept| {
                Arc::ptr_eq(&kept.analysis.result, &alternative.analysis.result)
                    && kept.meeting.reached_index() == alternative.meeting.reached_index()
            }) {
                continue;
            }
            self.public.retained_witnesses = self
                .public
                .retained_witnesses
                .saturating_add(alternative.meeting.path_qualities().iter().count());
            self.alternatives.push(alternative);
        }
    }

    pub(super) fn key(&self) -> &str {
        &self.public.id
    }

    pub(super) fn file(&self) -> &ProjectFile {
        &self.file
    }

    pub(super) fn byte_span(&self) -> std::ops::Range<usize> {
        self.byte_span.clone()
    }

    pub(super) fn public_ref(&self) -> super::CodeQueryResultRef {
        super::CodeQueryResultRef::FlowEndpoint {
            id: self.public.id.clone(),
            plan_ref: self.public.plan_ref.clone(),
            path: self.public.path.clone(),
            range: self.public.range,
        }
    }
}

fn flow_status_rank(status: CodeQueryFlowStatus) -> u8 {
    match status {
        CodeQueryFlowStatus::Complete => 0,
        CodeQueryFlowStatus::Partial => 1,
        CodeQueryFlowStatus::Ambiguous => 2,
        CodeQueryFlowStatus::Unproven => 3,
        CodeQueryFlowStatus::Unknown => 4,
        CodeQueryFlowStatus::Unsupported => 5,
        CodeQueryFlowStatus::SemanticBudgetExhausted
        | CodeQueryFlowStatus::SolverBudgetExhausted => 6,
        CodeQueryFlowStatus::SemanticCancelled
        | CodeQueryFlowStatus::SolverCancelled
        | CodeQueryFlowStatus::QueryCancelled => 7,
    }
}

#[cfg(all(test, feature = "query-result-fixtures"))]
mod endpoint_merge_properties {
    use super::super::results::{CodeQuerySemanticCompleteness, CodeQuerySemanticProof};
    use super::*;

    fn quality(proven: bool, complete: bool) -> CodeQuerySemanticEvidence {
        CodeQuerySemanticEvidence::new(
            if proven {
                CodeQuerySemanticProof::Proven
            } else {
                CodeQuerySemanticProof::Unproven
            },
            if complete {
                CodeQuerySemanticCompleteness::Complete
            } else {
                CodeQuerySemanticCompleteness::Partial
            },
            None,
        )
    }

    fn endpoint(
        certainty: CodeQueryFlowCertainty,
        status: CodeQueryFlowStatus,
        qualities: Vec<CodeQuerySemanticEvidence>,
    ) -> SemanticFlowEndpointValue {
        let public = CodeQueryFlowEndpoint {
            id: "same-pair".into(),
            plan_ref: "test:pair".into(),
            reachability: CodeQueryFlowReachability::Reached,
            certainty: Some(certainty),
            status,
            path_qualities: qualities,
            ..Default::default()
        };
        SemanticFlowEndpointValue {
            public,
            plan_ref: "test:pair".parse().unwrap(),
            alternatives: Vec::new(),
            file: ProjectFile::new(std::env::current_dir().unwrap(), "pair.rs"),
            byte_span: 0..0,
        }
    }

    #[test]
    fn may_alternatives_do_not_synthesize_exact_and_merge_is_order_independent() {
        let left = endpoint(
            CodeQueryFlowCertainty::May,
            CodeQueryFlowStatus::Complete,
            vec![quality(true, false)],
        );
        let right = endpoint(
            CodeQueryFlowCertainty::May,
            CodeQueryFlowStatus::Unknown,
            vec![quality(false, true)],
        );
        let mut forward = left.clone();
        forward.merge_evidence(right.clone());
        let mut reverse = right;
        reverse.merge_evidence(left);
        assert_eq!(forward.public, reverse.public);
        assert_eq!(forward.public.certainty, Some(CodeQueryFlowCertainty::May));
        assert_eq!(forward.public.status, CodeQueryFlowStatus::Unknown);
        assert_eq!(forward.public.path_qualities.len(), 2);
        let once = forward.public.clone();
        forward.merge_evidence(reverse);
        assert_eq!(forward.public, once);
    }

    #[test]
    fn actual_exact_alternative_survives_a_may_alternative() {
        let mut may = endpoint(
            CodeQueryFlowCertainty::May,
            CodeQueryFlowStatus::Unknown,
            vec![quality(false, true)],
        );
        let exact = endpoint(
            CodeQueryFlowCertainty::Exact,
            CodeQueryFlowStatus::Complete,
            vec![quality(true, true)],
        );
        may.merge_evidence(exact);
        assert_eq!(may.public.certainty, Some(CodeQueryFlowCertainty::Exact));
        assert_eq!(may.public.status, CodeQueryFlowStatus::Unknown);
        assert_eq!(may.public.path_qualities.len(), 2);
    }
}

impl SemanticFlowWitnessValue {
    pub(super) fn key(&self) -> &str {
        &self.public.id
    }

    pub(super) fn file(&self) -> &ProjectFile {
        &self.file
    }

    pub(super) fn byte_span(&self) -> std::ops::Range<usize> {
        self.byte_span.clone()
    }

    pub(super) fn public_ref(&self) -> super::CodeQueryResultRef {
        super::CodeQueryResultRef::FlowWitness {
            id: self.public.id.clone(),
            endpoint_id: self.public.endpoint_id.clone(),
            path: self.public.path.clone(),
            range: self.public.range,
        }
    }
}

fn analysis_semantic_status(analysis: &ValueFlowAnalysisResult) -> SemanticInputStatus {
    analysis.plan.discovery_status().merge(
        analysis
            .plan
            .public_semantic_status(analysis.result.result()),
    )
}

fn public_status(
    semantic_status: SemanticInputStatus,
    result: &ValueFlowSummaryResult,
) -> (CodeQueryFlowStatus, Option<String>) {
    let semantic = public_semantic_status(semantic_status, result.is_complete());
    let solver = match result.result().termination() {
        SolverTermination::FixedPoint => PublicSolverOutcome::FixedPoint,
        SolverTermination::Cancelled => PublicSolverOutcome::Cancelled,
        SolverTermination::ExceededBudget(exceeded) => {
            PublicSolverOutcome::BudgetExhausted(exceeded.to_string())
        }
    };
    apply_solver_outcome(semantic, solver)
}

fn public_semantic_status(
    semantic_status: SemanticInputStatus,
    result_complete: bool,
) -> (CodeQueryFlowStatus, Option<String>) {
    if result_complete && matches!(semantic_status, SemanticInputStatus::Complete) {
        return (CodeQueryFlowStatus::Complete, None);
    }
    match semantic_status {
        SemanticInputStatus::Complete => (
            CodeQueryFlowStatus::Partial,
            Some("value-flow analysis retained incomplete semantic evidence".to_owned()),
        ),
        SemanticInputStatus::Ambiguous => (
            CodeQueryFlowStatus::Ambiguous,
            Some("semantic input retained ambiguous alternatives".to_owned()),
        ),
        SemanticInputStatus::Unknown => (
            CodeQueryFlowStatus::Unknown,
            Some("semantic input could not establish the requested relation".to_owned()),
        ),
        SemanticInputStatus::Unproven => (
            CodeQueryFlowStatus::Unproven,
            Some("semantic input retained an unproven relation".to_owned()),
        ),
        SemanticInputStatus::Unsupported { capability } => (
            CodeQueryFlowStatus::Unsupported,
            Some(format!(
                "semantic capability `{}` is unsupported",
                capability.label()
            )),
        ),
        SemanticInputStatus::ExceededBudget { exceeded } => (
            CodeQueryFlowStatus::SemanticBudgetExhausted,
            Some(exceeded.to_string()),
        ),
        SemanticInputStatus::Cancelled => (
            CodeQueryFlowStatus::SemanticCancelled,
            Some("semantic input construction was cancelled".to_owned()),
        ),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PublicSolverOutcome {
    FixedPoint,
    BudgetExhausted(String),
    Cancelled,
}

fn apply_solver_outcome(
    semantic: (CodeQueryFlowStatus, Option<String>),
    solver: PublicSolverOutcome,
) -> (CodeQueryFlowStatus, Option<String>) {
    let (semantic_status, semantic_reason) = semantic;
    match solver {
        PublicSolverOutcome::FixedPoint => (semantic_status, semantic_reason),
        PublicSolverOutcome::BudgetExhausted(solver_reason) => (
            CodeQueryFlowStatus::SolverBudgetExhausted,
            Some(combine_solver_and_semantic_reason(
                solver_reason,
                semantic_status,
                semantic_reason,
            )),
        ),
        PublicSolverOutcome::Cancelled => (
            CodeQueryFlowStatus::SolverCancelled,
            Some(combine_solver_and_semantic_reason(
                "value-flow solver was cancelled".to_owned(),
                semantic_status,
                semantic_reason,
            )),
        ),
    }
}

fn combine_solver_and_semantic_reason(
    solver_reason: String,
    semantic_status: CodeQueryFlowStatus,
    semantic_reason: Option<String>,
) -> String {
    if semantic_status == CodeQueryFlowStatus::Complete {
        return solver_reason;
    }
    match semantic_reason {
        Some(semantic_reason) => format!(
            "{solver_reason}; semantic status {}: {semantic_reason}",
            semantic_status.label()
        ),
        None => format!(
            "{solver_reason}; semantic status {}",
            semantic_status.label()
        ),
    }
}

fn public_event(
    workspace: &WorkspaceAnalyzer,
    plan_ref: &ValueFlowPlanRef,
    role: &'static str,
    spec: &impl FlowEventSpec,
) -> CodeQueryFlowEvent {
    let locator = spec.locator();
    let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.flow_event.v1");
    digest.push(plan_ref.to_string().as_bytes());
    digest.push(role.as_bytes());
    hash_public_locator(&mut digest, locator);
    digest.push(&spec.ordinal().to_le_bytes());
    CodeQueryFlowEvent {
        id: digest.finish().to_string(),
        site: public_symbol_site(workspace, locator),
        path: locator.path().as_str().to_string(),
        range: locator_range(workspace, locator),
        phase: spec.phase_label(),
        ordinal: spec.ordinal(),
        carrier: public_carrier_symbol(
            workspace,
            &spec
                .carrier()
                .stable_key()
                .expect("validated value-flow event carrier has stable identity"),
        ),
    }
}

trait FlowEventSpec {
    fn locator(&self) -> &SemanticLocator;
    fn ordinal(&self) -> u32;
    fn phase_label(&self) -> &'static str;
    fn carrier(&self) -> &brokk_bifrost_flow_api::value_flow::model::ValueFlowCarrier;
}

impl FlowEventSpec for ValueFlowSourceSpec {
    fn locator(&self) -> &SemanticLocator {
        self.key().site()
    }

    fn ordinal(&self) -> u32 {
        self.key().ordinal()
    }

    fn phase_label(&self) -> &'static str {
        phase_label(self.phase())
    }

    fn carrier(&self) -> &brokk_bifrost_flow_api::value_flow::model::ValueFlowCarrier {
        ValueFlowSourceSpec::carrier(self)
    }
}

impl FlowEventSpec for brokk_bifrost_flow_api::value_flow::model::ValueFlowSinkSpec {
    fn locator(&self) -> &SemanticLocator {
        self.key().site()
    }

    fn ordinal(&self) -> u32 {
        self.key().ordinal()
    }

    fn phase_label(&self) -> &'static str {
        phase_label(self.phase())
    }

    fn carrier(&self) -> &brokk_bifrost_flow_api::value_flow::model::ValueFlowCarrier {
        brokk_bifrost_flow_api::value_flow::model::ValueFlowSinkSpec::carrier(self)
    }
}

fn phase_label(phase: ValueFlowObservationPhase) -> &'static str {
    match phase {
        ValueFlowObservationPhase::BeforeEffects => "before_effects",
        ValueFlowObservationPhase::AfterEffects => "after_effects",
    }
}

/// Alternative meeting derivations are one existential source/sink answer.
/// Its identity contains the registered plan and full stable event identities,
/// never a meeting, path, uncertainty or witness detail.
fn endpoint_id(
    plan_ref: &ValueFlowPlanRef,
    plan_digest: &str,
    source: &ValueFlowSourceSpec,
    sink: &brokk_bifrost_flow_api::value_flow::model::ValueFlowSinkSpec,
) -> String {
    let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.flow_endpoint.v2");
    digest.push(plan_ref.to_string().as_bytes());
    digest.push(plan_digest.as_bytes());
    for (role, key, phase, carrier) in [
        (
            b"source".as_slice(),
            source.key(),
            source.phase(),
            source.carrier(),
        ),
        (b"sink".as_slice(), sink.key(), sink.phase(), sink.carrier()),
    ] {
        digest.push(role);
        hash_public_locator(&mut digest, key.site());
        digest.push(&key.ordinal().to_le_bytes());
        digest.push(phase_label(phase).as_bytes());
        hash_public_carrier_key(
            &mut digest,
            &carrier
                .stable_key()
                .expect("validated event carrier has stable identity"),
        );
    }
    digest.finish().to_string()
}

fn hash_public_carrier_key(digest: &mut LengthDelimitedDigest, root: &ValueFlowCarrierKey) {
    enum Part<'key> {
        Carrier(&'key ValueFlowCarrierKey),
        Selector(&'key ValueFlowSelectorKey),
    }

    let mut pending = vec![Part::Carrier(root)];
    while let Some(part) = pending.pop() {
        match part {
            Part::Carrier(ValueFlowCarrierKey::Value {
                locator,
                role,
                ordinal,
            }) => {
                digest.push(b"value");
                hash_public_locator(digest, locator);
                digest.push(role.as_bytes());
                digest.push(&ordinal.unwrap_or(u32::MAX).to_le_bytes());
            }
            Part::Carrier(ValueFlowCarrierKey::Port { procedure, kind }) => {
                digest.push(b"port");
                hash_public_locator(digest, procedure);
                match kind {
                    ValueFlowPortKey::Receiver => digest.push(b"receiver"),
                    ValueFlowPortKey::Parameter { ordinal } => {
                        digest.push(b"parameter");
                        digest.push(&ordinal.to_le_bytes());
                    }
                    ValueFlowPortKey::NormalReturn => digest.push(b"normal_return"),
                    ValueFlowPortKey::IndexedNormalReturn { ordinal } => {
                        digest.push(b"indexed_normal_return");
                        digest.push(&ordinal.to_le_bytes());
                    }
                    ValueFlowPortKey::ExceptionalReturn => digest.push(b"exceptional_return"),
                    ValueFlowPortKey::Capture { slot } => {
                        digest.push(b"capture");
                        digest.push(&slot.to_le_bytes());
                    }
                }
            }
            Part::Carrier(ValueFlowCarrierKey::Allocation { locator }) => {
                digest.push(b"allocation");
                hash_public_locator(digest, locator);
            }
            Part::Carrier(ValueFlowCarrierKey::CallResult {
                call,
                result,
                callee,
            }) => {
                digest.push(b"call_result");
                hash_public_locator(digest, call);
                hash_public_locator(digest, callee);
                pending.push(Part::Carrier(result));
            }
            Part::Carrier(ValueFlowCarrierKey::ScopedRoot { kind, locator }) => {
                digest.push(b"scoped_root");
                digest.push(match kind {
                    ValueFlowScopedRootKind::Static => b"static",
                    ValueFlowScopedRootKind::TypeSummary => b"type_summary",
                    ValueFlowScopedRootKind::ModuleObject => b"module_object",
                    ValueFlowScopedRootKind::External => b"external",
                });
                hash_public_locator(digest, locator);
            }
            Part::Carrier(ValueFlowCarrierKey::RuntimeObject {
                runtime_profile_digest,
                realm,
                exposure_id,
                container_member,
                state_boundary,
                refinement_identity,
                active_model_set_hash,
                manifest_digest,
                shard_id,
                behavior_id,
                activation_source,
            }) => {
                digest.push(b"runtime_object");
                digest.push(runtime_profile_digest.as_bytes());
                digest.push(realm.as_bytes());
                digest.push(exposure_id.as_bytes());
                digest.push(container_member.as_bytes());
                digest.push(state_boundary.as_bytes());
                digest.push(refinement_identity.as_bytes());
                digest.push(active_model_set_hash.as_bytes());
                digest.push(manifest_digest.as_bytes());
                digest.push(shard_id.as_bytes());
                digest.push(behavior_id.as_bytes());
                digest.push(activation_source.as_bytes());
            }
            Part::Carrier(ValueFlowCarrierKey::LexicalCell { locator, binding }) => {
                digest.push(b"lexical_cell");
                hash_public_locator(digest, locator);
                digest.push(b"binding");
                hash_public_locator(digest, &binding.locator);
                digest.push(binding.role.as_bytes());
                match binding.ordinal {
                    Some(ordinal) => {
                        digest.push(b"ordinal");
                        digest.push(&ordinal.to_le_bytes());
                    }
                    None => digest.push(b"no_ordinal"),
                }
            }
            Part::Carrier(ValueFlowCarrierKey::Location {
                root,
                selectors,
                exact,
            }) => {
                digest.push(b"location");
                digest.push(if *exact { b"exact" } else { b"prefix" });
                digest.push(&saturating_u64(selectors.len()).to_le_bytes());
                for selector in selectors.iter().rev() {
                    pending.push(Part::Selector(selector));
                }
                pending.push(Part::Carrier(root));
            }
            Part::Selector(ValueFlowSelectorKey::Field(locator)) => {
                digest.push(b"field");
                hash_public_locator(digest, locator);
            }
            Part::Selector(ValueFlowSelectorKey::Property(property)) => {
                digest.push(b"property");
                digest.push(property.as_bytes());
            }
            Part::Selector(ValueFlowSelectorKey::ExactIndex(index)) => {
                digest.push(b"exact_index");
                pending.push(Part::Carrier(index));
            }
            Part::Selector(ValueFlowSelectorKey::ConstantIndex(index)) => {
                digest.push(b"constant_index");
                digest.push(&index.to_le_bytes());
            }
            Part::Selector(ValueFlowSelectorKey::AnyIndex) => digest.push(b"any_index"),
        }
    }
}

fn negative_endpoint_id(
    plan_ref: &ValueFlowPlanRef,
    sink_id: &str,
    reachability: CodeQueryFlowReachability,
) -> String {
    let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.flow_endpoint.v1");
    digest.push(plan_ref.to_string().as_bytes());
    digest.push(b"");
    digest.push(sink_id.as_bytes());
    digest.push(match reachability {
        CodeQueryFlowReachability::Reached => b"reached",
        CodeQueryFlowReachability::NotReached => b"not_reached",
        CodeQueryFlowReachability::Inconclusive => b"inconclusive",
    });
    digest.finish().to_string()
}

fn witness_id(endpoint_id: &str, witness_index: usize, quality: PathQuality) -> String {
    let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.flow_witness.v1");
    digest.push(endpoint_id.as_bytes());
    digest.push(&(witness_index as u64).to_le_bytes());
    digest.push(if quality.is_proven() {
        b"proven"
    } else {
        b"unproven"
    });
    digest.push(if quality.is_complete() {
        b"complete"
    } else {
        b"partial"
    });
    digest.finish().to_string()
}

fn public_path_quality(quality: PathQuality) -> CodeQuerySemanticEvidence {
    super::results::public_semantic_evidence(quality.is_proven(), quality.is_complete(), None, None)
}

pub(crate) fn public_witness_step(
    workspace: &WorkspaceAnalyzer,
    step: &brokk_bifrost_flow_api::dataflow::witness::SummaryWitnessStep,
) -> CodeQueryFlowWitnessStep {
    let kind = map_witness_step_kind(
        step.kind(),
        CodeQueryFlowWitnessStepKind::Seed,
        |edge_kind| CodeQueryFlowWitnessStepKind::Edge { edge_kind },
        |return_kind| CodeQueryFlowWitnessStepKind::EndSummaryGap { return_kind },
    );
    CodeQueryFlowWitnessStep {
        kind,
        summary_fingerprint: step
            .summary()
            .map(|summary| summary.fingerprint().to_string()),
        source: public_program_point_site(workspace, step.source()),
        source_symbol: None,
        target: step
            .target()
            .map(|point| public_program_point_site(workspace, point)),
        target_symbol: None,
        origin: step.origin().map(|call| public_call_site(workspace, call)),
        origin_symbol: None,
        boundary: step.boundary().map(|kind| kind.label().to_string()),
        input: None,
        output: None,
        evidence: public_evidence(step.proof(), step.completeness()),
    }
}

fn public_fact_symbol(
    workspace: &WorkspaceAnalyzer,
    plan_ref: &ValueFlowPlanRef,
    plan: &ValueFlowPlan,
    result: &ValueFlowSummaryResult,
    fact_id: FactId,
) -> CodeQueryFlowFactSymbol {
    let fact = *result
        .result()
        .fact(fact_id)
        .expect("validated value-flow witness fact resolves");
    let uncertain = !fact.uncertainty().is_empty();
    let (source, carrier, sink) = match (fact.source(), fact.carrier(), fact.sink()) {
        (None, None, None) => (None, None, None),
        (Some(source_id), Some(carrier_id), None) => (
            Some(public_event(
                workspace,
                plan_ref,
                "source",
                plan.source(source_id)
                    .expect("validated value-flow witness source resolves"),
            )),
            Some(public_carrier_symbol(
                workspace,
                plan.carrier_key(carrier_id)
                    .expect("validated value-flow witness carrier resolves"),
            )),
            None,
        ),
        (Some(source_id), None, Some(sink_id)) => (
            Some(public_event(
                workspace,
                plan_ref,
                "source",
                plan.source(source_id)
                    .expect("validated value-flow witness source resolves"),
            )),
            None,
            Some(public_event(
                workspace,
                plan_ref,
                "sink",
                plan.sink(sink_id)
                    .expect("validated value-flow witness sink resolves"),
            )),
        ),
        shape => panic!("invalid value-flow witness fact shape: {shape:?}"),
    };
    public_flow_fact_symbol(source, carrier, sink, uncertain)
}

pub(super) fn public_carrier_symbol(
    workspace: &WorkspaceAnalyzer,
    key: &ValueFlowCarrierKey,
) -> CodeQueryFlowCarrierSymbol {
    let id = public_carrier_symbol_id(key);
    match key {
        ValueFlowCarrierKey::Value {
            locator,
            role,
            ordinal,
        } => CodeQueryFlowCarrierSymbol::Value {
            id,
            site: public_symbol_site(workspace, locator),
            role: role.to_string(),
            ordinal: *ordinal,
        },
        ValueFlowCarrierKey::Port { procedure, kind } => CodeQueryFlowCarrierSymbol::Port {
            id,
            procedure: public_symbol_site(workspace, procedure),
            port: match kind {
                ValueFlowPortKey::Receiver => CodeQueryFlowPortSymbol::Receiver,
                ValueFlowPortKey::Parameter { ordinal } => {
                    CodeQueryFlowPortSymbol::Parameter { ordinal: *ordinal }
                }
                ValueFlowPortKey::NormalReturn => CodeQueryFlowPortSymbol::NormalReturn,
                ValueFlowPortKey::IndexedNormalReturn { ordinal } => {
                    CodeQueryFlowPortSymbol::IndexedNormalReturn { ordinal: *ordinal }
                }
                ValueFlowPortKey::ExceptionalReturn => CodeQueryFlowPortSymbol::ExceptionalReturn,
                ValueFlowPortKey::Capture { slot } => {
                    CodeQueryFlowPortSymbol::Capture { slot: *slot }
                }
            },
        },
        ValueFlowCarrierKey::Allocation { locator } => CodeQueryFlowCarrierSymbol::Allocation {
            id,
            site: public_symbol_site(workspace, locator),
        },
        ValueFlowCarrierKey::CallResult {
            call,
            result,
            callee,
        } => CodeQueryFlowCarrierSymbol::CallResult {
            id,
            call: public_symbol_site(workspace, call),
            result: Box::new(public_carrier_symbol(workspace, result)),
            callee: public_symbol_site(workspace, callee),
        },
        ValueFlowCarrierKey::ScopedRoot { kind, locator } => {
            CodeQueryFlowCarrierSymbol::ScopedRoot {
                id,
                root_kind: match kind {
                    ValueFlowScopedRootKind::Static => "static",
                    ValueFlowScopedRootKind::TypeSummary => "type_summary",
                    ValueFlowScopedRootKind::ModuleObject => "module_object",
                    ValueFlowScopedRootKind::External => "external",
                },
                site: public_symbol_site(workspace, locator),
            }
        }
        ValueFlowCarrierKey::RuntimeObject {
            runtime_profile_digest,
            realm,
            exposure_id,
            container_member,
            state_boundary,
            refinement_identity,
            active_model_set_hash,
            manifest_digest,
            shard_id,
            behavior_id,
            activation_source,
        } => CodeQueryFlowCarrierSymbol::RuntimeObject {
            id,
            runtime_profile_digest: runtime_profile_digest.clone(),
            realm: realm.clone(),
            exposure_id: exposure_id.clone(),
            container_member: container_member.clone(),
            state_boundary: state_boundary.clone(),
            refinement_identity: refinement_identity.to_string(),
            active_model_set_hash: active_model_set_hash.clone(),
            manifest_digest: manifest_digest.clone(),
            shard_id: shard_id.clone(),
            behavior_id: behavior_id.clone(),
            activation_source: activation_source.clone(),
        },
        ValueFlowCarrierKey::LexicalCell { binding, .. } => {
            CodeQueryFlowCarrierSymbol::ScopedRoot {
                id,
                root_kind: "lexical_cell",
                site: public_symbol_site(workspace, &binding.locator),
            }
        }
        ValueFlowCarrierKey::Location {
            root,
            selectors,
            exact,
        } => CodeQueryFlowCarrierSymbol::Location {
            id,
            root: Box::new(public_carrier_symbol(workspace, root)),
            selectors: selectors
                .iter()
                .map(|selector| match selector {
                    ValueFlowSelectorKey::Field(locator) => CodeQueryFlowSelectorSymbol::Field {
                        field: public_symbol_site(workspace, locator),
                    },
                    ValueFlowSelectorKey::Property(key) => {
                        CodeQueryFlowSelectorSymbol::Property { key: key.clone() }
                    }
                    ValueFlowSelectorKey::ExactIndex(index) => {
                        CodeQueryFlowSelectorSymbol::ExactIndex {
                            index: Box::new(public_carrier_symbol(workspace, index)),
                        }
                    }
                    ValueFlowSelectorKey::ConstantIndex(index) => {
                        CodeQueryFlowSelectorSymbol::ConstantIndex {
                            index: index.to_string(),
                        }
                    }
                    ValueFlowSelectorKey::AnyIndex => CodeQueryFlowSelectorSymbol::AnyIndex,
                })
                .collect(),
            exact: *exact,
        },
    }
}

fn public_carrier_symbol_id(key: &ValueFlowCarrierKey) -> String {
    let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.flow_carrier.v1");
    hash_public_carrier_key(&mut digest, key);
    digest.finish().to_string()
}

pub(super) fn public_symbol_site(
    workspace: &WorkspaceAnalyzer,
    locator: &SemanticLocator,
) -> CodeQueryFlowSymbolSite {
    let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.flow_symbol_site.v1");
    hash_public_locator(&mut digest, locator);
    let anchor = locator.anchor();
    let span = anchor.span();
    CodeQueryFlowSymbolSite {
        id: digest.finish().to_string(),
        path: locator.path().as_str().to_string(),
        language: locator.language().stable_label(),
        declaration: locator
            .declaration()
            .segments()
            .iter()
            .map(|segment| {
                let span = segment.anchor().span();
                CodeQueryFlowDeclarationSegment {
                    kind: segment.kind().stable_label(),
                    name: segment.name().map(str::to_string),
                    start_byte: span.start_byte(),
                    end_byte: span.end_byte(),
                    occurrence: segment.anchor().occurrence(),
                    sibling_ordinal: segment.sibling_ordinal(),
                }
            })
            .collect(),
        role: locator.role().stable_label(),
        start_byte: span.start_byte(),
        end_byte: span.end_byte(),
        occurrence: anchor.occurrence(),
        range: locator_range(workspace, locator),
    }
}

pub(super) fn point_symbol_site(
    workspace: &WorkspaceAnalyzer,
    handle: &ProgramPointHandle,
) -> CodeQueryFlowSymbolSite {
    public_symbol_site(workspace, program_point_locator(handle))
}

pub(super) fn call_symbol_site(
    workspace: &WorkspaceAnalyzer,
    handle: &crate::analyzer::semantic::CallSiteHandle,
) -> CodeQueryFlowSymbolSite {
    public_symbol_site(workspace, call_site_locator(handle))
}

fn locator_span(locator: &SemanticLocator) -> std::ops::Range<usize> {
    let span = locator.anchor().span();
    super::byte_span_from_offsets(span.start_byte() as usize, span.end_byte() as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::Language;
    use crate::analyzer::semantic::{
        DeclarationLocator, DeclarationSegment, DeclarationSegmentKind, DurableValueIdentity,
        SemanticLanguage, SemanticRole, SourceAnchor, SourcePosition, SourceSpan, WorkspaceMountId,
        WorkspaceRelativePath,
    };
    use brokk_bifrost_test_macros::hardwon;
    use std::collections::HashSet;

    fn test_locator(offset: u32, role: SemanticRole) -> SemanticLocator {
        let anchor = SourceAnchor::new(
            SourceSpan::new(
                SourcePosition::new(offset, 0, offset),
                SourcePosition::new(offset + 1, 0, offset + 1),
            )
            .expect("ordered test span"),
            0,
        );
        let declaration = DeclarationLocator::new(vec![
            DeclarationSegment::named(DeclarationSegmentKind::Function, "recoverBox", anchor, 0)
                .expect("named declaration"),
        ])
        .expect("non-empty declaration");
        SemanticLocator::new(
            WorkspaceMountId::hash_bytes(b"test mount"),
            WorkspaceRelativePath::new("src/Issue3099.go").expect("valid path"),
            SemanticLanguage::Standard(Language::Go),
            declaration,
            role,
            anchor,
        )
    }

    #[test]
    #[hardwon("#3110: distinct captured bindings collided at one procedure-entry mapping")]
    fn public_carrier_ids_distinguish_shared_cell_binding_identity() {
        let cell_locator = test_locator(0, SemanticRole::MemoryLocation);
        let binding_locator = test_locator(20, SemanticRole::Value);
        let key = |role: &str, ordinal: Option<u32>| ValueFlowCarrierKey::LexicalCell {
            locator: cell_locator.clone(),
            binding: DurableValueIdentity {
                locator: binding_locator.clone(),
                role: role.into(),
                ordinal,
            },
        };

        let parameter = public_carrier_symbol_id(&key("parameter", Some(0)));
        let local = public_carrier_symbol_id(&key("local", Some(0)));
        let second = public_carrier_symbol_id(&key("parameter", Some(1)));
        let unordinaled = public_carrier_symbol_id(&key("parameter", None));
        let max_ordinal = public_carrier_symbol_id(&key("parameter", Some(u32::MAX)));

        assert_ne!(parameter, local);
        assert_ne!(parameter, second);
        assert_ne!(unordinaled, max_ordinal);
    }

    #[test]
    fn old_flow_outcome_triples_remain_distinguishable() {
        struct Case {
            old_triple: &'static str,
            semantic: (CodeQueryFlowStatus, Option<String>),
            solver: PublicSolverOutcome,
            expected_status: CodeQueryFlowStatus,
        }

        let cases = [
            Case {
                old_triple: "complete/complete/fixed_point",
                semantic: (CodeQueryFlowStatus::Complete, None),
                solver: PublicSolverOutcome::FixedPoint,
                expected_status: CodeQueryFlowStatus::Complete,
            },
            Case {
                old_triple: "complete/incomplete/fixed_point",
                semantic: (
                    CodeQueryFlowStatus::Partial,
                    Some("incomplete semantic evidence".to_owned()),
                ),
                solver: PublicSolverOutcome::FixedPoint,
                expected_status: CodeQueryFlowStatus::Partial,
            },
            Case {
                old_triple: "ambiguous/incomplete/fixed_point",
                semantic: (
                    CodeQueryFlowStatus::Ambiguous,
                    Some("ambiguous alternatives".to_owned()),
                ),
                solver: PublicSolverOutcome::FixedPoint,
                expected_status: CodeQueryFlowStatus::Ambiguous,
            },
            Case {
                old_triple: "unknown/incomplete/fixed_point",
                semantic: (
                    CodeQueryFlowStatus::Unknown,
                    Some("unknown relation".to_owned()),
                ),
                solver: PublicSolverOutcome::FixedPoint,
                expected_status: CodeQueryFlowStatus::Unknown,
            },
            Case {
                old_triple: "unproven/incomplete/fixed_point",
                semantic: (
                    CodeQueryFlowStatus::Unproven,
                    Some("unproven relation".to_owned()),
                ),
                solver: PublicSolverOutcome::FixedPoint,
                expected_status: CodeQueryFlowStatus::Unproven,
            },
            Case {
                old_triple: "unsupported/unsupported/fixed_point",
                semantic: (
                    CodeQueryFlowStatus::Unsupported,
                    Some("unsupported capability".to_owned()),
                ),
                solver: PublicSolverOutcome::FixedPoint,
                expected_status: CodeQueryFlowStatus::Unsupported,
            },
            Case {
                old_triple: "exceeded_budget/budget_exhausted/fixed_point",
                semantic: (
                    CodeQueryFlowStatus::SemanticBudgetExhausted,
                    Some("semantic row budget exhausted".to_owned()),
                ),
                solver: PublicSolverOutcome::FixedPoint,
                expected_status: CodeQueryFlowStatus::SemanticBudgetExhausted,
            },
            Case {
                old_triple: "cancelled/cancelled/fixed_point",
                semantic: (
                    CodeQueryFlowStatus::SemanticCancelled,
                    Some("semantic construction cancelled".to_owned()),
                ),
                solver: PublicSolverOutcome::FixedPoint,
                expected_status: CodeQueryFlowStatus::SemanticCancelled,
            },
            Case {
                old_triple: "complete/budget_exhausted/budget_exhausted",
                semantic: (CodeQueryFlowStatus::Complete, None),
                solver: PublicSolverOutcome::BudgetExhausted(
                    "solver reached-state budget exhausted".to_owned(),
                ),
                expected_status: CodeQueryFlowStatus::SolverBudgetExhausted,
            },
            Case {
                old_triple: "ambiguous/budget_exhausted/budget_exhausted",
                semantic: (
                    CodeQueryFlowStatus::Ambiguous,
                    Some("ambiguous alternatives".to_owned()),
                ),
                solver: PublicSolverOutcome::BudgetExhausted(
                    "solver reached-state budget exhausted".to_owned(),
                ),
                expected_status: CodeQueryFlowStatus::SolverBudgetExhausted,
            },
            Case {
                old_triple: "complete/cancelled/cancelled",
                semantic: (CodeQueryFlowStatus::Complete, None),
                solver: PublicSolverOutcome::Cancelled,
                expected_status: CodeQueryFlowStatus::SolverCancelled,
            },
            Case {
                old_triple: "ambiguous/cancelled/cancelled",
                semantic: (
                    CodeQueryFlowStatus::Ambiguous,
                    Some("ambiguous alternatives".to_owned()),
                ),
                solver: PublicSolverOutcome::Cancelled,
                expected_status: CodeQueryFlowStatus::SolverCancelled,
            },
        ];

        let mut mapped = HashSet::new();
        for case in cases {
            let outcome = apply_solver_outcome(case.semantic, case.solver);
            assert_eq!(outcome.0, case.expected_status, "{}", case.old_triple);
            assert_eq!(
                serde_json::to_value(outcome.0).expect("flow status serializes"),
                serde_json::Value::String(outcome.0.label().to_owned()),
                "{} public label",
                case.old_triple
            );
            assert!(
                mapped.insert(outcome),
                "{} collapsed onto an earlier public status/reason pair",
                case.old_triple
            );
        }
        assert!(
            mapped.insert((
                CodeQueryFlowStatus::QueryCancelled,
                Some("query execution was cancelled".to_owned()),
            )),
            "complete/cancelled/fixed_point query-envelope outcome collapsed"
        );
    }
}
