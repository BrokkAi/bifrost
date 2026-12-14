//! The sole link-time flow backend.

use crate::analyzer::semantic::{IcfgProvider, ProcedureHandle, SemanticBudget};
use crate::dataflow::{DataflowRequest, WitnessReconstructionLimits, WitnessRetentionLimits};
use crate::model_attribution::TaintModelReceiptInputs;
use crate::taint::{
    IcfgTaintError, IcfgTaintSession, TaintAnalysisPlan, TaintAttributionBudget, TaintBatch,
    TaintBatchPlanner, TaintFindingCollectionLimits, TaintPlanError, TaintPolicyPlan,
};
use brokk_bifrost_flow_lib::engine::ProductionSemanticSummarySet;
use brokk_bifrost_flow_lib::engine::{
    BarrierClassifier, FlowEngine, IcfgTaintOutcome, IcfgTaintSessionBackend,
    IcfgTaintSessionHandle,
};

struct FlowEngineImpl;

impl FlowEngine for FlowEngineImpl {
    #[allow(clippy::too_many_arguments)]
    fn compose_typestate_subject(
        &self,
        discovery: WorkspaceCompositionDiscovery<'_>,
        execution_budget: brokk_bifrost_analysis::analyzer::semantic::SemanticExecutionBudget,
        composition_budget: CompositionBudget,
        protocol: &CompiledProtocol,
        bindings: &TypestateBindingPlan,
        subject: &BoundTypestateSubject,
        context: TypestateBindingContext,
        max_retained_bytes: usize,
        request: &mut SemanticRequest<'_>,
    ) -> Result<TypestateCompositionResult, brokk_bifrost_flow_lib::taint::compose::ComposeError>
    {
        let provider = crate::composition::TypestateCompositionProvider::new(
            discovery,
            execution_budget,
            composition_budget,
            protocol,
            bindings,
            subject,
            context,
            max_retained_bytes,
        );
        let terminal_roots = provider.terminal_roots();
        let mut seen = crate::hash::HashSet::default();
        let roots = terminal_roots
            .iter()
            .map(|(_, anchor)| anchor.clone())
            .filter(|anchor| seen.insert(anchor.clone()))
            .collect();
        let outcome = crate::taint::compose::search_object_roots(
            roots,
            crate::typestate::TypestateComposeLabels::new(protocol, bindings),
            &provider,
            composition_budget,
            request,
        )?;
        let execution_observation = provider.execution_observation(&outcome);
        let terminal_roots = provider.terminal_roots();
        let judgments =
            crate::typestate::judge_object_roots(&terminal_roots, &outcome, protocol, bindings);
        let (composed_findings, admission_complete) = provider
            .composed_findings(&outcome, request)
            .map_err(
                |error| match crate::taint::compose::CompositionProvider::acquisition_refusal(
                    &provider, &error,
                ) {
                    Some(refusal) => {
                        crate::taint::compose::ComposeError::AcquisitionRefused(refusal)
                    }
                    None => crate::taint::compose::ComposeError::SemanticProvider(error),
                },
            )?;
        Ok(TypestateCompositionResult {
            object_reach_count: outcome.object_reaches.len(),
            terminal_roots,
            execution_observation,
            judgments,
            composed_findings,
            admission_complete,
        })
    }
    fn typestate_transfer_source(
        &self,
        discovery: &WorkspaceCompositionDiscovery<'_>,
        call: &CallSiteHandle,
        from: TypestateEventPort,
        context: &OracleCallContext,
        request: &mut SemanticRequest<'_>,
    ) -> Result<TypestateTransferSource, SemanticProviderError> {
        crate::typestate::ordered::selected_transfer_source(discovery, call, from, context, request)
    }
    #[allow(clippy::too_many_arguments)]
    fn typestate_receiver_event_object(
        &self,
        discovery: &WorkspaceCompositionDiscovery<'_>,
        procedure: &ProcedureHandle,
        call: &CallSiteHandle,
        context: &OracleCallContext,
        phase: ProtocolObservationPhase,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<(AbstractObject, TypestateBindingQuality)>, SemanticProviderError> {
        crate::typestate::ordered::selected_receiver_event_object(
            discovery, procedure, call, context, phase, request,
        )
    }
    fn direct_scalar_source(
        &self,
        procedure: &ProcedureHandle,
        value: ValueId,
    ) -> Option<DirectScalarSource> {
        crate::typestate::direct_scalar_source(procedure, value)
    }
    fn direct_snapshot_of(
        &self,
        procedure: &ProcedureHandle,
        value: ValueId,
        origin: ValueId,
    ) -> bool {
        crate::typestate::direct_snapshot_of(procedure, value, origin)
    }
    fn project_workspace_root_call_closure(
        &self,
        root: &ProcedureHandle,
        workspace: &WorkspaceAnalyzer,
        request: &mut SemanticRequest<'_>,
    ) -> Result<RootCallClosure, ProductionSummaryProjectionError> {
        crate::typestate::project_workspace_root_call_closure(
            root,
            &brokk_bifrost_analysis::analyzer::semantic::WorkspaceIcfgProvider::new(workspace),
            workspace,
            request,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn solve_value_flow_with_witnesses(
        &self,
        root: &ProcedureHandle,
        provider: &dyn IcfgProvider,
        plan: &ValueFlowPlan,
        witness_retention: WitnessRetentionLimits,
        semantic_budget: &mut SemanticBudget,
        request: &mut DataflowRequest<'_>,
    ) -> Result<ValueFlowSummaryResult, ValueFlowSolveError> {
        crate::value_flow::solve_value_flow_with_witnesses(
            root,
            provider,
            plan,
            witness_retention,
            semantic_budget,
            request,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn solve_typestate_with_production_summaries(
        &self,
        repository: &ProductionTypestateSummaryRepository,
        observer: &dyn SummaryReadObserver,
        root: &ProcedureHandle,
        entry_facts: &[TypestateFact],
        provider: &dyn IcfgProvider,
        projection_provider: &dyn IcfgProvider,
        coverage_source: Option<&WorkspaceAnalyzer>,
        execution_context: ProductionTypestateExecutionContext<'_>,
        protocol: &CompiledProtocol,
        bindings: &TypestateBindingPlan,
        semantic_budget: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticBudget,
        request: &mut DataflowRequest<'_>,
    ) -> Result<ProductionTypestateSolveResult, ProductionTypestateSolveError> {
        let repository = repository
            .as_any()
            .downcast_ref::<crate::typestate::production::ProductionTypestateSummaryRepository>()
            .expect("FlowEngine handle must come from FlowEngineImpl");
        crate::typestate::solve_typestate_with_production_summaries(
            repository,
            observer,
            root,
            entry_facts,
            provider,
            projection_provider,
            coverage_source,
            execution_context,
            protocol,
            bindings,
            semantic_budget,
            request,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_summary_findings_with_limits(
        &self,
        protocol: &CompiledProtocol,
        bindings: &TypestateBindingPlan,
        typestate_result: &TypestateSummaryResult,
        limits: TypestateFindingLimits,
        cancellation: &CancellationToken,
    ) -> Result<TypestateFindingReport, TypestateFlowProblemError> {
        crate::typestate::collect_summary_findings_with_limits(
            protocol,
            bindings,
            typestate_result,
            limits,
            cancellation,
        )
    }

    fn prepare_pointer_provenance(
        &self,
        root: ProcedureHandle,
        snapshots: Vec<ValueFlowInput<ValueFlowSnapshot>>,
        bindings: Vec<ValueFlowInput<CallBindings>>,
        facts: PointerProvenanceAdditionalFacts,
    ) -> Result<PointerProvenancePlan, ValueFlowPlanError> {
        crate::value_flow::PointerProvenancePlan::try_new_with_additional_facts(
            root, snapshots, bindings, facts,
        )
        .map(|plan| PointerProvenancePlan::from_backend(std::sync::Arc::new(plan)))
    }

    #[allow(clippy::too_many_arguments)]
    fn solve_pointer_provenance_on_snapshot(
        &self,
        provider: &dyn IcfgProvider,
        plan: &PointerProvenancePlan,
        input: IcfgSolveInput<'_>,
        limits: OracleLimits,
        semantic_budget: &mut SemanticBudget,
        request: &mut DataflowRequest<'_>,
    ) -> Result<PointerProvenanceResult, ValueFlowSolveError> {
        let barrier_out_at_sinks = plan.barrier_out_at_sinks();
        let plan = plan
            .as_any()
            .downcast_ref::<crate::value_flow::PointerProvenancePlan>()
            .expect("FlowEngine handle must come from FlowEngineImpl");
        crate::value_flow::solve_pointer_provenance_with_barrier(
            provider,
            plan,
            barrier_out_at_sinks,
            input,
            limits,
            semantic_budget,
            request,
        )
    }

    fn new_procedure_refinements(&self) -> ProcedureRefinements {
        ProcedureRefinements::from_backend(crate::type_flow::ProcedureRefinements::default())
    }
    fn new_type_flow_partitions(&self) -> TypeFlowSummaryPartitions {
        TypeFlowSummaryPartitions::from_backend(Arc::new(
            crate::type_flow::summary::TypeFlowSummaryPartitions::default(),
        ))
    }
    fn new_type_flow_summary(&self, workspace: &WorkspaceAnalyzer) -> TypeFlowSummaryState {
        TypeFlowSummaryState::from_backend(Arc::new(
            crate::type_flow::summary::TypeFlowSummaryState::new(workspace),
        ))
    }
    fn select_type_flow_summary(
        &self,
        partitions: &TypeFlowSummaryPartitions,
        workspace: &WorkspaceAnalyzer,
        solver: SolverWork,
        semantic: SemanticWork,
    ) -> TypeFlowSummaryState {
        let partitions = partitions
            .as_any()
            .downcast_ref::<crate::type_flow::summary::TypeFlowSummaryPartitions>()
            .expect("FlowEngine handle must come from FlowEngineImpl");
        TypeFlowSummaryState::from_backend(Arc::new(partitions.select(workspace, solver, semantic)))
    }
    fn type_flow_field_slot_indexes(&self, state: &TypeFlowSummaryState) -> FieldSlotIndexCache {
        let state = state
            .as_any()
            .downcast_ref::<crate::type_flow::summary::TypeFlowSummaryState>()
            .expect("FlowEngine handle must come from FlowEngineImpl");
        FieldSlotIndexCache::from_backend(Arc::new(state.field_slot_indexes()))
    }
    fn active_semantic_model_pack_digest(&self, input: &SemanticModelInput) -> StableDigest {
        crate::type_flow::active_semantic_model_pack_digest(input)
    }
    fn field_slot_class_identity(&self, class: &ClassIdentity) -> StableDigest {
        crate::type_flow::field_slot_class_identity(class)
    }
    fn sort_unknown_reasons(
        &self,
        reasons: &mut [brokk_bifrost_analysis::analyzer::semantic::UnknownReason],
    ) {
        crate::type_flow::sort_unknown_reasons(reasons);
    }

    #[allow(clippy::too_many_arguments)]
    fn acquire_field_slots(
        &self,
        workspace: &WorkspaceAnalyzer,
        adapter: &dyn TypeFlowAdapter,
        provider_behavior: IcfgProviderBehaviorIdentity,
        semantic_model_input: SemanticModelInput,
        cache: &FieldSlotIndexCache,
        value_flow_cache: ValueFlowCache,
        semantic_budget: &mut SemanticBudget,
        cancellation: &crate::analyzer::semantic::CancellationToken,
    ) -> Result<FieldSlotIndexAcquisition, TypeFlowPlanError> {
        let cache = cache
            .as_any()
            .downcast_ref::<crate::type_flow::field_slots::FieldSlotIndexCache>()
            .expect("FlowEngine handle must come from FlowEngineImpl");
        crate::type_flow::field_slots::FieldSlotIndex::acquire(
            workspace,
            adapter,
            provider_behavior,
            semantic_model_input,
            cache,
            value_flow_cache,
            semantic_budget,
            cancellation,
        )
        .map(|acquisition| FieldSlotIndexAcquisition {
            index: Arc::clone(&acquisition.index.handle),
            kind: acquisition.kind,
            miss_reason: acquisition.miss_reason,
            published: acquisition.published,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn solve_type_flow_for_root_with_refinements(
        &self,
        workspace: &WorkspaceAnalyzer,
        adapter: &dyn TypeFlowAdapter,
        field_slots: &FieldSlotIndex,
        root: &ProcedureHandle,
        semantic_model_input: SemanticModelInput,
        limits: ClosureLimits,
        feedback_limits: FeedbackLimits,
        value_flow_cache: ValueFlowCache,
        summary_state: TypeFlowSummaryState,
        semantic_budget: &mut SemanticBudget,
        request: &mut DataflowRequest<'_>,
        refinements: &mut ProcedureRefinements,
    ) -> Result<TypeFlowRootResult, TypeFlowError> {
        let field_slots = field_slots
            .as_any()
            .downcast_ref::<crate::type_flow::field_slots::FieldSlotIndex>()
            .expect("FlowEngine handle must come from FlowEngineImpl");
        let summary_state = summary_state
            .as_any()
            .downcast_ref::<crate::type_flow::summary::TypeFlowSummaryState>()
            .expect("FlowEngine handle must come from FlowEngineImpl");
        let refinements = refinements
            .as_any_mut()
            .downcast_mut::<crate::type_flow::ProcedureRefinements>()
            .expect("FlowEngine handle must come from FlowEngineImpl");
        crate::type_flow::solve_type_flow_for_root_with_refinements(
            workspace,
            adapter,
            field_slots,
            root,
            semantic_model_input,
            limits,
            feedback_limits,
            value_flow_cache,
            summary_state.clone(),
            semantic_budget,
            request,
            refinements,
        )
    }
    fn new_typestate_repository(
        &self,
        limits: TypestateSummaryRepositoryLimits,
        attribution: OwnedMemoCapability,
    ) -> brokk_bifrost_flow_lib::engine::ProductionTypestateSummaryRepository {
        brokk_bifrost_flow_lib::engine::ProductionTypestateSummaryRepository::from_backend(
            Arc::new(
                crate::typestate::production::ProductionTypestateSummaryRepository::with_limits(
                    limits,
                    attribution,
                ),
            ),
        )
    }
    fn new_semantic_repository(
        &self,
        limits: SummaryRepositoryLimits,
        attribution: OwnedMemoCapability,
    ) -> brokk_bifrost_flow_lib::engine::SemanticSummaryRepository {
        brokk_bifrost_flow_lib::engine::SemanticSummaryRepository::from_backend(Arc::new(
            crate::dataflow::reusable_summary::ProductionSemanticSummaryRepository::with_limits(
                limits,
                attribution,
            ),
        ))
    }
    fn new_field_slot_cache(&self) -> FieldSlotIndexCache {
        FieldSlotIndexCache::from_backend(Arc::new(
            crate::type_flow::field_slots::FieldSlotIndexCache::default(),
        ))
    }
    fn build_field_slots(
        &self,
        workspace: &WorkspaceAnalyzer,
        adapter: &dyn TypeFlowAdapter,
        semantic_budget: &mut SemanticBudget,
        cancellation: &CancellationToken,
    ) -> Result<FieldSlotIndex, TypeFlowPlanError> {
        crate::type_flow::field_slots::FieldSlotIndex::build(
            workspace,
            adapter,
            semantic_budget,
            cancellation,
        )
        .map(|index| FieldSlotIndex::from_backend(Arc::new(index)))
    }
    fn new_workspace_state(
        &self,
    ) -> std::sync::Arc<dyn brokk_bifrost_flow_lib::engine::FlowWorkspaceBackend> {
        std::sync::Arc::new(crate::FlowWorkspaceStateImpl::new())
    }
    fn discover_icfg_taint_with_model_receipts<'receipts>(
        &self,
        root: &ProcedureHandle,
        provider: &dyn IcfgProvider,
        plan: &TaintAnalysisPlan,
        receipts: &'receipts TaintModelReceiptInputs,
        retention: WitnessRetentionLimits,
        semantic: &mut SemanticBudget,
        request: &mut DataflowRequest<'_>,
        max_origins: usize,
        witnesses: WitnessReconstructionLimits,
        collection: TaintFindingCollectionLimits,
        attribution: &mut TaintAttributionBudget,
    ) -> Result<IcfgTaintSessionHandle<'receipts>, IcfgTaintError> {
        IcfgTaintSession::discover_with_model_receipts(
            root,
            provider,
            plan,
            receipts,
            retention,
            semantic,
            request,
            max_origins,
            witnesses,
            collection,
            attribution,
        )
        .map(|session| IcfgTaintSessionHandle::from_backend(Box::new(session)))
    }

    fn partition_taint_batches(
        &self,
        policies: Vec<TaintPolicyPlan>,
    ) -> Result<Vec<TaintBatch>, TaintPlanError> {
        TaintBatchPlanner::partition(policies)
    }
}

impl IcfgTaintSessionBackend for IcfgTaintSession<'_> {
    fn attribute_sources(
        self: Box<Self>,
        plan: &TaintAnalysisPlan,
        request: &mut DataflowRequest<'_>,
        attribution: &mut TaintAttributionBudget,
    ) -> Result<IcfgTaintOutcome, IcfgTaintError> {
        (*self).attribute_sources(plan, request, attribution)
    }

    fn refine(
        self: Box<Self>,
        plan: &TaintAnalysisPlan,
        request: &mut DataflowRequest<'_>,
        attribution: &mut TaintAttributionBudget,
        classify: &mut BarrierClassifier<'_>,
    ) -> Result<IcfgTaintOutcome, IcfgTaintError> {
        (*self).refine(plan, request, attribution, classify)
    }
}

#[unsafe(no_mangle)]
fn __brokk_bifrost_flow_backend_v1() -> &'static dyn FlowEngine {
    &FlowEngineImpl
}

impl brokk_bifrost_flow_lib::engine::FlowWorkspaceBackend for crate::FlowWorkspaceStateImpl {
    #[cfg(feature = "test-support")]
    fn retention_census_for_test(
        &self,
        census: &mut brokk_bifrost_core::retention_census::RetentionCensus<'_>,
    ) {
        self.retention_census_for_test(census);
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn value_flow_cache(&self) -> crate::value_flow::ValueFlowCache {
        self.value_flow_cache()
    }
    fn typestate_summaries(
        &self,
        workspace: &crate::analyzer::WorkspaceAnalyzer,
    ) -> std::sync::Arc<brokk_bifrost_flow_lib::engine::ProductionTypestateSummaryRepository> {
        self.typestate_summaries(workspace)
    }
    fn type_flow_summaries(&self) -> brokk_bifrost_flow_lib::engine::TypeFlowSummaryPartitions {
        brokk_bifrost_flow_lib::engine::TypeFlowSummaryPartitions::from_backend(
            std::sync::Arc::new(self.type_flow_summaries()),
        )
    }
    fn semantic_summaries(
        &self,
        workspace: &crate::analyzer::WorkspaceAnalyzer,
    ) -> std::sync::Arc<brokk_bifrost_flow_lib::engine::SemanticSummaryRepository> {
        self.semantic_summaries(workspace)
    }
}

use brokk_bifrost_analysis::analyzer::semantic::CancellationToken;
use brokk_bifrost_flow_api::{
    dataflow::summary_key::SummaryReadObserver,
    typestate::{
        binding::TypestateBindingPlan,
        fact::{TypestateFact, TypestateFlowProblemError, TypestateSummaryResult},
        finding::{TypestateFindingLimits, TypestateFindingReport},
        production::{
            ProductionTypestateExecutionContext, ProductionTypestateSolveError,
            ProductionTypestateSolveResult,
        },
        protocol::CompiledProtocol,
    },
    value_flow::solve_error::ValueFlowSolveError,
};
use brokk_bifrost_flow_lib::value_flow::{ValueFlowPlan, ValueFlowSummaryResult};

use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
use brokk_bifrost_flow_lib::engine::ProductionTypestateSummaryRepository;

use crate::analyzer::semantic::{CallBindings, OracleLimits, ValueFlowSnapshot};
use crate::dataflow::IcfgSolveInput;
use crate::value_flow::{PointerProvenanceAdditionalFacts, ValueFlowInput, ValueFlowPlanError};
use brokk_bifrost_flow_lib::engine::{PointerProvenancePlan, PointerProvenanceResult};

use crate::value_flow::{ClosureLimits, ValueFlowCache};
use brokk_bifrost_analysis::analyzer::semantic::{
    ClassIdentity, IcfgProviderBehaviorIdentity, SemanticBudgetExceeded, SemanticProviderError,
    SemanticWork, StableDigest, TypeFlowAdapter,
};
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
use brokk_bifrost_flow_api::{
    dataflow::budget::SolverWork,
    type_flow::{
        error::{TypeFlowError, TypeFlowPlanError},
        result::{FeedbackLimits, TypeFlowRootResult},
    },
};

use brokk_bifrost_flow_lib::engine::{
    FieldSlotIndex, FieldSlotIndexAcquisition, FieldSlotIndexBackend, FieldSlotIndexCache,
    ProcedureRefinements, TypeFlowSummaryPartitions, TypeFlowSummaryState,
};
use std::sync::Arc;

impl FieldSlotIndexBackend for crate::type_flow::field_slots::FieldSlotIndex {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn digest(&self) -> StableDigest {
        self.digest()
    }
    fn class_content(&self, identity: StableDigest) -> StableDigest {
        self.class_content(identity)
    }
    fn is_shareable(&self) -> bool {
        self.is_shareable()
    }
    fn source_refusals(&self) -> &[SemanticProviderError] {
        self.source_refusals()
    }
    fn semantic_budget_exhausted(&self) -> bool {
        self.semantic_budget_exhausted()
    }
    fn semantic_budget_exhaustion(&self) -> Option<SemanticBudgetExceeded> {
        self.semantic_budget_exhaustion()
    }
    fn slots(&self) -> &[brokk_bifrost_flow_lib::engine::FieldSlot] {
        self.slots()
    }
    fn slot(
        &self,
        workspace: &WorkspaceAnalyzer,
        adapter: &dyn TypeFlowAdapter,
        class: &ClassIdentity,
        member: &str,
    ) -> Option<&brokk_bifrost_flow_lib::engine::FieldSlot> {
        self.slot(workspace, adapter, class, member)
    }
}

impl brokk_bifrost_flow_lib::engine::TypestateRepositoryBackend
    for crate::typestate::production::ProductionTypestateSummaryRepository
{
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn counters(&self) -> ProductionSummaryLifecycleCounters {
        self.counters()
    }
    fn retained_result_count(&self) -> usize {
        self.retained_result_count()
    }
    fn retained_result_bytes(&self) -> usize {
        self.retained_result_bytes()
    }
    fn retained_semantic_count(&self) -> usize {
        self.retained_semantic_count()
    }
    fn observe_semantic_reads(
        &self,
        summaries: &ProductionSemanticSummarySet,
        observer: &dyn SummaryReadObserver,
    ) {
        self.observe_semantic_reads(summaries, observer)
    }
    fn contains_semantic_set(&self, summaries: &ProductionSemanticSummarySet) -> bool {
        self.contains_semantic_set(summaries)
    }
    fn publish_semantic_set(
        &self,
        summaries: &ProductionSemanticSummarySet,
    ) -> Result<SummaryPublicationOutcome, ProductionTypestateSolveError> {
        self.publish_semantic_set(summaries)
    }
    fn record_rejection(&self) {
        self.record_rejection()
    }
    fn record_miss(&self) {
        self.record_miss()
    }
    fn record_recomputation(&self) {
        self.record_recomputation()
    }
}

impl brokk_bifrost_flow_lib::engine::SemanticRepositoryBackend
    for crate::dataflow::reusable_summary::ProductionSemanticSummaryRepository
{
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn get(&self, key: &ProcedureSummaryKey) -> Option<SemanticProcedureSummary> {
        self.get(key)
    }
    fn get_observed(
        &self,
        key: &ProcedureSummaryKey,
        observer: &dyn SummaryReadObserver,
    ) -> Option<SemanticProcedureSummary> {
        self.get_observed(key, observer)
    }
    fn complete_closure(
        &self,
        roots: &[ProcedureSummaryIdentity],
    ) -> Option<RetainedSemanticSummaryClosure> {
        self.complete_closure(roots)
    }
    fn public_content_for_identity(&self, identity: StableDigest) -> Option<StableDigest> {
        self.public_content_for_identity(identity)
    }
    fn contains_all(&self, summaries: &[SemanticProcedureSummary]) -> bool {
        self.contains_all(summaries)
    }
    fn publish_components(
        &self,
        summaries: &[SemanticProcedureSummary],
        components: &[Range<usize>],
    ) -> Result<SummaryPublicationOutcome, SummaryPublicationError> {
        self.publish_components(summaries, components)
    }
    fn len(&self) -> usize {
        self.len()
    }
    fn is_empty(&self) -> bool {
        self.is_empty()
    }
}

use brokk_bifrost_analysis::analyzer::workspace_authority::OwnedMemoCapability;
use brokk_bifrost_flow_api::{
    dataflow::{reusable_summary::*, summary_key::*},
    typestate::production::ProductionSummaryLifecycleCounters,
};
use std::ops::Range;

use brokk_bifrost_flow_lib::engine::{
    RetainedSemanticSummaryClosure, SummaryPublicationOutcome, SummaryRepositoryLimits,
    TypestateSummaryRepositoryLimits,
};

impl brokk_bifrost_analysis::analyzer::SummaryAnswers
    for crate::dataflow::reusable_summary::ProductionSemanticSummaryRepository
{
    fn summary_content(&self, identity: StableDigest) -> Option<StableDigest> {
        self.public_content_for_identity(identity)
    }
}

impl crate::type_flow::field_slots::FieldSlotIndexInput
    for crate::type_flow::field_slots::FieldSlotIndex
{
    fn field_slot_index(&self) -> &crate::type_flow::field_slots::FieldSlotIndex {
        self
    }
}

impl crate::type_flow::field_slots::FieldSlotIndexInput
    for brokk_bifrost_flow_lib::engine::FieldSlotIndex
{
    fn field_slot_index(&self) -> &crate::type_flow::field_slots::FieldSlotIndex {
        self.as_any()
            .downcast_ref::<crate::type_flow::field_slots::FieldSlotIndex>()
            .expect("FlowEngine handle must come from FlowEngineImpl")
    }
}

impl crate::type_flow::field_slots::FieldSlotIndexInput
    for Arc<brokk_bifrost_flow_lib::engine::FieldSlotIndex>
{
    fn field_slot_index(&self) -> &crate::type_flow::field_slots::FieldSlotIndex {
        self.as_any()
            .downcast_ref::<crate::type_flow::field_slots::FieldSlotIndex>()
            .expect("FlowEngine handle must come from FlowEngineImpl")
    }
}

impl crate::type_flow::summary::TypeFlowSummaryInput
    for crate::type_flow::summary::TypeFlowSummaryState
{
    fn type_flow_summary(&self) -> &crate::type_flow::summary::TypeFlowSummaryState {
        self
    }
}

impl crate::type_flow::summary::TypeFlowSummaryInput
    for brokk_bifrost_flow_lib::engine::TypeFlowSummaryState
{
    fn type_flow_summary(&self) -> &crate::type_flow::summary::TypeFlowSummaryState {
        self.as_any()
            .downcast_ref::<crate::type_flow::summary::TypeFlowSummaryState>()
            .expect("FlowEngine handle must come from FlowEngineImpl")
    }
}

impl crate::type_flow::summary::TypeFlowSummaryInput
    for Arc<brokk_bifrost_flow_lib::engine::TypeFlowSummaryState>
{
    fn type_flow_summary(&self) -> &crate::type_flow::summary::TypeFlowSummaryState {
        self.as_any()
            .downcast_ref::<crate::type_flow::summary::TypeFlowSummaryState>()
            .expect("FlowEngine handle must come from FlowEngineImpl")
    }
}

impl crate::typestate::production::TypestateRepositoryInput
    for crate::typestate::production::ProductionTypestateSummaryRepository
{
    fn typestate_repository(
        &self,
    ) -> &crate::typestate::production::ProductionTypestateSummaryRepository {
        self
    }
}

impl crate::typestate::production::TypestateRepositoryInput
    for brokk_bifrost_flow_lib::engine::ProductionTypestateSummaryRepository
{
    fn typestate_repository(
        &self,
    ) -> &crate::typestate::production::ProductionTypestateSummaryRepository {
        self.as_any()
            .downcast_ref::<crate::typestate::production::ProductionTypestateSummaryRepository>()
            .expect("FlowEngine handle must come from FlowEngineImpl")
    }
}

impl crate::typestate::production::TypestateRepositoryInput
    for Arc<brokk_bifrost_flow_lib::engine::ProductionTypestateSummaryRepository>
{
    fn typestate_repository(
        &self,
    ) -> &crate::typestate::production::ProductionTypestateSummaryRepository {
        self.as_any()
            .downcast_ref::<crate::typestate::production::ProductionTypestateSummaryRepository>()
            .expect("FlowEngine handle must come from FlowEngineImpl")
    }
}

use brokk_bifrost_analysis::analyzer::semantic::{
    AbstractObject, CallSiteHandle, OracleCallContext, SemanticRequest, ValueId,
};
use brokk_bifrost_flow_api::typestate::{
    binding::*,
    production::{DirectScalarSource, RootCallClosure, TypestateTransferSource},
    protocol::ProtocolObservationPhase,
};
use brokk_bifrost_flow_lib::composition::WorkspaceCompositionDiscovery;

use crate::taint::compose::CompositionBudget;
use brokk_bifrost_flow_lib::engine::TypestateCompositionResult;

use brokk_bifrost_flow_lib::engine::ProductionSummaryProjectionError;

#[cfg(test)]
mod tests {
    #[test]
    fn typestate_transfer_source_fails_closed_through_real_lowering() {
        // This latent site already refuses the fixture on base due to pointee uncertainty.
        use crate::analyzer::semantic::*;
        use crate::composition::WorkspaceCompositionDiscovery;
        use crate::typestate::TypestateEventPort;
        use crate::value_flow::{ValueFlowCache, WorkspaceValueFlowProvider};
        use brokk_bifrost_flow_api::typestate::production::TypestateTransferSource;

        let project = crate::inline_project::InlineTestProject::with_language(crate::analyzer::Language::TypeScript)
            .file("main.ts", "function helper(...args: object[]) {} export function root() { const obj = {}; const xs = [obj]; helper(...xs, obj); }\n")
            .build();
        let workspace = project.workspace_analyzer(crate::analyzer::AnalyzerConfig::default());
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let artifact = workspace
            .materialize_program_semantics(&project.file("main.ts"), &mut request)
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let root = artifact
            .procedures()
            .iter()
            .find(|p| {
                p.locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|s| s.name())
                    == Some("root")
            })
            .and_then(|p| artifact.procedure_handle(p.id()))
            .unwrap();
        let call = root
            .call_site_handle(root.semantics().call_sites()[0].id)
            .unwrap();
        // Closed-container binding uses this same conservative API-layer
        // selector; exercise it against an actual lowered spread as well.
        let row = root.semantics().call_site(call.id()).unwrap();
        assert!(matches!(
            row.arguments[0].expansion,
            CallArgumentExpansion::Spread(_)
        ));
        assert!(matches!(
            row.runtime_argument(1, default_positional_width),
            RuntimeArgument::UnknownWidth(_)
        ));
        let discovery = WorkspaceCompositionDiscovery::new(
            &workspace,
            WorkspaceValueFlowProvider::new(&workspace, ValueFlowCache::default()),
        );
        let source = brokk_bifrost_flow_lib::engine::engine()
            .typestate_transfer_source(
                &discovery,
                &call,
                TypestateEventPort::Argument { ordinal: 0 },
                &OracleCallContext::empty(),
                &mut request,
            )
            .unwrap();
        assert!(
            matches!(source, TypestateTransferSource::Uncertified),
            "{source:?}"
        );
    }

    #[test]
    fn engine_impl_typestate_policy_helpers() {
        use crate::analyzer::semantic::*;
        let project = crate::inline_project::InlineTestProject::with_language(
            crate::analyzer::Language::TypeScript,
        )
        .file(
            "main.ts",
            "function helper(value: number) { return value; } export function root(value: number) { return helper(value); }\n",
        )
        .build();
        let workspace = project.workspace_analyzer(crate::analyzer::AnalyzerConfig::default());
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let artifact = workspace
            .materialize_program_semantics(&project.file("main.ts"), &mut request)
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let root = artifact
            .procedures()
            .iter()
            .find(|p| {
                p.locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|s| s.name())
                    == Some("root")
            })
            .and_then(|p| artifact.procedure_handle(p.id()))
            .unwrap();
        let backend = brokk_bifrost_flow_lib::engine::engine();
        for value in root.semantics().values() {
            assert_eq!(
                backend.direct_scalar_source(&root, value.id),
                crate::typestate::direct_scalar_source(&root, value.id)
            );
            assert_eq!(
                backend.direct_snapshot_of(&root, value.id, value.id),
                crate::typestate::direct_snapshot_of(&root, value.id, value.id)
            );
        }
        let closure = backend
            .project_workspace_root_call_closure(&root, &workspace, &mut request)
            .unwrap();
        let direct = crate::typestate::project_workspace_root_call_closure(
            &root,
            &WorkspaceIcfgProvider::new(&workspace),
            &workspace,
            &mut request,
        )
        .unwrap();
        assert_eq!(closure, direct);
        use crate::composition::WorkspaceCompositionDiscovery;
        use crate::typestate::*;
        use crate::value_flow::{ValueFlowCache, WorkspaceValueFlowProvider};
        let discovery = || {
            WorkspaceCompositionDiscovery::new(
                &workspace,
                WorkspaceValueFlowProvider::new(&workspace, ValueFlowCache::default()),
            )
        };
        let call = root
            .call_site_handle(root.semantics().call_sites()[0].id)
            .unwrap();
        assert!(
            backend
                .typestate_receiver_event_object(
                    &discovery(),
                    &root,
                    &call,
                    &OracleCallContext::empty(),
                    ProtocolObservationPhase::BeforeCall,
                    &mut request
                )
                .unwrap()
                .is_none()
        );
        let actual = backend
            .typestate_transfer_source(
                &discovery(),
                &call,
                TypestateEventPort::Argument { ordinal: 0 },
                &OracleCallContext::empty(),
                &mut request,
            )
            .unwrap();
        let expected = crate::typestate::ordered::selected_transfer_source(
            &discovery(),
            &call,
            TypestateEventPort::Argument { ordinal: 0 },
            &OracleCallContext::empty(),
            &mut request,
        )
        .unwrap();
        assert_eq!(format!("{actual:?}"), format!("{expected:?}"));
        let protocol = ProtocolSpec::from_json(
            br#"{
            "schema_version":1,"states":["open"],"initial_state":"open",
            "accepting_states":["open"],"error_states":[],"events":[],
            "transitions":[],"terminal_expectations":[{"id":"done","on":{"type":"event","observation":{"occurrence":{"type":"endpoint","phase":"at_match"}}},"expected_states":["open"]}],
            "semantics":{"analysis_mode":"may","unmatched_event":"preserve_state",
            "uncertainty":{"ambiguous_dispatch":"abstain","unknown_call":"abstain",
            "external_call":"abstain","escape":"abstain","incomplete_analysis":"abstain"}}
        }"#,
        )
        .unwrap()
        .compile()
        .unwrap();
        let object = AbstractObject::new(
            AbstractObjectIdentity::Value(
                root.value_handle(root.semantics().values()[0].id).unwrap(),
            ),
            ObjectCardinality::Unknown,
        )
        .unwrap();
        let subject = BoundTypestateSubjectSpec::new(
            TypestateSubjectClassKey::new("resource").unwrap(),
            object,
            TypestateBindingQuality::proven_unique(),
        );
        let bindings = TypestateBindingPlan::try_new(
            &protocol,
            vec![subject.clone()],
            vec![TypestateInitialSeedSpec::new(
                subject.key().clone(),
                ProtocolStateKey::new("open").unwrap(),
                TypestateObservationSite::program_point(
                    root.point_handle(root.semantics().entry_point()).unwrap(),
                    TypestateBindingContext::root(),
                ),
                TypestateObjectRole::MatchedValue,
                TypestateBindingQuality::proven_unique(),
            )],
            vec![],
            vec![TypestateTerminalBindingSpec::new(
                ProtocolExpectationKey::new("done").unwrap(),
                subject.key().clone(),
                TypestateObservationSite::program_point(
                    root.point_handle(root.semantics().entry_point()).unwrap(),
                    TypestateBindingContext::root(),
                ),
                TypestateObjectRole::MatchedValue,
                TypestateBindingQuality::proven_unique(),
            )],
        )
        .unwrap();
        let result = backend
            .compose_typestate_subject(
                discovery(),
                SemanticExecutionBudget::new(10),
                crate::taint::compose::CompositionBudget {
                    max_procedures: 10,
                    max_hops: 100,
                    max_callers_per_procedure: 10,
                },
                &protocol,
                &bindings,
                &bindings.subjects()[0],
                TypestateBindingContext::root(),
                1024 * 1024,
                &mut request,
            )
            .unwrap();
        assert!(result.object_reach_count > 0);
        assert_eq!(result.terminal_roots.len(), 1);
        assert_eq!(result.judgments.len(), 1);
        assert_eq!(result.judgments[0].root, result.terminal_roots[0].1);
        assert_eq!(result.judgments[0].binding, result.terminal_roots[0].0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15556: Any-typed summary-set inputs panicked on Arc deref coercion"
    )]
    fn engine_impl_summary_repository_accepts_arc_summary_sets() {
        use crate::analyzer::{AnalyzerConfig, Language};
        use crate::dataflow::{
            NoSummaryReadObserver, SummaryBehaviorKey, SummaryPublicationOutcome,
        };
        use crate::inline_project::InlineTestProject;
        use crate::typestate::RootCallClosure;
        use brokk_bifrost_flow_lib::engine::{
            ProductionSemanticSummarySet, ProductionSummaryBehavior,
        };
        use std::sync::Arc;

        let fixture = InlineTestProject::with_language(Language::Python)
            .file("app.py", "pass\n")
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let repository = crate::FlowWorkspaceState::new().typestate_summaries(&workspace);
        let behavior = SummaryBehaviorKey::from_digest(
            crate::analyzer::semantic::StableDigest::sha256(b"arc-summary-set-regression"),
        );
        let summaries = Arc::new(ProductionSemanticSummarySet::from_parts(
            Vec::new(),
            Vec::new(),
            ProductionSummaryBehavior {
                workspace: behavior,
                call_free: behavior,
            },
            false,
            false,
            Vec::new(),
            RootCallClosure::new(Vec::new(), Vec::new(), Vec::new()),
        ));
        repository.observe_semantic_reads(&summaries, &NoSummaryReadObserver);
        assert!(repository.contains_semantic_set(&summaries));
        assert_eq!(
            repository
                .publish_semantic_set(&summaries)
                .expect("empty summary set publication"),
            SummaryPublicationOutcome::AlreadyPresent
        );
    }

    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#15556: fresh facade Arcs on memory hits broke shared policy/RQL index identity")]
    fn engine_impl_field_slot_memory_hits_share_public_arc() {
        use crate::analyzer::semantic::{
            CancellationToken, IcfgProvider, SemanticBudget, WorkspaceIcfgProvider,
            type_flow_adapter,
        };
        use crate::analyzer::{AnalyzerConfig, Language, WorkspaceAnalyzer};
        use crate::inline_project::InlineTestProject;
        use crate::type_flow::FieldSlotIndexAcquisitionKind;
        use brokk_bifrost_flow_lib::engine::{FieldSlotIndex, FieldSlotIndexCache, engine};
        use std::sync::Arc;

        let fixture = InlineTestProject::with_language(Language::Python)
            .with_git()
            .file(
                "app.py",
                "class Base:
    @classmethod
    def attach(cls, name, value):
        setattr(cls, name, value)
",
            )
            .build();
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            fixture.project_dyn(),
            AnalyzerConfig::default(),
        )
        .expect("ephemeral workspace");
        let adapter = type_flow_adapter(Language::Python).expect("Python adapter");
        let provider = WorkspaceIcfgProvider::new(&workspace);
        let cache = FieldSlotIndexCache::default();
        let values = crate::value_flow::ValueFlowCache::default();
        let cancellation = CancellationToken::default();
        let acquire = || {
            engine()
                .acquire_field_slots(
                    &workspace,
                    adapter,
                    provider.behavior_identity(),
                    brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::ModelFree,
                    &cache,
                    values.clone(),
                    &mut SemanticBudget::default(),
                    &cancellation,
                )
                .expect("field slots acquired")
        };
        let first = acquire();
        assert_eq!(first.kind, FieldSlotIndexAcquisitionKind::Built);
        assert!(first.index.is_shareable());
        let second = acquire();
        assert_eq!(second.kind, FieldSlotIndexAcquisitionKind::MemoryHit);
        assert!(Arc::ptr_eq(&first.index, &second.index));
        let facade = FieldSlotIndex::acquire(
            &workspace,
            adapter,
            provider.behavior_identity(),
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::ModelFree,
            &cache,
            values,
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .expect("facade reuses field slots");
        assert_eq!(facade.kind, FieldSlotIndexAcquisitionKind::MemoryHit);
        assert!(Arc::ptr_eq(&first.index, &facade.index));
    }

    #[test]
    fn engine_impl_linked_backend_is_stable() {
        let workspace = crate::FlowWorkspaceState::new();
        let clone = workspace.clone();
        assert!(std::sync::Arc::ptr_eq(workspace.backend(), clone.backend()));
        let backend = brokk_bifrost_flow_lib::engine::engine();
        let partitions = workspace.type_flow_summaries();
        assert!(
            partitions
                .as_any()
                .is::<crate::type_flow::summary::TypeFlowSummaryPartitions>()
        );
        let cache = brokk_bifrost_flow_lib::engine::FieldSlotIndexCache::default();
        assert!(
            cache
                .as_any()
                .is::<crate::type_flow::field_slots::FieldSlotIndexCache>()
        );
        let mut refinements = brokk_bifrost_flow_lib::engine::ProcedureRefinements::default();
        assert!(
            refinements
                .as_any_mut()
                .is::<crate::type_flow::ProcedureRefinements>()
        );
        assert_eq!(
            backend.active_semantic_model_pack_digest(
                &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::ModelFree
            ),
            crate::type_flow::active_semantic_model_pack_digest(
                &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::ModelFree
            )
        );
        backend.sort_unknown_reasons(&mut []);
        assert!(std::ptr::eq(
            backend,
            brokk_bifrost_flow_lib::engine::engine()
        ));
        assert!(
            backend
                .partition_taint_batches(Vec::new())
                .expect("empty partition")
                .is_empty()
        );
    }
}
