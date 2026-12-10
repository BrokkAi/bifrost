//! Object-safe access to the linked flow backend.
//!
//! Taint discovery and reconstruction are deliberately separate: discovery's
//! semantic-budget borrow ends before a caller classifies barrier values.
//!
//! Binaries invoking `FlowEngine` or `FlowWorkspaceState::new()` must link
//! `brokk-bifrost-flow`, which defines the backend symbol. This follows the
//! same link-time registry convention as `__brokk_bifrost_language_supports_v1`.

use crate::taint::{
    TaintAnalysisPlan, TaintAttributionBudget, TaintBatch, TaintFindingCollectionLimits,
    TaintFindingReport, TaintPlanError, TaintPolicyPlan,
    compose::{ValueTypeBarrierFindingNotes, ValueTypeBarrierPairEvidence},
};
use brokk_bifrost_analysis::analyzer::semantic::{
    BarrierObservation, IcfgProvider, ProcedureHandle, SemanticBudget, ValueTypeBarrierDecision,
    ValueTypePredicate,
};
use brokk_bifrost_flow_api::{
    dataflow::{
        budget::DataflowRequest,
        witness::{WitnessReconstructionLimits, WitnessRetentionLimits},
    },
    model_attribution::TaintModelReceiptInputs,
    taint::error::{IcfgTaintError, IcfgTaintIncomplete},
};

/// The completed reconstruction and its original discovery coverage.
pub struct IcfgTaintOutcome {
    pub report: TaintFindingReport,
    pub barrier_pairs: Vec<ValueTypeBarrierPairEvidence>,
    pub barrier_notes: Vec<ValueTypeBarrierFindingNotes>,
    pub source_coverage: Option<IcfgTaintIncomplete>,
}

/// Caller-owned classifier; predicates are passed by value, as in refinement.
pub type BarrierClassifier<'a> = dyn FnMut(&BarrierObservation, ValueTypePredicate) -> Result<ValueTypeBarrierDecision, Box<str>>
    + 'a;

/// A request-owned session can borrow model receipts, but never the budgets.
pub struct IcfgTaintSessionHandle<'receipts>(Box<dyn IcfgTaintSessionBackend + 'receipts>);

impl<'receipts> IcfgTaintSessionHandle<'receipts> {
    #[doc(hidden)]
    pub fn from_backend(backend: Box<dyn IcfgTaintSessionBackend + 'receipts>) -> Self {
        Self(backend)
    }

    pub fn attribute_sources(
        self,
        plan: &TaintAnalysisPlan,
        request: &mut DataflowRequest<'_>,
        attribution: &mut TaintAttributionBudget,
    ) -> Result<IcfgTaintOutcome, IcfgTaintError> {
        self.0.attribute_sources(plan, request, attribution)
    }

    pub fn refine(
        self,
        plan: &TaintAnalysisPlan,
        request: &mut DataflowRequest<'_>,
        attribution: &mut TaintAttributionBudget,
        classify: &mut BarrierClassifier<'_>,
    ) -> Result<IcfgTaintOutcome, IcfgTaintError> {
        self.0.refine(plan, request, attribution, classify)
    }
}

#[doc(hidden)]
pub trait IcfgTaintSessionBackend {
    fn attribute_sources(
        self: Box<Self>,
        plan: &TaintAnalysisPlan,
        request: &mut DataflowRequest<'_>,
        attribution: &mut TaintAttributionBudget,
    ) -> Result<IcfgTaintOutcome, IcfgTaintError>;

    fn refine(
        self: Box<Self>,
        plan: &TaintAnalysisPlan,
        request: &mut DataflowRequest<'_>,
        attribution: &mut TaintAttributionBudget,
        classify: &mut BarrierClassifier<'_>,
    ) -> Result<IcfgTaintOutcome, IcfgTaintError>;
}

/// Stateless engine entry points supplied by the linked backend.
pub trait FlowEngine: Send + Sync + 'static {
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
    ) -> Result<TypestateCompositionResult, crate::taint::compose::ComposeError>;
    fn typestate_transfer_source(
        &self,
        discovery: &WorkspaceCompositionDiscovery<'_>,
        call: &CallSiteHandle,
        from: TypestateEventPort,
        context: &OracleCallContext,
        request: &mut SemanticRequest<'_>,
    ) -> Result<TypestateTransferSource, SemanticProviderError>;
    #[allow(clippy::too_many_arguments)]
    fn typestate_receiver_event_object(
        &self,
        discovery: &WorkspaceCompositionDiscovery<'_>,
        procedure: &ProcedureHandle,
        call: &CallSiteHandle,
        context: &OracleCallContext,
        phase: ProtocolObservationPhase,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<(AbstractObject, TypestateBindingQuality)>, SemanticProviderError>;
    fn direct_scalar_source(
        &self,
        procedure: &ProcedureHandle,
        value: ValueId,
    ) -> Option<DirectScalarSource>;
    fn direct_snapshot_of(
        &self,
        procedure: &ProcedureHandle,
        value: ValueId,
        origin: ValueId,
    ) -> bool;
    fn project_workspace_root_call_closure(
        &self,
        root: &ProcedureHandle,
        workspace: &WorkspaceAnalyzer,
        request: &mut SemanticRequest<'_>,
    ) -> Result<RootCallClosure, ProductionSummaryProjectionError>;

    #[allow(clippy::too_many_arguments)]
    fn solve_value_flow_with_witnesses(
        &self,
        root: &ProcedureHandle,
        provider: &dyn IcfgProvider,
        plan: &ValueFlowPlan,
        witness_retention: WitnessRetentionLimits,
        semantic_budget: &mut SemanticBudget,
        request: &mut DataflowRequest<'_>,
    ) -> Result<ValueFlowSummaryResult, ValueFlowSolveError>;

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
    ) -> Result<ProductionTypestateSolveResult, ProductionTypestateSolveError>;

    #[allow(clippy::too_many_arguments)]
    fn collect_summary_findings_with_limits(
        &self,
        protocol: &CompiledProtocol,
        bindings: &TypestateBindingPlan,
        typestate_result: &TypestateSummaryResult,
        limits: TypestateFindingLimits,
        cancellation: &CancellationToken,
    ) -> Result<TypestateFindingReport, TypestateFlowProblemError>;

    fn prepare_pointer_provenance(
        &self,
        root: ProcedureHandle,
        snapshots: Vec<ValueFlowInput<ValueFlowSnapshot>>,
        bindings: Vec<ValueFlowInput<CallBindings>>,
        facts: PointerProvenanceAdditionalFacts,
    ) -> Result<PointerProvenancePlan, crate::value_flow::ValueFlowPlanError>;
    #[allow(clippy::too_many_arguments)]
    fn solve_pointer_provenance_on_snapshot(
        &self,
        provider: &dyn IcfgProvider,
        plan: &PointerProvenancePlan,
        input: IcfgSolveInput<'_>,
        limits: OracleLimits,
        semantic_budget: &mut SemanticBudget,
        request: &mut DataflowRequest<'_>,
    ) -> Result<PointerProvenanceResult, ValueFlowSolveError>;

    fn new_procedure_refinements(&self) -> ProcedureRefinements;
    fn new_type_flow_partitions(&self) -> TypeFlowSummaryPartitions;
    fn new_type_flow_summary(&self, workspace: &WorkspaceAnalyzer) -> TypeFlowSummaryState;
    fn select_type_flow_summary(
        &self,
        partitions: &TypeFlowSummaryPartitions,
        workspace: &WorkspaceAnalyzer,
        solver: SolverWork,
        semantic: SemanticWork,
    ) -> TypeFlowSummaryState;
    fn type_flow_field_slot_indexes(&self, state: &TypeFlowSummaryState) -> FieldSlotIndexCache;
    fn active_semantic_model_pack_digest(
        &self,
        snapshot: Option<&ActiveSemanticModelSnapshot>,
    ) -> StableDigest;
    fn field_slot_class_identity(&self, class: &ClassIdentity) -> StableDigest;
    fn sort_unknown_reasons(
        &self,
        reasons: &mut [brokk_bifrost_analysis::analyzer::semantic::UnknownReason],
    );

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
        cancellation: &CancellationToken,
    ) -> Result<FieldSlotIndexAcquisition, TypeFlowPlanError>;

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
    ) -> Result<TypeFlowRootResult, TypeFlowError>;
    fn new_typestate_repository(
        &self,
        limits: TypestateSummaryRepositoryLimits,
        attribution: OwnedMemoCapability,
    ) -> ProductionTypestateSummaryRepository;
    fn new_semantic_repository(
        &self,
        limits: SummaryRepositoryLimits,
        attribution: OwnedMemoCapability,
    ) -> SemanticSummaryRepository;

    fn new_field_slot_cache(&self) -> FieldSlotIndexCache;
    fn build_field_slots(
        &self,
        workspace: &WorkspaceAnalyzer,
        adapter: &dyn TypeFlowAdapter,
        semantic_budget: &mut SemanticBudget,
        cancellation: &CancellationToken,
    ) -> Result<FieldSlotIndex, TypeFlowPlanError>;

    fn new_workspace_state(&self) -> Arc<dyn FlowWorkspaceBackend>;
    #[allow(clippy::too_many_arguments)]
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
    ) -> Result<IcfgTaintSessionHandle<'receipts>, IcfgTaintError>;

    fn partition_taint_batches(
        &self,
        policies: Vec<TaintPolicyPlan>,
    ) -> Result<Vec<TaintBatch>, TaintPlanError>;
}

unsafe extern "Rust" {
    safe fn __brokk_bifrost_flow_backend_v1() -> &'static dyn FlowEngine;
}

#[doc(hidden)]
pub fn engine() -> &'static dyn FlowEngine {
    __brokk_bifrost_flow_backend_v1()
}

use crate::value_flow::ValueFlowCache;
use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
use std::{any::Any, fmt, sync::Arc};

macro_rules! opaque_handle {
    ($($name:ident),* $(,)?) => {$(
        #[derive(Clone)]
        pub struct $name(Arc<dyn Any + Send + Sync>);
        impl $name {
            #[doc(hidden)]
            pub fn from_backend<T: Any + Send + Sync>(backend: Arc<T>) -> Self {
                Self(backend)
            }
            #[doc(hidden)]
            pub fn as_any(&self) -> &dyn Any { self.0.as_ref() }
        }
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    )*};
}

opaque_handle!(
    FieldSlotIndexCache,
    TypeFlowSummaryPartitions,
    TypeFlowSummaryState,
);

/// Opaque pointer-provenance plan handle. The solver-independent option below
/// travels with the handle, because the backend plan behind it is shared.
#[derive(Clone)]
pub struct PointerProvenancePlan {
    backend: Arc<dyn Any + Send + Sync>,
    barrier_out_at_sinks: bool,
}

impl PointerProvenancePlan {
    #[doc(hidden)]
    pub fn from_backend<T: Any + Send + Sync>(backend: Arc<T>) -> Self {
        Self {
            backend,
            barrier_out_at_sinks: false,
        }
    }

    #[doc(hidden)]
    pub fn as_any(&self) -> &dyn Any {
        self.backend.as_ref()
    }

    /// Report an invalidation only at the first eligible sink on each path
    /// (CodeQL's outgoing sink barrier). The default keeps ordinary
    /// propagation.
    pub fn with_barrier_out_at_sinks(mut self, enabled: bool) -> Self {
        self.barrier_out_at_sinks = enabled;
        self
    }

    pub const fn barrier_out_at_sinks(&self) -> bool {
        self.barrier_out_at_sinks
    }
}

impl fmt::Debug for PointerProvenancePlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PointerProvenancePlan")
            .field("barrier_out_at_sinks", &self.barrier_out_at_sinks)
            .finish_non_exhaustive()
    }
}

/// Workspace-owned reusable caches, independent of the concrete solver types.
pub trait FlowWorkspaceBackend: Any + Send + Sync + fmt::Debug {
    #[cfg(feature = "test-support")]
    fn retention_census_for_test(
        &self,
        _census: &mut brokk_bifrost_core::retention_census::RetentionCensus<'_>,
    ) {
        panic!("retention census requires the concrete flow backend's test-support feature");
    }
    #[doc(hidden)]
    fn as_any(&self) -> &dyn Any;
    fn value_flow_cache(&self) -> ValueFlowCache;
    fn typestate_summaries(
        &self,
        workspace: &WorkspaceAnalyzer,
    ) -> Arc<ProductionTypestateSummaryRepository>;
    fn type_flow_summaries(&self) -> TypeFlowSummaryPartitions;
    fn semantic_summaries(&self, workspace: &WorkspaceAnalyzer) -> Arc<SemanticSummaryRepository>;
}

/// Clones share the same backend allocation and all four workspace caches.
#[derive(Debug, Clone)]
pub struct FlowWorkspaceState(Arc<dyn FlowWorkspaceBackend>);

impl Default for FlowWorkspaceState {
    fn default() -> Self {
        Self(engine().new_workspace_state())
    }
}

impl FlowWorkspaceState {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn value_flow_cache(&self) -> ValueFlowCache {
        self.0.value_flow_cache()
    }
    pub fn typestate_summaries(
        &self,
        workspace: &WorkspaceAnalyzer,
    ) -> Arc<ProductionTypestateSummaryRepository> {
        self.0.typestate_summaries(workspace)
    }
    pub fn type_flow_summaries(&self) -> TypeFlowSummaryPartitions {
        self.0.type_flow_summaries()
    }
    pub fn semantic_summaries(
        &self,
        workspace: &WorkspaceAnalyzer,
    ) -> Arc<SemanticSummaryRepository> {
        self.0.semantic_summaries(workspace)
    }
    #[doc(hidden)]
    pub fn backend(&self) -> &Arc<dyn FlowWorkspaceBackend> {
        &self.0
    }
}

use crate::value_flow::{ValueFlowPlan, ValueFlowSummaryResult};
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

use crate::value_flow::ValueFlowInput;
use brokk_bifrost_analysis::analyzer::semantic::{CallBindings, OracleLimits, ValueFlowSnapshot};
use brokk_bifrost_flow_api::dataflow::budget::SolverTermination;
use brokk_bifrost_flow_api::dataflow::input::IcfgSolveInput;
use brokk_bifrost_flow_api::value_flow::pointer::{
    PointerProvenanceAccess, PointerProvenanceAdditionalFacts,
};
#[derive(Debug, Clone)]
pub struct PointerProvenanceResult {
    accesses: Box<[PointerProvenanceAccess]>,
    flow: ValueFlowSummaryResult,
    sink_barrier_termination: Option<SolverTermination>,
    sink_barrier_coverage_complete: bool,
}

impl PointerProvenanceResult {
    #[doc(hidden)]
    pub fn from_parts(
        accesses: Box<[PointerProvenanceAccess]>,
        flow: ValueFlowSummaryResult,
    ) -> Self {
        Self {
            accesses,
            flow,
            sink_barrier_termination: None,
            sink_barrier_coverage_complete: true,
        }
    }

    /// Record how the outgoing sink-barrier solve ended and whether its
    /// coverage was complete.
    #[doc(hidden)]
    pub fn set_sink_barrier(&mut self, termination: SolverTermination, coverage_complete: bool) {
        self.sink_barrier_termination = Some(termination);
        self.sink_barrier_coverage_complete = coverage_complete;
    }

    pub fn accesses(&self) -> &[PointerProvenanceAccess] {
        &self.accesses
    }

    /// How the outgoing sink-barrier solve ended, when the plan enabled it.
    /// A non-fixed-point termination keeps every unrestricted witness.
    pub const fn sink_barrier_termination(&self) -> Option<SolverTermination> {
        self.sink_barrier_termination
    }

    pub const fn value_flow(&self) -> &ValueFlowSummaryResult {
        &self.flow
    }

    /// Consume the result, keeping only the value-flow evidence.
    #[doc(hidden)]
    pub fn into_value_flow(self) -> ValueFlowSummaryResult {
        self.flow
    }

    pub fn is_complete(&self) -> bool {
        self.sink_barrier_coverage_complete
            && self
                .sink_barrier_termination
                .is_none_or(|termination| termination.is_fixed_point())
            && self.flow.is_complete()
            && self
                .accesses
                .iter()
                .all(PointerProvenanceAccess::is_complete)
    }
}

impl PointerProvenancePlan {
    pub fn try_new(
        root: ProcedureHandle,
        snapshots: Vec<ValueFlowInput<ValueFlowSnapshot>>,
        bindings: Vec<ValueFlowInput<CallBindings>>,
    ) -> Result<Self, crate::value_flow::ValueFlowPlanError> {
        Self::try_new_with_additional_facts(
            root,
            snapshots,
            bindings,
            PointerProvenanceAdditionalFacts::default(),
        )
    }
    pub fn try_new_with_additional_facts(
        root: ProcedureHandle,
        snapshots: Vec<ValueFlowInput<ValueFlowSnapshot>>,
        bindings: Vec<ValueFlowInput<CallBindings>>,
        facts: PointerProvenanceAdditionalFacts,
    ) -> Result<Self, crate::value_flow::ValueFlowPlanError> {
        engine().prepare_pointer_provenance(root, snapshots, bindings, facts)
    }
}

use crate::value_flow::ClosureLimits;
use brokk_bifrost_analysis::analyzer::semantic::{
    ClassAtom, ClassIdentity, IcfgProviderBehaviorIdentity, SemanticBudgetExceeded,
    SemanticProviderError, SemanticWork, SourceSite, StableDigest, TypeFlowAdapter,
};
use brokk_bifrost_analysis::analyzer::semantic_model::{
    ActiveSemanticModelSnapshot, SemanticModelInput,
};
use brokk_bifrost_flow_api::{
    dataflow::budget::SolverWork,
    type_flow::{
        error::{TypeFlowError, TypeFlowPlanError},
        result::{
            FeedbackLimits, FieldSlotIndexAcquisitionKind, FieldSlotIndexMissReason,
            TypeFlowRootResult,
        },
    },
};
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldSlot {
    pub class: ClassIdentity,
    pub member: Box<str>,
    pub atoms: Vec<(ClassAtom, SourceSite)>,
}

/// The small read-only surface consumers need from a retained index.
pub trait FieldSlotIndexBackend: Any + Send + Sync + fmt::Debug {
    #[doc(hidden)]
    fn as_any(&self) -> &dyn Any;
    fn digest(&self) -> StableDigest;
    fn class_content(&self, identity: StableDigest) -> StableDigest;
    fn is_shareable(&self) -> bool;
    fn source_refusals(&self) -> &[SemanticProviderError];
    fn semantic_budget_exhausted(&self) -> bool;
    fn semantic_budget_exhaustion(&self) -> Option<SemanticBudgetExceeded>;
    fn slots(&self) -> &[FieldSlot];
    fn slot(
        &self,
        workspace: &WorkspaceAnalyzer,
        adapter: &dyn TypeFlowAdapter,
        class: &ClassIdentity,
        member: &str,
    ) -> Option<&FieldSlot>;
}
#[derive(Debug, Clone)]
pub struct FieldSlotIndex(Arc<dyn FieldSlotIndexBackend>);
pub type FieldSlotIndexHandle = FieldSlotIndex;
impl FieldSlotIndex {
    #[doc(hidden)]
    pub fn from_backend<T: FieldSlotIndexBackend>(backend: Arc<T>) -> Self {
        Self(backend)
    }
    #[doc(hidden)]
    pub fn as_any(&self) -> &dyn Any {
        self.0.as_any()
    }
    pub fn digest(&self) -> StableDigest {
        self.0.digest()
    }
    pub fn class_content(&self, identity: StableDigest) -> StableDigest {
        self.0.class_content(identity)
    }
    pub fn is_shareable(&self) -> bool {
        self.0.is_shareable()
    }
    pub fn source_refusals(&self) -> &[SemanticProviderError] {
        self.0.source_refusals()
    }
    pub fn semantic_budget_exhausted(&self) -> bool {
        self.0.semantic_budget_exhausted()
    }
    pub fn semantic_budget_exhaustion(&self) -> Option<SemanticBudgetExceeded> {
        self.0.semantic_budget_exhaustion()
    }
    pub fn slots(&self) -> &[FieldSlot] {
        self.0.slots()
    }
    pub fn slot(
        &self,
        workspace: &WorkspaceAnalyzer,
        adapter: &dyn TypeFlowAdapter,
        class: &ClassIdentity,
        member: &str,
    ) -> Option<&FieldSlot> {
        self.0.slot(workspace, adapter, class, member)
    }
}
#[derive(Debug)]
pub struct FieldSlotIndexAcquisition {
    pub index: Arc<FieldSlotIndex>,
    pub kind: FieldSlotIndexAcquisitionKind,
    pub miss_reason: Option<FieldSlotIndexMissReason>,
    pub published: bool,
}
#[derive(Debug)]
pub struct ProcedureRefinements(Box<dyn Any + Send + Sync>);
impl ProcedureRefinements {
    #[doc(hidden)]
    pub fn from_backend<T: Any + Send + Sync>(backend: T) -> Self {
        Self(Box::new(backend))
    }
    #[doc(hidden)]
    pub fn as_any_mut(&mut self) -> &mut dyn Any {
        &mut *self.0
    }
}
impl Default for ProcedureRefinements {
    fn default() -> Self {
        engine().new_procedure_refinements()
    }
}
impl Default for TypeFlowSummaryPartitions {
    fn default() -> Self {
        engine().new_type_flow_partitions()
    }
}
impl TypeFlowSummaryPartitions {
    pub fn select(
        &self,
        workspace: &WorkspaceAnalyzer,
        solver: SolverWork,
        semantic: SemanticWork,
    ) -> TypeFlowSummaryState {
        engine().select_type_flow_summary(self, workspace, solver, semantic)
    }
}
impl TypeFlowSummaryState {
    pub fn new(workspace: &WorkspaceAnalyzer) -> Self {
        engine().new_type_flow_summary(workspace)
    }
    pub fn field_slot_indexes(&self) -> FieldSlotIndexCache {
        engine().type_flow_field_slot_indexes(self)
    }
}

use brokk_bifrost_analysis::analyzer::{SummaryAnswers, workspace_authority::OwnedMemoCapability};
use brokk_bifrost_flow_api::{
    dataflow::{reusable_summary::*, summary_key::*},
    typestate::{
        production::ProductionSummaryLifecycleCounters, summary::ProtocolSummaryRepositoryLimits,
    },
};
use std::ops::Range;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SummaryPublicationOutcome {
    Inserted,
    AlreadyPresent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SummaryRepositoryLimits {
    pub max_entries: usize,
    pub max_bytes: usize,
}

impl Default for SummaryRepositoryLimits {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_SUMMARY_REPOSITORY_ENTRIES,
            max_bytes: DEFAULT_SUMMARY_REPOSITORY_BYTES,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypestateSummaryRepositoryLimits {
    pub semantic: SummaryRepositoryLimits,
    pub protocol: ProtocolSummaryRepositoryLimits,
    pub max_result_entries: usize,
    pub max_result_bytes: usize,
}

impl Default for TypestateSummaryRepositoryLimits {
    fn default() -> Self {
        Self {
            semantic: SummaryRepositoryLimits::default(),
            protocol: ProtocolSummaryRepositoryLimits::default(),
            max_result_entries: 1_024,
            max_result_bytes: 64 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetainedSemanticSummaryClosure {
    pub summaries: Vec<SemanticProcedureSummary>,
    pub components: Vec<Range<usize>>,
}

impl RetainedSemanticSummaryClosure {
    pub fn summaries(&self) -> &[SemanticProcedureSummary] {
        &self.summaries
    }

    pub fn components(&self) -> &[Range<usize>] {
        &self.components
    }

    /// Announce only a closure a caller will consume. A failed acquisition is
    /// a preflight miss followed by recomputation, so its temporary absence is
    /// not a semantic input to the final result.
    pub fn observe(&self, observer: &dyn SummaryReadObserver) {
        for summary in &self.summaries {
            observer.summary_read(
                summary.key().identity(),
                summary.public_content_digest(),
                summary.dependencies(),
            );
        }
    }
}
#[doc(hidden)]
pub trait TypestateRepositoryBackend: Any + Send + Sync + fmt::Debug + SummaryAnswers {
    fn as_any(&self) -> &dyn Any;
    fn counters(&self) -> ProductionSummaryLifecycleCounters;
    fn retained_result_count(&self) -> usize;
    fn retained_result_bytes(&self) -> usize;
    fn retained_semantic_count(&self) -> usize;
    fn observe_semantic_reads(
        &self,
        summaries: &ProductionSemanticSummarySet,
        observer: &dyn SummaryReadObserver,
    );
    fn contains_semantic_set(&self, summaries: &ProductionSemanticSummarySet) -> bool;
    fn publish_semantic_set(
        &self,
        summaries: &ProductionSemanticSummarySet,
    ) -> Result<SummaryPublicationOutcome, ProductionTypestateSolveError>;
    fn record_rejection(&self);
    fn record_miss(&self);
    fn record_recomputation(&self);
}
#[derive(Debug, Clone)]
pub struct ProductionTypestateSummaryRepository(Arc<dyn TypestateRepositoryBackend>);
impl ProductionTypestateSummaryRepository {
    #[doc(hidden)]
    pub fn from_backend<T: TypestateRepositoryBackend>(backend: Arc<T>) -> Self {
        Self(backend)
    }
    #[doc(hidden)]
    pub fn as_any(&self) -> &dyn Any {
        self.0.as_any()
    }
    pub fn new(attribution: OwnedMemoCapability) -> Self {
        Self::with_limits(TypestateSummaryRepositoryLimits::default(), attribution)
    }
    pub fn with_limits(
        limits: TypestateSummaryRepositoryLimits,
        attribution: OwnedMemoCapability,
    ) -> Self {
        engine().new_typestate_repository(limits, attribution)
    }
    pub fn counters(&self) -> ProductionSummaryLifecycleCounters {
        self.0.counters()
    }
    pub fn retained_result_count(&self) -> usize {
        self.0.retained_result_count()
    }
    pub fn retained_result_bytes(&self) -> usize {
        self.0.retained_result_bytes()
    }
    pub fn retained_semantic_count(&self) -> usize {
        self.0.retained_semantic_count()
    }
    pub fn observe_semantic_reads(
        &self,
        summaries: &ProductionSemanticSummarySet,
        observer: &dyn SummaryReadObserver,
    ) {
        self.0.observe_semantic_reads(summaries, observer)
    }
    pub fn contains_semantic_set(&self, summaries: &ProductionSemanticSummarySet) -> bool {
        self.0.contains_semantic_set(summaries)
    }
    pub fn publish_semantic_set(
        &self,
        summaries: &ProductionSemanticSummarySet,
    ) -> Result<SummaryPublicationOutcome, ProductionTypestateSolveError> {
        self.0.publish_semantic_set(summaries)
    }
    pub fn record_rejection(&self) {
        self.0.record_rejection()
    }
    pub fn record_miss(&self) {
        self.0.record_miss()
    }
    pub fn record_recomputation(&self) {
        self.0.record_recomputation()
    }
}
impl SummaryAnswers for ProductionTypestateSummaryRepository {
    fn summary_content(&self, identity: StableDigest) -> Option<StableDigest> {
        self.0.summary_content(identity)
    }
}

#[doc(hidden)]
pub trait SemanticRepositoryBackend: Any + Send + Sync + fmt::Debug + SummaryAnswers {
    fn as_any(&self) -> &dyn Any;
    fn get(&self, key: &ProcedureSummaryKey) -> Option<SemanticProcedureSummary>;
    fn get_observed(
        &self,
        key: &ProcedureSummaryKey,
        observer: &dyn SummaryReadObserver,
    ) -> Option<SemanticProcedureSummary>;
    fn complete_closure(
        &self,
        roots: &[ProcedureSummaryIdentity],
    ) -> Option<RetainedSemanticSummaryClosure>;
    fn public_content_for_identity(&self, identity: StableDigest) -> Option<StableDigest>;
    fn contains_all(&self, summaries: &[SemanticProcedureSummary]) -> bool;
    fn publish_components(
        &self,
        summaries: &[SemanticProcedureSummary],
        components: &[Range<usize>],
    ) -> Result<SummaryPublicationOutcome, SummaryPublicationError>;
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool;
}
#[derive(Debug, Clone)]
pub struct SemanticSummaryRepository(Arc<dyn SemanticRepositoryBackend>);
impl SemanticSummaryRepository {
    #[doc(hidden)]
    pub fn from_backend<T: SemanticRepositoryBackend>(backend: Arc<T>) -> Self {
        Self(backend)
    }
    #[doc(hidden)]
    pub fn as_any(&self) -> &dyn Any {
        self.0.as_any()
    }
    pub fn new(attribution: OwnedMemoCapability) -> Self {
        Self::with_limits(SummaryRepositoryLimits::default(), attribution)
    }
    pub fn with_limits(limits: SummaryRepositoryLimits, attribution: OwnedMemoCapability) -> Self {
        engine().new_semantic_repository(limits, attribution)
    }
    pub fn get(&self, key: &ProcedureSummaryKey) -> Option<SemanticProcedureSummary> {
        self.0.get(key)
    }
    pub fn get_observed(
        &self,
        key: &ProcedureSummaryKey,
        observer: &dyn SummaryReadObserver,
    ) -> Option<SemanticProcedureSummary> {
        self.0.get_observed(key, observer)
    }
    pub fn complete_closure(
        &self,
        roots: &[ProcedureSummaryIdentity],
    ) -> Option<RetainedSemanticSummaryClosure> {
        self.0.complete_closure(roots)
    }
    pub fn public_content_for_identity(&self, identity: StableDigest) -> Option<StableDigest> {
        self.0.public_content_for_identity(identity)
    }
    pub fn contains_all(&self, summaries: &[SemanticProcedureSummary]) -> bool {
        self.0.contains_all(summaries)
    }
    pub fn publish_components(
        &self,
        summaries: &[SemanticProcedureSummary],
        components: &[Range<usize>],
    ) -> Result<SummaryPublicationOutcome, SummaryPublicationError> {
        self.0.publish_components(summaries, components)
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
impl SummaryAnswers for SemanticSummaryRepository {
    fn summary_content(&self, identity: StableDigest) -> Option<StableDigest> {
        self.0.summary_content(identity)
    }
}

impl Default for FieldSlotIndexCache {
    fn default() -> Self {
        engine().new_field_slot_cache()
    }
}
impl FieldSlotIndex {
    #[allow(clippy::too_many_arguments)]
    pub fn acquire(
        workspace: &WorkspaceAnalyzer,
        adapter: &dyn TypeFlowAdapter,
        provider_behavior: IcfgProviderBehaviorIdentity,
        semantic_model_input: SemanticModelInput,
        cache: &FieldSlotIndexCache,
        value_flow_cache: ValueFlowCache,
        semantic_budget: &mut SemanticBudget,
        cancellation: &CancellationToken,
    ) -> Result<FieldSlotIndexAcquisition, TypeFlowPlanError> {
        engine().acquire_field_slots(
            workspace,
            adapter,
            provider_behavior,
            semantic_model_input,
            cache,
            value_flow_cache,
            semantic_budget,
            cancellation,
        )
    }
    pub fn build(
        workspace: &WorkspaceAnalyzer,
        adapter: &dyn TypeFlowAdapter,
        semantic_budget: &mut SemanticBudget,
        cancellation: &CancellationToken,
    ) -> Result<Self, TypeFlowPlanError> {
        engine().build_field_slots(workspace, adapter, semantic_budget, cancellation)
    }
}

use crate::composition::WorkspaceCompositionDiscovery;
use brokk_bifrost_analysis::analyzer::semantic::{
    AbstractObject, CallSiteHandle, OracleCallContext, SemanticRequest, ValueId,
};
use brokk_bifrost_flow_api::typestate::{
    binding::*,
    production::{DirectScalarSource, RootCallClosure, TypestateTransferSource},
    protocol::ProtocolObservationPhase,
};

use crate::taint::compose::{CompositionBudget, HopQuality, ObjectAnchor};
use brokk_bifrost_flow_api::typestate::{
    fact::{TypestateFactKind, TypestateUncertainty, TypestateUncertaintySet},
    finding::TypestateFinding,
};
/// Alternatives at one port. Every alternative keeps its own uncertainty and
/// abstention, so an incomplete branch cannot certify a clean path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TypestateComposeFact(Box<[TypestateFact]>);

impl TypestateComposeFact {
    pub fn formal_entry(
        bindings: &TypestateBindingPlan,
        subject: TypestateSubjectId,
        initial_state: ProtocolStateId,
    ) -> Self {
        Self::new([TypestateFact::summary_state(
            bindings.hash(),
            subject,
            initial_state,
            TypestateUncertaintySet::empty(),
            false,
        )])
    }

    pub fn from_initial_seed(
        bindings: &TypestateBindingPlan,
        seed: &BoundTypestateInitialSeed,
    ) -> Self {
        let fact = TypestateFact::summary_state(
            bindings.hash(),
            seed.subject(),
            seed.state(),
            TypestateUncertaintySet::empty(),
            false,
        );
        Self::new([if seed.quality().is_definitive() {
            fact
        } else {
            mark_incomplete(fact, TypestateUncertainty::IncompleteAnalysis)
        }])
    }

    pub fn new(facts: impl IntoIterator<Item = TypestateFact>) -> Self {
        let mut facts: Vec<_> = facts.into_iter().collect();
        facts.sort_unstable();
        facts.dedup();
        Self(facts.into())
    }

    pub fn alternatives(&self) -> &[TypestateFact] {
        &self.0
    }

    /// A negative lifecycle proof needs every live alternative closed and
    /// every traversed hop and search inventory complete. Observation facts
    /// remain evidence, but a violation or uncertain observation vetoes it.
    pub fn proves_closed(
        &self,
        expected_states: &[ProtocolStateId],
        quality: crate::taint::compose::HopQuality,
        search_complete: bool,
    ) -> bool {
        if !search_complete || !quality.is_certain() || self.0.is_empty() {
            return false;
        }
        let mut saw_state = false;
        for fact in &self.0 {
            if !fact.uncertainty().is_empty() || fact.abstained() {
                return false;
            }
            match fact.0 {
                TypestateFactKind::State { state, .. }
                | TypestateFactKind::Terminal { state, .. } => {
                    saw_state = true;
                    if expected_states.binary_search(&state).is_err() {
                        return false;
                    }
                }
                TypestateFactKind::Violation { .. } | TypestateFactKind::Zero => return false,
                TypestateFactKind::NonViolation { .. } => {}
            }
        }
        saw_state
    }
}

#[derive(Debug, Clone)]
pub struct TypestateObjectJudgment {
    pub binding: TypestateTerminalBindingId,
    pub root: ObjectAnchor,
    pub reached: TypestateComposeFact,
    pub quality: HopQuality,
    pub complete: bool,
    pub closed: bool,
}

/// Execution stops observed while searching one subject's composition roots.
#[derive(Debug, Default, Clone, Copy)]
pub struct CompositionExecutionObservation {
    pub search_stopped: bool,
    pub nested_summary_stopped: bool,
    pub recursive_pending_used: bool,
}

impl CompositionExecutionObservation {
    pub fn execution_dependent(self) -> bool {
        self.search_stopped || self.nested_summary_stopped || self.recursive_pending_used
    }
}

/// Owned policy projection of a subject search. Policy accounts for reached
/// rows using their count; reaches with indexes into the query-local label
/// table stay in the backend. Label functions are evaluated into judgments
/// and findings before the provider is released.
pub struct TypestateCompositionResult {
    pub object_reach_count: usize,
    pub terminal_roots: Vec<(TypestateTerminalBindingId, ObjectAnchor)>,
    pub execution_observation: CompositionExecutionObservation,
    pub judgments: Vec<TypestateObjectJudgment>,
    pub composed_findings: Vec<TypestateFinding>,
    pub admission_complete: bool,
}

use brokk_bifrost_flow_api::typestate::protocol::ProtocolStateId;
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProductionSummaryProjectionError {
    Provider(SemanticProviderError),
    CallTransferBudgetExceeded {
        procedure: Box<ProcedureSummaryIdentity>,
        exceeded: SemanticBudgetExceeded,
    },
    RetainedClosureBudgetExceeded(SemanticBudgetExceeded),
    Cancelled,
    GraphBudgetExceeded,
    InvalidDependencyGraph,
    Validation(SummaryValidationError),
}

impl fmt::Display for ProductionSummaryProjectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Provider(error) => write!(formatter, "semantic provider failed: {error}"),
            Self::CallTransferBudgetExceeded {
                procedure,
                exceeded,
            } => write!(
                formatter,
                "cannot cache call-transfer closure for {:?}: {exceeded}",
                procedure.declaration(),
            ),
            Self::RetainedClosureBudgetExceeded(exceeded) => {
                write!(
                    formatter,
                    "retained semantic summary closure exceeded budget: {exceeded}"
                )
            }
            Self::Cancelled => formatter.write_str("semantic summary projection was cancelled"),
            Self::GraphBudgetExceeded => {
                formatter.write_str("semantic summary graph-analysis budget was exceeded")
            }
            Self::InvalidDependencyGraph => {
                formatter.write_str("semantic summary dependency graph was invalid")
            }
            Self::Validation(error) => write!(formatter, "invalid semantic summary: {error}"),
        }
    }
}

impl std::error::Error for ProductionSummaryProjectionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Provider(error) => Some(error),
            Self::Validation(error) => Some(error),
            Self::CallTransferBudgetExceeded { exceeded, .. } => Some(exceeded),
            Self::RetainedClosureBudgetExceeded(exceeded) => Some(exceeded),
            Self::Cancelled | Self::GraphBudgetExceeded | Self::InvalidDependencyGraph => None,
        }
    }
}

impl From<SemanticProviderError> for ProductionSummaryProjectionError {
    fn from(error: SemanticProviderError) -> Self {
        Self::Provider(error)
    }
}

impl From<SummaryValidationError> for ProductionSummaryProjectionError {
    fn from(error: SummaryValidationError) -> Self {
        Self::Validation(error)
    }
}

#[doc(hidden)]
pub fn mark_incomplete(fact: TypestateFact, cause: TypestateUncertainty) -> TypestateFact {
    match fact.0 {
        TypestateFactKind::Zero => fact,
        TypestateFactKind::State {
            plan,
            subject,
            state,
            uncertainty,
            abstained,
        } => TypestateFact(TypestateFactKind::State {
            plan,
            subject,
            state,
            uncertainty: uncertainty.with(cause),
            abstained,
        }),
        TypestateFactKind::Violation {
            plan,
            subject,
            violation,
            uncertainty,
            abstained,
        } => TypestateFact(TypestateFactKind::Violation {
            plan,
            subject,
            violation,
            uncertainty: uncertainty.with(cause),
            abstained,
        }),
        TypestateFactKind::NonViolation {
            plan,
            subject,
            event_binding,
            uncertainty,
            abstained,
        } => TypestateFact(TypestateFactKind::NonViolation {
            plan,
            subject,
            event_binding,
            uncertainty: uncertainty.with(cause),
            abstained,
        }),
        TypestateFactKind::Terminal {
            plan,
            subject,
            terminal_binding,
            state,
            uncertainty,
            abstained,
        } => TypestateFact(TypestateFactKind::Terminal {
            plan,
            subject,
            terminal_binding,
            state,
            uncertainty: uncertainty.with(cause),
            abstained,
        }),
    }
}

use brokk_bifrost_analysis::analyzer::semantic::FootprintAdmission;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct ProtocolAdmissionDecision {
    pub call_control: bool,
    pub footprint: bool,
}
impl ProtocolAdmissionDecision {
    /// Each coverage may be admitted only after its own obligations discharge.
    #[doc(hidden)]
    pub fn from_coverage(
        call_control: Option<&FootprintAdmission>,
        footprint: Option<&FootprintAdmission>,
        call_control_discharged: bool,
        footprint_discharged: bool,
    ) -> Self {
        Self {
            call_control: call_control
                .is_some_and(|admission| admission.admitted(call_control_discharged)),
            footprint: footprint.is_some_and(|admission| admission.admitted(footprint_discharged)),
        }
    }
}
/// Owned semantic identities in bottom-up publication order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductionSemanticSummarySet {
    summaries: Vec<SemanticProcedureSummary>,
    components: Vec<std::ops::Range<usize>>,
    behavior: ProductionSummaryBehavior,
    procedure_semantics_precharged: bool,
    admission_refused: bool,
    protocol_admissions: Vec<ProtocolAdmissionDecision>,
    root_call_closure: RootCallClosure,
}
impl ProductionSemanticSummarySet {
    /// Test-only repository fixture. This deliberately certifies projected
    /// effects that production cannot yet certify; see #9642.
    #[cfg(any(test, feature = "test-support"))]
    pub fn synthetic_complete_for_repository_tests(mut self) -> Self {
        self.summaries = self
            .summaries
            .into_iter()
            .map(|projected| {
                SemanticProcedureSummary::try_new(
                    projected.key().clone(),
                    projected.transfers().to_vec(),
                    projected.effects().to_vec(),
                    projected.dependencies().to_vec(),
                    SummaryCompleteness::Complete,
                )
                .expect("synthetic repository summary is valid")
            })
            .collect();
        self.admission_refused = false;
        self
    }
}
impl ProductionSemanticSummarySet {
    pub fn root_call_closure(&self) -> &RootCallClosure {
        &self.root_call_closure
    }
    pub fn summaries(&self) -> &[SemanticProcedureSummary] {
        &self.summaries
    }

    pub fn len(&self) -> usize {
        self.summaries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.summaries.is_empty()
    }

    pub fn summary_for(&self, procedure: &ProcedureHandle) -> Option<&SemanticProcedureSummary> {
        let identity = self.behavior.summary_identity(procedure);
        self.summaries
            .iter()
            .find(|summary| summary.key().identity() == &identity)
    }

    /// Whether projection already paid to materialize every live procedure
    /// body. A retained closure contains stable rows only, so reconnecting it
    /// to current handles must charge the solver's live semantic scans.
    pub const fn procedure_semantics_precharged(&self) -> bool {
        self.procedure_semantics_precharged
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct ProductionSummaryBehavior {
    pub workspace: SummaryBehaviorKey,
    pub call_free: SummaryBehaviorKey,
}
impl ProductionSummaryBehavior {
    #[doc(hidden)]
    pub fn summary_identity(self, procedure: &ProcedureHandle) -> ProcedureSummaryIdentity {
        let provider_behavior = if procedure.semantics().call_sites().is_empty() {
            self.call_free
        } else {
            self.workspace
        };
        ProcedureSummaryIdentity::new(
            procedure.artifact().key().clone(),
            procedure.semantics().locator().declaration().clone(),
            SummarySchemaVersion::CURRENT,
            SummarySemanticsVersion::hash_bytes(PRODUCTION_SUMMARY_SEMANTICS),
            SummaryContextKey::hash_bytes(EMPTY_CALL_CONTEXT),
            provider_behavior,
            SummaryOrigin::Inferred,
        )
    }
}
const PRODUCTION_SUMMARY_SEMANTICS: &[u8] = b"bifrost-production-semantic-summary-v27";
const EMPTY_CALL_CONTEXT: &[u8] = b"bifrost-production-empty-call-context-v1";

impl ProductionSemanticSummarySet {
    #[doc(hidden)]
    pub fn from_parts(
        summaries: Vec<SemanticProcedureSummary>,
        components: Vec<Range<usize>>,
        behavior: ProductionSummaryBehavior,
        procedure_semantics_precharged: bool,
        admission_refused: bool,
        protocol_admissions: Vec<ProtocolAdmissionDecision>,
        root_call_closure: RootCallClosure,
    ) -> Self {
        Self {
            summaries,
            components,
            behavior,
            procedure_semantics_precharged,
            admission_refused,
            protocol_admissions,
            root_call_closure,
        }
    }
    #[doc(hidden)]
    pub fn components(&self) -> &[Range<usize>] {
        &self.components
    }
    #[doc(hidden)]
    pub fn protocol_admissions(&self) -> &[ProtocolAdmissionDecision] {
        &self.protocol_admissions
    }
    #[doc(hidden)]
    pub fn admission_refused(&self) -> bool {
        self.admission_refused
    }
    #[doc(hidden)]
    pub fn into_root_call_closure(self) -> RootCallClosure {
        self.root_call_closure
    }
    #[doc(hidden)]
    pub fn set_projection_metadata(
        &mut self,
        protocol_admissions: Vec<ProtocolAdmissionDecision>,
        root_call_closure: RootCallClosure,
    ) {
        self.protocol_admissions = protocol_admissions;
        self.root_call_closure = root_call_closure;
    }
}
