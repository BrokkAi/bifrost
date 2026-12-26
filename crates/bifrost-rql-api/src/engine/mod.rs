//! The link-time seam between the RQL contract crate and its executor.
//!
//! `brokk-bifrost-rql-api` defines every type a policy host names and the
//! entry points it calls; `brokk-bifrost-rql` supplies the executor. The api
//! crate cannot depend on the executor, so the executor defines one symbol,
//! `__brokk_bifrost_rql_backend_v1`, and this crate declares it `extern`. A
//! binary that calls any wrapper in [`wrappers`] must therefore link
//! `brokk-bifrost-rql`; this crate's own unit tests never call one.
//!
//! The suffix `_v1` is the contract epoch: both ends build together in this
//! workspace, so a trait change is internal until a published crate ships it.
//!
//! The trait has no `cfg` attributes, generics, or `impl Trait` parameters, so
//! both ends agree on one vtable layout in every feature combination.

use brokk_bifrost_flow_api::taint::model::TaintModelError;
use brokk_bifrost_flow_lib::taint::{
    finding::TaintFindingReport, output_product::OutputReportRow, plan::TaintAnalysisPlan,
};

pub mod handle;
pub mod wrappers;

use crate::query::{CodeQuery, CodeQueryPlan, QueryStep};
use crate::structural::DiagnosticLanguageFamily;
use crate::structural::results::*;
use crate::structural::search::bounded_reachability::BoundedReachabilityProbeOutcome;
use crate::structural::search::detailed_result::{DetailedCodeQueryResult, DetailedSelectorResult};
use crate::structural::search::embedding_gaps::UnanalyzedEmbeddingGaps;
use crate::structural::search::flow_resources::SemanticFlowResources;
use crate::structural::search::refusal_gaps::RefusedSourceGaps;
use crate::structural::search::root_allotment::CodeQueryRootAllotment;
use crate::structural::search::root_memo::TypeFlowRootMemo;
use crate::structural::search::row_family_session::CodeQueryRowFamilySession;
use crate::structural::search::scope::CodeQueryExecutionScope;
use crate::structural::search::unit_limits::StepOutputCap;
use crate::structural::search::unit_results::{
    MergedUnitRows, SelectorUnitExecution, UnitExecutionResult,
};
use crate::structural::search::unit_rows::UnitRow;
use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use brokk_bifrost_analysis::analyzer::semantic::{
    SemanticArtifactLeaseSnapshot, SemanticBudget, SemanticExecutionBudget,
};
use brokk_bifrost_analysis::analyzer::{
    IAnalyzer, ProjectFile, QueryReadIncomplete, WorkspaceAnalyzer,
};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::execution_memory_budget::{ExecutionMemoryBudget, MemoryBudgetExceeded};
use handle::BackendBox;
use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

/// The executor's side of the contract. Every method is the body of the
/// correspondingly named wrapper in [`wrappers`], with the flow resources
/// already converted and every closure or iterator passed as a trait object.
#[allow(clippy::too_many_arguments)]
pub trait RqlEngine: Send + Sync + 'static {
    fn execute_workspace_request_with_limits(
        &self,
        workspace: &WorkspaceAnalyzer,
        flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
    ) -> CodeQueryResponse;
    fn execute_workspace_request_with_cancellation(
        &self,
        workspace: &WorkspaceAnalyzer,
        flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: &CancellationToken,
    ) -> CodeQueryResponse;
    #[allow(clippy::too_many_arguments)]
    fn execute_workspace_request_with_cancellation_and_build_cancellation(
        &self,
        workspace: &WorkspaceAnalyzer,
        flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        semantic_ir_build_cancellation: Option<&CancellationToken>,
        cancellation: &CancellationToken,
    ) -> CodeQueryResponse;
    fn execute_workspace_request_with_limits_and_build_cancellation(
        &self,
        workspace: &WorkspaceAnalyzer,
        flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        semantic_ir_build_cancellation: Option<&CancellationToken>,
    ) -> CodeQueryResponse;
    fn execute_workspace_request_with_registrations_and_limits(
        &self,
        workspace: &WorkspaceAnalyzer,
        flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
        workspace_generation: u64,
        registrations: &ProtocolRegistrationSet,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
    ) -> CodeQueryResponse;
    #[allow(clippy::too_many_arguments)]
    fn execute_workspace_request_with_registrations_and_limits_and_build_cancellation(
        &self,
        workspace: &WorkspaceAnalyzer,
        flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
        workspace_generation: u64,
        registrations: &ProtocolRegistrationSet,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        semantic_ir_build_cancellation: Option<&CancellationToken>,
        cancellation: Option<&CancellationToken>,
    ) -> CodeQueryResponse;
    fn execute_workspace_request_with_analysis_registrations(
        &self,
        workspace: &WorkspaceAnalyzer,
        flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
        workspace_generation: u64,
        registrations: &ProtocolRegistrationSet,
        value_flow_registrations: &ValueFlowPlanRegistrationSet,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
    ) -> CodeQueryResponse;
    #[allow(clippy::too_many_arguments)]
    fn execute_workspace_request_with_analysis_registrations_and_build_cancellation(
        &self,
        workspace: &WorkspaceAnalyzer,
        flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
        workspace_generation: u64,
        registrations: &ProtocolRegistrationSet,
        value_flow_registrations: &ValueFlowPlanRegistrationSet,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        semantic_ir_build_cancellation: Option<&CancellationToken>,
        cancellation: Option<&CancellationToken>,
    ) -> CodeQueryResponse;
    fn execute_workspace_request_with_all_analysis_registrations(
        &self,
        workspace: &WorkspaceAnalyzer,
        flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
        workspace_generation: u64,
        registrations: &ProtocolRegistrationSet,
        value_flow_registrations: &ValueFlowPlanRegistrationSet,
        taint_registrations: &TaintResultRegistrationSet,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
    ) -> CodeQueryResponse;
    #[allow(clippy::too_many_arguments)]
    fn execute_workspace_request_with_all_analysis_registrations_and_build_cancellation(
        &self,
        workspace: &WorkspaceAnalyzer,
        flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
        workspace_generation: u64,
        registrations: &ProtocolRegistrationSet,
        value_flow_registrations: &ValueFlowPlanRegistrationSet,
        taint_registrations: &TaintResultRegistrationSet,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        semantic_ir_build_cancellation: Option<&CancellationToken>,
        cancellation: Option<&CancellationToken>,
    ) -> CodeQueryResponse;

    fn continue_empty_operand_zero(
        &self,
        access: BackendAccess,
        analyzer: &dyn IAnalyzer,
        flow_state: SemanticFlowResources,
        workspace: Option<&WorkspaceAnalyzer>,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        seeds: &[ProjectFile],
        empty: CompleteEmptyFromOperandZero,
        scope: CodeQueryExecutionScope<'_>,
    ) -> IntersectContinuationResult;
    fn continue_intersect_prefix(
        &self,
        access: BackendAccess,
        analyzer: &dyn IAnalyzer,
        flow_state: SemanticFlowResources,
        workspace: Option<&WorkspaceAnalyzer>,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        seeds: &[ProjectFile],
        prefixes: Vec<IntersectPrefixProduct>,
        scope: CodeQueryExecutionScope<'_>,
    ) -> IntersectContinuationResult;

    fn call_reachability_source_encode(
        &self,
        access: BackendAccess,
        product: &CallReachabilitySourceProduct,
        plan: &CodeQueryPlan,
    ) -> Result<serde_json::Value, CorruptIntersectProduct>;
    fn call_reachability_source_decode(
        &self,
        access: BackendAccess,
        analyzer: &dyn IAnalyzer,
        workspace: Option<&WorkspaceAnalyzer>,
        limits: CodeQueryExecutionLimits,
        plan: &CodeQueryPlan,
        seed: ProjectFile,
        reads: Vec<brokk_bifrost_analysis::analyzer::read_ledger::ReadKey>,
        encoded: serde_json::Value,
    ) -> Result<CallReachabilitySourceProduct, CorruptIntersectProduct>;
    fn call_reachability_operands_insert_source(
        &self,
        access: BackendAccess,
        operands: &mut CallReachabilityOperands,
        plan: &CodeQueryPlan,
        product: CallReachabilitySourceProduct,
    );
    fn execute_intersect_prefix(
        &self,
        access: BackendAccess,
        analyzer: &dyn IAnalyzer,
        flow_state: SemanticFlowResources,
        workspace: Option<&WorkspaceAnalyzer>,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        scope: CodeQueryExecutionScope<'_>,
    ) -> IntersectPrefixProduct;
    fn continue_selector_intersect_prefix(
        &self,
        access: BackendAccess,
        analyzer: &dyn IAnalyzer,
        flow_state: SemanticFlowResources,
        workspace: Option<&WorkspaceAnalyzer>,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        seeds: &[ProjectFile],
        prefixes: Vec<IntersectPrefixProduct>,
        scope: CodeQueryExecutionScope<'_>,
    ) -> SelectorContinuationResult;
    fn continue_selector_empty_operand_zero(
        &self,
        access: BackendAccess,
        analyzer: &dyn IAnalyzer,
        flow_state: SemanticFlowResources,
        workspace: Option<&WorkspaceAnalyzer>,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        seeds: &[ProjectFile],
        empty: CompleteEmptyFromOperandZero,
        scope: CodeQueryExecutionScope<'_>,
    ) -> SelectorContinuationResult;
    fn execute_call_reachability_source(
        &self,
        access: BackendAccess,
        analyzer: &dyn IAnalyzer,
        flow_state: SemanticFlowResources,
        workspace: Option<&WorkspaceAnalyzer>,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        scope: CodeQueryExecutionScope<'_>,
    ) -> CallReachabilitySourceProduct;

    fn execute_call_reachability_sink(
        &self,
        access: BackendAccess,
        analyzer: &dyn IAnalyzer,
        flow_state: SemanticFlowResources,
        workspace: Option<&WorkspaceAnalyzer>,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        scope: CodeQueryExecutionScope<'_>,
    ) -> crate::structural::search::call_reachability_operands::CallReachabilitySinkProduct;

    fn intersect_prefix_operand_row_counts(&self, product: &IntersectPrefixProduct) -> Vec<usize>;
    fn intersect_prefix_reserve_decoded_rows(
        &self,
        access: BackendAccess,
        product: &mut IntersectPrefixProduct,
        budget: Arc<ExecutionMemoryBudget>,
    ) -> Result<(), MemoryBudgetExceeded>;
    fn intersect_prefix_reached_limit(
        &self,
        product: &IntersectPrefixProduct,
        query: &CodeQuery,
        limits: &CodeQueryExecutionLimits,
    ) -> Option<MergedLimit>;
    fn intersect_prefix_encode_product(
        &self,
        product: &IntersectPrefixProduct,
        plan: &crate::query::CodeQueryPlan,
    ) -> Result<serde_json::Value, CorruptIntersectProduct>;
    fn intersect_prefix_decode_product(
        &self,
        access: BackendAccess,
        analyzer: &dyn IAnalyzer,
        workspace: Option<&WorkspaceAnalyzer>,
        limits: CodeQueryExecutionLimits,
        plan: &crate::query::CodeQueryPlan,
        seed: ProjectFile,
        reads: Vec<brokk_bifrost_analysis::analyzer::read_ledger::ReadKey>,
        encoded: serde_json::Value,
    ) -> Result<IntersectPrefixProduct, CorruptIntersectProduct>;
    fn intersect_prefix_encode_rows(
        &self,
        product: &IntersectPrefixProduct,
        plan: &crate::query::CodeQueryPlan,
    ) -> Result<serde_json::Value, CorruptIntersectProduct>;
    fn intersect_prefix_decode_rows(
        &self,
        access: BackendAccess,
        product: &mut IntersectPrefixProduct,
        analyzer: &dyn IAnalyzer,
        workspace: Option<&WorkspaceAnalyzer>,
        limits: CodeQueryExecutionLimits,
        plan: &crate::query::CodeQueryPlan,
        encoded: serde_json::Value,
    ) -> Result<(), CorruptIntersectProduct>;

    fn project_output_report(
        &self,
        workspace: &WorkspaceAnalyzer,
        report: &OutputReportRow,
        projection_scope: &str,
        limits: CodeQueryTaintProjectionLimits,
    ) -> Vec<CodeQueryTaintFinding>;

    fn project_taint_finding_report(
        &self,
        workspace: &WorkspaceAnalyzer,
        plan: &TaintAnalysisPlan,
        report: &TaintFindingReport,
        projection_scope: &str,
        limits: CodeQueryTaintProjectionLimits,
    ) -> Result<Vec<CodeQueryTaintFinding>, TaintModelError>;

    fn execute_code_query_detailed_eager_index_in_scope(
        &self,
        analyzer: &dyn IAnalyzer,
        flow_state: SemanticFlowResources,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        execution_scope: CodeQueryExecutionScope<'_>,
    ) -> DetailedCodeQueryResult;

    fn execute_code_query_detailed_eager_index_with_row_family_session_in_scope(
        &self,
        analyzer: &dyn IAnalyzer,
        flow_state: SemanticFlowResources,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        row_family_session: &mut CodeQueryRowFamilySession,
        execution_scope: CodeQueryExecutionScope<'_>,
    ) -> DetailedCodeQueryResult;

    fn execute_code_query_detailed_eager_index_workspace_in_scope(
        &self,
        workspace: &WorkspaceAnalyzer,
        flow_state: SemanticFlowResources,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        execution_scope: CodeQueryExecutionScope<'_>,
    ) -> DetailedCodeQueryResult;

    fn execute_exact_call_reachability_workspace(
        &self,
        workspace: &WorkspaceAnalyzer,
        flow_state: SemanticFlowResources,
        file: &ProjectFile,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
    ) -> Option<DetailedCodeQueryResult>;

    fn execute_code_query_selector_rows(
        &self,
        workspace: &WorkspaceAnalyzer,
        flow_state: SemanticFlowResources,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        root_allotment: CodeQueryRootAllotment,
        cancellation: Option<&CancellationToken>,
        parent_semantic: &SemanticBudget,
        parent_execution: &SemanticExecutionBudget,
        artifact_leases: SemanticArtifactLeaseSnapshot,
        execution_scope: CodeQueryExecutionScope<'_>,
    ) -> DetailedSelectorResult;

    fn execute_code_query_selector_rows_with_row_family_session(
        &self,
        workspace: &WorkspaceAnalyzer,
        flow_state: SemanticFlowResources,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        root_allotment: CodeQueryRootAllotment,
        cancellation: Option<&CancellationToken>,
        parent_semantic: &SemanticBudget,
        parent_execution: &SemanticExecutionBudget,
        artifact_leases: SemanticArtifactLeaseSnapshot,
        execution_scope: CodeQueryExecutionScope<'_>,
        row_family_session: &mut CodeQueryRowFamilySession,
    ) -> DetailedSelectorResult;

    fn execute_code_query_selector_unit(
        &self,
        workspace: &WorkspaceAnalyzer,
        flow_state: SemanticFlowResources,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        root_allotment: CodeQueryRootAllotment,
        cancellation: Option<&CancellationToken>,
        parent_semantic: &SemanticBudget,
        parent_execution: &SemanticExecutionBudget,
        artifact_leases: SemanticArtifactLeaseSnapshot,
        scope: CodeQueryExecutionScope<'_>,
    ) -> SelectorUnitExecution;

    fn execute_code_query_unit(
        &self,
        analyzer: &dyn IAnalyzer,
        flow_state: SemanticFlowResources,
        workspace: Option<&WorkspaceAnalyzer>,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        scope: CodeQueryExecutionScope<'_>,
    ) -> UnitExecutionResult;

    fn execute_code_query_unit_only_in_scope(
        &self,
        analyzer: &dyn IAnalyzer,
        flow_state: SemanticFlowResources,
        workspace: Option<&WorkspaceAnalyzer>,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        scope: CodeQueryExecutionScope<'_>,
    ) -> UnitExecutionResult;

    /// `units` is lazy on purpose: the merge charges each unit as it arrives.
    fn merge_unit_rows_in_scope(
        &self,
        query: &CodeQuery,
        units: &mut dyn Iterator<Item = UnitExecutionResult>,
        scope: CodeQueryExecutionScope<'_>,
    ) -> MergedUnitRows;

    fn probe_bounded_reachability_candidates_in_files(
        &self,
        workspace: &WorkspaceAnalyzer,
        workspace_files: &[ProjectFile],
        seed_files: &[ProjectFile],
        suffix_steps: &[QueryStep],
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        memory_budget: &Arc<ExecutionMemoryBudget>,
    ) -> BoundedReachabilityProbeOutcome;

    fn plan_refused_source_gaps(
        &self,
        analyzer: &dyn IAnalyzer,
        plan: &CodeQueryPlan,
        in_scope: &dyn Fn(&str) -> bool,
        cancellation: Option<&CancellationToken>,
    ) -> RefusedSourceGaps;

    /// The physical counter layout of a persisted unit product for `query`.
    fn unit_step_output_caps(&self, query: &CodeQuery) -> Vec<Option<StepOutputCap>>;

    /// The physical counter layout of an ordinary operand plan, which runs
    /// directly rather than through flattened per-seed union leaves.
    fn ordinary_plan_step_output_caps(&self, query: &CodeQuery) -> Vec<Option<StepOutputCap>>;

    fn plan_option_iii_snapshot_diagnostics(
        &self,
        analyzer: &dyn IAnalyzer,
        plan: &CodeQueryPlan,
        workspace_all_rel_paths: Option<&HashSet<WorkspaceRelativePath>>,
        selected_families: &BTreeSet<DiagnosticLanguageFamily>,
        in_selected_scope: &dyn Fn(&str) -> bool,
        cancellation: &CancellationToken,
    ) -> Option<Vec<crate::structural::results::CodeQueryDiagnostic>>;

    fn static_capability_diagnostics_absent(
        &self,
        analyzer: &dyn IAnalyzer,
        plan: &CodeQueryPlan,
    ) -> bool;

    fn plan_has_unanalyzed_embedding_leaves(&self, plan: &CodeQueryPlan) -> bool;

    fn plan_unanalyzed_embedding_gaps(
        &self,
        plan: &CodeQueryPlan,
        workspace_files: &[ProjectFile],
        include_path: &dyn Fn(&str) -> bool,
        set_withheld_rows_path: bool,
        cancellation: Option<&CancellationToken>,
    ) -> UnanalyzedEmbeddingGaps;

    fn workspace_template_listing(
        &self,
        workspace: Option<&WorkspaceAnalyzer>,
        analyzer: &dyn IAnalyzer,
    ) -> std::io::Result<Arc<std::collections::BTreeSet<ProjectFile>>>;

    fn plan_unanalyzed_embedding_diagnostics(
        &self,
        plan: &CodeQueryPlan,
        workspace_files: &[ProjectFile],
        include_path: &dyn Fn(&str) -> bool,
        set_withheld_rows_path: bool,
        cancellation: Option<&CancellationToken>,
    ) -> Option<Vec<crate::structural::results::CodeQueryDiagnostic>>;

    fn estimated_unit_row_bytes(&self, row: &UnitRow) -> usize;

    fn push_unit_budget_diagnostic(
        &self,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
        limits: CodeQueryExecutionLimits,
        work: &CodeQueryExecutionWork,
        budgeted: &CodeQueryBudgetedWork,
    );

    fn push_skipped_unit_diagnostic(
        &self,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
        skipped: usize,
        limits: CodeQueryExecutionLimits,
        work: &CodeQueryExecutionWork,
        budgeted: &CodeQueryBudgetedWork,
    );

    fn push_memory_budget_diagnostic(
        &self,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
        exceeded: MemoryBudgetExceeded,
        stage: &'static str,
    );

    fn push_result_limit_diagnostic(
        &self,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
        limit: usize,
    );

    fn fold_query_read_incompleteness(
        &self,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
        reasons: &mut dyn Iterator<Item = QueryReadIncomplete>,
    );

    /// Check the structural profile a profiled execution attached to its result.
    fn assert_query_profile_invariants(&self, profile: &BackendBox);

    fn new_row_family_session(&self) -> CodeQueryRowFamilySession;

    fn new_row_family_session_for_ast_ids(&self, ast_ids: Vec<String>)
    -> CodeQueryRowFamilySession;

    fn new_type_flow_root_memo(&self) -> TypeFlowRootMemo;
}

/// Identity of this instance of the contract crate. The executor receives its
/// address and refuses to hand out an engine unless the executor was compiled
/// against this very instance: two copies of this crate (a registry copy and a
/// path or Git copy, or two feature sets) have different `CONTRACT_INSTANCE`
/// addresses and different type layouts. A mutable static is never merged with
/// another instance's static, so the address identifies the instance.
#[doc(hidden)]
pub static CONTRACT_INSTANCE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

unsafe extern "C" {
    /// Defined by `brokk-bifrost-rql`. Returns a pointer to a static
    /// `&'static dyn RqlEngine`, and panics (aborts) when `expected_contract`
    /// is not the contract instance the executor was compiled against.
    fn __brokk_bifrost_rql_backend_v1(
        expected_contract: *const std::sync::atomic::AtomicU8,
    ) -> *const ();
}

#[doc(hidden)]
pub fn engine() -> &'static dyn RqlEngine {
    // SAFETY: the symbol is defined by `brokk-bifrost-rql` with exactly this C
    // signature. The call passes this crate instance's identity anchor, and the
    // provider aborts unless it was compiled against the same instance, so the
    // returned pointer, a pointer to a `&'static dyn RqlEngine` static, has the
    // `RqlEngine` vtable layout this instance expects.
    unsafe {
        *__brokk_bifrost_rql_backend_v1(&raw const CONTRACT_INSTANCE)
            .cast::<&'static dyn RqlEngine>()
    }
}

// The opaque handles carry executor state that used to live in these types
// directly; every payload is `Send + Sync`, so the contract types keep the
// auto traits they always had. A payload that stops being `Send + Sync` fails
// to compile at `BackendArc::new` / `BackendBox::new`; this pins the types.
const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<CodeQueryRowFamilySession>();
    assert_send_sync::<TypeFlowRootMemo>();
    assert_send_sync::<CodeQueryExecutionScope<'static>>();
    assert_send_sync::<
        crate::structural::search::call_reachability_operands::CallReachabilityOperands,
    >();
    assert_send_sync::<DetailedCodeQueryResult>();
    assert_send_sync::<DetailedSelectorResult>();
    assert_send_sync::<UnitExecutionResult>();
    assert_send_sync::<MergedUnitRows>();
    assert_send_sync::<SelectorUnitExecution>();
};

use crate::structural::search::intersect_prefix::{
    CorruptIntersectProduct, IntersectPrefixProduct,
};

use crate::structural::search::{
    call_reachability_operands::{CallReachabilityOperands, CallReachabilitySourceProduct},
    intersect_prefix::{CompleteEmptyFromOperandZero, SelectorContinuationResult},
};

use crate::structural::search::MergedLimit;

/// Sealed capability proving the caller is the linked `RqlEngine` backend.
/// Only `brokk-bifrost-rql-api` constructs this token and only passes it into
/// the statically linked `RqlEngine` trait methods.
#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct BackendAccess {
    _sealed: (),
}
impl BackendAccess {
    pub(crate) const fn new() -> Self {
        Self { _sealed: () }
    }
}

use crate::structural::search::intersect_prefix::IntersectContinuationResult;

use crate::structural::analysis_context::{
    ProtocolRegistrationSet, TaintResultRegistrationSet, ValueFlowPlanRegistrationSet,
};

use crate::CodeQueryResponse;
