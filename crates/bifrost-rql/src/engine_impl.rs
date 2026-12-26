//! The executor's side of the `brokk-bifrost-rql-api` engine seam.
//!
//! The api crate declares `__brokk_bifrost_rql_backend_v1` as an external
//! symbol; this crate defines it. Every method delegates to the executor entry
//! point of the same name.

use brokk_bifrost_rql_api::structural::analysis_context::{
    ProtocolRegistrationSet, TaintResultRegistrationSet, ValueFlowPlanRegistrationSet,
};

use brokk_bifrost_rql_api::CodeQueryResponse;

use brokk_bifrost_flow_api::taint::model::TaintModelError;
use brokk_bifrost_flow_lib::taint::{
    finding::TaintFindingReport, output_product::OutputReportRow, plan::TaintAnalysisPlan,
};

use crate::structural::search::backend_entry_points as backend;
use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use brokk_bifrost_analysis::analyzer::semantic::{
    SemanticArtifactLeaseSnapshot, SemanticBudget, SemanticExecutionBudget,
};
use brokk_bifrost_analysis::analyzer::{
    IAnalyzer, ProjectFile, QueryReadIncomplete, WorkspaceAnalyzer,
};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::execution_memory_budget::{ExecutionMemoryBudget, MemoryBudgetExceeded};
use brokk_bifrost_rql_api::engine::{CONTRACT_INSTANCE, RqlEngine, handle::BackendBox};
use brokk_bifrost_rql_api::query::{CodeQuery, CodeQueryPlan, QueryStep};
use brokk_bifrost_rql_api::structural::results::*;
use brokk_bifrost_rql_api::structural::search::embedding_gaps::UnanalyzedEmbeddingGaps;
use brokk_bifrost_rql_api::structural::search::{
    bounded_reachability::BoundedReachabilityProbeOutcome,
    detailed_result::{DetailedCodeQueryResult, DetailedSelectorResult},
    flow_resources::SemanticFlowResources,
    refusal_gaps::RefusedSourceGaps,
    root_allotment::CodeQueryRootAllotment,
    root_memo::TypeFlowRootMemo,
    row_family_session::CodeQueryRowFamilySession,
    scope::CodeQueryExecutionScope,
    unit_limits::StepOutputCap,
    unit_results::{MergedUnitRows, SelectorUnitExecution, UnitExecutionResult},
    unit_rows::UnitRow,
};
use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::sync::atomic::AtomicU8;

struct RqlEngineImpl;

static ENGINE: &dyn RqlEngine = &RqlEngineImpl;

/// Refuse to serve a contract crate instance this executor was not built against.
fn check_contract_instance(expected_contract: *const AtomicU8) {
    assert_eq!(
        expected_contract, &raw const CONTRACT_INSTANCE,
        "brokk-bifrost-rql was compiled against a different brokk-bifrost-rql-api crate instance"
    );
}

// A panic cannot unwind across `extern "C"`: a mismatched caller aborts the
// process, which is the intended refusal.
#[unsafe(no_mangle)]
extern "C" fn __brokk_bifrost_rql_backend_v1(expected_contract: *const AtomicU8) -> *const () {
    check_contract_instance(expected_contract);
    (&raw const ENGINE).cast::<()>()
}

#[allow(clippy::too_many_arguments)]
impl RqlEngine for RqlEngineImpl {
    fn execute_workspace_request_with_limits(
        &self,
        workspace: &WorkspaceAnalyzer,
        flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
    ) -> CodeQueryResponse {
        crate::structural::search::execute_workspace_request_with_limits(
            workspace, flow_state, query, limits,
        )
    }

    fn execute_workspace_request_with_cancellation(
        &self,
        workspace: &WorkspaceAnalyzer,
        flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: &CancellationToken,
    ) -> CodeQueryResponse {
        crate::structural::search::execute_workspace_request_with_cancellation(
            workspace,
            flow_state,
            query,
            limits,
            cancellation,
        )
    }

    fn execute_workspace_request_with_limits_and_build_cancellation(
        &self,
        workspace: &WorkspaceAnalyzer,
        flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        semantic_ir_build_cancellation: Option<&CancellationToken>,
    ) -> CodeQueryResponse {
        crate::structural::search::execute_workspace_request_with_limits_and_build_cancellation(
            workspace,
            flow_state,
            query,
            limits,
            semantic_ir_build_cancellation,
        )
    }

    fn execute_workspace_request_with_cancellation_and_build_cancellation(
        &self,
        workspace: &WorkspaceAnalyzer,
        flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        semantic_ir_build_cancellation: Option<&CancellationToken>,
        cancellation: &CancellationToken,
    ) -> CodeQueryResponse {
        crate::structural::search::execute_workspace_request_with_cancellation_and_build_cancellation(
            workspace,
            flow_state,
            query,
            limits,
            semantic_ir_build_cancellation,
            cancellation,
        )
    }

    fn execute_workspace_request_with_registrations_and_limits(
        &self,
        workspace: &WorkspaceAnalyzer,
        flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
        workspace_generation: u64,
        registrations: &ProtocolRegistrationSet,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
    ) -> CodeQueryResponse {
        crate::structural::search::execute_workspace_request_with_registrations_and_limits(
            workspace,
            flow_state,
            workspace_generation,
            registrations,
            query,
            limits,
            cancellation,
        )
    }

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
    ) -> CodeQueryResponse {
        crate::structural::search::execute_workspace_request_with_analysis_registrations(
            workspace,
            flow_state,
            workspace_generation,
            registrations,
            value_flow_registrations,
            query,
            limits,
            cancellation,
        )
    }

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
    ) -> CodeQueryResponse {
        crate::structural::search::execute_workspace_request_with_registrations_and_limits_and_build_cancellation(
            workspace,
            flow_state,
            workspace_generation,
            registrations,
            query,
            limits,
            semantic_ir_build_cancellation,
            cancellation,
        )
    }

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
    ) -> CodeQueryResponse {
        crate::structural::search::execute_workspace_request_with_analysis_registrations_and_build_cancellation(
            workspace,
            flow_state,
            workspace_generation,
            registrations,
            value_flow_registrations,
            query,
            limits,
            semantic_ir_build_cancellation,
            cancellation,
        )
    }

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
    ) -> CodeQueryResponse {
        crate::structural::search::execute_workspace_request_with_all_analysis_registrations(
            workspace,
            flow_state,
            workspace_generation,
            registrations,
            value_flow_registrations,
            taint_registrations,
            query,
            limits,
            cancellation,
        )
    }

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
    ) -> CodeQueryResponse {
        crate::structural::search::execute_workspace_request_with_all_analysis_registrations_and_build_cancellation(
            workspace,
            flow_state,
            workspace_generation,
            registrations,
            value_flow_registrations,
            taint_registrations,
            query,
            limits,
            semantic_ir_build_cancellation,
            cancellation,
        )
    }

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
    ) -> IntersectContinuationResult {
        backend::continue_empty_operand_zero_backend(
            access,
            analyzer,
            flow_state,
            workspace,
            query,
            limits,
            cancellation,
            seeds,
            empty,
            scope,
        )
    }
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
    ) -> IntersectContinuationResult {
        backend::continue_intersect_prefix_backend(
            access,
            analyzer,
            flow_state,
            workspace,
            query,
            limits,
            cancellation,
            seeds,
            prefixes,
            scope,
        )
    }

    fn call_reachability_source_encode(
        &self,
        access: BackendAccess,
        product: &CallReachabilitySourceProduct,
        plan: &CodeQueryPlan,
    ) -> Result<serde_json::Value, CorruptIntersectProduct> {
        backend::call_reachability_source_encode(access, product, plan)
    }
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
    ) -> Result<CallReachabilitySourceProduct, CorruptIntersectProduct> {
        #[cfg(test)]
        record_test_backend_access(access);
        backend::call_reachability_source_decode(
            access,
            analyzer,
            workspace,
            limits,
            &plan.with_intrinsic_language_scopes(),
            seed,
            reads,
            encoded,
        )
    }
    fn call_reachability_operands_insert_source(
        &self,
        access: BackendAccess,
        operands: &mut CallReachabilityOperands,
        plan: &CodeQueryPlan,
        product: CallReachabilitySourceProduct,
    ) {
        backend::call_reachability_operands_insert_source(access, operands, plan, product)
    }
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
    ) -> IntersectPrefixProduct {
        #[cfg(test)]
        record_test_backend_access(access);
        backend::execute_intersect_prefix_backend(
            access,
            analyzer,
            flow_state,
            workspace,
            query,
            limits,
            cancellation,
            scope,
        )
    }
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
    ) -> SelectorContinuationResult {
        backend::continue_selector_intersect_prefix_backend(
            access,
            analyzer,
            flow_state,
            workspace,
            query,
            limits,
            cancellation,
            seeds,
            prefixes,
            scope,
        )
    }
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
    ) -> SelectorContinuationResult {
        backend::continue_selector_empty_operand_zero_backend(
            access,
            analyzer,
            flow_state,
            workspace,
            query,
            limits,
            cancellation,
            seeds,
            empty,
            scope,
        )
    }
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
    ) -> CallReachabilitySourceProduct {
        #[cfg(test)]
        record_test_backend_access(access);
        backend::execute_call_reachability_source_backend(
            access,
            analyzer,
            flow_state,
            workspace,
            query,
            limits,
            cancellation,
            scope,
        )
    }

    fn intersect_prefix_operand_row_counts(&self, product: &IntersectPrefixProduct) -> Vec<usize> {
        backend::intersect_prefix_operand_row_counts(product)
    }
    fn intersect_prefix_reserve_decoded_rows(
        &self,
        access: BackendAccess,
        product: &mut IntersectPrefixProduct,
        budget: Arc<ExecutionMemoryBudget>,
    ) -> Result<(), MemoryBudgetExceeded> {
        backend::intersect_prefix_reserve_decoded_rows(access, product, budget)
    }
    fn intersect_prefix_reached_limit(
        &self,
        product: &IntersectPrefixProduct,
        query: &CodeQuery,
        limits: &CodeQueryExecutionLimits,
    ) -> Option<MergedLimit> {
        backend::intersect_prefix_reached_limit(
            product,
            &query.with_intrinsic_language_scopes(),
            limits,
        )
    }
    fn intersect_prefix_encode_product(
        &self,
        product: &IntersectPrefixProduct,
        plan: &crate::query::CodeQueryPlan,
    ) -> Result<serde_json::Value, CorruptIntersectProduct> {
        backend::intersect_prefix_encode_product(product, &plan.with_intrinsic_language_scopes())
    }
    fn intersect_prefix_decode_product(
        &self,
        access: BackendAccess,
        analyzer: &dyn IAnalyzer,
        workspace: Option<&WorkspaceAnalyzer>,
        limits: CodeQueryExecutionLimits,
        plan: &crate::query::CodeQueryPlan,
        seed: ProjectFile,
        reads: Vec<crate::analyzer::read_ledger::ReadKey>,
        encoded: serde_json::Value,
    ) -> Result<IntersectPrefixProduct, CorruptIntersectProduct> {
        #[cfg(test)]
        record_test_backend_access(access);
        backend::intersect_prefix_decode_product(
            access,
            analyzer,
            workspace,
            limits,
            &plan.with_intrinsic_language_scopes(),
            seed,
            reads,
            encoded,
        )
    }
    fn intersect_prefix_encode_rows(
        &self,
        product: &IntersectPrefixProduct,
        plan: &crate::query::CodeQueryPlan,
    ) -> Result<serde_json::Value, CorruptIntersectProduct> {
        backend::intersect_prefix_encode_rows(product, &plan.with_intrinsic_language_scopes())
    }
    fn intersect_prefix_decode_rows(
        &self,
        access: BackendAccess,
        product: &mut IntersectPrefixProduct,
        analyzer: &dyn IAnalyzer,
        workspace: Option<&WorkspaceAnalyzer>,
        limits: CodeQueryExecutionLimits,
        plan: &crate::query::CodeQueryPlan,
        encoded: serde_json::Value,
    ) -> Result<(), CorruptIntersectProduct> {
        backend::intersect_prefix_decode_rows(
            access,
            product,
            analyzer,
            workspace,
            limits,
            &plan.with_intrinsic_language_scopes(),
            encoded,
        )
    }

    fn project_output_report(
        &self,
        workspace: &WorkspaceAnalyzer,
        report: &OutputReportRow,
        projection_scope: &str,
        limits: CodeQueryTaintProjectionLimits,
    ) -> Vec<CodeQueryTaintFinding> {
        backend::project_output_report_backend(workspace, report, projection_scope, limits)
    }

    fn project_taint_finding_report(
        &self,
        workspace: &WorkspaceAnalyzer,
        plan: &TaintAnalysisPlan,
        report: &TaintFindingReport,
        projection_scope: &str,
        limits: CodeQueryTaintProjectionLimits,
    ) -> Result<Vec<CodeQueryTaintFinding>, TaintModelError> {
        backend::project_taint_finding_report_backend(
            workspace,
            plan,
            report,
            projection_scope,
            limits,
        )
    }

    fn execute_code_query_detailed_eager_index_in_scope(
        &self,
        analyzer: &dyn IAnalyzer,
        flow_state: SemanticFlowResources,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        execution_scope: CodeQueryExecutionScope<'_>,
    ) -> DetailedCodeQueryResult {
        backend::execute_code_query_detailed_eager_index_in_scope_backend(
            analyzer,
            flow_state,
            query,
            limits,
            cancellation,
            execution_scope,
        )
    }

    fn execute_code_query_detailed_eager_index_with_row_family_session_in_scope(
        &self,
        analyzer: &dyn IAnalyzer,
        flow_state: SemanticFlowResources,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        row_family_session: &mut CodeQueryRowFamilySession,
        execution_scope: CodeQueryExecutionScope<'_>,
    ) -> DetailedCodeQueryResult {
        backend::execute_code_query_detailed_eager_index_with_row_family_session_in_scope_backend(
            analyzer,
            flow_state,
            query,
            limits,
            cancellation,
            row_family_session,
            execution_scope,
        )
    }

    fn execute_code_query_detailed_eager_index_workspace_in_scope(
        &self,
        workspace: &WorkspaceAnalyzer,
        flow_state: SemanticFlowResources,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        execution_scope: CodeQueryExecutionScope<'_>,
    ) -> DetailedCodeQueryResult {
        backend::execute_code_query_detailed_eager_index_workspace_in_scope_backend(
            workspace,
            flow_state,
            query,
            limits,
            cancellation,
            execution_scope,
        )
    }

    fn execute_exact_call_reachability_workspace(
        &self,
        workspace: &WorkspaceAnalyzer,
        flow_state: SemanticFlowResources,
        file: &ProjectFile,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
    ) -> Option<DetailedCodeQueryResult> {
        crate::structural::search::execute_exact_call_reachability_workspace(
            workspace,
            flow_state,
            file,
            procedure,
            query,
            limits,
            cancellation,
        )
    }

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
    ) -> DetailedSelectorResult {
        backend::execute_code_query_selector_rows_backend(
            workspace,
            flow_state,
            query,
            limits,
            root_allotment,
            cancellation,
            parent_semantic,
            parent_execution,
            artifact_leases,
            execution_scope,
        )
    }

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
    ) -> DetailedSelectorResult {
        backend::execute_code_query_selector_rows_with_row_family_session_backend(
            workspace,
            flow_state,
            query,
            limits,
            root_allotment,
            cancellation,
            parent_semantic,
            parent_execution,
            artifact_leases,
            execution_scope,
            row_family_session,
        )
    }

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
    ) -> SelectorUnitExecution {
        backend::execute_code_query_selector_unit_backend(
            workspace,
            flow_state,
            query,
            limits,
            root_allotment,
            cancellation,
            parent_semantic,
            parent_execution,
            artifact_leases,
            scope,
        )
    }

    fn execute_code_query_unit(
        &self,
        analyzer: &dyn IAnalyzer,
        flow_state: SemanticFlowResources,
        workspace: Option<&WorkspaceAnalyzer>,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        scope: CodeQueryExecutionScope<'_>,
    ) -> UnitExecutionResult {
        backend::execute_code_query_unit_backend(
            analyzer,
            flow_state,
            workspace,
            query,
            limits,
            cancellation,
            scope,
        )
    }

    fn execute_code_query_unit_only_in_scope(
        &self,
        analyzer: &dyn IAnalyzer,
        flow_state: SemanticFlowResources,
        workspace: Option<&WorkspaceAnalyzer>,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        scope: CodeQueryExecutionScope<'_>,
    ) -> UnitExecutionResult {
        backend::execute_code_query_unit_only_in_scope_backend(
            analyzer,
            flow_state,
            workspace,
            query,
            limits,
            cancellation,
            scope,
        )
    }

    fn merge_unit_rows_in_scope(
        &self,
        query: &CodeQuery,
        units: &mut dyn Iterator<Item = UnitExecutionResult>,
        scope: CodeQueryExecutionScope<'_>,
    ) -> MergedUnitRows {
        backend::merge_unit_rows_in_scope_backend(query, units, scope)
    }

    fn probe_bounded_reachability_candidates_in_files(
        &self,
        workspace: &WorkspaceAnalyzer,
        workspace_files: &[ProjectFile],
        seed_files: &[ProjectFile],
        suffix_steps: &[QueryStep],
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        memory_budget: &Arc<ExecutionMemoryBudget>,
    ) -> BoundedReachabilityProbeOutcome {
        backend::probe_bounded_reachability_candidates_in_files_backend(
            workspace,
            workspace_files,
            seed_files,
            suffix_steps,
            limits,
            cancellation,
            memory_budget,
        )
    }

    fn plan_refused_source_gaps(
        &self,
        analyzer: &dyn IAnalyzer,
        plan: &CodeQueryPlan,
        in_scope: &dyn Fn(&str) -> bool,
        cancellation: Option<&CancellationToken>,
    ) -> RefusedSourceGaps {
        backend::plan_refused_source_gaps_backend(analyzer, plan, in_scope, cancellation)
    }

    fn execute_call_reachability_sink(
        &self,
        _access: brokk_bifrost_rql_api::engine::BackendAccess,
        analyzer: &dyn IAnalyzer,
        flow_state: brokk_bifrost_rql_api::structural::search::flow_resources::SemanticFlowResources,
        workspace: Option<&WorkspaceAnalyzer>,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        scope: CodeQueryExecutionScope<'_>,
    ) -> brokk_bifrost_rql_api::structural::search::call_reachability_operands::CallReachabilitySinkProduct
{
        crate::structural::search::execute_call_reachability_sink(
            analyzer,
            flow_state,
            workspace,
            query,
            limits,
            cancellation,
            scope,
        )
    }

    fn plan_option_iii_snapshot_diagnostics(
        &self,
        analyzer: &dyn IAnalyzer,
        plan: &CodeQueryPlan,
        workspace_all_rel_paths: Option<&HashSet<WorkspaceRelativePath>>,
        selected_families: &BTreeSet<brokk_bifrost_rql_api::structural::DiagnosticLanguageFamily>,
        in_selected_scope: &dyn Fn(&str) -> bool,
        cancellation: &CancellationToken,
    ) -> Option<Vec<CodeQueryDiagnostic>> {
        backend::plan_option_iii_snapshot_diagnostics_backend(
            analyzer,
            plan,
            workspace_all_rel_paths,
            selected_families,
            in_selected_scope,
            cancellation,
        )
    }

    fn static_capability_diagnostics_absent(
        &self,
        analyzer: &dyn IAnalyzer,
        plan: &CodeQueryPlan,
    ) -> bool {
        crate::structural::search::static_capability_diagnostics_absent(analyzer, plan)
    }

    fn plan_has_unanalyzed_embedding_leaves(&self, plan: &CodeQueryPlan) -> bool {
        backend::plan_has_unanalyzed_embedding_leaves_backend(plan)
    }

    fn plan_unanalyzed_embedding_gaps(
        &self,
        plan: &CodeQueryPlan,
        workspace_files: &[ProjectFile],
        include_path: &dyn Fn(&str) -> bool,
        set_withheld_rows_path: bool,
        cancellation: Option<&CancellationToken>,
    ) -> UnanalyzedEmbeddingGaps {
        backend::plan_unanalyzed_embedding_gaps_backend(
            plan,
            workspace_files,
            include_path,
            set_withheld_rows_path,
            cancellation,
        )
    }

    fn workspace_template_listing(
        &self,
        workspace: Option<&WorkspaceAnalyzer>,
        analyzer: &dyn IAnalyzer,
    ) -> std::io::Result<Arc<std::collections::BTreeSet<ProjectFile>>> {
        crate::structural::search::workspace_template_listing(workspace, analyzer)
    }

    fn plan_unanalyzed_embedding_diagnostics(
        &self,
        plan: &CodeQueryPlan,
        workspace_files: &[ProjectFile],
        include_path: &dyn Fn(&str) -> bool,
        set_withheld_rows_path: bool,
        cancellation: Option<&CancellationToken>,
    ) -> Option<Vec<CodeQueryDiagnostic>> {
        crate::structural::search::plan_unanalyzed_embedding_diagnostics(
            plan,
            workspace_files,
            include_path,
            set_withheld_rows_path,
            cancellation,
        )
    }

    fn unit_step_output_caps(&self, query: &CodeQuery) -> Vec<Option<StepOutputCap>> {
        backend::unit_step_output_caps(&query.with_intrinsic_language_scopes())
    }

    fn ordinary_plan_step_output_caps(&self, query: &CodeQuery) -> Vec<Option<StepOutputCap>> {
        backend::ordinary_plan_step_output_caps(&query.with_intrinsic_language_scopes())
    }

    fn estimated_unit_row_bytes(&self, row: &UnitRow) -> usize {
        backend::estimated_unit_row_bytes_backend(row)
    }

    fn push_unit_budget_diagnostic(
        &self,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
        limits: CodeQueryExecutionLimits,
        work: &CodeQueryExecutionWork,
        budgeted: &CodeQueryBudgetedWork,
    ) {
        backend::push_unit_budget_diagnostic_backend(diagnostics, limits, work, budgeted);
    }

    fn push_skipped_unit_diagnostic(
        &self,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
        skipped: usize,
        limits: CodeQueryExecutionLimits,
        work: &CodeQueryExecutionWork,
        budgeted: &CodeQueryBudgetedWork,
    ) {
        backend::push_skipped_unit_diagnostic_backend(diagnostics, skipped, limits, work, budgeted);
    }

    fn push_memory_budget_diagnostic(
        &self,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
        exceeded: MemoryBudgetExceeded,
        stage: &'static str,
    ) {
        backend::push_memory_budget_diagnostic_backend(diagnostics, exceeded, stage);
    }

    fn push_result_limit_diagnostic(
        &self,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
        limit: usize,
    ) {
        backend::push_result_limit_diagnostic_backend(diagnostics, limit);
    }

    fn fold_query_read_incompleteness(
        &self,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
        reasons: &mut dyn Iterator<Item = QueryReadIncomplete>,
    ) {
        backend::fold_query_read_incompleteness_backend(diagnostics, reasons);
    }

    fn assert_query_profile_invariants(&self, profile: &BackendBox) {
        backend::assert_query_profile_invariants_backend(profile);
    }

    fn new_row_family_session(&self) -> CodeQueryRowFamilySession {
        CodeQueryRowFamilySession::from_backend(BackendBox::new(
            backend::RowFamilySessionState::default(),
        ))
    }

    fn new_row_family_session_for_ast_ids(
        &self,
        ast_ids: Vec<String>,
    ) -> CodeQueryRowFamilySession {
        CodeQueryRowFamilySession::from_backend(BackendBox::new(
            backend::RowFamilySessionState::for_ast_ids(ast_ids),
        ))
    }

    fn new_type_flow_root_memo(&self) -> TypeFlowRootMemo {
        backend::TypeFlowRootMemoState::new_handle()
    }
}

use brokk_bifrost_rql_api::structural::search::intersect_prefix::{
    CorruptIntersectProduct, IntersectPrefixProduct,
};

use brokk_bifrost_rql_api::structural::search::{
    call_reachability_operands::{CallReachabilityOperands, CallReachabilitySourceProduct},
    intersect_prefix::{CompleteEmptyFromOperandZero, SelectorContinuationResult},
};

use brokk_bifrost_rql_api::structural::search::MergedLimit;

use brokk_bifrost_rql_api::structural::search::intersect_prefix::IntersectContinuationResult;

use brokk_bifrost_rql_api::engine::BackendAccess;

#[cfg(test)]
static TEST_BACKEND_ACCESS: std::sync::OnceLock<BackendAccess> = std::sync::OnceLock::new();
#[cfg(test)]
fn record_test_backend_access(access: BackendAccess) {
    TEST_BACKEND_ACCESS.get_or_init(|| access);
}
#[cfg(test)]
pub(crate) fn test_backend_access() -> BackendAccess {
    *TEST_BACKEND_ACCESS
        .get()
        .expect("a real prefix execution must precede test mutation")
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict;
    use brokk_bifrost_rql_api::structural::search::intersect_prefix::SelectorContinuationResult;

    #[test]
    fn rql_continuation_link_smoke() {
        let query = CodeQuery::from_json(&serde_json::json!({
            "schema_version": 1,
            "match": {"kind": "function"},
            "limit": 10
        }))
        .expect("valid structural query");
        let continuation = SelectorContinuationResult {
            detailed: None,
            gap_sites: Default::default(),
            completion: CodeQueryCompletion::Complete,
            depth_bound_status: None,
            diagnostics: QueryDiagnostics::default(),
            work: CodeQueryExecutionWork::default(),
            budgeted_work: CodeQueryBudgetedWork::default(),
            reuse: ReuseVerdict::Content,
        };
        let merged = continuation.into_merged_rows(&query);
        assert!(merged.truncated);
        assert!(merged.items.is_empty());
        let union = CodeQuery::from_sexp("(union (enclosing-decl (function :name \"a\")) (enclosing-decl (function :name \"a\")))").unwrap();
        let engine = brokk_bifrost_rql_api::engine::engine();
        assert_ne!(
            engine.ordinary_plan_step_output_caps(&union).len(),
            engine.unit_step_output_caps(&union).len()
        );
        let union_merged = SelectorContinuationResult {
            detailed: None,
            gap_sites: Default::default(),
            completion: CodeQueryCompletion::Complete,
            depth_bound_status: None,
            diagnostics: QueryDiagnostics::default(),
            work: CodeQueryExecutionWork::default(),
            budgeted_work: CodeQueryBudgetedWork::default(),
            reuse: ReuseVerdict::Content,
        }
        .into_merged_rows(&union);
        assert_eq!(
            format!("{:?}", union_merged.step_output_caps),
            format!("{:?}", engine.ordinary_plan_step_output_caps(&union))
        );
        assert_eq!(
            format!("{:?}", merged.step_output_caps),
            format!(
                "{:?}",
                brokk_bifrost_rql_api::engine::engine().ordinary_plan_step_output_caps(&query)
            )
        );
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#15556: externally replaceable native payloads could panic during prefix inspection or source preparation"
    )]
    #[test]
    fn intersect_prefix_and_source_use_sealed_backend_access() {
        use brokk_bifrost_analysis::{AnalyzerConfig, Language, inline_project::InlineTestProject};
        use brokk_bifrost_rql_api::structural::search::{
            execute_call_reachability_source, execute_intersect_prefix,
        };
        let project = InlineTestProject::with_language(Language::Rust)
            .file("app.rs", "fn entry() {}\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let files = workspace.analyzer().analyzed_files();
        assert_eq!(files.len(), 1);
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let query = CodeQuery::from_json(&serde_json::json!({
            "schema_version": 1,
            "intersect": [{"match": {"kind": "function"}}, {"match": {"kind": "function"}}],
            "limit": 10
        }))
        .expect("valid intersect");
        let limits = CodeQueryExecutionLimits::default();
        let memory = ExecutionMemoryBudget::new(limits.max_pipeline_bytes, None);
        let mut prefix = execute_intersect_prefix(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &query,
            limits,
            None,
            CodeQueryExecutionScope::for_seed_files(&files, &files),
        );
        assert_eq!(prefix.operand_row_counts().collect::<Vec<_>>(), vec![1, 1]);
        prefix
            .reserve_decoded_rows(memory.clone())
            .expect("reserve real prefix");
        let encoded = prefix
            .encode_product_json(&query.plan)
            .expect("encode real prefix");
        let mut decoded = IntersectPrefixProduct::decode_product_json(
            workspace.analyzer(),
            &query.plan,
            files[0].clone(),
            prefix.reads.clone(),
            encoded,
        )
        .expect("decode real prefix");
        decoded
            .reserve_decoded_rows(memory.clone())
            .expect("reserve decoded prefix");
        assert!(decoded.reached_limit(&query, &limits).is_none());
        let source_query = CodeQuery::from_sexp("(enclosing-decl (language rust (function)))")
            .expect("source query");
        assert!(matches!(
            decoded.reached_limit(&source_query, &limits),
            Some(MergedLimit::UnitTruncated)
        ));
        let mut source = execute_call_reachability_source(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &source_query,
            limits,
            None,
            CodeQueryExecutionScope::for_seed_files(&files, &files),
        );
        source.set_reads(&prefix.reads);
        let encoded = source.encode(&source_query.plan).expect("encode source");
        let mut source = CallReachabilitySourceProduct::decode(
            workspace.analyzer(),
            Some(&workspace),
            limits,
            &source_query.plan,
            files[0].clone(),
            prefix.reads.clone(),
            encoded,
        )
        .expect("decode source");
        source.reserve_decoded_rows(memory).expect("reserve source");
        let mut operands = CallReachabilityOperands::default();
        operands.insert_source(&source_query.plan, source);
        assert_eq!(operands.sources().len(), 1);
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#15556: the backend symbol was resolved by name with no check that the provider was built against the caller's contract crate instance"
    )]
    #[test]
    #[should_panic(expected = "different brokk-bifrost-rql-api crate instance")]
    fn a_foreign_contract_instance_is_refused() {
        static OTHER: AtomicU8 = AtomicU8::new(0);
        check_contract_instance(&raw const OTHER);
    }

    #[test]
    fn the_matching_contract_instance_receives_the_engine() {
        let served = __brokk_bifrost_rql_backend_v1(&raw const CONTRACT_INSTANCE);
        assert_eq!(served, (&raw const ENGINE).cast::<()>());
        // The public entry point resolves through the same symbol.
        let resolved = brokk_bifrost_rql_api::engine::engine() as *const dyn RqlEngine;
        assert_eq!(
            resolved.cast::<()>(),
            (ENGINE as *const dyn RqlEngine).cast::<()>()
        );
    }
}
