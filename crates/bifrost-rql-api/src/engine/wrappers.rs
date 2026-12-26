//! The public entry points of the RQL executor.
//!
//! Each function converts its flow resources, then calls the executor through
//! [`engine`]. Callers must link `brokk-bifrost-rql`, which supplies it.

use super::engine;
use crate::query::{CodeQuery, CodeQueryPlan, QueryStep};
use crate::structural::results::*;
use crate::structural::search::bounded_reachability::BoundedReachabilityProbeOutcome;
use crate::structural::search::detailed_result::{DetailedCodeQueryResult, DetailedSelectorResult};
use crate::structural::search::flow_resources::SemanticFlowResources;
use crate::structural::search::refusal_gaps::RefusedSourceGaps;
use crate::structural::search::root_allotment::CodeQueryRootAllotment;
use crate::structural::search::row_family_session::CodeQueryRowFamilySession;
use crate::structural::search::scope::CodeQueryExecutionScope;
use crate::structural::search::unit_results::{
    MergedUnitRows, SelectorUnitExecution, UnitExecutionResult,
};
use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use brokk_bifrost_analysis::analyzer::semantic::{
    SemanticArtifactLeaseSnapshot, SemanticBudget, SemanticExecutionBudget,
};
use brokk_bifrost_analysis::analyzer::{
    IAnalyzer, ProjectFile, QueryReadIncomplete, WorkspaceAnalyzer,
};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::execution_memory_budget::{ExecutionMemoryBudget, MemoryBudgetExceeded};
use std::sync::Arc;

/// Eager structural execution over an explicit query execution scope.
///
/// `CodeQueryExecutionScope::whole_workspace()` preserves the behavior of the
/// historical whole-workspace entry point. A narrowed scope restricts seed
/// enumeration while retaining the scope's full workspace file set for
/// dependency and provider lookups.
pub fn execute_code_query_detailed_eager_index_in_scope(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    execution_scope: CodeQueryExecutionScope<'_>,
) -> DetailedCodeQueryResult {
    let effective_query = query.with_intrinsic_language_scopes();
    let query = effective_query.as_ref();
    engine().execute_code_query_detailed_eager_index_in_scope(
        analyzer,
        flow_state.into(),
        query,
        limits,
        cancellation,
        execution_scope,
    )
}

/// Eager structural execution with shared row-family products over an exact
/// seed-file scope.
#[doc(hidden)]
pub fn execute_code_query_detailed_eager_index_with_row_family_session_in_scope(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    row_family_session: &mut CodeQueryRowFamilySession,
    execution_scope: CodeQueryExecutionScope<'_>,
) -> DetailedCodeQueryResult {
    let effective_query = query.with_intrinsic_language_scopes();
    let query = effective_query.as_ref();
    engine().execute_code_query_detailed_eager_index_with_row_family_session_in_scope(
        analyzer,
        flow_state.into(),
        query,
        limits,
        cancellation,
        row_family_session,
        execution_scope,
    )
}

/// Eager workspace-backed structural execution over an explicit query
/// execution scope.
pub fn execute_code_query_detailed_eager_index_workspace_in_scope(
    workspace: &WorkspaceAnalyzer,
    flow_state: impl Into<SemanticFlowResources>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    execution_scope: CodeQueryExecutionScope<'_>,
) -> DetailedCodeQueryResult {
    let effective_query = query.with_intrinsic_language_scopes();
    let query = effective_query.as_ref();
    engine().execute_code_query_detailed_eager_index_workspace_in_scope(
        workspace,
        flow_state.into(),
        query,
        limits,
        cancellation,
        execution_scope,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_code_query_selector_rows(
    workspace: &WorkspaceAnalyzer,
    flow_state: impl Into<SemanticFlowResources>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    root_allotment: CodeQueryRootAllotment,
    cancellation: Option<&CancellationToken>,
    parent_semantic: &SemanticBudget,
    parent_execution: &SemanticExecutionBudget,
    artifact_leases: SemanticArtifactLeaseSnapshot,
    execution_scope: CodeQueryExecutionScope<'_>,
) -> DetailedSelectorResult {
    let effective_query = query.with_intrinsic_language_scopes();
    let query = effective_query.as_ref();
    engine().execute_code_query_selector_rows(
        workspace,
        flow_state.into(),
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

/// Eager workspace query execution that also reuses complete occurrence and
/// lexical-environment row families across one explicitly bounded selector
/// compilation.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn execute_code_query_selector_rows_with_row_family_session(
    workspace: &WorkspaceAnalyzer,
    flow_state: impl Into<SemanticFlowResources>,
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
    let effective_query = query.with_intrinsic_language_scopes();
    let query = effective_query.as_ref();
    engine().execute_code_query_selector_rows_with_row_family_session(
        workspace,
        flow_state.into(),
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

/// Execute one selector unit: `query` over exactly `scope`'s seed files, under
/// the caller's own semantic ledgers.
///
/// The receipt is what lets the session charge each unit's semantic work
/// cumulatively, in seed order, so the compile's remaining budget after the
/// last unit is the budget one whole-workspace selector execution would have
/// left.
#[allow(clippy::too_many_arguments)]
pub fn execute_code_query_selector_unit(
    workspace: &WorkspaceAnalyzer,
    flow_state: impl Into<SemanticFlowResources>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    root_allotment: CodeQueryRootAllotment,
    cancellation: Option<&CancellationToken>,
    parent_semantic: &SemanticBudget,
    parent_execution: &SemanticExecutionBudget,
    artifact_leases: SemanticArtifactLeaseSnapshot,
    scope: CodeQueryExecutionScope<'_>,
) -> SelectorUnitExecution {
    engine().execute_code_query_selector_unit(
        workspace,
        flow_state.into(),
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

/// Execute one evaluation unit: `query` over exactly `scope`'s seed files.
///
/// `workspace` is the generation-bound workspace oracles, when the caller
/// holds them: a unit must run under whichever of the analyzer-only and
/// workspace-backed execution its whole execution would have used, or its rows
/// would not be that execution's rows.
#[allow(clippy::too_many_arguments)]
pub fn execute_code_query_unit(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources>,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    scope: CodeQueryExecutionScope<'_>,
) -> UnitExecutionResult {
    let effective_query = query.with_intrinsic_language_scopes();
    let query = effective_query.as_ref();
    engine().execute_code_query_unit(
        analyzer,
        flow_state.into(),
        workspace,
        query,
        limits,
        cancellation,
        scope,
    )
}

/// Execute one whole policy query directly into `UnitExecutionResult` without
/// allocating `SelectorResultItem` or retaining a parallel
/// `Vec<DetailedCodeQueryEvidence>`.
#[allow(clippy::too_many_arguments)]
pub fn execute_code_query_unit_only_in_scope(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources>,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    scope: CodeQueryExecutionScope<'_>,
) -> UnitExecutionResult {
    let effective_query = query.with_intrinsic_language_scopes();
    let query = effective_query.as_ref();
    engine().execute_code_query_unit_only_in_scope(
        analyzer,
        flow_state.into(),
        workspace,
        query,
        limits,
        cancellation,
        scope,
    )
}

/// Merge the rows of several unit executions into one deterministic answer.
///
/// `units` must cover the complete `plan_seed_files` inventory. In particular,
/// complete-empty except proofs cannot establish absence for omitted seeds.
/// Callers report any omitted units as incomplete rather than publishing a
/// complete merged answer.
///
/// `units` must arrive in seed order -- the order the family's own comparator
/// puts their seed files in, which [`seed_file_order`](super::unit_limits::seed_file_order)
/// and [`structural_seed_file_order`](super::unit_limits::structural_seed_file_order)
/// expose. A leaf plan's whole row vector is the concatenation of its
/// per-seed-file row vectors in that order. A set minuend in an except
/// preserves authored branch order within each file; its cross-file result
/// order need not equal the whole executor's order. An eligible union unit
/// contains leaf rows in seed-major order, so this function stably sorts those
/// raw rows by their full branch path before applying the same first-writer
/// deduplication as the executor.
///
/// Every counter lane is summed and diagnostics are concatenated in order. The
/// per-key equivalence this reproduces is claimed only while no cumulative
/// cap was reached, which is what the summed lanes let a caller check.
pub fn merge_unit_rows(
    query: &CodeQuery,
    units: impl IntoIterator<Item = UnitExecutionResult>,
) -> MergedUnitRows {
    let effective_query = query.with_intrinsic_language_scopes();
    let query = effective_query.as_ref();
    merge_unit_rows_in_scope(query, units, CodeQueryExecutionScope::whole_workspace())
}

/// Merge with the consumer's depth-completion setting, including when there
/// are no seed products from which that setting could be inferred.
#[doc(hidden)]
pub fn merge_unit_rows_in_scope(
    query: &CodeQuery,
    units: impl IntoIterator<Item = UnitExecutionResult>,
    scope: CodeQueryExecutionScope<'_>,
) -> MergedUnitRows {
    let effective_query = query.with_intrinsic_language_scopes();
    let query = effective_query.as_ref();
    engine().merge_unit_rows_in_scope(query, &mut units.into_iter(), scope)
}

/// Find Rust declarations whose call-site suffix may contribute a row or an
/// incomplete diagnostic. The authored query still decides reachability and
/// emits its own rows and diagnostics.
pub fn probe_bounded_reachability_candidates_in_files(
    workspace: &WorkspaceAnalyzer,
    workspace_files: &[ProjectFile],
    seed_files: &[ProjectFile],
    suffix_steps: &[QueryStep],
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    memory_budget: &Arc<ExecutionMemoryBudget>,
) -> BoundedReachabilityProbeOutcome {
    engine().probe_bounded_reachability_candidates_in_files(
        workspace,
        workspace_files,
        seed_files,
        suffix_steps,
        limits,
        cancellation,
        memory_budget,
    )
}

/// The `source_admission_refused` gaps of `plan`: one per source file that
/// admission refused inside the language and path scope of any of the plan's
/// seeds and accepted by `in_scope` (#14646).
///
/// A refused source is never parsed, so it is not in the analyzed set that
/// seed scans enumerate; without these gaps a plan over its language would
/// answer complete without it. The gaps are a property of the plan and the
/// workspace's refusal inventory, not of any seed execution, so they are
/// computed once: a whole-workspace execution appends them at its root, and a
/// coordinator that runs the plan as units appends the same list to its
/// merged product on every run. Units never carry them, because charging a
/// unit with the workspace inventory would invalidate every unit whenever any
/// refusal changed.
///
/// A gap keeps the refused file as its `withheld_rows_path` only while every
/// operator between its seed and the root passes rows through, exactly the
/// attribution an executed seed diagnostic keeps; otherwise rows of any file
/// may be affected. A file that several seeds reach is one gap, attributed
/// only if every reaching seed is.
pub fn plan_refused_source_gaps(
    analyzer: &dyn IAnalyzer,
    plan: &CodeQueryPlan,
    in_scope: impl Fn(&str) -> bool,
    cancellation: Option<&CancellationToken>,
) -> RefusedSourceGaps {
    engine().plan_refused_source_gaps(analyzer, plan, &in_scope, cancellation)
}

/// Name an exhausted unit budget as the cause of a truncated merge whose
/// remaining physical limits left no room for further units.
pub fn push_unit_budget_diagnostic(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    limits: CodeQueryExecutionLimits,
    work: &CodeQueryExecutionWork,
    budgeted: &CodeQueryBudgetedWork,
) {
    engine().push_unit_budget_diagnostic(diagnostics, limits, work, budgeted);
}

/// Report units or leaves omitted after a physical allowance ran out.
pub fn push_skipped_unit_diagnostic(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    skipped: usize,
    limits: CodeQueryExecutionLimits,
    work: &CodeQueryExecutionWork,
    budgeted: &CodeQueryBudgetedWork,
) {
    engine().push_skipped_unit_diagnostic(diagnostics, skipped, limits, work, budgeted);
}

#[doc(hidden)]
pub fn push_memory_budget_diagnostic(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    exceeded: MemoryBudgetExceeded,
    stage: &'static str,
) {
    engine().push_memory_budget_diagnostic(diagnostics, exceeded, stage);
}

/// Fold typed analyzer read gaps into the query's public diagnostic contract.
pub fn fold_query_read_incompleteness(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    reasons: impl IntoIterator<Item = QueryReadIncomplete>,
) {
    engine().fold_query_read_incompleteness(diagnostics, &mut reasons.into_iter());
}

/// Fold typed analyzer read gaps into a rendered `QueryDiagnostics` carrier,
/// preserving any presentation refusal and deduplicating against existing entries.
pub fn fold_query_read_incompleteness_into_query_diagnostics(
    diagnostics: &mut QueryDiagnostics,
    reasons: impl IntoIterator<Item = QueryReadIncomplete>,
) {
    let mut folded = Vec::new();
    fold_query_read_incompleteness(&mut folded, reasons);
    for diagnostic in folded {
        if !diagnostics.iter().any(|existing| {
            existing.code() == diagnostic.code
                && existing
                    .message()
                    .split_once("\ncall-binding refusal:")
                    .map_or(existing.message(), |(base, _)| base)
                    == diagnostic.message.as_str()
                && existing.incompleteness() == diagnostic.incompleteness
        }) {
            diagnostics.push(diagnostic);
        }
    }
}

/// Estimate all retained payloads of a projected unit row.
pub fn estimated_unit_row_bytes(row: &crate::structural::search::unit_rows::UnitRow) -> usize {
    engine().estimated_unit_row_bytes(row)
}

use brokk_bifrost_flow_api::taint::model::TaintModelError;
use brokk_bifrost_flow_lib::taint::{
    finding::TaintFindingReport, output_product::OutputReportRow, plan::TaintAnalysisPlan,
};

pub fn project_output_report(
    workspace: &WorkspaceAnalyzer,
    report: &OutputReportRow,
    projection_scope: &str,
    limits: CodeQueryTaintProjectionLimits,
) -> Vec<CodeQueryTaintFinding> {
    engine().project_output_report(workspace, report, projection_scope, limits)
}

pub fn project_taint_finding_report(
    workspace: &WorkspaceAnalyzer,
    plan: &TaintAnalysisPlan,
    report: &TaintFindingReport,
    projection_scope: &str,
    limits: CodeQueryTaintProjectionLimits,
) -> Result<Vec<CodeQueryTaintFinding>, TaintModelError> {
    engine().project_taint_finding_report(workspace, plan, report, projection_scope, limits)
}

use crate::structural::search::{
    call_reachability_operands::CallReachabilitySourceProduct,
    intersect_prefix::{CompleteEmptyFromOperandZero, SelectorContinuationResult},
};

use crate::structural::search::intersect_prefix::IntersectPrefixProduct;
pub fn execute_intersect_prefix(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    scope: CodeQueryExecutionScope<'_>,
) -> IntersectPrefixProduct {
    let effective_query = query.with_intrinsic_language_scopes();
    let query = effective_query.as_ref();
    engine().execute_intersect_prefix(
        crate::engine::BackendAccess::new(),
        analyzer,
        flow_state.into(),
        workspace,
        query,
        limits,
        cancellation,
        scope,
    )
}
#[allow(clippy::too_many_arguments)]
pub fn continue_selector_intersect_prefix(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    seeds: &[ProjectFile],
    prefixes: Vec<IntersectPrefixProduct>,
    scope: CodeQueryExecutionScope<'_>,
) -> SelectorContinuationResult {
    let effective_query = query.with_intrinsic_language_scopes();
    let query = effective_query.as_ref();
    engine().continue_selector_intersect_prefix(
        crate::engine::BackendAccess::new(),
        analyzer,
        flow_state.into(),
        workspace,
        query,
        limits,
        cancellation,
        seeds,
        prefixes,
        scope,
    )
}
#[allow(clippy::too_many_arguments)]
pub fn continue_selector_empty_operand_zero(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    seeds: &[ProjectFile],
    empty: CompleteEmptyFromOperandZero,
    scope: CodeQueryExecutionScope<'_>,
) -> SelectorContinuationResult {
    let effective_query = query.with_intrinsic_language_scopes();
    let query = effective_query.as_ref();
    engine().continue_selector_empty_operand_zero(
        crate::engine::BackendAccess::new(),
        analyzer,
        flow_state.into(),
        workspace,
        query,
        limits,
        cancellation,
        seeds,
        empty,
        scope,
    )
}
pub fn execute_call_reachability_source(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    scope: CodeQueryExecutionScope<'_>,
) -> CallReachabilitySourceProduct {
    let effective_query = query.with_intrinsic_language_scopes();
    let query = effective_query.as_ref();
    engine().execute_call_reachability_source(
        crate::engine::BackendAccess::new(),
        analyzer,
        flow_state.into(),
        workspace,
        query,
        limits,
        cancellation,
        scope,
    )
}

use crate::structural::search::intersect_prefix::IntersectContinuationResult;

#[allow(clippy::too_many_arguments)]
pub fn execute_call_reachability_sink(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    scope: CodeQueryExecutionScope<'_>,
) -> crate::structural::search::call_reachability_operands::CallReachabilitySinkProduct {
    let effective_query = query.with_intrinsic_language_scopes();
    let query = effective_query.as_ref();
    engine().execute_call_reachability_sink(
        crate::engine::BackendAccess::new(),
        analyzer,
        flow_state.into(),
        workspace,
        query,
        limits,
        cancellation,
        scope,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn continue_intersect_prefix(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    seeds: &[ProjectFile],
    prefixes: Vec<IntersectPrefixProduct>,
    scope: CodeQueryExecutionScope<'_>,
) -> IntersectContinuationResult {
    let effective_query = query.with_intrinsic_language_scopes();
    let query = effective_query.as_ref();
    engine().continue_intersect_prefix(
        crate::engine::BackendAccess::new(),
        analyzer,
        flow_state.into(),
        workspace,
        query,
        limits,
        cancellation,
        seeds,
        prefixes,
        scope,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn continue_empty_operand_zero(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    seeds: &[ProjectFile],
    empty: CompleteEmptyFromOperandZero,
    scope: CodeQueryExecutionScope<'_>,
) -> IntersectContinuationResult {
    let effective_query = query.with_intrinsic_language_scopes();
    let query = effective_query.as_ref();
    engine().continue_empty_operand_zero(
        crate::engine::BackendAccess::new(),
        analyzer,
        flow_state.into(),
        workspace,
        query,
        limits,
        cancellation,
        seeds,
        empty,
        scope,
    )
}

/// Snapshot diagnostics the policy evaluator derives from one plan.
pub fn plan_option_iii_snapshot_diagnostics(
    analyzer: &dyn IAnalyzer,
    plan: &CodeQueryPlan,
    workspace_all_rel_paths: Option<&std::collections::HashSet<WorkspaceRelativePath>>,
    selected_families: &std::collections::BTreeSet<crate::structural::DiagnosticLanguageFamily>,
    in_selected_scope: impl Fn(&str) -> bool,
    cancellation: &CancellationToken,
) -> Option<Vec<CodeQueryDiagnostic>> {
    let effective_plan = plan.with_intrinsic_language_scopes();
    let plan = effective_plan.as_ref();
    engine().plan_option_iii_snapshot_diagnostics(
        analyzer,
        plan,
        workspace_all_rel_paths,
        selected_families,
        &in_selected_scope,
        cancellation,
    )
}

/// Prove that query-wide static capability diagnostics cannot be emitted.
/// `false` means unknown or unsupported. This checks every evaluated operand
/// against the active executor providers without enumerating files. Callers
/// must first validate the complete `CodeQuery` (for example, with
/// `CodeQuery::validate_steps`); this does not check invalid-plan diagnostics.
/// Selected-root, content and embedding coverage also remain caller obligations.
pub fn static_capability_diagnostics_absent(
    analyzer: &dyn IAnalyzer,
    plan: &CodeQueryPlan,
) -> bool {
    let effective_plan = plan.with_intrinsic_language_scopes();
    let plan = effective_plan.as_ref();
    engine().static_capability_diagnostics_absent(analyzer, plan)
}

/// Whether `plan` contains any seed leaf whose language scope covers an
/// unanalyzed embedded-template extension.
pub fn plan_has_unanalyzed_embedding_leaves(plan: &CodeQueryPlan) -> bool {
    let effective_plan = plan.with_intrinsic_language_scopes();
    let plan = effective_plan.as_ref();
    engine().plan_has_unanalyzed_embedding_leaves(plan)
}

/// Embedded-template coverage diagnostics for `plan` over `workspace_files`.
pub fn plan_unanalyzed_embedding_gaps(
    plan: &CodeQueryPlan,
    workspace_files: &[ProjectFile],
    include_path: impl Fn(&str) -> bool,
    set_withheld_rows_path: bool,
    cancellation: Option<&CancellationToken>,
) -> crate::structural::search::embedding_gaps::UnanalyzedEmbeddingGaps {
    let effective_plan = plan.with_intrinsic_language_scopes();
    let plan = effective_plan.as_ref();
    engine().plan_unanalyzed_embedding_gaps(
        plan,
        workspace_files,
        &include_path,
        set_withheld_rows_path,
        cancellation,
    )
}

/// Every project file a workspace template/listing scope can see.
pub fn workspace_template_listing(
    workspace: Option<&WorkspaceAnalyzer>,
    analyzer: &dyn IAnalyzer,
) -> std::io::Result<Arc<std::collections::BTreeSet<ProjectFile>>> {
    engine().workspace_template_listing(workspace, analyzer)
}

/// Embedded-template coverage diagnostics for one plan.
pub fn plan_unanalyzed_embedding_diagnostics(
    plan: &CodeQueryPlan,
    workspace_files: &[ProjectFile],
    include_path: impl Fn(&str) -> bool,
    set_withheld_rows_path: bool,
    cancellation: Option<&CancellationToken>,
) -> Option<Vec<CodeQueryDiagnostic>> {
    let effective_plan = plan.with_intrinsic_language_scopes();
    let plan = effective_plan.as_ref();
    engine().plan_unanalyzed_embedding_diagnostics(
        plan,
        workspace_files,
        &include_path,
        set_withheld_rows_path,
        cancellation,
    )
}

use crate::structural::analysis_context::{
    ProtocolRegistrationSet, TaintResultRegistrationSet, ValueFlowPlanRegistrationSet,
};

#[allow(clippy::too_many_arguments)]
pub fn execute_workspace_request_with_limits(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
) -> CodeQueryResponse {
    engine().execute_workspace_request_with_limits(workspace, flow_state, query, limits)
}

pub fn execute_workspace_request_with_limits_and_build_cancellation(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    semantic_ir_build_cancellation: Option<&CancellationToken>,
) -> CodeQueryResponse {
    engine().execute_workspace_request_with_limits_and_build_cancellation(
        workspace,
        flow_state,
        query,
        limits,
        semantic_ir_build_cancellation,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_workspace_request_with_cancellation(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: &CancellationToken,
) -> CodeQueryResponse {
    engine().execute_workspace_request_with_cancellation(
        workspace,
        flow_state,
        query,
        limits,
        cancellation,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_workspace_request_with_cancellation_and_build_cancellation(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    semantic_ir_build_cancellation: Option<&CancellationToken>,
    cancellation: &CancellationToken,
) -> CodeQueryResponse {
    engine().execute_workspace_request_with_cancellation_and_build_cancellation(
        workspace,
        flow_state,
        query,
        limits,
        semantic_ir_build_cancellation,
        cancellation,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_workspace_request_with_registrations_and_limits(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    workspace_generation: u64,
    registrations: &ProtocolRegistrationSet,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
) -> CodeQueryResponse {
    engine().execute_workspace_request_with_registrations_and_limits(
        workspace,
        flow_state,
        workspace_generation,
        registrations,
        query,
        limits,
        cancellation,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_workspace_request_with_registrations_and_limits_and_build_cancellation(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    workspace_generation: u64,
    registrations: &ProtocolRegistrationSet,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    semantic_ir_build_cancellation: Option<&CancellationToken>,
    cancellation: Option<&CancellationToken>,
) -> CodeQueryResponse {
    engine().execute_workspace_request_with_registrations_and_limits_and_build_cancellation(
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
pub fn execute_workspace_request_with_analysis_registrations(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    workspace_generation: u64,
    registrations: &ProtocolRegistrationSet,
    value_flow_registrations: &ValueFlowPlanRegistrationSet,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
) -> CodeQueryResponse {
    engine().execute_workspace_request_with_analysis_registrations(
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
pub fn execute_workspace_request_with_analysis_registrations_and_build_cancellation(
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
    engine().execute_workspace_request_with_analysis_registrations_and_build_cancellation(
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

#[allow(clippy::too_many_arguments)]
pub fn execute_workspace_request_with_all_analysis_registrations(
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
    engine().execute_workspace_request_with_all_analysis_registrations(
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
pub fn execute_workspace_request_with_all_analysis_registrations_and_build_cancellation(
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
    engine().execute_workspace_request_with_all_analysis_registrations_and_build_cancellation(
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

/// Execute source-root reachability from an exact semantic procedure.
#[doc(hidden)]
pub fn execute_exact_call_reachability_workspace(
    workspace: &WorkspaceAnalyzer,
    flow_state: impl Into<SemanticFlowResources>,
    file: &ProjectFile,
    procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
) -> Option<DetailedCodeQueryResult> {
    engine().execute_exact_call_reachability_workspace(
        workspace,
        flow_state.into(),
        file,
        procedure,
        query,
        limits,
        cancellation,
    )
}

pub fn execute_code_query_detailed_eager_index_workspace(
    workspace: &WorkspaceAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
) -> DetailedCodeQueryResult {
    execute_code_query_detailed_eager_index_workspace_in_scope(
        workspace,
        flow_state,
        query,
        limits,
        cancellation,
        CodeQueryExecutionScope::whole_workspace(),
    )
}

use crate::CodeQueryResponse;
