//! Ordinary-plan operands retained independently of per-seed traversal answers.
pub use brokk_bifrost_rql_api::engine::wrappers::execute_call_reachability_source;
pub use brokk_bifrost_rql_api::structural::search::call_reachability_operands::CallReachabilitySourceProduct;
use super::super::call_reachability::sink_endpoints;
use super::*;
use brokk_bifrost_rql_api::engine::handle::BackendBox;
use brokk_bifrost_rql_api::structural::search::call_reachability_operands::{
    PreparedReachabilitySource, deserialize_operand_result, serialize_operand_result,
};
pub(in crate::structural::search) use brokk_bifrost_rql_api::structural::search::call_reachability_operands::operand_key;

fn source_wrapper(plan: &CodeQueryPlan) -> CodeQueryPlan {
    CodeQueryPlan {
        source: CodeQueryPlanSource::Set {
            op: SetOperator::Union,
            branches: vec![plan.clone()],
        },
        steps: Vec::new(),
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceEnvelope {
    #[serde(
        serialize_with = "serialize_operand_result",
        deserialize_with = "deserialize_operand_result"
    )]
    result: UnitExecutionResult,
    rows: serde_json::Value,
    certificates: Vec<Option<CallPathEvidence>>,
}

// Only the linked backend receives BackendAccess and can construct or mutate
// source/native prefixes; native payloads are always IntersectPrefixPayload.
pub fn call_reachability_operands_insert_source(
    access: BackendAccess,
    operands: &mut CallReachabilityOperands,
    plan: &CodeQueryPlan,
    product: CallReachabilitySourceProduct,
) {
    let (result, mut native) = product.into_parts(access);
    let payload = native
        .backend_mut(access)
        .downcast_mut::<IntersectPrefixPayload>()
        .expect("source prefix payload");
    let mut rows = std::mem::take(&mut payload.operands)
        .into_iter()
        .next()
        .unwrap_or_default();
    for row in &mut rows {
        for trace in &mut row.traces {
            assert_eq!(trace.branch.first(), Some(&0));
            trace.branch.remove(0);
        }
    }
    let truncated = result.completion != CodeQueryCompletion::Complete;
    let execution = PlanExecution::new(rows, truncated, std::mem::take(&mut payload.reservation));
    let budget = payload
        .allocation_budget
        .take()
        .expect("native replay rows were admitted");
    operands.insert_prepared_source(
        access,
        operand_key(plan),
        PreparedReachabilitySource::new(access, BackendBox::new(execution), result, budget),
    );
}
#[allow(clippy::too_many_arguments)]
pub fn execute_call_reachability_source_backend(
    access: BackendAccess,
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    scope: CodeQueryExecutionScope<'_>,
) -> CallReachabilitySourceProduct {
    let build = scope
        .semantic_ir_build_cancellation()
        .cloned()
        .unwrap_or_default();
    let wait = cancellation.cloned().unwrap_or_default();
    crate::analyzer::i_analyzer::run_with_rust_placement_retry(
        analyzer,
        cancellation,
        || {
            execute_call_reachability_source_backend_once(
                access,
                analyzer,
                flow_state.clone(),
                workspace,
                query,
                limits,
                cancellation,
                scope.clone(),
            )
        },
        || match workspace {
            Some(workspace) => {
                workspace.ensure_resolution_for_languages(&[Language::Rust], &build, &wait)
            }
            None => {
                analyzer.ensure_resolution_for_languages_for_tool(&[Language::Rust], &build, &wait)
            }
        },
        |outcome, mut result| {
            if matches!(
                outcome,
                crate::analyzer::i_analyzer::RustPlacementRetryUnready::InvalidatedAfterEnsure
            ) {
                result = withhold_invalidated_call_reachability_source(
                    access,
                    analyzer,
                    cancellation,
                    result,
                );
            }
            (result, true)
        },
    )
}

pub(in crate::structural::search) fn withhold_invalidated_call_reachability_source(
    access: BackendAccess,
    analyzer: &dyn IAnalyzer,
    cancellation: Option<&CancellationToken>,
    mut result: CallReachabilitySourceProduct,
) -> CallReachabilitySourceProduct {
    let (mut unit, mut native) = result.into_parts(access);
    unit.completion = CodeQueryCompletion::Incomplete {
        codes: vec![CodeQueryDiagnosticCode::SemanticProviderFailed],
    };
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        unit.completion = CodeQueryCompletion::Cancelled;
    }
    let refusal = rust_placement_unready_result(
        analyzer,
        crate::analyzer::i_analyzer::RustPlacementRetryUnready::InvalidatedAfterEnsure,
    );
    unit.diagnostics
        .extend(refusal.diagnostics.semantic().iter().cloned());
    unit.except_left_complete_empty = None;
    unit.rows.clear();
    unit.reuse
        .join_in(ReuseVerdict::ExecutionDependent(ExecutionCause::Other));
    let payload = native.payload_mut(access);
    for rows in &mut payload.operands {
        rows.clear();
    }
    payload.reservation = MemoryReservation::empty();
    native.completion = unit.completion.clone();
    native
        .diagnostics
        .extend(refusal.diagnostics.semantic().iter().cloned());
    native.reads_closed = false;
    native
        .reuse
        .join_in(ReuseVerdict::ExecutionDependent(ExecutionCause::Other));
    result = CallReachabilitySourceProduct::from_backend_parts(access, unit, native);
    result
}

#[allow(clippy::too_many_arguments)]
fn execute_call_reachability_source_backend_once(
    access: BackendAccess,
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    scope: CodeQueryExecutionScope<'_>,
) -> CallReachabilitySourceProduct {
    // The outer query publishes skipped capability gaps for display. A
    // reusable operand only carries gaps encountered by its execution.
    let mut scope = scope;
    scope.publish_residual_capabilities = false;
    let seed = scope
        .seed_files()
        .expect("source operand requires one seed")[0]
        .clone();
    let allocation_budget = scope
        .execution_memory_budget()
        .cloned()
        .unwrap_or_else(|| ExecutionMemoryBudget::new(limits.max_pipeline_bytes, None));
    let scope = scope.with_execution_memory_budget(Arc::clone(&allocation_budget));
    let mut row_keys = Vec::new();
    let mut rows = PlanExecution::new(Vec::new(), false, MemoryReservation::empty());
    let executed = execute_unit_with_finalizer(
        analyzer,
        flow_state,
        workspace,
        query,
        limits,
        cancellation,
        scope,
        &mut row_keys,
        Some(&mut rows),
        OwnerProofEligibility::SyntheticOperand,
        ProjectSelectorRows,
    );
    drop(executed.detailed);
    let mut result = executed.unit;
    result.release_selector_detail_charge();
    if let Err(exceeded) = rows.prefix_trace_branches(&[0], &mut SeedMemo::default()) {
        push_memory_budget_diagnostic(&mut result.diagnostics, exceeded, "reachability_operand");
        result.truncated = true;
        result.completion = code_query_completion(true, &result.diagnostics);
        result.reuse.join_in(EXECUTION_DEPENDENT);
        result.budgeted_work.peak_tracked_bytes = result
            .budgeted_work
            .peak_tracked_bytes
            .max(allocation_budget.local_peak_bytes());
    }
    let native = IntersectPrefixProduct::from_backend_parts(
        access,
        BackendBox::new(IntersectPrefixPayload {
            seed,
            operands: vec![rows.rows],
            reservation: rows.reservation,
            allocation_budget: Some(allocation_budget),
            operand_step_outputs: vec![
                result
                    .budgeted_work
                    .step_outputs
                    .clone()
                    .unwrap_or_default(),
            ],
        }),
        result.work,
        result.budgeted_work.clone(),
        result.completion.clone(),
        result.depth_bound_status,
        result.depth_answers.clone(),
        result.diagnostics.clone(),
        Vec::new(),
        true,
        result.reuse,
    );
    CallReachabilitySourceProduct::from_backend_parts(access, result, native)
}

#[allow(clippy::too_many_arguments)]
pub fn execute_call_reachability_sink(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    scope: CodeQueryExecutionScope<'_>,
) -> CallReachabilitySinkProduct {
    let build = scope
        .semantic_ir_build_cancellation()
        .cloned()
        .unwrap_or_default();
    let wait = cancellation.cloned().unwrap_or_default();
    crate::analyzer::i_analyzer::run_with_rust_placement_retry(
        analyzer,
        cancellation,
        || {
            execute_call_reachability_sink_once(
                analyzer,
                flow_state.clone(),
                workspace,
                query,
                limits,
                cancellation,
                scope.clone(),
            )
        },
        || match workspace {
            Some(workspace) => {
                workspace.ensure_resolution_for_languages(&[Language::Rust], &build, &wait)
            }
            None => {
                analyzer.ensure_resolution_for_languages_for_tool(&[Language::Rust], &build, &wait)
            }
        },
        |outcome, mut result| {
            if matches!(
                outcome,
                crate::analyzer::i_analyzer::RustPlacementRetryUnready::InvalidatedAfterEnsure
            ) {
                result =
                    withhold_invalidated_call_reachability_sink(analyzer, cancellation, result);
            }
            (result, true)
        },
    )
}

pub(in crate::structural::search) fn withhold_invalidated_call_reachability_sink(
    analyzer: &dyn IAnalyzer,
    cancellation: Option<&CancellationToken>,
    mut result: CallReachabilitySinkProduct,
) -> CallReachabilitySinkProduct {
    result.result.completion = CodeQueryCompletion::Incomplete {
        codes: vec![CodeQueryDiagnosticCode::SemanticProviderFailed],
    };
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        result.result.completion = CodeQueryCompletion::Cancelled;
    }
    let refusal = rust_placement_unready_result(
        analyzer,
        crate::analyzer::i_analyzer::RustPlacementRetryUnready::InvalidatedAfterEnsure,
    );
    result
        .result
        .diagnostics
        .extend(refusal.diagnostics.semantic().iter().cloned());
    result.result.except_left_complete_empty = None;
    result.result.rows.clear();
    result.endpoints.clear();
    result
        .result
        .reuse
        .join_in(ReuseVerdict::ExecutionDependent(ExecutionCause::Other));
    result
}

#[allow(clippy::too_many_arguments)]
fn execute_call_reachability_sink_once(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    scope: CodeQueryExecutionScope<'_>,
) -> CallReachabilitySinkProduct {
    // Sinks are the far end of a relation, not candidates for any finding.
    let mut scope = scope.without_candidate_census();
    scope.publish_residual_capabilities = false;
    let mut row_keys = Vec::new();
    let mut rows = PlanExecution::new(Vec::new(), false, MemoryReservation::empty());
    let executed = execute_unit_with_finalizer(
        analyzer,
        flow_state,
        workspace,
        query,
        limits,
        cancellation,
        scope,
        &mut row_keys,
        Some(&mut rows),
        OwnerProofEligibility::SyntheticOperand,
        ProjectSelectorRows,
    );
    let mut endpoints = sink_endpoints(&rows.rows);
    endpoints.sort_by(|left, right| left.site.cmp(&right.site));
    drop(executed.detailed);
    let mut result = executed.unit;
    result.release_selector_detail_charge();
    CallReachabilitySinkProduct { result, endpoints }
}

/// The executor's view of a prepared source's retained plan execution.
pub(in crate::structural::search) trait PreparedReachabilitySourceExt {
    fn plan_execution(&self) -> &PlanExecution;
}

impl PreparedReachabilitySourceExt for PreparedReachabilitySource {
    fn plan_execution(&self) -> &PlanExecution {
        self.execution()
            .downcast_ref::<PlanExecution>()
            .expect("prepared sources are created by this executor")
    }
}

pub fn call_reachability_source_encode(
    access: BackendAccess,
    product: &CallReachabilitySourceProduct,
    plan: &CodeQueryPlan,
) -> Result<serde_json::Value, CorruptIntersectProduct> {
    let payload = product
        .native(access)
        .backend()
        .downcast_ref::<IntersectPrefixPayload>()
        .ok_or(CorruptIntersectProduct)?;
    serde_json::to_value(SourceEnvelope {
        result: product.result.clone(),
        rows: product
            .native(access)
            .encode_rows_json(&source_wrapper(plan))?,
        certificates: payload.operands[0]
            .iter()
            .map(|row| row.call_path_evidence.clone())
            .collect(),
    })
    .map_err(|_| CorruptIntersectProduct)
}

#[allow(clippy::too_many_arguments)]
pub fn call_reachability_source_decode(
    access: BackendAccess,
    analyzer: &dyn IAnalyzer,
    workspace: Option<&WorkspaceAnalyzer>,
    limits: CodeQueryExecutionLimits,
    plan: &CodeQueryPlan,
    seed: ProjectFile,
    reads: Vec<crate::analyzer::read_ledger::ReadKey>,
    encoded: serde_json::Value,
) -> Result<CallReachabilitySourceProduct, CorruptIntersectProduct> {
    let envelope: SourceEnvelope =
        serde_json::from_value(encoded).map_err(|_| CorruptIntersectProduct)?;
    if envelope.result.completion != CodeQueryCompletion::Complete || envelope.result.truncated {
        return Err(CorruptIntersectProduct);
    }
    let mut native = IntersectPrefixProduct::from_backend_parts(
        access,
        BackendBox::new(IntersectPrefixPayload {
            seed,
            operands: vec![Vec::new()],
            reservation: MemoryReservation::empty(),
            allocation_budget: None,
            operand_step_outputs: vec![
                envelope
                    .result
                    .budgeted_work
                    .step_outputs
                    .clone()
                    .ok_or(CorruptIntersectProduct)?,
            ],
        }),
        envelope.result.work,
        envelope.result.budgeted_work.clone(),
        envelope.result.completion.clone(),
        envelope.result.depth_bound_status,
        envelope.result.depth_answers.clone(),
        envelope.result.diagnostics.clone(),
        reads,
        true,
        ReuseVerdict::Content,
    );
    native.decode_rows_json_with_limits(
        analyzer,
        workspace,
        limits,
        &source_wrapper(plan),
        envelope.rows,
    )?;
    if native.payload().operands[0].len() != envelope.certificates.len() {
        return Err(CorruptIntersectProduct);
    }
    for (row, certificate) in native.payload_mut(access).operands[0]
        .iter_mut()
        .zip(envelope.certificates)
    {
        if let Some(certificate) = &certificate {
            let PipelineValue::Declaration(root) = &row.value else {
                return Err(CorruptIntersectProduct);
            };
            if !certificate.validate()
                || certificate.paths.iter().any(|path| {
                    path.root_identity != root.declaration_id()
                        || path.primary_root.rel_path != rel_path_string(root.unit.source())
                        || path.primary_root.byte_span
                            != (root.range.start_byte..root.range.end_byte)
                })
            {
                return Err(CorruptIntersectProduct);
            }
        }
        row.call_path_evidence = certificate;
    }
    Ok(CallReachabilitySourceProduct::from_backend_parts(
        access,
        envelope.result,
        native,
    ))
}

use brokk_bifrost_rql_api::engine::BackendAccess;
