//! Shared, protocol-neutral execution for code-intelligence requests.
//!
//! MCP and LSP own different transport and workspace-lifecycle concerns: MCP
//! owns watcher-backed snapshots and response rendering, while LSP owns editor
//! overlays, request workers, and progress reporting. Both hosts execute the
//! same structural queries and RQL policies against a caller-owned workspace.
//! This module is the typed boundary for that common work. It deliberately
//! knows nothing about JSON-RPC, LSP types, MCP renderers, or host state.

use crate::CancellationToken;
use crate::analyzer::WorkspaceAnalyzer;
use crate::policy::{
    PolicyBatchOutcome, PolicyCoordinatorError, PolicyEvaluationInput, PolicyEvaluationOptions,
    PolicySourceIdentity, PolicySuppressionPreflight,
    evaluate_policy_inputs_for_host_session_with_build_cancellation,
    evaluate_policy_inputs_for_host_session_with_suppression_preflight_and_build_cancellation,
};
use brokk_bifrost_flow_lib::FlowWorkspaceState;
use brokk_bifrost_rql_api::{
    CodeQuery, CodeQueryExecutionLimits, CodeQueryResponse, ProtocolRegistrationSet,
    TaintResultRegistrationSet, ValueFlowPlanRegistrationSet,
    execute_workspace_request_with_all_analysis_registrations_and_build_cancellation,
    execute_workspace_request_with_analysis_registrations_and_build_cancellation,
    execute_workspace_request_with_cancellation_and_build_cancellation,
    execute_workspace_request_with_limits_and_build_cancellation,
    execute_workspace_request_with_registrations_and_limits_and_build_cancellation,
};
use std::path::Path;

/// Executes typed code-intelligence requests against one caller-owned workspace.
///
/// Construction borrows rather than owns the workspace so hosts retain their
/// lifecycle semantics. In particular, an LSP runtime continues to observe its
/// overlay project, and an MCP runtime continues to use its watcher-refreshed
/// snapshot.
pub struct CodeIntelligenceRuntime<'a> {
    workspace: &'a WorkspaceAnalyzer,
    flow_state: &'a FlowWorkspaceState,
    cancellation: Option<&'a CancellationToken>,
    /// The host's build-phase token for semantic IR preparation. It must be
    /// independent of `cancellation`: the ensure flight keeps lowering and
    /// committing after the request deadline.
    semantic_ir_build_cancellation: Option<CancellationToken>,
}

impl<'a> CodeIntelligenceRuntime<'a> {
    pub const fn new(
        workspace: &'a WorkspaceAnalyzer,
        flow_state: &'a FlowWorkspaceState,
        cancellation: Option<&'a CancellationToken>,
    ) -> Self {
        Self {
            workspace,
            flow_state,
            cancellation,
            semantic_ir_build_cancellation: None,
        }
    }

    /// Carry the host's build-phase cancellation token into semantic IR
    /// preparation for this runtime's queries and policy runs.
    #[must_use]
    pub fn with_semantic_ir_build_cancellation(mut self, cancellation: CancellationToken) -> Self {
        self.semantic_ir_build_cancellation = Some(cancellation);
        self
    }

    /// Execute a structural query without host-specific protocol registrations.
    pub fn execute_query(
        &self,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
    ) -> CodeQueryResponse {
        match self.cancellation {
            Some(cancellation) => {
                execute_workspace_request_with_cancellation_and_build_cancellation(
                    self.workspace,
                    self.flow_state,
                    query,
                    limits,
                    self.semantic_ir_build_cancellation.as_ref(),
                    cancellation,
                )
            }
            None => execute_workspace_request_with_limits_and_build_cancellation(
                self.workspace,
                self.flow_state,
                query,
                limits,
                self.semantic_ir_build_cancellation.as_ref(),
            ),
        }
    }

    /// Execute a query with caller-owned typestate registrations and summaries.
    ///
    /// Long-lived hosts that cache production typestate summaries pass the
    /// workspace's shared repository handle here. That handle is semantic
    /// execution context, not an MCP concern, so it belongs at this boundary.
    pub fn execute_query_with_registrations(
        &self,
        workspace_generation: u64,
        registrations: &ProtocolRegistrationSet,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
    ) -> CodeQueryResponse {
        execute_workspace_request_with_registrations_and_limits_and_build_cancellation(
            self.workspace,
            self.flow_state,
            workspace_generation,
            registrations,
            query,
            limits,
            self.semantic_ir_build_cancellation.as_ref(),
            self.cancellation,
        )
    }

    /// Execute a query with caller-owned typestate and value-flow registrations.
    pub fn execute_query_with_analysis_registrations(
        &self,
        workspace_generation: u64,
        registrations: &ProtocolRegistrationSet,
        value_flow_registrations: &ValueFlowPlanRegistrationSet,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
    ) -> CodeQueryResponse {
        execute_workspace_request_with_analysis_registrations_and_build_cancellation(
            self.workspace,
            self.flow_state,
            workspace_generation,
            registrations,
            value_flow_registrations,
            query,
            limits,
            self.semantic_ir_build_cancellation.as_ref(),
            self.cancellation,
        )
    }

    /// Execute a query with every caller-owned immutable analysis registration.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_query_with_all_analysis_registrations(
        &self,
        workspace_generation: u64,
        registrations: &ProtocolRegistrationSet,
        value_flow_registrations: &ValueFlowPlanRegistrationSet,
        taint_registrations: &TaintResultRegistrationSet,
        query: &CodeQuery,
        limits: CodeQueryExecutionLimits,
    ) -> CodeQueryResponse {
        execute_workspace_request_with_all_analysis_registrations_and_build_cancellation(
            self.workspace,
            self.flow_state,
            workspace_generation,
            registrations,
            value_flow_registrations,
            taint_registrations,
            query,
            limits,
            self.semantic_ir_build_cancellation.as_ref(),
            self.cancellation,
        )
    }

    /// Evaluate a mixed set of workspace-backed and embedded RQL policies.
    ///
    /// Policy evaluation answers one question whatever the host: the
    /// coordinator analyzes this workspace's project under the policy
    /// configuration and activates the policy's own semantic sources, exactly
    /// as the CLI does, so a session's findings and published evidence agree
    /// with every other entry point's (#3735).
    pub fn evaluate_policy_inputs(
        &self,
        root: &Path,
        policy_inputs: &[PolicyEvaluationInput],
        options: &PolicyEvaluationOptions,
        retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    ) -> Result<PolicyBatchOutcome, PolicyCoordinatorError> {
        evaluate_policy_inputs_for_host_session_with_build_cancellation(
            root,
            policy_inputs,
            self.workspace,
            options,
            self.semantic_ir_build_cancellation.as_ref(),
            self.cancellation,
            retention_budget,
        )
    }

    /// Evaluate policies using suppression configuration already validated by
    /// the host before it waited for workspace readiness.
    pub fn evaluate_policy_inputs_with_suppression_preflight(
        &self,
        root: &Path,
        policy_inputs: &[PolicyEvaluationInput],
        options: &PolicyEvaluationOptions,
        suppression_preflight: PolicySuppressionPreflight,
        retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    ) -> Result<PolicyBatchOutcome, PolicyCoordinatorError> {
        evaluate_policy_inputs_for_host_session_with_suppression_preflight_and_build_cancellation(
            root,
            policy_inputs,
            self.workspace,
            options,
            suppression_preflight,
            self.semantic_ir_build_cancellation.as_ref(),
            self.cancellation,
            retention_budget,
        )
    }

    /// Evaluate an editor-provided RQL policy source against this workspace.
    pub fn evaluate_policy_source(
        &self,
        root: &Path,
        source_identity: PolicySourceIdentity,
        source: &str,
        options: &PolicyEvaluationOptions,
        retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    ) -> Result<PolicyBatchOutcome, PolicyCoordinatorError> {
        self.evaluate_policy_inputs(
            root,
            &[PolicyEvaluationInput::embedded(source_identity, source)],
            options,
            retention_budget,
        )
    }
}
