//! Link-time implementation of the policy API backend.

struct PolicyBackend;

impl brokk_bifrost_policy_api::PolicyEngine for PolicyBackend {
    fn evaluate_policy_inputs_for_host_session(
        &self,
        root: &std::path::Path,
        policy_inputs: &[brokk_bifrost_policy_api::PolicyEvaluationInput],
        session: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        options: &brokk_bifrost_policy_api::PolicyEvaluationOptions,
        cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    ) -> Result<
        brokk_bifrost_policy_api::PolicyBatchOutcome,
        brokk_bifrost_policy_api::PolicyCoordinatorError,
    > {
        crate::evaluate_policy_inputs_for_host_session(
            root,
            policy_inputs,
            session,
            options,
            cancellation,
            retention_budget,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_policy_inputs_for_host_session_with_build_cancellation(
        &self,
        root: &std::path::Path,
        policy_inputs: &[brokk_bifrost_policy_api::PolicyEvaluationInput],
        session: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        options: &brokk_bifrost_policy_api::PolicyEvaluationOptions,
        semantic_ir_build_cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    ) -> Result<
        brokk_bifrost_policy_api::PolicyBatchOutcome,
        brokk_bifrost_policy_api::PolicyCoordinatorError,
    > {
        crate::evaluate_policy_inputs_for_host_session_with_build_cancellation(
            root,
            policy_inputs,
            session,
            options,
            semantic_ir_build_cancellation,
            cancellation,
            retention_budget,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_policy_inputs_for_host_session_with_suppression_preflight(
        &self,
        root: &std::path::Path,
        policy_inputs: &[brokk_bifrost_policy_api::PolicyEvaluationInput],
        session: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        options: &brokk_bifrost_policy_api::PolicyEvaluationOptions,
        suppression_preflight: brokk_bifrost_policy_api::PolicySuppressionPreflight,
        cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    ) -> Result<
        brokk_bifrost_policy_api::PolicyBatchOutcome,
        brokk_bifrost_policy_api::PolicyCoordinatorError,
    > {
        crate::evaluate_policy_inputs_for_host_session_with_suppression_preflight(
            root,
            policy_inputs,
            session,
            options,
            suppression_preflight,
            cancellation,
            retention_budget,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_policy_inputs_for_host_session_with_suppression_preflight_and_build_cancellation(
        &self,
        root: &std::path::Path,
        policy_inputs: &[brokk_bifrost_policy_api::PolicyEvaluationInput],
        session: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        options: &brokk_bifrost_policy_api::PolicyEvaluationOptions,
        suppression_preflight: brokk_bifrost_policy_api::PolicySuppressionPreflight,
        semantic_ir_build_cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    ) -> Result<
        brokk_bifrost_policy_api::PolicyBatchOutcome,
        brokk_bifrost_policy_api::PolicyCoordinatorError,
    > {
        crate::evaluate_policy_inputs_for_host_session_with_suppression_preflight_and_build_cancellation(
            root,
            policy_inputs,
            session,
            options,
            suppression_preflight,
            semantic_ir_build_cancellation,
            cancellation,
            retention_budget,
        )
    }

    fn suppression_preflight_failure_outcome(
        &self,
        options: &brokk_bifrost_policy_api::PolicyEvaluationOptions,
        preflight: brokk_bifrost_policy_api::PolicySuppressionPreflight,
        selection_elapsed: std::time::Duration,
        suppression_preflight_elapsed: std::time::Duration,
    ) -> Result<
        brokk_bifrost_policy_api::PolicyBatchOutcome,
        brokk_bifrost_policy_api::PolicyCoordinatorError,
    > {
        crate::suppression_preflight_failure_outcome(
            options,
            preflight,
            selection_elapsed,
            suppression_preflight_elapsed,
        )
    }

    fn workspace_snapshot_deadline_outcome_with_preflight(
        &self,
        options: &brokk_bifrost_policy_api::PolicyEvaluationOptions,
        selected_policy_ids: Vec<brokk_bifrost_policy_api::PolicyId>,
        selection_elapsed: std::time::Duration,
        suppression_preflight: &brokk_bifrost_policy_api::PolicySuppressionPreflight,
        suppression_preflight_elapsed: std::time::Duration,
        snapshot_elapsed: std::time::Duration,
    ) -> Result<
        brokk_bifrost_policy_api::PolicyBatchOutcome,
        brokk_bifrost_policy_api::PolicyCoordinatorError,
    > {
        crate::workspace_snapshot_deadline_outcome_with_preflight(
            options,
            selected_policy_ids,
            selection_elapsed,
            suppression_preflight,
            suppression_preflight_elapsed,
            snapshot_elapsed,
        )
    }

    fn preflight_policy_suppressions(
        &self,
        root: &std::path::Path,
        options: &brokk_bifrost_policy_api::PolicyEvaluationOptions,
    ) -> Result<
        brokk_bifrost_policy_api::PolicySuppressionPreflight,
        brokk_bifrost_policy_api::PolicyCoordinatorError,
    > {
        crate::preflight_policy_suppressions(root, options)
    }

    #[allow(clippy::too_many_arguments)]
    fn explain_policy_inputs_with_semantic_models(
        &self,
        root: &std::path::Path,
        policy_inputs: &[brokk_bifrost_policy_api::PolicyEvaluationInput],
        target: &brokk_bifrost_policy_api::ExplanationTarget,
        generation: Option<brokk_bifrost_policy_api::ExplanationGeneration>,
        workspace: Option<&brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer>,
        semantic_models: Option<
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead,
        >,
        flow_state: Option<&brokk_bifrost_flow_lib::engine::FlowWorkspaceState>,
        cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        limits: &brokk_bifrost_policy_api::ExplanationLimits,
        retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    ) -> Result<brokk_bifrost_policy_api::PolicyExplanation, brokk_bifrost_policy_api::ExplainError>
    {
        crate::explain_policy_inputs_with_semantic_models(
            root,
            policy_inputs,
            target,
            generation,
            workspace,
            semantic_models,
            flow_state,
            cancellation,
            limits,
            retention_budget,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn explain_policy_inputs_with_semantic_models_and_build_cancellation(
        &self,
        root: &std::path::Path,
        policy_inputs: &[brokk_bifrost_policy_api::PolicyEvaluationInput],
        target: &brokk_bifrost_policy_api::ExplanationTarget,
        generation: Option<brokk_bifrost_policy_api::ExplanationGeneration>,
        workspace: Option<&brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer>,
        semantic_models: Option<
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead,
        >,
        flow_state: Option<&brokk_bifrost_flow_lib::engine::FlowWorkspaceState>,
        semantic_ir_build_cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        limits: &brokk_bifrost_policy_api::ExplanationLimits,
        retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    ) -> Result<brokk_bifrost_policy_api::PolicyExplanation, brokk_bifrost_policy_api::ExplainError>
    {
        crate::explain_policy_inputs_with_semantic_models_and_build_cancellation(
            root,
            policy_inputs,
            target,
            generation,
            workspace,
            semantic_models,
            flow_state,
            semantic_ir_build_cancellation,
            cancellation,
            limits,
            retention_budget,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn rank_policy_near_misses_with_semantic_models(
        &self,
        root: &std::path::Path,
        policy_inputs: &[brokk_bifrost_policy_api::PolicyEvaluationInput],
        candidates: &brokk_bifrost_policy_api::NearMissCandidates,
        generation: Option<brokk_bifrost_policy_api::ExplanationGeneration>,
        workspace: Option<&brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer>,
        semantic_models: Option<
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead,
        >,
        flow_state: Option<&brokk_bifrost_flow_lib::engine::FlowWorkspaceState>,
        cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        limits: &brokk_bifrost_policy_api::ExplanationLimits,
        retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    ) -> Result<
        brokk_bifrost_policy_api::PolicyNearMissRanking,
        brokk_bifrost_policy_api::ExplainError,
    > {
        crate::rank_policy_near_misses_with_semantic_models(
            root,
            policy_inputs,
            candidates,
            generation,
            workspace,
            semantic_models,
            flow_state,
            cancellation,
            limits,
            retention_budget,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn rank_policy_near_misses_with_semantic_models_and_build_cancellation(
        &self,
        root: &std::path::Path,
        policy_inputs: &[brokk_bifrost_policy_api::PolicyEvaluationInput],
        candidates: &brokk_bifrost_policy_api::NearMissCandidates,
        generation: Option<brokk_bifrost_policy_api::ExplanationGeneration>,
        workspace: Option<&brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer>,
        semantic_models: Option<
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead,
        >,
        flow_state: Option<&brokk_bifrost_flow_lib::engine::FlowWorkspaceState>,
        semantic_ir_build_cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        limits: &brokk_bifrost_policy_api::ExplanationLimits,
        retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    ) -> Result<
        brokk_bifrost_policy_api::PolicyNearMissRanking,
        brokk_bifrost_policy_api::ExplainError,
    > {
        crate::rank_policy_near_misses_with_semantic_models_and_build_cancellation(
            root,
            policy_inputs,
            candidates,
            generation,
            workspace,
            semantic_models,
            flow_state,
            semantic_ir_build_cancellation,
            cancellation,
            limits,
            retention_budget,
        )
    }

    fn workspace_scaled_query_limits(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
    ) -> brokk_bifrost_rql_api::structural::results::CodeQueryExecutionLimits {
        crate::workspace_scaled_query_limits(workspace)
    }

    fn built_in_policy_catalog(
        &self,
    ) -> Result<
        &'static dyn brokk_bifrost_policy_api::BuiltInPolicyCatalogHandle,
        brokk_bifrost_policy_api::BuiltInPolicyError,
    > {
        crate::built_in_policy_catalog()
            .map(|catalog| catalog as &dyn brokk_bifrost_policy_api::BuiltInPolicyCatalogHandle)
    }

    fn policy_bundles(
        &self,
    ) -> Result<
        &'static dyn brokk_bifrost_policy_api::PolicyBundlesHandle,
        brokk_bifrost_policy_api::BuiltInPolicyError,
    > {
        crate::policy_bundles()
            .map(|bundles| bundles as &dyn brokk_bifrost_policy_api::PolicyBundlesHandle)
    }

    fn catalog_identifier_typos(
        &self,
    ) -> Option<
        &'static std::sync::Arc<
            brokk_bifrost_rql_api::structural::identifier_typos::IdentifierTypoTable,
        >,
    > {
        crate::builtin::catalog_identifier_typos().ok().flatten()
    }
}

#[unsafe(no_mangle)]
fn __brokk_bifrost_policy_backend_v1() -> &'static dyn brokk_bifrost_policy_api::PolicyEngine {
    &PolicyBackend
}
