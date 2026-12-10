//! Bounded, versioned why/why-not explanations for policy findings and
//! candidates. Tracked by issue #2433.
//!
//! Two questions, one schema:
//!
//! - [`explain_finding`] answers **why** a retained finding exists, by
//!   projecting the evidence the run already kept. It executes nothing, so it
//!   can never disagree with the report it reads. It serves `match`,
//!   `assertion`, `flow`, `taint` and `typestate` findings, dispatching on the
//!   evidence the finding carries.
//! - [`rank_near_misses`] answers **which came closest**, by relaxing the
//!   policy's own declared predicates one at a time over a bounded candidate
//!   set the caller either supplies or asks to have searched inside the
//!   policy's own seed scope. It publishes the sibling
//!   `bifrost_policy_near_miss/v1` document rather than a node tree, because a
//!   ranking is an ordered list over many subjects rather than a tree about
//!   one.
//! - [`explain_candidate`] answers **why not** for one explicit candidate
//!   position, by re-executing bounded prefixes of the policy's selector plan
//!   and reporting the first stage at which the candidate stopped being
//!   covered. It serves `match` and `assertion` policies;
//!   [`explain_match_candidate`] is its `match` adapter.
//! - [`explain_flow_candidate`] answers **why not** for one explicit `flow` or
//!   `taint` candidate: a source position and an observation position. It is
//!   not a projection of anything retained, so it runs the production compiler
//!   and solver over only the analysis regions that bind both sites, and, for
//!   a negative, once more over the policy with its kills removed to name the
//!   kill that blocked the path (issue 3686).
//!
//! Both return a [`PolicyExplanation`]: a versioned root
//! (`bifrost_policy_explanation/v2`) over a bounded tree of nodes, each with a
//! content-derived identifier, a kind, an outcome, optional expected/actual
//! prose, an exact location where one exists, and per-node truncation
//! counters.
//!
//! # One workspace, stated
//!
//! Every host-facing question takes an optional [`ExplanationGeneration`]: the
//! analyzer's own whole-workspace content identity, which a caller pins so an
//! answer about a workspace that has moved since the report is refused rather
//! than produced. Each answer also states the generation it was produced under,
//! which is where a caller gets the value to pin.
//!
//! # `failed` is not `unknown`
//!
//! The schema keeps the two apart everywhere. `failed` means the analyzer
//! finished, declared its result exhaustive, and the candidate was still not
//! there. `unknown` means the analyzer did not establish that: the query was
//! incomplete, cancelled, invalid, or a declared proven subset. A consumer may
//! act on `failed`; a consumer must not read `unknown` as evidence of absence.
//!
//! # Zero cost when unused
//!
//! This module is additive. Ordinary policy evaluation calls nothing here,
//! and nothing a candidate question builds outlives its answer. A
//! host-facing explanation activates semantic sources only when it owns the
//! disposable analyzer snapshot; a caller-owned analyzer is read under one
//! pinned active-model publication and is not re-activated.

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
mod host;
mod model;
mod near_miss;
mod why;
mod why_assertion;
mod why_flow;
mod why_not;
mod why_not_flow;
mod why_not_relational;
mod why_typestate;

// Status questions apply only to an activation, never to a model-free graph.
fn activation_read_for_explanation(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
) -> Result<
    brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead,
    ExplainError,
> {
    match SemanticModelInput::capture(analyzer) {
        SemanticModelInput::Activation(read) => Ok(read),
        SemanticModelInput::ModelFree => Err(ExplainError::ModelFree),
    }
}

// A prebound caller keeps its canonical authority. An unbound caller must
// remain unbound: own a nested request for this question instead of installing
// a default authority in the caller's immutable resource slot.
fn value_flow_question_scope(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    activation: SemanticModelInput,
) -> Result<brokk_bifrost_analysis::analyzer::AnalyzerQueryScope<'_>, ExplainError> {
    use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, current_outer_request};
    use brokk_bifrost_flow_api::value_flow::retention::{
        ValueFlowRetentionScope, ValueFlowRetentionScopeError,
    };

    let unavailable = |error: ValueFlowRetentionScopeError| ExplainError::PolicyUnavailable {
        message: format!("the explanation's value-flow retention scope is unavailable: {error}"),
    };
    let bound = match current_outer_request() {
        Some(request) => {
            let bound = ValueFlowRetentionScope::current(&request);
            if request.is_closed() || bound.as_ref().is_some_and(|scope| scope.is_closed()) {
                return Err(unavailable(ValueFlowRetentionScopeError::Closed));
            }
            bound
        }
        None => None,
    };
    let question = if bound.is_some() {
        AnalyzerQueryScope::with_semantic_model_input(analyzer, activation)
    } else {
        // Preserve enclosing read attribution and cancellation, as ordinary
        // policy evaluation does, while closing only this owned request.
        AnalyzerQueryScope::with_new_outer_request_and_semantic_model_input(analyzer, activation)
    };
    if bound.is_none() {
        // These are the existing registration limits. Only the question-owned
        // slot is filled, through the capture-safe budget capability.
        let defaults = brokk_bifrost_rql_api::structural::search::value_flow_retention::default_value_flow_retention_budget();
        ValueFlowRetentionScope::bind(&question.outer_request(), &defaults).map_err(unavailable)?;
    }
    Ok(question)
}

#[cfg(test)]
mod host_bounds_contract;
#[cfg(test)]
mod tests;

pub use host::{
    ExplanationTarget, explain_loaded_policy, explain_policy_inputs,
    explain_policy_inputs_with_host_activation_context, explain_policy_inputs_with_semantic_models,
    explain_policy_inputs_with_semantic_models_and_build_cancellation, rank_policy_near_misses,
    rank_policy_near_misses_with_host_activation_context,
    rank_policy_near_misses_with_semantic_models,
    rank_policy_near_misses_with_semantic_models_and_build_cancellation,
};
pub use model::{
    ExplainError, ExplanationBudgetLimit, ExplanationGeneration, ExplanationGenerationParseError,
    ExplanationLimits, ExplanationNode, ExplanationNodeId, ExplanationNodeKind, ExplanationOutcome,
    ExplanationPosition, ExplanationQuestion, ExplanationSubject, ExplanationTruncation,
    NEAR_MISS_ADAPTER_ANALYSIS_TYPES, POLICY_EXPLANATION_FORMAT, PolicyExplanation,
    WHY_ADAPTER_ANALYSIS_TYPES, WHY_NOT_ADAPTER_ANALYSIS_TYPES,
};
pub use near_miss::{
    NearMissCandidates, NearMissEntry, NearMissEnumeration, NearMissTruncation,
    POLICY_NEAR_MISS_FORMAT, PolicyNearMissRanking, rank_near_misses,
};
pub use why::explain_finding;
pub use why_not::{ExplanationCandidate, explain_candidate, explain_match_candidate};
pub(crate) use why_not::{absence_reasons, row_covers_candidate};
pub use why_not_flow::{FlowExplanationCandidate, explain_flow_candidate};

#[cfg(test)]
mod model_input_tests {
    use super::model::ExplanationLimitsExt;
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        SemanticModelActivationRead, SemanticModelOverlayStatus,
    };
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, AnalyzerQueryScope, Language};

    #[test]
    fn explanation_status_refuses_model_free_and_preserves_activation() {
        let project = InlineTestProject::with_language(Language::Go)
            .file("main.go", "package main\nfunc target() {}\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let limits = ExplanationLimits::default();
        {
            let _scope = AnalyzerQueryScope::with_semantic_model_input(
                workspace.analyzer(),
                SemanticModelInput::ModelFree,
            );
            assert!(matches!(
                limits.stating_semantic_models_of(workspace.analyzer()),
                Err(ExplainError::ModelFree)
            ));
            assert_eq!(
                ExplainError::ModelFree.to_string(),
                "this operation is model-free; no semantic-model activation applies"
            );
        }
        let read =
            SemanticModelActivationRead::for_test(None, SemanticModelOverlayStatus::NoModels);
        let _scope = AnalyzerQueryScope::with_semantic_model_input(
            workspace.analyzer(),
            SemanticModelInput::Activation(read.clone()),
        );
        let stated = limits
            .stating_semantic_models_of(workspace.analyzer())
            .expect("activation status applies");
        assert_eq!(stated.limits().semantic_models(), read.status());
    }
}
