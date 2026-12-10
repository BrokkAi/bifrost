//! `why-not` for a flow or taint policy: one explicit origin and observation
//! pair, answered by the production solver (issue 3686).
//!
//! # The candidate contract
//!
//! A flow or taint finding is a value that enters at one site and is observed
//! at another, so a candidate names both: the **source** position (a flow
//! origin or a taint source) and the **observation** position (a flow
//! observation or a taint sink). Each position is an [`ExplanationCandidate`]
//! (a workspace-relative path and a byte range) and resolves, under the same
//! containment rule a `match` candidate uses, to the innermost site a compiled
//! endpoint of that role binds. The policy, the workspace generation the host
//! pins, and the one semantic-model snapshot frozen for the question complete
//! the identity.
//!
//! # One production route
//!
//! The answer comes from the ordinary taint compiler and solver, narrowed to
//! the analysis regions that bind both sites
//! (`crate::taint_policy::solve_flow_candidate`). A reached candidate is then
//! projected by the ordinary evaluator, so the finding it names is the finding
//! an ordinary run reports, with the same identity and retained witnesses.
//!
//! When the solve is exhaustive and the candidate is not reached, and the
//! candidate regions bind kills, one more pass runs the same route over the
//! policy with its kills removed. A counterfactual path that reaches the
//! observation there, matched to the kills of the first pass by program-point
//! identity, is what names the kill that blocked the candidate. Each pass is
//! bounded by the policy's own budget, and the explanation's execution limit
//! caps the passes at two.
//!
//! # Outcomes
//!
//! The stages render in order: the origin binding, the observation binding,
//! the analysis region, the propagation, and the kill attribution. A stage is
//! `failed` only on exhaustive evidence: every endpoint selector finished, no
//! region was skipped or refused, and the candidate regions' solve reached a
//! fixed point with complete coverage. Anything less is `unknown`, and every
//! limit is published as a typed `boundary:<kind>` child carrying the run's own
//! incomplete reasons: unknown dispatch, a missing or incompatible model, an
//! unsupported flow, cancellation, and an exhausted budget all land there
//! rather than in `failed`.

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;

use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
use brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap;

use crate::budget::PolicyBudget;
use crate::definition::PolicyAnalysis;
use crate::evaluator::{DefaultPolicyEvaluator, PolicyEvaluationContext, PolicyEvaluator};
use crate::finding::{
    PolicyFinding, PolicyFindingEvidence, PolicyIncompleteReason, PolicyRunCompletion,
    PolicySourceLocation,
};
use crate::resolved::{LoadedPolicy, ResolvedEndpointIdentity, ResolvedTaintPolicySpec};
use crate::taint_policy::{
    CandidateBinding, CandidateBoundary, CandidateBoundaryKind, CandidatePass, CandidateSite,
    CandidateSolve, project_candidate_witness, solve_flow_candidate,
};

use super::model::ExplanationLimitsExt;
use super::model::{
    ExplainError, ExplanationBudgetLimit, ExplanationLimits, ExplanationNodeKind,
    ExplanationOutcome, ExplanationPosition, ExplanationQuestion, ExplanationSubject,
    PolicyExplanation, RawNode, build_explanation,
};
use super::why_flow::{
    certainty_node, completeness_node, endpoint_entry, proof_node, retained_witness_node,
    witness_node,
};
use super::why_not::ExplanationCandidate;

pub use brokk_bifrost_policy_api::FlowExplanationCandidate;

/// The two families' own words for the same stages.
struct Vocabulary {
    root: &'static str,
    source: &'static str,
    observation: &'static str,
    kill: &'static str,
    source_stage: &'static str,
    observation_stage: &'static str,
    attribution_stage: &'static str,
}

const FLOW_VOCABULARY: Vocabulary = Vocabulary {
    root: "flow_candidate",
    source: "origin",
    observation: "observation",
    kill: "kill",
    source_stage: "origin_endpoint",
    observation_stage: "observation_endpoint",
    attribution_stage: "kill_attribution",
};

const TAINT_VOCABULARY: Vocabulary = Vocabulary {
    root: "taint_candidate",
    source: "source",
    observation: "sink",
    kill: "sanitizer",
    source_stage: "source_endpoint",
    observation_stage: "sink_endpoint",
    attribution_stage: "sanitizer_attribution",
};

/// Explain why one explicit flow or taint candidate is, or is not, reported.
///
/// # Errors
///
/// - [`ExplainError::CandidateSourceUnsupported`] for a `match` or
///   `assertion` policy, whose candidate is one position.
/// - [`ExplainError::ExplanationAdapterUnavailable`] for a `typestate` policy.
/// - [`ExplainError::PolicyUnavailable`] when the context carries no
///   workspace analyzer, which the production solver needs, or when the
///   ordinary evaluator cannot project a reached candidate.
/// - [`ExplainError::BudgetExhausted`] when `limits` allow no production pass
///   or cannot hold a root node.
pub fn explain_flow_candidate(
    policy: &LoadedPolicy,
    context: &PolicyEvaluationContext<'_>,
    candidate: &FlowExplanationCandidate,
    budget: &PolicyBudget,
    limits: &ExplanationLimits,
) -> Result<PolicyExplanation, ExplainError> {
    let semantic_models = limits.stating_semantic_models_of(context.analyzer)?;
    let limits = semantic_models.limits();
    let analysis_type = policy.definition().analysis.analysis_type();
    let vocabulary = match &policy.definition().analysis {
        PolicyAnalysis::Flow { .. } => &FLOW_VOCABULARY,
        PolicyAnalysis::Taint { .. } => &TAINT_VOCABULARY,
        PolicyAnalysis::Match { .. } | PolicyAnalysis::Assertion { .. } => {
            return Err(ExplainError::CandidateSourceUnsupported { analysis_type });
        }
        PolicyAnalysis::Typestate { .. } => {
            return Err(ExplainError::adapter_unavailable(
                analysis_type,
                ExplanationQuestion::WhyNot,
            ));
        }
    };
    let spec = policy
        .resolved_taint()
        .ok_or_else(|| ExplainError::PolicyUnavailable {
            message: "the loaded policy is missing its resolved taint-shaped specification"
                .to_owned(),
        })?;
    let workspace = context
        .workspace
        .ok_or_else(|| ExplainError::PolicyUnavailable {
            message: "a flow or taint candidate is answered by the production solver, which \
                      needs a workspace analyzer"
                .to_owned(),
        })?;
    // A direct caller has not passed the host's choke point. This is an
    // idempotent verify for a host-owned workspace and fails closed when the
    // view cannot provide the rows the solver reads.
    super::host::ensure_explanation_semantic_ir(workspace, None, context.cancellation)?;
    if limits.max_prefix_executions() == 0 {
        return Err(ExplainError::BudgetExhausted {
            limit: ExplanationBudgetLimit::PrefixExecutions,
        });
    }
    // One model publication for the whole question: both passes, and the
    // projection of a reached candidate, read this exact snapshot.
    let snapshot = SemanticModelInput::capture(context.analyzer);
    let _question_scope = super::value_flow_question_scope(context.analyzer, snapshot.clone())?;
    // Pointer identities remain valid because the admitted products stay
    // owned by the two solves until this question finishes. A refusal is
    // terminal, so no dropped owner can be mistaken for a later allocation.
    let mut input_retention = (limits.max_prefix_executions() >= 2 && !spec.sanitizers.is_empty())
        .then(|| RetainedHeap::bounded(budget.max_retained_report_bytes()));
    let mut authored = solve_flow_candidate(
        policy,
        context.flow_resources(),
        spec,
        workspace,
        snapshot.clone(),
        context.cancellation,
        budget,
        candidate,
        input_retention.as_mut(),
    );

    let mut root = RawNode::new(
        ExplanationNodeKind::FindingProjection,
        ExplanationOutcome::Unknown,
        vocabulary.root,
    )
    .with_expected(format!(
        "a value entering at the {} position reaches the {} position without passing a {}, \
         and the policy reports it",
        vocabulary.source, vocabulary.observation, vocabulary.kill
    ))
    .with_location(Some(match &authored.observation {
        CandidateBinding::Bound(sites) => sites[0].location.clone(),
        CandidateBinding::Unbound | CandidateBinding::Unevaluated => {
            PolicySourceLocation::artifact(candidate.observation().path().clone())
        }
    }));

    let (outcome, actual) = if let (CandidateBinding::Unevaluated, CandidateBinding::Unevaluated) =
        (&authored.origin, &authored.observation)
    {
        assert!(
            !authored.selection_gaps.is_empty(),
            "a pass that never reached the candidate's sites states why"
        );
        for gap in &authored.selection_gaps {
            root.push_child(boundary_node(gap));
        }
        (
            ExplanationOutcome::Unknown,
            String::from("the policy could not be compiled into a plan for this candidate"),
        )
    } else {
        let mut stages = Vec::new();
        let source_stage = binding_stage(
            vocabulary.source_stage,
            vocabulary.source,
            &authored.origin,
            &authored.selection_gaps,
            candidate.source(),
        );
        let observation_stage = binding_stage(
            vocabulary.observation_stage,
            vocabulary.observation,
            &authored.observation,
            &authored.selection_gaps,
            candidate.observation(),
        );
        stages.extend(source_stage);
        stages.extend(observation_stage);
        // A reached path through the retained selector rows is not a complete
        // finding when another origin, observation or kill row was withheld.
        // In particular, a missing kill could invalidate the reached path.
        stages.extend(authored.selection_gaps.iter().map(boundary_node));
        let bound = matches!(authored.origin, CandidateBinding::Bound(_))
            && matches!(authored.observation, CandidateBinding::Bound(_));
        if bound {
            stages.push(region_stage(&authored));
        }
        let mut decided = decided_by(&stages);
        // The propagation stage explains the retained path whenever both sites
        // are bound and solved, including under a global selection gap. When a
        // stage already holds the verdict, propagation is shown but never
        // decides: the root keeps the held stage, and no attribution runs.
        let undecided = decided.is_none();
        if !stages
            .iter()
            .any(|stage| stage.outcome == ExplanationOutcome::Failed)
            && let Some(solve) = authored.solve.as_ref().filter(|_| bound)
        {
            let projected = propagation_stage(
                policy,
                context,
                &authored,
                solve,
                vocabulary,
                budget,
                snapshot.clone(),
            );
            let propagation = if undecided {
                projected?
            } else {
                // Name the stages that hold the verdict, whichever they are.
                let held_by = stages
                    .iter()
                    .filter(|stage| stage.outcome != ExplanationOutcome::Satisfied)
                    .map(|stage| stage.label.as_str())
                    .collect::<Vec<_>>();
                let held = format!("the verdict stays unknown because of {held_by:?}");
                match projected {
                    Ok(mut node) => {
                        // A run that misses the withheld rows cannot prove the
                        // pair unreported, so a negative projection stays open.
                        if node.outcome == ExplanationOutcome::Failed {
                            node.outcome = ExplanationOutcome::Unknown;
                        }
                        node.actual = Some(match node.actual.take() {
                            Some(actual) => format!("{actual}; {held}"),
                            None => held,
                        });
                        node
                    }
                    // The verdict is already held; a projection that could not
                    // run leaves this stage open instead of the whole answer.
                    Err(ExplainError::PolicyUnavailable { message }) => RawNode::new(
                        ExplanationNodeKind::Derivation,
                        ExplanationOutcome::Unknown,
                        "propagation",
                    )
                    .with_actual(format!("{message}; {held}")),
                    Err(error) => return Err(error),
                }
            };
            let negative = undecided && propagation.outcome == ExplanationOutcome::Failed;
            stages.push(propagation);
            if negative && solve.kill_sites().next().is_some() {
                authored.discard_negative_display();
                stages.push(attribution_stage(
                    policy,
                    spec,
                    context,
                    workspace,
                    &authored,
                    candidate,
                    vocabulary,
                    budget,
                    limits,
                    snapshot,
                    input_retention.as_mut(),
                )?);
            }
            // Under a held verdict propagation is never Failed and comes after
            // the holding stage, so this still returns the holding stage.
            decided = decided_by(&stages);
        }
        let outcome = match decided {
            Some(stage) => stage.outcome,
            None => ExplanationOutcome::Satisfied,
        };
        let actual = match decided {
            Some(stage) if stage.outcome == ExplanationOutcome::Failed => {
                format!(
                    "the candidate is not reported: stage {} failed",
                    stage.label
                )
            }
            Some(stage) => format!("the stage {} could not decide the candidate", stage.label),
            None => String::from("the candidate is reported"),
        };
        for stage in stages {
            root.push_child(stage);
        }
        (outcome, actual)
    };
    root.outcome = outcome;
    root.actual = Some(actual);
    build_explanation(
        ExplanationQuestion::WhyNot,
        policy.definition().metadata.id.clone(),
        policy.semantic_hash(),
        analysis_type,
        ExplanationSubject::FlowCandidate {
            source: position(candidate.source()),
            observation: position(candidate.observation()),
        },
        root,
        limits,
    )
}

/// The first stage that is not `satisfied`, in rendering order.
fn decided_by(stages: &[RawNode]) -> Option<&RawNode> {
    // A proven failure anywhere decides the candidate even when an earlier
    // stage is undecided: an origin that is provably unbound cannot be
    // reported whatever the observation's selection says.
    stages
        .iter()
        .find(|stage| stage.outcome == ExplanationOutcome::Failed)
        .or_else(|| {
            stages
                .iter()
                .find(|stage| stage.outcome != ExplanationOutcome::Satisfied)
        })
}

fn position(candidate: &ExplanationCandidate) -> ExplanationPosition {
    ExplanationPosition::from_candidate(candidate)
}

/// One typed limit as an `unknown` coverage obligation.
fn boundary_node(boundary: &CandidateBoundary) -> RawNode {
    let mut node = RawNode::new(
        ExplanationNodeKind::CoverageObligation,
        ExplanationOutcome::Unknown,
        format!("boundary:{}", boundary.kind.label()),
    )
    .with_expected("the analysis covers this stage exhaustively")
    .with_actual(boundary.detail.clone())
    .with_location(boundary.location.clone())
    .with_reasons(boundary.reasons.clone());
    // Every stored cause is a child; `build_explanation` applies the shared
    // child limit and reports what it omits.
    for cause in &boundary.causes {
        node.push_child(
            RawNode::new(
                ExplanationNodeKind::CoverageObligation,
                ExplanationOutcome::Unknown,
                format!("cause:{}", cause.family),
            )
            .with_actual(cause.message.clone())
            .with_location(cause.location.clone()),
        );
    }
    node
}

fn boundary_reasons<'a>(
    boundaries: impl IntoIterator<Item = &'a CandidateBoundary>,
) -> Vec<PolicyIncompleteReason> {
    boundaries
        .into_iter()
        .flat_map(|boundary| boundary.reasons.iter().copied())
        .collect()
}

fn describe_sites(role: &str, sites: &[CandidateSite]) -> String {
    let entries = sites
        .iter()
        .map(|site| format!("`{}`", endpoint_entry(&site.endpoint)))
        .collect::<Vec<_>>()
        .join(", ");
    match sites[0].location.byte_span() {
        Some(span) => format!(
            "{role} endpoint {entries} binds the site at bytes [{}, {})",
            span.start(),
            span.end()
        ),
        None => format!("{role} endpoint {entries} binds a whole-file site"),
    }
}

/// Whether a compiled endpoint of one role binds the candidate's position.
/// `None` when the compile stopped before that role's sites were known and
/// another stage decides the candidate.
fn binding_stage(
    label: &str,
    role: &str,
    binding: &CandidateBinding,
    gaps: &[CandidateBoundary],
    position: &ExplanationCandidate,
) -> Option<RawNode> {
    let expected = format!("a compiled {role} endpoint binds a site covering this position");
    let node = match binding {
        CandidateBinding::Unevaluated => return None,
        CandidateBinding::Bound(sites) => RawNode::new(
            ExplanationNodeKind::SelectorStage,
            ExplanationOutcome::Satisfied,
            label,
        )
        .with_expected(expected)
        .with_actual(describe_sites(role, sites))
        .with_location(Some(sites[0].location.clone())),
        CandidateBinding::Unbound if gaps.is_empty() => RawNode::new(
            ExplanationNodeKind::SelectorStage,
            ExplanationOutcome::Failed,
            label,
        )
        .with_expected(expected)
        .with_actual(format!(
            "no {role} endpoint binds a site covering this position, and every endpoint \
                     selector finished exhaustively"
        ))
        .with_location(Some(PolicySourceLocation::artifact(
            position.path().clone(),
        ))),
        CandidateBinding::Unbound => RawNode::new(
            ExplanationNodeKind::SelectorStage,
            ExplanationOutcome::Unknown,
            label,
        )
        .with_expected(expected)
        .with_actual(format!(
            "no {role} endpoint binds a site covering this position, but the \
                         endpoint selection was not exhaustive"
        ))
        .with_location(Some(PolicySourceLocation::artifact(
            position.path().clone(),
        )))
        .with_reasons(boundary_reasons(gaps)),
    };
    Some(node)
}

/// Whether a compiled analysis region binds both sites, which is where a flow
/// between them can exist at all.
fn region_stage(pass: &CandidatePass) -> RawNode {
    if let Some(boundary) = pass
        .selection_gaps
        .iter()
        .find(|boundary| boundary.kind == CandidateBoundaryKind::DisconnectedFallback)
    {
        return RawNode::new(
            ExplanationNodeKind::Derivation,
            ExplanationOutcome::Unknown,
            "analysis_region",
        )
        .with_expected("a compiled analysis region contains both endpoint sites")
        .with_actual(boundary.detail.clone())
        .with_reasons(boundary.reasons.clone());
    }
    if pass.store_channel_search {
        return RawNode::new(
            ExplanationNodeKind::Derivation,
            ExplanationOutcome::Satisfied,
            "analysis_region",
        )
        .with_expected("compiled regions can connect through a declared store")
        .with_actual(format!(
            "{} of {} compiled analysis region(s) were solved, including remote store writers",
            pass.candidate_regions, pass.compiled_regions
        ));
    }
    let expected = "a compiled analysis region contains both endpoint sites";
    if pass.candidate_regions > 0 {
        return RawNode::new(
            ExplanationNodeKind::Derivation,
            ExplanationOutcome::Satisfied,
            "analysis_region",
        )
        .with_expected(expected)
        .with_actual(format!(
            "{} of {} compiled analysis region(s) bind both sites; only those were solved",
            pass.candidate_regions, pass.compiled_regions
        ));
    }
    if pass.selection_gaps.is_empty() {
        return RawNode::new(
            ExplanationNodeKind::Derivation,
            ExplanationOutcome::Failed,
            "analysis_region",
        )
        .with_expected(expected)
        .with_actual(format!(
            "none of {} compiled analysis region(s) binds both sites, and no region was skipped \
             or refused, so no call path connects them",
            pass.compiled_regions
        ));
    }
    RawNode::new(
        ExplanationNodeKind::Derivation,
        ExplanationOutcome::Unknown,
        "analysis_region",
    )
    .with_expected(expected)
    .with_actual(format!(
        "none of {} compiled analysis region(s) binds both sites, but the region selection was \
         not exhaustive",
        pass.compiled_regions
    ))
    .with_reasons(boundary_reasons(&pass.selection_gaps))
}

/// What the solve of the candidate regions established, and whether the
/// candidate was reached.
///
/// A reached candidate is projected by the ordinary evaluator over exactly the
/// candidate regions' payload, and the stage names the finding that
/// projection reports with its retained witnesses: the same finding an
/// ordinary run reports.
fn propagation_stage(
    policy: &LoadedPolicy,
    context: &PolicyEvaluationContext<'_>,
    pass: &CandidatePass,
    solve: &CandidateSolve,
    vocabulary: &Vocabulary,
    budget: &PolicyBudget,
    snapshot: SemanticModelInput,
) -> Result<RawNode, ExplainError> {
    let expected = format!(
        "the solver reaches the {} from the {} without passing a {}",
        vocabulary.observation, vocabulary.source, vocabulary.kill
    );
    if solve.reached {
        let mut run_budget = *budget;
        let run = DefaultPolicyEvaluator::new()
            .with_taint(&pass.evaluator)
            .with_semantic_model_input(snapshot)
            .evaluate(policy, context, &mut run_budget)
            .map_err(|error| ExplainError::PolicyUnavailable {
                message: format!("the reached candidate could not be projected: {error:?}"),
            })?;
        let (CandidateBinding::Bound(origin_sites), CandidateBinding::Bound(observation_sites)) =
            (&pass.origin, &pass.observation)
        else {
            unreachable!("a solved candidate has both sites bound");
        };
        let finding = run.findings().iter().find(|finding| {
            finding.evaluation_location().unwrap_or(finding.primary())
                == &observation_sites[0].location
                && reported_origin(finding).is_some_and(|endpoint| {
                    origin_sites.iter().any(|site| &site.endpoint == endpoint)
                })
        });
        let Some(finding) = finding else {
            let store_write_observation = policy.resolved_taint().is_some_and(|spec| {
                observation_sites.iter().any(|site| {
                    spec.store_writes
                        .iter()
                        .any(|write| write.identity == site.endpoint)
                })
            });
            if store_write_observation {
                let complete = pass.selection_gaps.is_empty() && solve.boundaries.is_empty();
                let mut node = RawNode::new(
                    ExplanationNodeKind::Derivation,
                    if complete {
                        ExplanationOutcome::Satisfied
                    } else {
                        ExplanationOutcome::Unknown
                    },
                    "propagation",
                )
                .with_expected(expected)
                .with_actual(format!(
                    "the solver reaches the declared store write from the {}; the write is the selected observation",
                    vocabulary.source
                ));
                push_candidate_paths(
                    &mut node,
                    context
                        .workspace
                        .expect("candidate evaluation has a workspace"),
                    solve,
                    budget,
                )?;
                return Ok(node);
            }
            let complete = matches!(run.completion(), PolicyRunCompletion::Complete);
            let mut node = RawNode::new(
                ExplanationNodeKind::Derivation,
                if complete {
                    ExplanationOutcome::Failed
                } else {
                    ExplanationOutcome::Unknown
                },
                "propagation",
            )
            .with_expected(expected)
            .with_actual(format!(
                "the solver reached the {} from the {}, but the policy's projection reports no \
                 finding for this pair: no label the value carries there is one the {} endpoint \
                 mints and the {} endpoint accepts",
                vocabulary.observation,
                vocabulary.source,
                vocabulary.source,
                vocabulary.observation
            ));
            if let PolicyRunCompletion::Inconclusive { reasons, .. } = run.completion() {
                node = node.with_reasons(reasons.clone());
            }
            return Ok(node);
        };
        let mut node = RawNode::new(
            ExplanationNodeKind::Derivation,
            ExplanationOutcome::Satisfied,
            "propagation",
        )
        .with_expected(expected)
        .with_actual(format!(
            "the solver reaches the {} from the {}; the policy reports finding {}",
            vocabulary.observation,
            vocabulary.source,
            finding.id()
        ))
        .with_source_truncation(
            finding.witnesses_truncated(),
            finding.omitted_witnesses_lower_bound(),
        );
        node.push_child(
            RawNode::new(
                ExplanationNodeKind::SourceFact,
                ExplanationOutcome::Satisfied,
                "reported_finding",
            )
            .with_expected("the finding an ordinary run reports for this candidate")
            .with_actual(format!("finding {}: {}", finding.id(), finding.message()))
            .with_location(Some(finding.primary().clone())),
        );
        if pass.store_channel_search {
            // The projected finding groups all source sites of one endpoint.
            // A candidate must render only the witness paths retained for its
            // concrete source site, with that site's store crossing.
            push_candidate_paths(
                &mut node,
                context
                    .workspace
                    .expect("candidate evaluation has a workspace"),
                solve,
                budget,
            )?;
        } else {
            for witness in finding.witnesses() {
                node.push_child(witness_node(witness));
            }
        }
        node.push_child(certainty_node(finding));
        node.push_child(proof_node(finding.proof()));
        node.push_child(retained_witness_node(finding));
        node.push_child(completeness_node(finding));
        return Ok(node);
    }
    // The negative needs both halves of the coverage: the candidate regions'
    // solve, and the compile that built them. A selector that did not finish
    // can miss a declared transform or model inside these very regions, and
    // under optimistic call modeling that hides a flow.
    let gaps = pass
        .selection_gaps
        .iter()
        .chain(&solve.boundaries)
        .collect::<Vec<_>>();
    if gaps.is_empty() {
        let mut node = RawNode::new(
            ExplanationNodeKind::Derivation,
            ExplanationOutcome::Failed,
            "propagation",
        )
        .with_expected(expected)
        .with_actual(format!(
            "no path from the {} reaches the {} in {} solved analysis region(s)",
            vocabulary.source, vocabulary.observation, pass.candidate_regions
        ));
        node.push_child(
            RawNode::new(
                ExplanationNodeKind::CoverageObligation,
                ExplanationOutcome::Satisfied,
                "region_coverage",
            )
            .with_expected("the compile and the candidate regions' solve are exhaustive")
            .with_actual(if solve.proven_by_summary {
                "every endpoint selector finished, no region was skipped or refused, and the \
                 solve reached a fixed point whose open boundaries are closed by \
                 authored-complete external summaries"
            } else {
                "every endpoint selector finished, no region was skipped or refused, and the \
                 solve reached a fixed point with complete coverage"
            }),
        );
        return Ok(node);
    }
    let mut node = RawNode::new(
        ExplanationNodeKind::Derivation,
        ExplanationOutcome::Unknown,
        "propagation",
    )
    .with_expected(expected)
    .with_actual(format!(
        "no retained path from the {} reaches the {}, but the compile or the solve of the \
         candidate regions was not exhaustive",
        vocabulary.source, vocabulary.observation
    ))
    .with_reasons(boundary_reasons(gaps.iter().copied()));
    for boundary in gaps {
        node.push_child(boundary_node(boundary));
    }
    Ok(node)
}

fn push_candidate_paths(
    node: &mut RawNode,
    workspace: &WorkspaceAnalyzer,
    solve: &CandidateSolve,
    budget: &PolicyBudget,
) -> Result<(), ExplainError> {
    let mut omitted = solve
        .witnesses
        .len()
        .saturating_sub(budget.max_witnesses_per_finding());
    let mut shown = Vec::new();
    for (index, witness) in solve
        .witnesses
        .iter()
        .take(budget.max_witnesses_per_finding())
        .enumerate()
    {
        match project_candidate_witness(workspace, solve, witness, index, budget)
            .map_err(|message| ExplainError::PolicyUnavailable { message })?
        {
            Some(projected) => shown.push(witness_node(&projected)),
            // The step or byte bounds left nothing to show, so the path is
            // omitted just as one past the count bound is.
            None => omitted += 1,
        }
    }
    // The ordinary finding's omission count belongs to its own projection.
    // Candidate paths can overlap those witnesses, so keep their bound and
    // omission count on a separate node instead of adding the counts.
    let mut paths = RawNode::new(
        ExplanationNodeKind::Derivation,
        ExplanationOutcome::Satisfied,
        "candidate_paths",
    )
    .with_source_truncation(omitted > 0, u64::try_from(omitted).unwrap_or(u64::MAX));
    for child in shown {
        paths.push_child(child);
    }
    node.push_child(paths);
    Ok(())
}

/// The origin endpoint a projected flow or taint finding reports.
fn reported_origin(finding: &PolicyFinding) -> Option<&ResolvedEndpointIdentity> {
    match finding.evidence() {
        PolicyFindingEvidence::Flow { evidence } => Some(evidence.origin_endpoint()),
        PolicyFindingEvidence::Taint { evidence } => Some(evidence.source_endpoint()),
        _ => None,
    }
}

/// Which declared kill blocks the candidate, decided by the same production
/// route over the policy with its kills removed.
///
/// A flow candidate explanation uses one prefix execution for the authored
/// policy. Kill attribution needs a second execution of that candidate with
/// the declared kills removed, then checks its counterfactual paths against
/// the kills retained by the authored pass. A limit of one leaves attribution
/// unknown; a limit of two permits attribution when the paths are complete.
#[allow(clippy::too_many_arguments)]
fn attribution_stage(
    policy: &LoadedPolicy,
    spec: &ResolvedTaintPolicySpec,
    context: &PolicyEvaluationContext<'_>,
    workspace: &WorkspaceAnalyzer,
    authored: &CandidatePass,
    candidate: &FlowExplanationCandidate,
    vocabulary: &Vocabulary,
    budget: &PolicyBudget,
    limits: &ExplanationLimits,
    snapshot: SemanticModelInput,
    input_retention: Option<&mut RetainedHeap>,
) -> Result<RawNode, ExplainError> {
    let authored_solve = authored
        .solve
        .as_ref()
        .expect("kill attribution follows a solved authored candidate");
    let label = vocabulary.attribution_stage;
    let expected = format!(
        "with the policy's {}s removed, the same route reaches the {}, and every such path \
         passes a declared {}",
        vocabulary.kill, vocabulary.observation, vocabulary.kill
    );
    if limits.max_prefix_executions() < 2 {
        return Ok(RawNode::new(
            ExplanationNodeKind::Derivation,
            ExplanationOutcome::Unknown,
            label,
        )
        .with_expected(expected)
        .with_actual(
            "the explanation's execution limit allowed one production pass, so the \
                     counterfactual pass did not run",
        )
        .with_reasons(vec![PolicyIncompleteReason::ReportRetentionBudget]));
    }
    let mut relaxed_spec = spec.clone();
    relaxed_spec.sanitizers.clear();
    let relaxed_budget = budget.with_remaining_report_bytes(
        input_retention
            .as_ref()
            .map_or(budget.max_retained_report_bytes(), |heap| {
                heap.remaining_bytes()
            }),
    );
    // The second pass asks a different policy question. Shadow any enclosing
    // read ledger so its selector, artifact and absence reads cannot certify
    // the authored pass. Each solve also builds its own composition memo and
    // the candidate plan's compatibility includes its effective kill bindings.
    let (mut relaxed, _counterfactual_reads) =
        brokk_bifrost_analysis::analyzer::i_analyzer::capture_nested_reads(
            context.analyzer,
            || {
                solve_flow_candidate(
                    policy,
                    context.flow_resources(),
                    &relaxed_spec,
                    workspace,
                    snapshot,
                    context.cancellation,
                    &relaxed_budget,
                    candidate,
                    input_retention,
                )
            },
        );
    relaxed.discard_projection();
    let Some(relaxed_solve) = relaxed.solve.as_ref().filter(|solve| solve.reached) else {
        let boundaries = relaxed
            .selection_gaps
            .iter()
            .chain(
                relaxed
                    .solve
                    .iter()
                    .flat_map(|solve| solve.boundaries.iter()),
            )
            .collect::<Vec<_>>();
        let unreached_exhaustively = relaxed.solve.is_some() && boundaries.is_empty();
        let mut node = RawNode::new(
            ExplanationNodeKind::Derivation,
            if unreached_exhaustively {
                ExplanationOutcome::Failed
            } else {
                ExplanationOutcome::Unknown
            },
            label,
        )
        .with_expected(expected)
        .with_actual(if unreached_exhaustively {
            format!(
                "with the {}s removed the {} is still unreached, so the absence does not depend \
                 on a declared {}",
                vocabulary.kill, vocabulary.observation, vocabulary.kill
            )
        } else {
            String::from("the counterfactual pass did not decide the candidate")
        })
        .with_reasons(boundary_reasons(boundaries.iter().copied()));
        for boundary in boundaries {
            node.push_child(boundary_node(boundary));
        }
        return Ok(node);
    };

    let mut kills = Vec::<&CandidateSite>::new();
    let mut unattributed = 0usize;
    let mut paths = Vec::new();
    let incomplete_steps = relaxed_solve.witnesses.is_empty()
        || relaxed_solve
            .witnesses
            .iter()
            .any(|witness| witness.truncated() || witness.steps().is_empty());
    for (index, witness) in relaxed_solve
        .witnesses
        .iter()
        .take(budget.max_witnesses_per_finding())
        .enumerate()
    {
        let on_path = authored_solve.kills_on(witness);
        if on_path.is_empty() {
            unattributed += 1;
        }
        for kill in on_path {
            if !kills.contains(&kill) {
                kills.push(kill);
            }
        }
        // Several solver findings at one observation can retain the same
        // path; it is published once.
        if let Some(projected) =
            project_candidate_witness(workspace, relaxed_solve, witness, index, budget)
                .map_err(|message| ExplainError::PolicyUnavailable { message })?
            && !paths
                .iter()
                .any(|path: &crate::finding::BoundedWitness| path.steps() == projected.steps())
        {
            paths.push(projected);
        }
    }
    // A representative can disclose other paths without retaining their exact
    // count. Its boolean proves at least one omission, not one per witness;
    // those paths may also overlap the local retained-vector cutoff.
    let omitted_paths = relaxed_solve
        .witnesses
        .len()
        .saturating_sub(budget.max_witnesses_per_finding())
        .max(usize::from(
            relaxed_solve
                .witnesses
                .iter()
                .any(|witness| witness.alternatives_truncated()),
        ));
    let boundaries = relaxed
        .selection_gaps
        .iter()
        .chain(relaxed_solve.boundaries.iter())
        .collect::<Vec<_>>();
    let receipt_budget = std::cell::Cell::new(false);
    let correspondence = authored.collective_kill_dependence(&relaxed, &receipt_budget);
    if receipt_budget.get() {
        // Only a receipt actually consulted by the correspondence proof can
        // make this answer execution-dependent. Unused optional receipts do
        // not prevent reuse of an otherwise complete explanation. The explicit
        // verdict joins the open capture beside the ambient marks.
        let verdict =
            brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
                brokk_bifrost_analysis::analyzer::reuse_verdict::ExecutionCause::BudgetRefusal,
            );
        // dual-write: verdict
        workspace.analyzer().mark_execution_dependent();
        workspace.analyzer().record_budget_dependences(1);
        workspace.analyzer().join_reuse_verdict(verdict);
    }
    let attributed = correspondence.is_ok();
    if attributed {
        // These are members of the collectively blocking set. The proof does
        // not establish individual necessity of the displayed examples.
        kills = authored_solve.kill_sites().collect();
    }
    let retained_paths = relaxed_solve
        .witnesses
        .len()
        .min(budget.max_witnesses_per_finding());
    let mut node = RawNode::new(
        ExplanationNodeKind::Derivation,
        if attributed {
            ExplanationOutcome::Satisfied
        } else {
            ExplanationOutcome::Unknown
        },
        label,
    )
    .with_expected(expected)
    .with_actual(if attributed {
        format!(
            "the complete strict own-source relation has no accepted meeting; the corresponding \
             relaxed relation reaches the {} with only bound {} class removals disabled, so every \
             accepted relaxed derivation depends on the declared {} set collectively; \
             {retained_paths} representative path(s) retained, at least {omitted_paths} omitted",
            vocabulary.observation, vocabulary.kill, vocabulary.kill
        )
    } else {
        let reason = correspondence
            .err()
            .unwrap_or("counterfactual selector coverage is incomplete");
        format!(
            "collective {} dependence is unknown: {reason}; {} of {retained_paths} retained \
             path(s) pass a declared {}; at least {omitted_paths} display path(s) were omitted",
            vocabulary.kill,
            retained_paths.saturating_sub(unattributed),
            vocabulary.kill
        )
    })
    .with_source_truncation(
        omitted_paths > 0 || incomplete_steps,
        u64::try_from(omitted_paths).unwrap_or(u64::MAX),
    );
    if !attributed {
        let mut reasons = vec![PolicyIncompleteReason::CapabilityIncomplete];
        if receipt_budget.get()
            || authored_solve.input_retention_refused()
            || relaxed_solve.input_retention_refused()
        {
            reasons.push(PolicyIncompleteReason::ReportRetentionBudget);
        }
        reasons.extend(boundary_reasons(boundaries.iter().copied()));
        node = node.with_reasons(reasons);
    }
    for boundary in boundaries {
        node.push_child(boundary_node(boundary));
    }
    for kill in kills {
        node.push_child(
            RawNode::new(
                ExplanationNodeKind::SourceFact,
                ExplanationOutcome::Satisfied,
                vocabulary.kill,
            )
            .with_expected(format!(
                "a declared {} is bound in the authored pass",
                vocabulary.kill
            ))
            .with_actual(format!(
                "{} `{}` is bound at this program point",
                vocabulary.kill,
                endpoint_entry(&kill.endpoint)
            ))
            .with_location(Some(kill.location.clone())),
        );
    }
    for path in &paths {
        let mut path_node = witness_node(path);
        path_node.label = String::from("counterfactual_path");
        node.push_child(path_node);
    }
    Ok(node)
}
