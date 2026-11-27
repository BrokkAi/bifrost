use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
use brokk_bifrost_analysis::analyzer::structural::index::StructuralIndexAcquisition;
use brokk_bifrost_analysis::analyzer::usages::UsageProofAuthority;
use brokk_bifrost_analysis::analyzer::usages::call_relations::{
    CallRelationDiagnosticCode, CallRelationLimits, CallRelationService, CallerInventoryCoverage,
};
use brokk_bifrost_core::analyzer::project::analyzer_input_epoch;
use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_core::path_utils::rel_path_string;
use brokk_bifrost_rql::query::{CallTraversalCompleteness, PlanPartitioning, SetOperator};
use brokk_bifrost_rql::structural::search::{
    BoundedReachabilityProbeOutcome, CodeQueryExecutionLimits, DiagnosticExecutionCause,
    Incompleteness, probe_bounded_reachability_candidates_in_files,
};

use super::{
    CodeQuery, CodeQueryDiagnosticCode, CodeQueryExecutionScope, CodeQueryPlanSource, CodeUnit,
    DefaultPolicyEvaluator, Language, LoadedPolicy, PolicyAnalysis, PolicyBudget,
    PolicyEvaluationContext, PolicyMemoryScope, PolicyRun, PolicyRunError, ProjectFile, QueryStep,
    QueryValueKind, WorkspaceAnalyzer, adapt_match_query_unit, append_match_guard_load_notes,
    apply_approximate_family_backstop, assemble_match_run, execute_match_query_unit_in_scope,
    language_for_file, match_policy_query, policy_flow_resources, positive_seed_leaf_domains,
};
use crate::finding::{PolicyRunScope, safe_report_text, tighten_string};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BoundedForwardReachabilityPlan {
    max_depth: usize,
}

pub(super) fn classify_bounded_forward_reachability(
    policy: &LoadedPolicy,
) -> Option<BoundedForwardReachabilityPlan> {
    if !matches!(policy.definition().analysis, PolicyAnalysis::Match { .. }) {
        return None;
    }
    let query = match_policy_query(policy).ok()?;
    let CodeQueryPlanSource::Set {
        op: SetOperator::Union,
        branches,
    } = &query.plan.source
    else {
        return None;
    };
    let Some((QueryStep::CallSitesFrom(_), filters)) = query.plan.steps.split_first() else {
        return None;
    };
    if branches.len() < 2
        || !filters
            .iter()
            .all(|step| matches!(step, QueryStep::Filter(_)))
    {
        return None;
    }
    let mut max_depth = 0;
    for branch in branches {
        let mut prefix = branch.clone();
        if let Some(QueryStep::Callees(filter)) = branch.steps.last() {
            let depth = filter.depth.get();
            if depth > 2 || filter.completeness != CallTraversalCompleteness::Exhaustive {
                return None;
            }
            max_depth = max_depth.max(depth);
            prefix.steps.pop();
        }
        let prefix_query = CodeQuery {
            plan: prefix,
            ..query.clone()
        };
        let leaves = positive_seed_leaf_domains(&prefix_query.plan);
        if !PlanPartitioning::is_resident_selected_roots_file_local(&prefix_query.plan)
            || leaves.is_empty()
            || !leaves
                .iter()
                .all(|(languages, _)| *languages == [Language::Rust])
            || prefix_query.validate_row_kinds().ok()?.as_slice() != [QueryValueKind::Declaration]
        {
            return None;
        }
    }
    (max_depth > 0).then_some(BoundedForwardReachabilityPlan { max_depth })
}

pub(crate) enum BoundedReachabilityEvalOutcome {
    Scoped(Box<PolicyRun>),
    Fallback { reason: String },
}

impl From<PolicyRun> for BoundedReachabilityEvalOutcome {
    fn from(run: PolicyRun) -> Self {
        Self::Scoped(Box::new(run))
    }
}

// The batch reserves room for this maximum before any policy executes.
const MAX_FALLBACK_REASON_BYTES: usize = 512;

impl BoundedReachabilityEvalOutcome {
    fn fallback(reason: impl Into<String>) -> Self {
        let mut reason = safe_report_text(reason.into());
        reason.truncate(reason.floor_char_boundary(MAX_FALLBACK_REASON_BYTES));
        tighten_string(&mut reason);
        Self::Fallback { reason }
    }
}

pub(crate) fn worst_case_bounded_fallback_scope() -> PolicyRunScope {
    PolicyRunScope::resident_workspace_fallback(vec!["x".repeat(MAX_FALLBACK_REASON_BYTES)])
}

impl DefaultPolicyEvaluator<'_> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_bounded_forward_reachability(
        &self,
        policy: &LoadedPolicy,
        context: &PolicyEvaluationContext<'_>,
        budget: &mut PolicyBudget,
        plan: BoundedForwardReachabilityPlan,
        seed_files: &[ProjectFile],
        workspace_files: &[ProjectFile],
        allowed_workspace_files: &[ProjectFile],
    ) -> Result<BoundedReachabilityEvalOutcome, PolicyRunError> {
        let Some(workspace) = context.workspace else {
            return Ok(BoundedReachabilityEvalOutcome::fallback(
                "bounded-reachability-missing-workspace",
            ));
        };
        let memory_budget = context.execution_memory_budget(budget);
        let _memory_scope = PolicyMemoryScope::install(Arc::clone(&memory_budget));
        let query = match_policy_query(policy).expect("bounded reachability has a match selector");
        let rust_seeds: Vec<_> = seed_files
            .iter()
            .filter(|file| language_for_file(file) == Language::Rust)
            .cloned()
            .collect();
        if rust_seeds.is_empty() {
            return self
                .evaluate_in_scope(
                    policy,
                    context,
                    budget,
                    CodeQueryExecutionScope::for_seed_files(&[], workspace_files)
                        .with_execution_memory_budget(Arc::clone(&memory_budget)),
                )
                .map(BoundedReachabilityEvalOutcome::from);
        }
        self.evaluate_with_policy_completion(policy, context, budget, |budget| {
            let rust_seed_paths: HashSet<_> = rust_seeds.iter().map(rel_path_string).collect();
            let limits = budget.query_limits();
            let input_epoch = analyzer_input_epoch();
            let candidates = match probe_bounded_reachability_candidates_in_files(
                workspace,
                workspace_files,
                &rust_seeds,
                &query.plan.steps,
                limits,
                context.cancellation,
                &memory_budget,
            ) {
                BoundedReachabilityProbeOutcome::Complete(candidates) => candidates,
                BoundedReachabilityProbeOutcome::Incomplete(reason) => {
                    return Ok(BoundedReachabilityEvalOutcome::fallback(reason));
                }
            };
            // A seed outside the selection can contribute only by reaching a
            // declaration whose suffix may produce selected evidence or a gap.
            let execution_seeds = if candidates.is_empty() {
                rust_seeds.clone()
            } else {
                let ancestor_files = match reverse_caller_files(
                    workspace,
                    candidates,
                    plan,
                    limits,
                    context.cancellation,
                ) {
                    Ok(files) => files,
                    Err(reason) => return Ok(BoundedReachabilityEvalOutcome::fallback(reason)),
                };
                let allowed: HashSet<_> = allowed_workspace_files.iter().collect();
                let mut execution_seeds = ancestor_files;
                execution_seeds.extend(rust_seeds.iter().cloned());
                execution_seeds.retain(|file| allowed.contains(file));
                let total_rust_files = workspace_files
                    .iter()
                    .filter(|file| language_for_file(file) == Language::Rust)
                    .count();
                if execution_seeds.len() > 128
                    || (total_rust_files >= 200 && execution_seeds.len() * 10 > total_rust_files)
                {
                    return Ok(BoundedReachabilityEvalOutcome::fallback(
                        "bounded-reachability-seed-cap",
                    ));
                }
                execution_seeds.into_iter().collect()
            };
            if input_epoch != analyzer_input_epoch() {
                return Ok(BoundedReachabilityEvalOutcome::fallback(
                    "bounded-reachability-analyzer-input-epoch-changed",
                ));
            }
            let definition = policy.definition();
            let depth_opt_in = definition.completion_on_depth_bound_reached;
            let mut evaluated = match execute_match_query_unit_in_scope(
                depth_opt_in,
                policy_flow_resources(policy, context.flow_resources(), budget),
                context.analyzer,
                Some(workspace),
                query,
                budget,
                context.cancellation,
                CodeQueryExecutionScope::for_seed_files(&execution_seeds, workspace_files)
                    .with_execution_memory_budget(Arc::clone(&memory_budget)),
            ) {
                Ok((executable, mut unit)) => {
                    let has_external_rows = unit
                        .rows
                        .iter()
                        .any(|row| !rust_seed_paths.contains(row.evidence.rel_path.as_ref()));
                    let result_limited = unit
                        .diagnostics
                        .iter()
                        .any(|d| d.code == CodeQueryDiagnosticCode::ResultLimitReached);
                    let budget_limited = unit.diagnostics.iter().any(|d| {
                        matches!(
                            d.incompleteness,
                            Incompleteness::Operational(DiagnosticExecutionCause::Budget)
                        )
                    });
                    if (has_external_rows && (unit.truncated || result_limited))
                        || (execution_seeds.len() > rust_seeds.len()
                            && (unit.truncated || result_limited || budget_limited))
                    {
                        return Ok(BoundedReachabilityEvalOutcome::fallback(
                            "bounded-reachability-external-truncation-or-budget",
                        ));
                    }
                    // When an in-scope row has truncated or empty provenance,
                    // `certainty_reasons` fails closed to branch-wide ambiguity
                    // matching, which can depend on unscanned seeds in U \ S_seed.
                    if unit.rows.iter().any(|row| {
                        rust_seed_paths.contains(row.evidence.rel_path.as_ref())
                            && (row.item.provenance_truncated || row.evidence.provenance.is_empty())
                    }) {
                        return Ok(BoundedReachabilityEvalOutcome::fallback(
                            "bounded-reachability-truncated-provenance",
                        ));
                    }
                    // Project before the Match adapter assigns ordinals and
                    // retains findings under the report budget.
                    unit.rows
                        .retain(|row| rust_seed_paths.contains(row.evidence.rel_path.as_ref()));
                    adapt_match_query_unit(
                        &definition.metadata.id,
                        depth_opt_in,
                        &executable,
                        unit,
                        budget,
                    )
                }
                Err(refusal) => refusal.into_run(budget),
            };
            append_match_guard_load_notes(policy, &mut evaluated);
            let run = assemble_match_run(
                policy,
                evaluated,
                context.cvss_overlays,
                context.organizational_risk,
                budget,
                context.acceptance_hint,
            )?;
            let activation_snapshot = self
                .active_semantic_model_snapshot
                .clone()
                .or_else(|| context.analyzer.active_semantic_model_snapshot());
            apply_approximate_family_backstop(
                run,
                activation_snapshot.as_deref(),
                budget,
                context.acceptance_hint,
            )
            .map(BoundedReachabilityEvalOutcome::from)
        })
    }
}

fn reverse_caller_files(
    workspace: &WorkspaceAnalyzer,
    candidates: Vec<CodeUnit>,
    plan: BoundedForwardReachabilityPlan,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
) -> Result<BTreeSet<ProjectFile>, &'static str> {
    use CallRelationDiagnosticCode::{ExternalBoundary, InactiveCfgSite, TargetsAmbiguous};

    let analyzer = workspace.analyzer();
    // MultiAnalyzer exposes the union of its delegates' fact indexes.
    // Fail closed if no Rust fact index is present to certify source admission.
    let mut found_rust_fact_index = false;
    for index in analyzer
        .workspace_fact_indexes()
        .into_iter()
        .filter(|index| index.fact_index_language() == Language::Rust)
    {
        found_rust_fact_index = true;
        if !index
            .refused_source_blobs()
            .is_ok_and(|refused| refused.is_empty())
        {
            return Err("bounded-reachability-rust-source-admission-incomplete");
        }
    }
    if !found_rust_fact_index {
        return Err("bounded-reachability-missing-rust-fact-index");
    }
    let provider = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == Language::Rust)
        .ok_or("bounded-reachability-missing-rust-structural-provider")?;
    let cache = provider
        .snapshot_structural_index_cache()
        .ok_or("bounded-reachability-missing-rust-structural-index")?;
    let uncancelled = brokk_bifrost_analysis::CancellationToken::default();
    let cancellation = cancellation.unwrap_or(&uncancelled);
    let scope = AnalyzerQueryScope::with_cancellation(analyzer, cancellation);
    let StructuralIndexAcquisition::Ready { index, .. } =
        cache.inner().acquire(provider, cancellation)
    else {
        return Err("bounded-reachability-rust-structural-index-unavailable");
    };
    if Some(index.content_identity()) != provider.structural_content_identity() {
        return Err("bounded-reachability-rust-structural-index-stale");
    }
    let (_, recovered_files) = index.recovered_inventory();
    if !recovered_files.is_empty() {
        let rust_delegate = if let WorkspaceAnalyzer::Multi(multi) = workspace {
            multi
                .delegates()
                .get(&Language::Rust)
                .map_or(analyzer, |delegate| delegate.analyzer())
        } else {
            analyzer
        };
        let candidate_files: Vec<_> = candidates
            .iter()
            .map(|candidate| candidate.source().clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if !rust_delegate
            .reverse_dependency_cone(&candidate_files, &recovered_files)
            .ok_or("bounded-reachability-missing-rust-analyzer")?
            .is_ok_and(|affected| !affected)
        {
            return Err("bounded-reachability-rust-recovered-syntax-in-cone");
        }
    }

    let mut grants = CallRelationLimits {
        max_files: limits.max_scanned_files.min(limits.max_call_scanned_files),
        max_source_bytes: limits
            .max_scanned_source_bytes
            .min(limits.max_call_scanned_source_bytes),
        max_candidates: limits.max_fact_nodes,
    };
    let mut seen: HashSet<_> = candidates.iter().map(CodeUnit::declaration_id).collect();
    let mut frontier = candidates;
    let mut ancestor_files = BTreeSet::new();
    for _ in 0..plan.max_depth {
        let mut next = Vec::new();
        for target in frontier {
            let result = CallRelationService::incoming_bounded(
                analyzer,
                scope.token(),
                &target,
                grants,
                Some(cancellation),
            );
            if result.proof_authority != UsageProofAuthority::Native
                || result.caller_inventory != CallerInventoryCoverage::Complete
                || result.truncated
                || result.cancelled
                || !result.budget_refusals.is_empty()
                || result.diagnostics.iter().any(|d| {
                    !matches!(
                        d.code,
                        TargetsAmbiguous | ExternalBoundary | InactiveCfgSite
                    )
                })
            {
                return Err("bounded-reachability-incomplete-caller-inventory");
            }
            grants.max_files = grants.max_files.saturating_sub(result.work.scanned_files);
            grants.max_source_bytes = grants
                .max_source_bytes
                .saturating_sub(result.work.scanned_source_bytes);
            grants.max_candidates = grants
                .max_candidates
                .saturating_sub(result.work.examined_candidates);
            let covered_callers: HashSet<_> = result
                .sites
                .iter()
                .map(|site| site.caller.declaration_id())
                .collect();
            if result
                .dispatch_candidates
                .iter()
                .any(|candidate| !covered_callers.contains(&candidate.site.caller.declaration_id()))
            {
                return Err("bounded-reachability-uncovered-dispatch-caller");
            }
            for site in result.sites {
                ancestor_files.insert(site.caller.source().clone());
                if seen.insert(site.caller.declaration_id()) {
                    next.push(site.caller);
                }
            }
        }
        frontier = next;
    }
    Ok(ancestor_files)
}
