use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
use brokk_bifrost_analysis::analyzer::structural::provider::{
    StructuralRecoveredInventoryOutcome, recorded_structural_recovered_inventory,
};
use brokk_bifrost_analysis::analyzer::usages::UsageProofAuthority;
use brokk_bifrost_analysis::analyzer::usages::call_relations::{
    CallRelationDiagnosticCode, CallRelationLimits, CallRelationService, CallerInventoryCoverage,
};
use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_core::path_utils::rel_path_string;
use brokk_bifrost_rql_api::engine::wrappers::probe_bounded_reachability_candidates_in_files;
use brokk_bifrost_rql_api::query::SetOperator;
use brokk_bifrost_rql_api::query::partition::PlanPartitioning;
use brokk_bifrost_rql_api::query::schema::CallTraversalCompleteness;
use brokk_bifrost_rql_api::structural::results::{
    CodeQueryExecutionLimits, DiagnosticExecutionCause, Incompleteness,
};
use brokk_bifrost_rql_api::structural::search::bounded_reachability::BoundedReachabilityProbeOutcome;

use super::{
    CodeQuery, CodeQueryCompletion, CodeQueryDiagnosticCode, CodeQueryExecutionScope,
    CodeQueryPlanSource, CodeUnit, DefaultPolicyEvaluator, Language, LoadedPolicy, PolicyAnalysis,
    PolicyBudget, PolicyEvaluationContext, PolicyMemoryScope, PolicyRun, PolicyRunError,
    ProjectFile, QueryStep, QueryValueKind, WorkspaceAnalyzer, adapt_match_query_unit,
    append_match_guard_load_notes, apply_approximate_family_backstop, assemble_match_run,
    execute_match_query_unit_in_scope, language_for_file, match_policy_query,
    policy_flow_resources, positive_seed_leaf_domains,
};
use crate::finding::{safe_report_text, tighten_string};

#[cfg(test)]
thread_local! {
    pub(crate) static PHASE_TWO_TEST_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
}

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

const MAX_FALLBACK_REASON_BYTES: usize = 512;

impl BoundedReachabilityEvalOutcome {
    fn fallback(reason: impl Into<String>) -> Self {
        let mut reason = safe_report_text(reason.into());
        reason.truncate(reason.floor_char_boundary(MAX_FALLBACK_REASON_BYTES));
        tighten_string(&mut reason);
        Self::Fallback { reason }
    }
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
            let stamp = workspace.bounded_reachability_stamp();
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
            let total_rust_files = workspace_files
                .iter()
                .filter(|file| language_for_file(file) == Language::Rust)
                .count();
            let mut execution_seeds: Vec<ProjectFile> = if candidates.is_empty() {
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
                if seed_cap_exceeded(execution_seeds.len(), total_rust_files) {
                    return Ok(BoundedReachabilityEvalOutcome::fallback(
                        "bounded-reachability-seed-cap",
                    ));
                }
                execution_seeds.into_iter().collect()
            };
            // The whole run evaluates every seed leaf in the workspace, and a
            // leaf outside the selection can reach a declaration that emits
            // an incomplete diagnostic (a Rust macro owner, an omitted
            // candidate, a candidate limit, a parse failure, ...). Those
            // diagnostics are run-level, so a selected run that never
            // evaluates the leaf would report a completion stronger than the
            // whole run's (#16168). Which declarations a leaf reaches needs
            // call resolution, so evaluate every outside leaf instead of
            // predicting it: seed each file that holds one, or decline.
            let seeded: HashSet<_> = execution_seeds.iter().cloned().collect();
            let scan_files: Vec<_> = allowed_workspace_files
                .iter()
                .filter(|file| language_for_file(file) == Language::Rust && !seeded.contains(file))
                .cloned()
                .collect();
            let outside_leaf_files = match leaf_files_in(
                policy,
                context,
                budget,
                &scan_files,
                execution_seeds.len(),
                total_rust_files,
                workspace_files,
                workspace,
                &memory_budget,
            ) {
                Ok(files) => files,
                Err(reason) => return Ok(BoundedReachabilityEvalOutcome::fallback(reason)),
            };
            execution_seeds.extend(outside_leaf_files);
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
                    // A site that used its own native resolution allowance is
                    // reported incomplete in the run; it is not evidence that
                    // the query budget ran out on unseen seeds (#16074).
                    let budget_limited = unit.diagnostics.iter().any(|d| {
                        d.code != CodeQueryDiagnosticCode::ResolutionBudgetExhausted
                            && matches!(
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
            #[cfg(test)]
            PHASE_TWO_TEST_HOOK.with(|hook| {
                if let Some(hook) = hook.borrow_mut().take() {
                    hook();
                }
            });
            if !workspace.bounded_reachability_stamp_is_current(stamp) {
                return Ok(BoundedReachabilityEvalOutcome::fallback(
                    "bounded-reachability-workspace-source-stamp-changed",
                ));
            }
            append_match_guard_load_notes(policy, &mut evaluated);
            let run = assemble_match_run(
                policy,
                evaluated,
                context.cvss_overlays,
                context.organizational_risk,
                budget,
                context.acceptance_hint,
            )?;
            let activation_read = self.semantic_model_input.clone().unwrap_or_else(|| {
                brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::capture(
                    context.analyzer,
                )
            });
            let activation_snapshot = activation_read.snapshot();
            apply_approximate_family_backstop(
                run,
                activation_snapshot.map(std::sync::Arc::as_ref),
                budget,
                context.acceptance_hint,
            )
            .map(BoundedReachabilityEvalOutcome::from)
        })
    }
}

fn seed_cap_exceeded(seeds: usize, total_rust_files: usize) -> bool {
    seeds > 128 || (total_rust_files >= 200 && seeds * 10 > total_rust_files)
}

/// Files scanned per leaf-prefix query. The scan stops as soon as the grown
/// seed set exceeds the cap, so a corpus that declines pays for a few chunks,
/// not for every Rust file.
const LEAF_SCAN_CHUNK_FILES: usize = 32;

/// The files among `scan_files` that hold a seed leaf of any union branch.
///
/// Each branch's leaf prefix is the branch without its trailing `callees`
/// step, which `classify_bounded_forward_reachability` requires to be a
/// file-local Rust declaration selector. The files are scanned in path order,
/// in chunks. The scan must be complete: a truncated or incomplete chunk could
/// hide a leaf, so it declines. It also declines as soon as `seeds_so_far`
/// plus the leaf files found exceeds the seed cap, without scanning the rest.
#[allow(clippy::too_many_arguments)]
fn leaf_files_in(
    policy: &LoadedPolicy,
    context: &PolicyEvaluationContext<'_>,
    budget: &mut PolicyBudget,
    scan_files: &[ProjectFile],
    seeds_so_far: usize,
    total_rust_files: usize,
    workspace_files: &[ProjectFile],
    workspace: &WorkspaceAnalyzer,
    memory_budget: &Arc<brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget>,
) -> Result<BTreeSet<ProjectFile>, String> {
    let query = match_policy_query(policy).expect("bounded reachability has a match selector");
    let CodeQueryPlanSource::Set { branches, .. } = &query.plan.source else {
        unreachable!("bounded reachability classifies a union selector");
    };
    let mut leaf_files = BTreeSet::new();
    if scan_files.is_empty() {
        return Ok(leaf_files);
    }
    let mut ordered: Vec<(String, &ProjectFile)> = scan_files
        .iter()
        .map(|file| (rel_path_string(file), file))
        .collect();
    ordered.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    let started = std::time::Instant::now();
    let mut scanned_files = 0;
    let note = |outcome: &str,
                detail: &dyn std::fmt::Debug,
                scanned_files: usize,
                leaf_files: &BTreeSet<ProjectFile>| {
        brokk_bifrost_core::profiling::note_with(|| {
            format!(
                "policy.bounded_reachability.leaf_scan outcome={outcome} total_files={} scanned_files={scanned_files} branches={} leaf_files={} elapsed_ms={} detail={detail:?}",
                scan_files.len(),
                branches.len(),
                leaf_files.len(),
                started.elapsed().as_millis()
            )
        });
    };
    for chunk in ordered.chunks(LEAF_SCAN_CHUNK_FILES) {
        let chunk_files: Vec<ProjectFile> = chunk.iter().map(|(_, file)| (*file).clone()).collect();
        let by_path: std::collections::HashMap<&str, &ProjectFile> = chunk
            .iter()
            .map(|(path, file)| (path.as_str(), *file))
            .collect();
        for branch in branches {
            let mut prefix = branch.clone();
            if matches!(prefix.steps.last(), Some(QueryStep::Callees(_))) {
                prefix.steps.pop();
            }
            let prefix_query = CodeQuery {
                plan: prefix,
                ..query.clone()
            };
            let (_, unit) = execute_match_query_unit_in_scope(
                false,
                policy_flow_resources(policy, context.flow_resources(), budget),
                context.analyzer,
                Some(workspace),
                &prefix_query,
                budget,
                context.cancellation,
                CodeQueryExecutionScope::for_seed_files(&chunk_files, workspace_files)
                    .with_execution_memory_budget(Arc::clone(memory_budget)),
            )
            .map_err(|refusal| {
                note(
                    "refused",
                    &(refusal.reason, refusal.message),
                    scanned_files,
                    &leaf_files,
                );
                "bounded-reachability-leaf-scan-refused".to_owned()
            })?;
            if unit.truncated || !matches!(unit.completion, CodeQueryCompletion::Complete) {
                let reason = if matches!(unit.completion, CodeQueryCompletion::Cancelled) {
                    "bounded-reachability-leaf-scan-cancelled"
                } else if unit.truncated {
                    "bounded-reachability-leaf-scan-truncated"
                } else {
                    "bounded-reachability-leaf-scan-incomplete"
                };
                note(
                    reason,
                    &(unit.truncated, &unit.completion),
                    scanned_files,
                    &leaf_files,
                );
                return Err(reason.to_owned());
            }
            for row in &unit.rows {
                let file = by_path.get(row.evidence.rel_path.as_ref()).ok_or_else(|| {
                    note(
                        "unknown-file",
                        &row.evidence.rel_path,
                        scanned_files,
                        &leaf_files,
                    );
                    "bounded-reachability-leaf-scan-unknown-file".to_owned()
                })?;
                leaf_files.insert((*file).clone());
            }
        }
        scanned_files += chunk.len();
        if seed_cap_exceeded(seeds_so_far + leaf_files.len(), total_rust_files) {
            note("seed-cap", &(), scanned_files, &leaf_files);
            return Err("bounded-reachability-outside-leaf-seed-cap".to_owned());
        }
    }
    note("complete", &(), scanned_files, &leaf_files);
    Ok(leaf_files)
}

fn reverse_caller_files(
    workspace: &WorkspaceAnalyzer,
    candidates: Vec<CodeUnit>,
    plan: BoundedForwardReachabilityPlan,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
) -> Result<BTreeSet<ProjectFile>, String> {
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
            return Err("bounded-reachability-rust-source-admission-incomplete".to_owned());
        }
    }
    if !found_rust_fact_index {
        return Err("bounded-reachability-missing-rust-fact-index".to_owned());
    }
    let provider = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == Language::Rust)
        .ok_or_else(|| "bounded-reachability-missing-rust-structural-provider".to_owned())?;
    let uncancelled = brokk_bifrost_analysis::CancellationToken::default();
    let cancellation = cancellation.unwrap_or(&uncancelled);
    let scope = AnalyzerQueryScope::with_cancellation(analyzer, cancellation);
    // The recovered inventory comes from the store's canonical structural
    // publications (#15246), never from the whole-snapshot posting index.
    let recovered_files =
        match recorded_structural_recovered_inventory(analyzer, provider, None, brokk_bifrost_analysis::analyzer::structural::provider::StructuralRecoveredInventoryLimits { max_source_bytes: limits.max_scanned_source_bytes, max_fact_nodes: limits.max_fact_nodes }, cancellation) {
            StructuralRecoveredInventoryOutcome::Complete(inventory) => inventory,
            StructuralRecoveredInventoryOutcome::MissingPublications(paths) => {
                return Err(format!(
                    "bounded-reachability-rust-recovered-inventory-missing-publication:{}",
                    rel_path_string(&paths[0])
                ));
            }
            StructuralRecoveredInventoryOutcome::Overlays => {
                return Err("bounded-reachability-rust-recovered-inventory-overlay".to_owned());
            }
            StructuralRecoveredInventoryOutcome::Stale => {
                return Err(
                    "bounded-reachability-rust-recovered-inventory-stale-identity".to_owned(),
                );
            }
            StructuralRecoveredInventoryOutcome::BudgetExceeded => { return Err("bounded-reachability-rust-recovered-inventory-budget".to_owned()); }
            StructuralRecoveredInventoryOutcome::Cancelled => {
                return Err("bounded-reachability-rust-recovered-inventory-cancelled".to_owned());
            }
            StructuralRecoveredInventoryOutcome::Unavailable(reason) => {
                return Err(format!(
                    "bounded-reachability-rust-recovered-inventory-unavailable:{reason}"
                ));
            }
        };
    if !recovered_files.paths.is_empty() {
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
            .reverse_dependency_cone(&candidate_files, &recovered_files.paths)
            .ok_or("bounded-reachability-missing-rust-analyzer")?
            .is_ok_and(|affected| !affected)
        {
            return Err("bounded-reachability-rust-recovered-syntax-in-cone".to_owned());
        }
    }

    let mut grants = CallRelationLimits {
        receiver_budget: limits.receiver_budget,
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
                return Err("bounded-reachability-incomplete-caller-inventory".to_owned());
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
                return Err("bounded-reachability-uncovered-dispatch-caller".to_owned());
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
