use super::*;
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
use brokk_bifrost_rql_api::structural::results::GapAttribution;

fn subtree_has_bounded_call_step(plan: &PhysicalQueryPlan, root: PhysicalQueryNodeId) -> bool {
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if matches!(
            plan.logical_node(node).operator(),
            LogicalQueryOperator::Step {
                step: QueryStep::Callers(_) | QueryStep::Callees(_),
                ..
            }
        ) {
            return true;
        }
        pending.extend(plan.node(node).dependencies());
    }
    false
}

/// The declared source languages of this physical subtree. An unconstrained
/// seed or a domain whose source languages are unknown cannot prove exclusion.
fn branch_code_languages(
    plan: &PhysicalQueryPlan,
    root: PhysicalQueryNodeId,
) -> Option<BTreeSet<(Language, bool)>> {
    let mut selected = BTreeSet::new();
    let mut seen = HashSet::default();
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if !seen.insert(node) {
            continue;
        }
        // Whether the seed is structural decides how it selects files: by
        // owner (adopted include fragments included) or by extension.
        let (languages, structural) = match plan.logical_node(node).operator() {
            LogicalQueryOperator::Seed(seed) => (&seed.languages, true),
            LogicalQueryOperator::OccurrenceSeed(seed) => (&seed.languages, false),
            LogicalQueryOperator::ScopeSeed(seed) => (&seed.languages, false),
            LogicalQueryOperator::BindingSeed(seed) => (&seed.languages, false),
            LogicalQueryOperator::GenerationSiteSeed(seed) => (&seed.languages, false),
            LogicalQueryOperator::ExportSeed(seed) => (&seed.languages, false),
            LogicalQueryOperator::PathSeed(seed) => (&seed.languages, false),
            LogicalQueryOperator::Step { .. }
            | LogicalQueryOperator::CallReachability { .. }
            | LogicalQueryOperator::Limit { .. }
            | LogicalQueryOperator::Set { .. } => {
                pending.extend(plan.node(node).dependencies());
                continue;
            }
            LogicalQueryOperator::ConfigurationFactsSeed(_)
            | LogicalQueryOperator::DependencyEvidenceSeed(_)
            | LogicalQueryOperator::Correlate { .. }
            | LogicalQueryOperator::RequireBoth { .. }
            | LogicalQueryOperator::Join { .. } => return None,
        };
        if languages.is_empty() {
            return None;
        }
        selected.extend(languages.iter().map(|language| (*language, structural)));
    }
    Some(selected)
}

/// Only a proof that every seed is scoped to absent languages can remove a
/// branch's pipeline share. Unknown domains and unscoped seeds keep a share.
fn branch_has_applicable_language(
    plan: &PhysicalQueryPlan,
    root: PhysicalQueryNodeId,
    scanned_languages: &super::ScannedLanguages,
) -> bool {
    branch_code_languages(plan, root).is_none_or(|languages| {
        languages
            .iter()
            .any(|(language, structural)| scanned_languages.contains(*language, *structural))
    })
}

struct UnaryPlanContinuation {
    node_id: PhysicalQueryNodeId,
    terminal_cap: Option<usize>,
    invocation_started: Option<Instant>,
    dependency_started: Option<Instant>,
}

struct PlanDependencyExecution {
    execution: PlanExecution,
    elapsed_ns: u64,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn execute_plan(
    plan: &PhysicalQueryPlan,
    token: QueryToken<'_>,
    node_id: PhysicalQueryNodeId,
    state: &mut QueryExecutionState<'_>,
    limits: CodeQueryExecutionLimits,
    terminal_cap: Option<usize>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    profile_branch: &mut Option<Vec<usize>>,
) -> PlanExecution {
    let mut continuations = Vec::new();
    let mut current_node_id = node_id;
    let caps = plan.terminal_caps(node_id, terminal_cap);
    let mut current_terminal_cap = caps[node_id.index()];
    let chain_diagnostic_start = diagnostics.len();
    let mut prepared_input = None;

    loop {
        let node = plan.node(current_node_id);
        let profiling = state.profile.is_some();
        if let LogicalQueryOperator::CallReachability { sources, .. } =
            plan.logical_node(current_node_id).operator()
            && let Some(source) = state
                .scope
                .reachability_operands
                .as_ref()
                .and_then(|operands| {
                    operands
                        .sources()
                        .get(&units::reachability_operands::operand_key(sources))
                })
        {
            // Keep operand diagnostics relative to this physical plan. The
            // enclosing leaf adds its authored path once, alongside traces.
            diagnostics.extend(source.result.diagnostics.clone());
            let result_incomplete = source.result.completion != CodeQueryCompletion::Complete;
            let mut input = PlanExecution::new(
                Vec::new(),
                source.plan_execution().is_truncated(),
                MemoryReservation::empty(),
            );
            if state.collect_consumed_coverage {
                // A previously prepared product may have discarded producer
                // rows before this join's coverage capture began.
                input.consumed_coverage.mark_unknown();
            }
            input.gap_receipt = input.gap_receipt.union(source.result.gap_receipt.clone());
            input.gap_evidence =
                GapEvidence::from_replayed(&source.result.gap_receipt, &source.result.diagnostics);
            input
                .gap_sites
                .direct
                .merge(source.result.gap_sites.clone());
            if Arc::ptr_eq(&source.budget, &state.memory_budget) {
                if !input.clone_rows(
                    &source.plan_execution().rows,
                    &state.memory_budget,
                    &mut state.seed_cache,
                    diagnostics,
                    "reachability_replay",
                ) {
                    state.mark_execution_dependent();
                }
            } else {
                match retry_after_seed_eviction(&mut state.seed_cache, || {
                    units::bind_pipeline_rows_to_budget(
                        std::slice::from_ref(&source.plan_execution().rows),
                        &state.memory_budget,
                    )
                }) {
                    Ok((mut operands, reservation)) => {
                        input.rows = operands.pop().expect("one prepared source");
                        input.reservation = reservation;
                    }
                    Err(exceeded) => {
                        input.mark_truncated();
                        push_memory_budget_diagnostic(diagnostics, exceeded, "reachability_replay");
                        state.mark_execution_dependent();
                    }
                }
            }
            input.withholding.has_unmapped_withheld_rows = (input.is_truncated()
                || result_incomplete)
                && units::plan_contains_difference(sources);
            prepared_input = Some(input);
            continuations.push(UnaryPlanContinuation {
                node_id: current_node_id,
                terminal_cap: current_terminal_cap,
                invocation_started: profiling.then(Instant::now),
                dependency_started: profiling.then(Instant::now),
            });
            break;
        }
        match (
            node.operator(),
            plan.logical_node(current_node_id).operator(),
        ) {
            (PhysicalQueryOperator::PipelineStep, LogicalQueryOperator::Step { .. })
            | (
                PhysicalQueryOperator::CallReachability,
                LogicalQueryOperator::CallReachability { .. },
            ) => {
                continuations.push(UnaryPlanContinuation {
                    node_id: current_node_id,
                    terminal_cap: current_terminal_cap,
                    invocation_started: profiling.then(Instant::now),
                    dependency_started: profiling.then(Instant::now),
                });
                current_node_id = node.dependencies()[0];
                current_terminal_cap = caps[current_node_id.index()];
            }
            (PhysicalQueryOperator::Limit, LogicalQueryOperator::Limit { .. }) => {
                let dependency = node.dependencies()[0];
                continuations.push(UnaryPlanContinuation {
                    node_id: current_node_id,
                    terminal_cap: current_terminal_cap,
                    invocation_started: profiling.then(Instant::now),
                    dependency_started: profiling.then(Instant::now),
                });
                current_node_id = dependency;
                current_terminal_cap = caps[dependency.index()];
            }
            _ => break,
        }
    }

    let profiling = state.profile.is_some();
    let mut execution = if let Some(input) = prepared_input {
        input
    } else if let Some(operands) = state.scope.take_intersect_operands() {
        let LogicalQueryOperator::Set {
            op, authored_path, ..
        } = plan.logical_node(current_node_id).operator()
        else {
            panic!("prefix continuation requires a set cut");
        };
        assert_eq!(
            operands.len(),
            plan.node(current_node_id).dependencies().len()
        );
        let (mut execution, _) = combine_set_rows(*op, operands, profiling, state, diagnostics);
        apply_refused_difference(
            state,
            authored_path,
            &mut execution.rows,
            &mut execution.withholding,
        );
        execution.release_discarded_rows();
        state.budget.pipeline_rows = state
            .budget
            .pipeline_rows
            .saturating_add(execution.rows.len());
        state.step_outputs[current_node_id.index()] = execution.rows.len() as u64;
        if let Some(cap) = current_terminal_cap
            && execution.rows.len() > cap
        {
            execution.truncate_rows(cap);
            push_truncation_diagnostic(diagnostics, &state.budget, cap);
            execution.mark_truncated();
        }
        execution
    } else {
        execute_plan_node(
            plan,
            token,
            current_node_id,
            state,
            limits,
            current_terminal_cap,
            diagnostics,
            profile_branch,
            profiling.then(Instant::now),
            None,
        )
    };
    let local_except = execution.except_file_local
        && !execution.is_truncated()
        && !execution.is_cancelled()
        && matches!(
            plan.logical_node(current_node_id).operator(),
            LogicalQueryOperator::Set {
                op: SetOperator::Except,
                ..
            }
        );
    if !passes_input_rows_through(plan, current_node_id) && !local_except {
        let only_qualifying_sites = matches!(
            plan.logical_node(current_node_id).operator(),
            LogicalQueryOperator::Seed(_)
        ) && execution
            .gap_evidence
            .is_only_code(CodeQueryDiagnosticCode::QualifyingTypeUnresolved);
        if !only_qualifying_sites {
            execution.gap_receipt = execution.gap_receipt.forget_file_attribution();
            execution.gap_evidence = if matches!(
                plan.logical_node(current_node_id).operator(),
                LogicalQueryOperator::Step {
                    step: QueryStep::CandidatesOf(_)
                        | QueryStep::CandidateTarget
                        | QueryStep::Filter(_),
                    ..
                }
            ) {
                execution
                    .gap_evidence
                    .forget_file_attribution_preserving_open_candidates()
            } else {
                execution.gap_evidence.forget_file_attribution()
            };
        }
        if matches!(
            plan.logical_node(current_node_id).operator(),
            LogicalQueryOperator::Seed(_)
        ) {
            // A qualifying-type gap at one site only affects that site's own
            // match decision; preserve its path so an enclosing union can still
            // discharge the same site from another branch.
            for diagnostic in &mut diagnostics[chain_diagnostic_start..] {
                if diagnostic.code != CodeQueryDiagnosticCode::QualifyingTypeUnresolved {
                    diagnostic.withheld_rows_path = None;
                }
            }
        } else {
            forget_withheld_rows_paths(&mut diagnostics[chain_diagnostic_start..]);
        }
    }

    while let Some(continuation) = continuations.pop() {
        let elapsed_ns = continuation
            .dependency_started
            .map(elapsed_ns)
            .unwrap_or_default();
        let operator = plan.logical_node(continuation.node_id).operator();
        if matches!(operator, LogicalQueryOperator::CallReachability { .. })
            && let Some(obligations) = state.capability_obligations
        {
            obligations.prefix_child(0, &mut diagnostics[chain_diagnostic_start..]);
        }
        if !passes_input_rows_through(plan, continuation.node_id) {
            execution.gap_receipt = execution.gap_receipt.forget_file_attribution();
            execution.gap_evidence = if matches!(
                operator,
                LogicalQueryOperator::Step {
                    step: QueryStep::CandidatesOf(_)
                        | QueryStep::CandidateTarget
                        | QueryStep::Filter(_),
                    ..
                }
            ) {
                execution
                    .gap_evidence
                    .forget_file_attribution_preserving_open_candidates()
            } else {
                execution.gap_evidence.forget_file_attribution()
            };
            forget_withheld_rows_paths(&mut diagnostics[chain_diagnostic_start..]);
        }
        if matches!(
            operator,
            LogicalQueryOperator::Step {
                step: QueryStep::CandidatesOf(_),
                ..
            }
        ) && !matches!(execution.gap_receipt, GapReceipt::NoGap)
        {
            execution.gap_evidence.clear_open_candidate_sites();
        }
        execution = execute_plan_node(
            plan,
            token,
            continuation.node_id,
            state,
            limits,
            continuation.terminal_cap,
            diagnostics,
            profile_branch,
            continuation.invocation_started,
            Some(PlanDependencyExecution {
                execution,
                elapsed_ns,
            }),
        );
    }

    execution
}

#[allow(unused_imports)] // Preserve internal paths used by the backend and its tests.
pub(crate) use brokk_bifrost_rql_api::structural::search::{
    is_strictly_file_local_procedure_language,
    is_strictly_file_local_redundant_boolean_branch_language, seed_is_value_local,
    step_is_value_local, step_preserves_except_withheld_rows_path,
};

/// Upstream file attribution survives only if all rows the gap could affect,
/// including changes to their values, still lie in the named file.
fn passes_input_rows_through(plan: &PhysicalQueryPlan, node: PhysicalQueryNodeId) -> bool {
    if let LogicalQueryOperator::Step { step, .. } = plan.logical_node(node).operator() {
        let languages = std::cell::OnceCell::new();
        return step_preserves_except_withheld_rows_path(step)
            || (matches!(step, QueryStep::BranchRelations(_))
                && step_preserves_input_row_owner_file(
                    step,
                    languages
                        .get_or_init(|| branch_code_languages(plan, node))
                        .as_ref(),
                ))
            || step_is_value_local(step, || {
                languages
                    .get_or_init(|| branch_code_languages(plan, node))
                    .as_ref()
                    .map_or_else(Vec::new, |languages| {
                        languages.iter().map(|(language, _)| *language).collect()
                    })
            });
    }
    operator_preserves_except_withheld_rows_path(plan.logical_node(node).operator())
}

// This proves only the owner of rows expanded from an input seed, not that
// their values are file-local. Never use it for incremental partitioning.
fn step_preserves_input_row_owner_file(
    step: &QueryStep,
    languages: Option<&BTreeSet<(Language, bool)>>,
) -> bool {
    let QueryStep::BranchRelations(filter) = step else {
        return false;
    };
    if filter.relations.is_empty() {
        return false;
    }
    languages.is_some_and(|languages| {
        !languages.is_empty()
            && languages.iter().all(|(language, _)| {
                filter
                    .relations
                    .iter()
                    .all(|relation| branch_relations::supports_relation(*language, *relation))
            })
    })
}

pub(super) fn cross_domain_code_complete(
    code: &PlanExecution,
    diagnostics: &[CodeQueryDiagnostic],
) -> bool {
    matches!(code.gap_receipt, GapReceipt::NoGap)
        && !code.is_truncated()
        && code_query_completion(false, diagnostics) == CodeQueryCompletion::Complete
}

fn except_operand_gap_accounted(
    plan: &PhysicalQueryPlan,
    node: PhysicalQueryNodeId,
    operand: &PlanExecution,
    diagnostics: &[CodeQueryDiagnostic],
) -> bool {
    if branch_maps_open_candidates_to_target_declarations(plan, node)
        && operand
            .gap_evidence
            .certified_open_candidate_sites(diagnostics)
            .is_some()
    {
        return true;
    }
    match &operand.gap_receipt {
        GapReceipt::NoGap => true,
        GapReceipt::Gap(GapAttribution::Unknown) => false,
        GapReceipt::Gap(GapAttribution::UnknownWithCauses(causes)) => {
            causes.accounts_for_diagnostics(diagnostics)
        }
        GapReceipt::Gap(GapAttribution::Files(_) | GapAttribution::FilesWithCauses { .. }) => {
            GapEvidence::from_replayed(&operand.gap_receipt, diagnostics)
                .accounts_for_diagnostics(diagnostics)
        }
    }
}

pub(super) fn with_cross_domain_receipts(
    mut code: PlanExecution,
    mut configuration: PlanExecution,
    execute: impl FnOnce(PlanExecution, PlanExecution) -> PlanExecution,
) -> PlanExecution {
    let receipt = std::mem::replace(&mut code.gap_receipt, GapReceipt::NoGap).union(
        std::mem::replace(&mut configuration.gap_receipt, GapReceipt::NoGap),
    );
    let operands_complete = matches!(receipt, GapReceipt::NoGap);
    let evidence = std::mem::take(&mut code.gap_evidence)
        .union(std::mem::take(&mut configuration.gap_evidence));
    let mut coverage = std::mem::take(&mut code.consumed_coverage);
    coverage.merge(std::mem::take(&mut configuration.consumed_coverage));
    let mut gap_sites = std::mem::take(&mut code.gap_sites);
    gap_sites.merge(std::mem::take(&mut configuration.gap_sites));
    let mut result = execute(code, configuration);
    result.consumed_coverage.merge(coverage);
    result.gap_sites.merge(gap_sites);
    result.gap_receipt = result.gap_receipt.union(receipt);
    result.gap_evidence = result.gap_evidence.union(evidence);
    debug_assert!(!matches!(result.gap_receipt, GapReceipt::NoGap) || operands_complete);
    result
}

fn operator_preserves_except_withheld_rows_path(operator: &LogicalQueryOperator) -> bool {
    match operator {
        LogicalQueryOperator::Seed(seed) => seed_is_value_local(seed),
        LogicalQueryOperator::OccurrenceSeed(_)
        | LogicalQueryOperator::ScopeSeed(_)
        | LogicalQueryOperator::BindingSeed(_)
        | LogicalQueryOperator::GenerationSiteSeed(_)
        | LogicalQueryOperator::ExportSeed(_)
        | LogicalQueryOperator::PathSeed(_)
        | LogicalQueryOperator::ConfigurationFactsSeed(_)
        | LogicalQueryOperator::DependencyEvidenceSeed(_)
        | LogicalQueryOperator::Limit { .. } => true,
        LogicalQueryOperator::Step { step, .. } => step_preserves_except_withheld_rows_path(step),
        LogicalQueryOperator::Set { op, .. } => *op == SetOperator::Union,
        LogicalQueryOperator::CallReachability { .. }
        | LogicalQueryOperator::Correlate { .. }
        | LogicalQueryOperator::RequireBoth { .. }
        | LogicalQueryOperator::Join { .. } => false,
    }
}

/// Withdraw attribution of the withheld rows when a later operator no longer
/// passes them through. The origin of the upstream diagnostic still holds.
fn forget_withheld_rows_paths(diagnostics: &mut [CodeQueryDiagnostic]) {
    for diagnostic in diagnostics {
        diagnostic.withheld_rows_path = None;
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ExceptIncompleteExclusion {
    None,
    RetainCompleteBindings(HashSet<BindingKey>),
    RetainDeclarations(std::collections::HashSet<CodeUnit>),
    WithholdPaths(HashSet<String>),
    WithholdPathsOrRetainBindings {
        paths: HashSet<String>,
        retained_bindings: HashMap<String, HashSet<BindingKey>>,
    },
    GlobalClear,
}

/// Receipts certify one binding-use traversal. Each other operator in
/// the branch must preserve that proof or select only among those rows.
fn branch_uses_binding_receipts(plan: &PhysicalQueryPlan, mut node: PhysicalQueryNodeId) -> bool {
    let mut saw_binding_uses = false;
    loop {
        let dependencies = plan.node(node).dependencies();
        match plan.logical_node(node).operator() {
            LogicalQueryOperator::BindingSeed(_) => {
                return saw_binding_uses && dependencies.is_empty();
            }
            LogicalQueryOperator::Limit { .. }
            | LogicalQueryOperator::Step {
                step: QueryStep::Filter(_) | QueryStep::Project(_),
                ..
            } => {}
            LogicalQueryOperator::Step {
                step: QueryStep::BindingOf(_),
                ..
            } if !saw_binding_uses => {}
            LogicalQueryOperator::Step {
                step: QueryStep::BindingUses,
                ..
            } if !saw_binding_uses => saw_binding_uses = true,
            _ => return false,
        }
        let [dependency] = dependencies else {
            return false;
        };
        node = *dependency;
    }
}

struct BindingSeedFilterChain<'a> {
    seed: &'a crate::query::BindingSeed,
    filters: Vec<&'a [crate::query::QueryRowPredicate]>,
}

fn branch_binding_seed_filter_chain(
    plan: &PhysicalQueryPlan,
    mut node: PhysicalQueryNodeId,
) -> Option<BindingSeedFilterChain<'_>> {
    let mut filters = Vec::new();
    loop {
        match (
            plan.logical_node(node).operator(),
            plan.node(node).dependencies(),
        ) {
            (LogicalQueryOperator::BindingSeed(seed), []) => {
                return Some(BindingSeedFilterChain { seed, filters });
            }
            (
                LogicalQueryOperator::Step {
                    step: QueryStep::Filter(predicates),
                    ..
                },
                [input],
            ) => {
                filters.push(predicates.as_slice());
                node = *input;
            }
            _ => return None,
        }
    }
}

struct BindingSeedExclusion<'a> {
    chain: BindingSeedFilterChain<'a>,
    identity_gap_paths: HashMap<&'a str, bool>,
}

impl<'a> BindingSeedExclusion<'a> {
    fn from_branch(
        plan: &'a PhysicalQueryPlan,
        node: PhysicalQueryNodeId,
        gaps: impl Iterator<Item = &'a CodeQueryDiagnostic>,
    ) -> Option<Self> {
        let chain = branch_binding_seed_filter_chain(plan, node)?;
        let mut identity_gap_paths = HashMap::default();
        for gap in gaps {
            let path = gap.withheld_rows_path.as_deref()?;
            WorkspaceRelativePath::new(path).ok()?;
            *identity_gap_paths.entry(path).or_insert(true) &=
                gap.code == CodeQueryDiagnosticCode::EnvironmentDerivationIncomplete;
        }
        Some(Self {
            chain,
            identity_gap_paths,
        })
    }

    fn certifies(
        &self,
        row: &PipelineRow,
        binding: &BindingValue,
        receipts: &environment::BindingReceipts,
        analyzer: &dyn IAnalyzer,
    ) -> Option<bool> {
        let path = except_row_path(row)?;
        // This strict chain is independently file-local even when
        // a sibling BindingUses branch requires workspace authority.
        Some(
            self.identity_gap_paths
                .get(path.as_str())
                .is_none_or(|&identity_only| {
                    identity_only
                        && receipts.has_seed_gap_for(binding)
                        && self.chain.excludes(analyzer, binding)
                }),
        )
    }
}

impl BindingSeedFilterChain<'_> {
    fn excludes(&self, analyzer: &dyn IAnalyzer, binding: &BindingValue) -> bool {
        use pipeline::BindingPredicateDecision::DefinitelyFalse;

        binding.canonical_row().logical_anchor.is_some()
            && (pipeline::binding_seed_invariant_decision(binding, &self.seed.filter)
                == DefinitelyFalse
                || self.filters.iter().any(|predicates| {
                    pipeline::binding_filter_invariant_decision(analyzer, binding, predicates)
                        == DefinitelyFalse
                }))
    }
}

fn branch_maps_open_candidates_to_target_declarations(
    plan: &PhysicalQueryPlan,
    node: PhysicalQueryNodeId,
) -> bool {
    use crate::query::{
        CandidateOutcomeLabel, QueryRowLiteral, QueryRowPredicateOp, QueryRowPredicateOperand,
    };
    let mut pending = vec![(node, false, false, false)];
    let mut visited = HashSet::default();
    while let Some((node, saw_target, selected, below)) = pending.pop() {
        if !visited.insert((node, saw_target, selected, below)) {
            continue;
        }
        let deps = plan.node(node).dependencies();
        if below {
            if matches!(
                plan.logical_node(node).operator(),
                LogicalQueryOperator::Step {
                    step: QueryStep::CandidatesOf(_),
                    ..
                }
            ) {
                return false;
            }
            pending.extend(deps.iter().map(|&dep| (dep, false, false, true)));
            continue;
        }
        match plan.logical_node(node).operator() {
            LogicalQueryOperator::Set {
                op: SetOperator::Union,
                ..
            } if !deps.is_empty() => {
                pending.extend(deps.iter().map(|&dep| (dep, saw_target, selected, false)))
            }
            LogicalQueryOperator::Step {
                step: QueryStep::Filter(predicates),
                ..
            } if deps.len() == 1 => {
                let selected = selected || (saw_target && predicates.iter().any(|p| p.field == "outcome" && p.op == QueryRowPredicateOp::Eq && matches!(&p.operand, QueryRowPredicateOperand::Literal(QueryRowLiteral::String(s) | QueryRowLiteral::ConstrainedEnum(s)) if s == "selected")));
                pending.push((deps[0], saw_target, selected, false));
            }
            LogicalQueryOperator::Step {
                step: QueryStep::CandidateTarget,
                ..
            } if !saw_target && deps.len() == 1 => pending.push((deps[0], true, false, false)),
            LogicalQueryOperator::Step {
                step: QueryStep::CandidatesOf(filter),
                ..
            } if saw_target
                && (selected
                    || filter.outcomes.as_slice() == [CandidateOutcomeLabel::Selected]) =>
            {
                pending.extend(deps.iter().map(|&dep| (dep, false, false, true)));
            }
            _ => return false,
        }
    }
    true
}

#[cfg(test)]
thread_local! { static TEST_EXCEPT_OPTIONAL_PRESSURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

#[expect(
    clippy::too_many_arguments,
    reason = "combines independent branch proof inputs"
)]
fn except_incomplete_exclusion(
    plan: &PhysicalQueryPlan,
    node_id: PhysicalQueryNodeId,
    right_deps: &[PhysicalQueryNodeId],
    right_diagnostics: &[Vec<CodeQueryDiagnostic>],
    right_receipts: &[environment::BindingReceipts],
    right_branches: &[PlanExecution],
    cancellation: &CancellationToken,
    left_rows: &[PipelineRow],
    state: &mut QueryExecutionState<'_>,
    proof_reservation: &mut Option<MemoryReservation>,
) -> ExceptIncompleteExclusion {
    let analyzer = state.analyzer;
    use ExceptIncompleteExclusion::{
        GlobalClear, RetainCompleteBindings, WithholdPaths, WithholdPathsOrRetainBindings,
    };

    if right_diagnostics.iter().any(|branch| {
        matches!(
            code_query_completion(false, branch),
            CodeQueryCompletion::ProvenSubset { .. } | CodeQueryCompletion::Cancelled
        ) || branch
            .iter()
            .any(|gap| gap.impact == CodeQueryDiagnosticImpact::DeclaredNonExhaustive)
    }) {
        return GlobalClear;
    }
    let incomplete = right_diagnostics
        .iter()
        .enumerate()
        .flat_map(|(index, branch)| {
            branch
                .iter()
                .filter(|gap| gap.impact == CodeQueryDiagnosticImpact::Incomplete)
                .map(move |gap| (index, gap))
        });
    if incomplete.clone().next().is_none() {
        return ExceptIncompleteExclusion::None;
    }

    let mut incomplete_branches = Vec::new();
    let mut use_receipt_eligible = vec![false; right_diagnostics.len()];
    let mut seed_chains: Vec<_> = (0..right_diagnostics.len()).map(|_| None).collect();
    for (index, branch) in right_diagnostics.iter().enumerate() {
        let mut gaps = branch
            .iter()
            .filter(|gap| gap.impact == CodeQueryDiagnosticImpact::Incomplete)
            .peekable();
        if gaps.peek().is_some() {
            incomplete_branches.push(index);
            seed_chains[index] =
                BindingSeedExclusion::from_branch(plan, right_deps[index], gaps.clone());
            use_receipt_eligible[index] = branch_uses_binding_receipts(plan, right_deps[index])
                && gaps.all(|gap| {
                    matches!(
                        gap.code,
                        CodeQueryDiagnosticCode::OccurrenceResolutionIncomplete
                            | CodeQueryDiagnosticCode::OccurrenceRoleUnsupported
                            | CodeQueryDiagnosticCode::EnvironmentAxisUnsupported
                            | CodeQueryDiagnosticCode::EnvironmentDerivationIncomplete
                            | CodeQueryDiagnosticCode::EnvironmentBoundedWorkLimit
                    )
                });
        }
    }
    if plan.logical_node(node_id).output_kind() == crate::query::QueryValueKind::Declaration
        && incomplete_branches.iter().all(|&index| {
            right_branches[index]
                .gap_evidence
                .certified_open_candidate_sites(&right_diagnostics[index])
                .is_some()
                && branch_maps_open_candidates_to_target_declarations(plan, right_deps[index])
        })
    {
        let mut required = 128usize * 1024;
        for &index in &incomplete_branches {
            for (path, _, _, spelling) in right_branches[index]
                .gap_evidence
                .certified_open_candidate_sites(&right_diagnostics[index])
                .expect("checked")
            {
                required = required
                    .saturating_add(512)
                    .saturating_add(path.as_str().len())
                    .saturating_add(spelling.len());
            }
        }
        #[cfg(test)]
        let _test_pressure = TEST_EXCEPT_OPTIONAL_PRESSURE.with(|enabled| {
            enabled.get().then(|| {
                let available = state.memory_budget.available_optional_bytes();
                state
                    .memory_budget
                    .try_reserve_optional(available.saturating_sub(1024))
                    .expect("test pressure reservation")
            })
        });
        let mut has_python_field = false;
        for row in left_rows {
            let PipelineValue::Declaration(decl) = &row.value else {
                return GlobalClear;
            };
            if decl.unit.source().declaration_language() == Language::Python && decl.unit.is_field()
            {
                has_python_field = true;
                required = required.saturating_add(
                    3usize.saturating_mul(
                        512usize
                            .saturating_add(decl.unit.fq_name_str().len())
                            .saturating_add(decl.unit.source().rel_path().as_os_str().len()),
                    ),
                );
            }
        }
        if !has_python_field {
            return GlobalClear;
        }
        let proof = (|| {
            let proof_cancel = cancellation.child_stopping_at_soft_deadline();
            if proof_cancel.is_cancelled() {
                return None;
            }
            let reservation = state.memory_budget.try_reserve_optional(required).ok()?;
            let mut sites = BTreeSet::new();
            let mut path_bytes = 0usize;
            for &index in &incomplete_branches {
                for (path, start, end, spelling) in right_branches[index]
                    .gap_evidence
                    .certified_open_candidate_sites(&right_diagnostics[index])
                    .expect("checked")
                {
                    let site = (path, *start, *end, spelling);
                    if !sites.contains(&site) {
                        if sites.len()
                            >= brokk_bifrost_rql_api::structural::results::MAX_OPEN_CANDIDATE_SITES
                        {
                            return Some((None, reservation));
                        }
                        path_bytes = path_bytes.saturating_add(path.as_str().len());
                        if path_bytes > 64 * 1024 {
                            return Some((None, reservation));
                        }
                        sites.insert(site);
                    }
                }
            }
            let mut targets = HashSet::default();
            for row in left_rows {
                if let PipelineValue::Declaration(decl) = &row.value
                    && decl.unit.source().declaration_language() == Language::Python
                    && decl.unit.is_field()
                {
                    targets.insert(decl.unit.clone());
                }
            }
            let sites = sites
                .into_iter()
                .map(|(path, start, end, spelling)| {
                    (
                        std::path::PathBuf::from(path.as_str()),
                        start,
                        end,
                        spelling.clone(),
                    )
                })
                .collect::<Vec<_>>();
            let excluded = analyzer.exclude_open_candidate_sites(
                &targets.into_iter().collect::<Vec<_>>(),
                &sites,
                &proof_cancel,
            )?;
            Some((Some(excluded), reservation))
        })();
        let Some((excluded, mut reservation)) = proof else {
            // dual-write: state
            state.mark_execution_dependent();
            return GlobalClear;
        };
        let Some(excluded) = excluded else {
            return GlobalClear;
        };
        let retained = excluded.iter().fold(0usize, |bytes, unit| {
            bytes
                .saturating_add(512)
                .saturating_add(unit.fq_name_str().len())
                .saturating_add(unit.source().rel_path().as_os_str().len())
        });
        reservation.release(required.saturating_sub(retained));
        *proof_reservation = Some(reservation);
        return ExceptIncompleteExclusion::RetainDeclarations(excluded);
    }
    let receipt_eligible =
        |index: usize| use_receipt_eligible[index] || seed_chains[index].is_some();
    let binding_receipt = |row: &PipelineRow, branches: &[usize]| {
        let PipelineValue::Binding(binding) = &row.value else {
            return None;
        };
        let key = binding.set_difference_key();
        let mut complete = true;
        for &index in branches {
            let receipts = &right_receipts[index];
            complete &= if let Some(seed) = &seed_chains[index] {
                seed.certifies(row, binding, receipts, analyzer)?
            } else {
                *receipts.uses.get(&key)?
            };
        }
        Some((key, complete))
    };
    // Attributed gaps have already crossed only file-local operators. A
    // file-bearing set key limits every affected row's presence and value
    // to the same file as the gap.
    let can_attribute_paths = except_key_names_its_file(plan.logical_node(node_id).output_kind())
        && file_local_exclusion_operands(plan, node_id);
    if can_attribute_paths {
        let mut incomplete_branches_for_path: HashMap<String, Vec<usize>> = HashMap::default();
        let all_paths_attributed = incomplete.clone().all(|(index, gap)| {
            let Some(path) = gap
                .withheld_rows_path
                .as_deref()
                .and_then(|path| WorkspaceRelativePath::new(path).ok())
            else {
                return false;
            };
            let branches = incomplete_branches_for_path
                .entry(path.as_str().to_owned())
                .or_default();
            if branches.last() != Some(&index) {
                branches.push(index);
            }
            true
        });
        if all_paths_attributed {
            // Every left row needs a receipt from each incomplete branch
            // that can affect its file.
            let mut retained_bindings: HashMap<_, HashSet<_>> = incomplete_branches_for_path
                .iter()
                .filter(|(_, branches)| branches.iter().all(|&index| receipt_eligible(index)))
                .map(|(path, _)| (path.clone(), HashSet::default()))
                .collect();
            let paths = incomplete_branches_for_path.keys().cloned().collect();
            for row in left_rows {
                let Some(path) = except_row_path(row) else {
                    return GlobalClear;
                };
                if let Some(retained) = retained_bindings.get_mut(path.as_str()) {
                    match binding_receipt(row, &incomplete_branches_for_path[path.as_str()]) {
                        Some((key, true)) => {
                            retained.insert(key);
                        }
                        Some((_, false)) => {}
                        None => {
                            retained_bindings.remove(path.as_str());
                        }
                    }
                }
            }
            return if retained_bindings.is_empty() {
                WithholdPaths(paths)
            } else {
                WithholdPathsOrRetainBindings {
                    paths,
                    retained_bindings,
                }
            };
        }
    }

    if incomplete_branches
        .iter()
        .all(|&index| receipt_eligible(index))
    {
        let mut retained_bindings = HashSet::default();
        for row in left_rows {
            match binding_receipt(row, &incomplete_branches) {
                Some((key, true)) => {
                    retained_bindings.insert(key);
                }
                Some((_, false)) => {}
                None => return GlobalClear,
            }
        }
        RetainCompleteBindings(retained_bindings)
    } else {
        GlobalClear
    }
}

/// All exclusion operands must be value-local. The plan validates matching
/// row domains across operands, but a union can carry multiple kinds.
fn file_local_exclusion_operands(plan: &PhysicalQueryPlan, except: PhysicalQueryNodeId) -> bool {
    let mut pending: Vec<_> = plan
        .node(except)
        .dependencies()
        .iter()
        .skip(1)
        .map(|&operand| (operand, true))
        .collect();
    while let Some((node, check_kind)) = pending.pop() {
        let logical = plan.logical_node(node);
        // Only the plan root is a limit. Inside an exclusion operand an
        // undecided row could take a limit slot from a row in another file.
        assert!(
            !matches!(logical.operator(), LogicalQueryOperator::Limit { .. }),
            "an except operand cannot contain the root limit"
        );
        if !operator_preserves_except_withheld_rows_path(logical.operator())
            || (check_kind && !except_key_names_its_file(logical.output_kind()))
        {
            return false;
        }
        if matches!(
            logical.operator(),
            LogicalQueryOperator::Step {
                step: QueryStep::BindingUses,
                ..
            }
        ) && branch_code_languages(plan, node).is_none_or(|languages| {
            languages
                .iter()
                .any(|(language, _)| *language == Language::Rust)
        }) {
            // Rust macro expansion can affect the evidence for a lexical use.
            return false;
        }
        // Only union, filter and project can propagate a mixed row domain.
        let check_child_kind = check_kind
            && matches!(
                logical.operator(),
                LogicalQueryOperator::Set {
                    op: SetOperator::Union,
                    ..
                } | LogicalQueryOperator::Step {
                    step: QueryStep::Filter(_) | QueryStep::Project(_),
                    ..
                }
            );
        pending.extend(
            plan.node(node)
                .dependencies()
                .iter()
                .map(|&child| (child, check_child_kind)),
        );
    }
    true
}

fn apply_refused_difference(
    state: &mut QueryExecutionState<'_>,
    authored_path: &[usize],
    rows: &mut Vec<PipelineRow>,
    removed: &mut DifferenceWithholding,
) -> usize {
    let Some(differences) = state.refused_differences.filter(|map| !map.is_empty()) else {
        return 0;
    };
    let prefix = &state.authored_plan_prefix;
    let withholding = if prefix.is_empty() {
        differences.get(authored_path)
    } else {
        differences.get(&[prefix.as_slice(), authored_path].concat())
    };
    let Some(withholding) = withholding else {
        return 0;
    };
    if withholding.global {
        state.refused_difference_global_clear = true;
        removed.has_unmapped_withheld_rows = true;
        removed.retain_rows(rows, |_| false)
    } else {
        let (discarded, cleared_globally) = withhold_except_paths_checked(
            rows,
            |_, path| withholding.paths.contains(path),
            removed,
        );
        if cleared_globally {
            state.refused_difference_global_clear = true;
        }
        discarded
    }
}

/// Merge both physical union implementations in authored arm order. Ordinary
/// dedup still merges the evidence of duplicates that can actually contribute.
fn merge_union_arms(
    branches: &mut [PlanExecution],
    varies_representative: bool,
    withholding: &mut DifferenceWithholding,
) -> usize {
    if branches.iter().all(|arm| arm.withholding.is_empty()) {
        return 0;
    }

    let mut emitted_keys = HashSet::default();
    let mut discarded = 0;
    for arm in branches {
        let before = arm.rows.len();
        if varies_representative && withholding.has_unmapped_withheld_rows {
            arm.rows.clear();
        } else {
            arm.rows.retain(|row| {
                let key = row.value.key();
                if varies_representative && withholding.withheld_union_keys.contains_key(&key) {
                    return false;
                }
                emitted_keys.insert(key);
                true
            });
            withholding.withheld_union_keys.extend(
                arm.withholding
                    .withheld_union_keys
                    .drain()
                    .filter(|(key, _)| !emitted_keys.contains(key)),
            );
            withholding.has_unmapped_withheld_rows |= arm.withholding.has_unmapped_withheld_rows;
        }
        discarded += before - arm.rows.len();
    }
    if !varies_representative {
        // Presence is monotonic. Only keys still absent can affect a
        // representative-sensitive union farther up the plan.
        withholding
            .withheld_union_keys
            .retain(|key, _| !emitted_keys.contains(key));
    }
    discarded
}

fn merge_set_executions(
    op: SetOperator,
    mut branches: Vec<PlanExecution>,
    varies_representative: bool,
    right_complete: bool,
    profiling: bool,
    state: &mut QueryExecutionState<'_>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> (PlanExecution, Option<super::pipeline::SetMergeMeasurement>) {
    let mut withholding = DifferenceWithholding::default();
    let discarded = if op == SetOperator::Union {
        merge_union_arms(&mut branches, varies_representative, &mut withholding)
    } else {
        let (left, right) = branches.split_first_mut().expect("set has a left operand");
        withholding = std::mem::take(&mut left.withholding);
        if op == SetOperator::Intersect {
            propagate_intersection_withholding(left, right, &mut withholding);
        } else if right_complete && !withholding.withheld_union_keys.is_empty() {
            let excluded = right
                .iter()
                .flat_map(|arm| arm.rows.iter().map(|row| row.value.set_difference_key()))
                .collect::<HashSet<_>>();
            withholding
                .withheld_union_keys
                .retain(|key, binding| !match binding {
                    Some(binding) => excluded.contains(&PipelineKey::Binding(binding.clone())),
                    None => excluded.contains(key),
                });
        }
        0
    };
    // Representative filtering happens before the metered set merge. Return
    // the pruned branches' row bytes before it reserves a merge index.
    if discarded != 0 {
        for branch in &mut branches {
            branch.release_discarded_rows();
        }
    }
    let (mut execution, mut measurement) =
        combine_set_rows(op, branches, profiling, state, diagnostics);
    if let Some(measurement) = &mut measurement {
        measurement.rows_discarded += discarded;
    }
    // A refused exclusion index leaves the difference undecided. A later arm
    // cannot safely supply a different representative for those lost rows.
    if op == SetOperator::Except && execution.is_truncated() {
        withholding.has_unmapped_withheld_rows = true;
    }
    execution.withholding = withholding;
    (execution, measurement)
}

fn propagate_intersection_withholding(
    left: &PlanExecution,
    right: &[PlanExecution],
    withholding: &mut DifferenceWithholding,
) {
    withholding.has_unmapped_withheld_rows |= right
        .iter()
        .any(|arm| arm.withholding.has_unmapped_withheld_rows);
    if right
        .iter()
        .all(|arm| arm.withholding.withheld_union_keys.is_empty())
    {
        return;
    }

    // A missing right candidate can withhold a proven left representative.
    // Only keys still possible in every right operand can cause that loss.
    let right_keys = right
        .iter()
        .map(|arm| {
            arm.rows
                .iter()
                .map(|row| row.value.key())
                .collect::<HashSet<_>>()
        })
        .collect::<Vec<_>>();
    for row in &left.rows {
        let key = row.value.key();
        if right
            .iter()
            .any(|arm| arm.withholding.withheld_union_keys.contains_key(&key))
            && right.iter().zip(&right_keys).all(|(arm, keys)| {
                keys.contains(&key)
                    || arm.withholding.withheld_union_keys.contains_key(&key)
                    || arm.is_truncated()
            })
        {
            withholding.record(&row.value);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_plan_node(
    plan: &PhysicalQueryPlan,
    token: QueryToken<'_>,
    node_id: PhysicalQueryNodeId,
    state: &mut QueryExecutionState<'_>,
    limits: CodeQueryExecutionLimits,
    terminal_cap: Option<usize>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    profile_branch: &mut Option<Vec<usize>>,
    invocation_started: Option<Instant>,
    dependency_execution: Option<PlanDependencyExecution>,
) -> PlanExecution {
    let gap_capture = GapCapture::enter(true);
    state.scope.sink_sites = state
        .sink_demand
        .as_ref()
        .and_then(|demand| demand.for_node(node_id));
    let profiling = state.profile.is_some();
    let physical_node = plan.node(node_id);
    let physical_operator = physical_node.operator();
    let logical_operator = plan.logical_node(node_id).operator();
    assert_eq!(
        matches!(
            physical_operator,
            PhysicalQueryOperator::PipelineStep
                | PhysicalQueryOperator::Limit
                | PhysicalQueryOperator::CallReachability
        ),
        dependency_execution.is_some(),
        "unary query operators receive exactly one completed dependency"
    );
    let mut input_rows = 0;
    let mut rows_visited = 0;
    let mut relation_expansions = 0;
    let mut rows_discarded = None;
    let mut temporary_capacity_bytes_lower_bound = 0;
    let mut disposition = QueryOperatorDisposition::Completed;
    let mut self_truncated = false;
    let mut dependency_execution_ns = 0u64;
    let mut dependency_wait_ns = 0u64;
    let mut merge_ns = 0u64;
    let mut scheduling_overhead_ns = 0u64;
    let mut terminations = profiling.then(Vec::new);
    let mut work_started = profiling.then(|| state_execution_work_snapshot(state));
    let mut cache_started = state.cache_profile;
    let mut own_diagnostic_start = diagnostics.len();

    // Completed sibling operands pin their handle-bearing rows only while this
    // operator runs; the entry count is restored when it finishes.
    let pinned_at_entry = state.pinned_row_artifacts;
    let mut execution = match (physical_operator, logical_operator) {
        (PhysicalQueryOperator::OccurrenceScan, LogicalQueryOperator::OccurrenceSeed(seed)) => {
            if state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                disposition = QueryOperatorDisposition::Skipped;
                push_operator_termination(
                    &mut terminations,
                    QueryOperatorTermination::CancellationBeforeWork,
                );
                PlanExecution::cancelled()
            } else {
                let execution =
                    execute_occurrence_seed(seed, terminal_cap, state, limits, diagnostics);
                if terminal_cap.is_some_and(|cap| execution.rows.len() >= cap) {
                    push_operator_termination(
                        &mut terminations,
                        QueryOperatorTermination::TerminalCap,
                    );
                }
                self_truncated = execution.is_truncated();
                if execution.is_cancelled() {
                    disposition = QueryOperatorDisposition::Cancelled;
                }
                execution
            }
        }
        (PhysicalQueryOperator::ScopeScan, LogicalQueryOperator::ScopeSeed(seed)) => {
            if state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                disposition = QueryOperatorDisposition::Skipped;
                push_operator_termination(
                    &mut terminations,
                    QueryOperatorTermination::CancellationBeforeWork,
                );
                PlanExecution::cancelled()
            } else {
                let execution = execute_environment_seed(
                    EnvironmentSeedKind::Scopes(&seed.filter),
                    &seed.where_globs,
                    &seed.languages,
                    terminal_cap,
                    state,
                    limits,
                    diagnostics,
                );
                if terminal_cap.is_some_and(|cap| execution.rows.len() >= cap) {
                    push_operator_termination(
                        &mut terminations,
                        QueryOperatorTermination::TerminalCap,
                    );
                }
                self_truncated = execution.is_truncated();
                if execution.is_cancelled() {
                    disposition = QueryOperatorDisposition::Cancelled;
                }
                execution
            }
        }
        (PhysicalQueryOperator::BindingScan, LogicalQueryOperator::BindingSeed(seed)) => {
            if state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                disposition = QueryOperatorDisposition::Skipped;
                push_operator_termination(
                    &mut terminations,
                    QueryOperatorTermination::CancellationBeforeWork,
                );
                PlanExecution::cancelled()
            } else {
                let execution = execute_environment_seed(
                    EnvironmentSeedKind::Bindings(&seed.filter),
                    &seed.where_globs,
                    &seed.languages,
                    terminal_cap,
                    state,
                    limits,
                    diagnostics,
                );
                if terminal_cap.is_some_and(|cap| execution.rows.len() >= cap) {
                    push_operator_termination(
                        &mut terminations,
                        QueryOperatorTermination::TerminalCap,
                    );
                }
                self_truncated = execution.is_truncated();
                if execution.is_cancelled() {
                    disposition = QueryOperatorDisposition::Cancelled;
                }
                execution
            }
        }
        (
            PhysicalQueryOperator::GenerationSiteScan,
            LogicalQueryOperator::GenerationSiteSeed(seed),
        ) => {
            if state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                disposition = QueryOperatorDisposition::Skipped;
                push_operator_termination(
                    &mut terminations,
                    QueryOperatorTermination::CancellationBeforeWork,
                );
                PlanExecution::cancelled()
            } else {
                let execution = execute_materialization_seed(
                    MaterializationSeedKind::GenerationSites(&seed.filter),
                    &seed.where_globs,
                    &seed.languages,
                    terminal_cap,
                    state,
                    limits,
                    diagnostics,
                );
                if terminal_cap.is_some_and(|cap| execution.rows.len() >= cap) {
                    push_operator_termination(
                        &mut terminations,
                        QueryOperatorTermination::TerminalCap,
                    );
                }
                self_truncated = execution.is_truncated();
                if execution.is_cancelled() {
                    disposition = QueryOperatorDisposition::Cancelled;
                }
                execution
            }
        }
        (PhysicalQueryOperator::ExportScan, LogicalQueryOperator::ExportSeed(seed)) => {
            if state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                disposition = QueryOperatorDisposition::Skipped;
                push_operator_termination(
                    &mut terminations,
                    QueryOperatorTermination::CancellationBeforeWork,
                );
                PlanExecution::cancelled()
            } else {
                let execution = execute_materialization_seed(
                    MaterializationSeedKind::Exports(&seed.filter),
                    &seed.where_globs,
                    &seed.languages,
                    terminal_cap,
                    state,
                    limits,
                    diagnostics,
                );
                if terminal_cap.is_some_and(|cap| execution.rows.len() >= cap) {
                    push_operator_termination(
                        &mut terminations,
                        QueryOperatorTermination::TerminalCap,
                    );
                }
                self_truncated = execution.is_truncated();
                if execution.is_cancelled() {
                    disposition = QueryOperatorDisposition::Cancelled;
                }
                execution
            }
        }
        (PhysicalQueryOperator::PathScan, LogicalQueryOperator::PathSeed(seed)) => {
            if state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                disposition = QueryOperatorDisposition::Skipped;
                push_operator_termination(
                    &mut terminations,
                    QueryOperatorTermination::CancellationBeforeWork,
                );
                PlanExecution::cancelled()
            } else {
                let execution = execute_path_seed(
                    &seed.filter,
                    &seed.where_globs,
                    &seed.languages,
                    terminal_cap,
                    state,
                    limits,
                    diagnostics,
                );
                if terminal_cap.is_some_and(|cap| execution.rows.len() >= cap) {
                    push_operator_termination(
                        &mut terminations,
                        QueryOperatorTermination::TerminalCap,
                    );
                }
                self_truncated = execution.is_truncated();
                if execution.is_cancelled() {
                    disposition = QueryOperatorDisposition::Cancelled;
                }
                execution
            }
        }
        (
            PhysicalQueryOperator::DependencyEvidenceScan,
            LogicalQueryOperator::DependencyEvidenceSeed(seed),
        ) => {
            let execution =
                execute_dependency_evidence_seed(seed, terminal_cap, state, limits, diagnostics);
            self_truncated = execution.is_truncated();
            if execution.is_cancelled() {
                disposition = QueryOperatorDisposition::Cancelled;
            }
            execution
        }
        (
            PhysicalQueryOperator::ConfigurationFactsScan,
            LogicalQueryOperator::ConfigurationFactsSeed(seed),
        ) => {
            if state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                disposition = QueryOperatorDisposition::Skipped;
                push_operator_termination(
                    &mut terminations,
                    QueryOperatorTermination::CancellationBeforeWork,
                );
                PlanExecution::cancelled()
            } else {
                let execution = execute_configuration_facts_seed(
                    seed,
                    terminal_cap,
                    state,
                    limits,
                    diagnostics,
                );
                if terminal_cap.is_some_and(|cap| execution.rows.len() >= cap) {
                    push_operator_termination(
                        &mut terminations,
                        QueryOperatorTermination::TerminalCap,
                    );
                }
                self_truncated = execution.is_truncated();
                if execution.is_cancelled() {
                    disposition = QueryOperatorDisposition::Cancelled;
                }
                execution
            }
        }
        (
            PhysicalQueryOperator::CallReachability,
            LogicalQueryOperator::CallReachability {
                sinks,
                depth,
                authored_path,
                ..
            },
        ) => {
            let child = dependency_execution
                .expect("call reachability has a source dependency")
                .execution;
            if child.is_cancelled() {
                child
            } else {
                super::call_reachability::execute(
                    token,
                    child,
                    sinks,
                    authored_path,
                    *depth,
                    state,
                    limits,
                    terminal_cap,
                    diagnostics,
                )
            }
        }
        (PhysicalQueryOperator::SeedScan, LogicalQueryOperator::Seed(seed)) => {
            if state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                disposition = QueryOperatorDisposition::Skipped;
                push_operator_termination(
                    &mut terminations,
                    QueryOperatorTermination::CancellationBeforeWork,
                );
                PlanExecution::cancelled()
            } else {
                let execution = execute_seed(seed, terminal_cap, state, limits, diagnostics);
                if terminal_cap.is_some_and(|cap| execution.rows.len() >= cap) {
                    push_operator_termination(
                        &mut terminations,
                        QueryOperatorTermination::TerminalCap,
                    );
                }
                self_truncated = execution.is_truncated();
                if execution.is_cancelled() {
                    disposition = QueryOperatorDisposition::Cancelled;
                }
                execution
            }
        }
        (
            PhysicalQueryOperator::PipelineStep,
            LogicalQueryOperator::Step {
                step,
                final_in_authored_suffix,
                call_binding_filter,
                ..
            },
        ) => {
            let PlanDependencyExecution {
                execution: child,
                elapsed_ns,
            } = dependency_execution.expect("pipeline step has a completed dependency");
            dependency_execution_ns = dependency_execution_ns.saturating_add(elapsed_ns);
            input_rows = child.rows.len();
            work_started = profiling.then(|| state_execution_work_snapshot(state));
            cache_started = state.cache_profile;
            own_diagnostic_start = diagnostics.len();
            if child.stop == PlanStop::Cancelled {
                disposition = QueryOperatorDisposition::Skipped;
                push_operator_termination(
                    &mut terminations,
                    QueryOperatorTermination::DependencyCancelled,
                );
                child
            } else if child.stop == PlanStop::HaltedPipeline {
                disposition = QueryOperatorDisposition::Skipped;
                push_operator_termination(
                    &mut terminations,
                    QueryOperatorTermination::DependencyPipelineHalted,
                );
                // The halt ends at the last step of its authored suffix; the
                // rows stay truncated past it.
                PlanExecution {
                    stop: if *final_in_authored_suffix {
                        PlanStop::Truncated
                    } else {
                        PlanStop::HaltedPipeline
                    },
                    ..child
                }
            } else {
                if let Some(obligations) = state.capability_obligations {
                    let node = plan.logical_node(node_id);
                    obligations.install(
                        &state.authored_plan_prefix,
                        node.authored_step_branch(),
                        node.authored_step_index()
                            .expect("an authored step records its index"),
                        diagnostics,
                    );
                    // Preflight coverage is separate from row-dependent step
                    // diagnostics and keeps its normal presentation identity.
                    own_diagnostic_start = diagnostics.len();
                }
                if matches!(step, QueryStep::ImportsOf | QueryStep::ImportersOf) {
                    let languages = if step == &QueryStep::ImportersOf {
                        // Reverse imports cover every possible importing source,
                        // including languages absent from the seed frontier.
                        Language::ANALYZABLE.to_vec()
                    } else {
                        branch_code_languages(plan, node_id)
                            .map(|languages| {
                                let mut languages = languages
                                    .into_iter()
                                    .map(|(language, _)| language)
                                    .collect::<Vec<_>>();
                                languages.dedup();
                                languages
                            })
                            .unwrap_or_else(|| Language::ANALYZABLE.to_vec())
                    };
                    if let Err(error) = state.analyzer.require_workspace_languages(&languages) {
                        state.analyzer.record_query_incomplete(
                            crate::analyzer::QueryReadIncomplete::StoreFailure(error),
                        );
                    }
                }
                let mut instrumentation = profiling.then(QueryStepInstrumentation::default);
                let depth_answer_start = state.depth_answers.len();
                let child_truncated = child.is_truncated();
                let child_gap_receipt = child.gap_receipt;
                if matches!(step, QueryStep::BranchRelations(_))
                    && !matches!(child_gap_receipt, GapReceipt::NoGap)
                {
                    // Missing seed rows could belong to any conditional; they
                    // were never visited by the branch producer.
                    GapCapture::forget_identical_body_owners();
                }
                let child_complete = matches!(child_gap_receipt, GapReceipt::NoGap);
                let mut child_gap_evidence = child.gap_evidence;
                if matches!(step, QueryStep::CandidatesOf(_)) {
                    if child_complete {
                        child_gap_evidence.begin_open_candidate_sites();
                    } else {
                        child_gap_evidence.clear_open_candidate_sites();
                    }
                }
                let child_coverage = child.consumed_coverage;
                let child_gap_sites = child.gap_sites;
                let mut withholding = child.withholding;
                if !matches!(step, QueryStep::Filter(_) | QueryStep::Project(_)) {
                    withholding.lose_key_mapping();
                }
                let demand = if state.scope.branch_path().is_empty()
                    && plan.node(plan.root()).dependencies().first() == Some(&node_id)
                    && matches!(step, QueryStep::ControlRelations(filter)
                    if filter.relations.as_slice() == [brokk_bifrost_core::analyzer::structural::control_relation::ControlRelationKind::Reaches]
                        && (filter.exit_partitions.is_empty()
                            || filter.exit_partitions.contains(
                                &brokk_bifrost_core::analyzer::structural::control_relation::ControlExitPartition::DERIVED_TODAY
                            ))) {
                    state.scope.control_reaches_demand.clone()
                } else {
                    None
                };
                let applied_demand = std::cell::Cell::new(false);
                let mut input = child.rows;
                let mut input_reservation = child.reservation;
                let python_call_demands = physical_node.python_call_demands();
                if !python_call_demands.is_empty() {
                    let written = input.len();
                    python_rule_facts::retain_python_calls_meeting_demands(
                        state.analyzer,
                        &mut state.environment_cache,
                        &mut input,
                        &mut input_reservation,
                        python_call_demands,
                        limits
                            .max_pipeline_rows
                            .saturating_sub(state.budget.pipeline_rows),
                        state.cancellation,
                    );
                    // An empty step no longer means its own relation is empty.
                    applied_demand.set(input.len() < written);
                }
                let mut stepped = apply_plan_step(
                    step,
                    plan.logical_node(node_id).site_filter(),
                    plan.logical_node(node_id).recursion_demand(),
                    if matches!(step, QueryStep::CallableSignature) {
                        plan.logical_node(node_id)
                            .callable_signature_python_receiver_demand()
                    } else {
                        PythonReceiverDemand::None
                    },
                    call_binding_filter.as_deref(),
                    token,
                    physical_node.derived_layer_request(),
                    physical_node.diagnostic_relevance_predicates(),
                    *final_in_authored_suffix,
                    input,
                    child_truncated,
                    input_reservation,
                    state,
                    limits,
                    plan.logical_node(node_id)
                        .operator()
                        .step_output_cap(terminal_cap),
                    diagnostics,
                    instrumentation.as_mut(),
                    demand.as_ref().map(|demand| (demand, &applied_demand)),
                );
                if let Some(key) = plan.logical_node(node_id).depth_bound_key() {
                    let key = state.scope.depth_bound_key(key);
                    for answer in &mut state.depth_answers[depth_answer_start..] {
                        answer.traversal = key.clone();
                    }
                }
                if let Some(instrumentation) = instrumentation {
                    rows_visited = instrumentation.rows_visited;
                    relation_expansions = instrumentation.relation_expansions;
                    temporary_capacity_bytes_lower_bound =
                        instrumentation.temporary_capacity_bytes_lower_bound;
                }
                // `max_step_outputs` is enforced per step and has no counter
                // of its own; a merge of per-seed executions can only see a
                // per-step truncation if each execution reports what each step
                // emitted. A retried set branch adds to its node's count, which
                // is the honest total of rows that step produced.
                state.step_outputs[node_id.index()] = state.step_outputs[node_id.index()]
                    .saturating_add(u64::try_from(stepped.rows.len()).unwrap_or(u64::MAX));
                if terminal_cap.is_some_and(|cap| stepped.rows.len() >= cap) {
                    push_operator_termination(
                        &mut terminations,
                        QueryOperatorTermination::TerminalCap,
                    );
                }
                self_truncated = stepped.is_truncated();
                if stepped.is_cancelled() {
                    disposition = QueryOperatorDisposition::Cancelled;
                }
                attribute_step_diagnostics(
                    plan.logical_node(node_id).authored_step_index(),
                    step,
                    (!applied_demand.get()).then_some(input_rows),
                    &stepped,
                    state,
                    own_diagnostic_start,
                    diagnostics,
                );
                if child_truncated {
                    stepped.mark_truncated();
                }
                stepped.withholding = withholding;
                stepped.gap_receipt = stepped.gap_receipt.union(child_gap_receipt);
                stepped.gap_evidence = stepped.gap_evidence.union(child_gap_evidence);
                stepped.consumed_coverage.merge(child_coverage);
                stepped.gap_sites.merge(child_gap_sites);
                debug_assert!(!matches!(stepped.gap_receipt, GapReceipt::NoGap) || child_complete);
                stepped
            }
        }
        (
            PhysicalQueryOperator::ParallelUnion,
            LogicalQueryOperator::Set {
                op: SetOperator::Union,
                ..
            },
        ) => {
            let parallel = execute_parallel_seed_union(
                plan,
                token,
                node_id,
                state,
                limits,
                terminal_cap,
                diagnostics,
                profile_branch,
                profiling,
            );
            input_rows = parallel.input_rows;
            rows_visited = parallel.rows_visited;
            rows_discarded = parallel.rows_discarded;
            temporary_capacity_bytes_lower_bound = parallel.temporary_capacity_bytes_lower_bound;
            self_truncated = parallel.operator_truncated;
            dependency_wait_ns = parallel.dependency_wait_ns;
            scheduling_overhead_ns = parallel.scheduling_overhead_ns;
            merge_ns = parallel.merge_ns;
            if self_truncated {
                push_operator_termination(&mut terminations, QueryOperatorTermination::TerminalCap);
            }
            work_started = profiling.then(|| state_execution_work_snapshot(state));
            cache_started = state.cache_profile;
            own_diagnostic_start = diagnostics.len();
            if parallel.execution.is_cancelled() {
                disposition = QueryOperatorDisposition::Skipped;
                push_operator_termination(
                    &mut terminations,
                    QueryOperatorTermination::DependencyCancelled,
                );
            }
            parallel.execution
        }
        (
            PhysicalQueryOperator::SequentialUnion
            | PhysicalQueryOperator::SequentialIntersection
            | PhysicalQueryOperator::SequentialExcept,
            LogicalQueryOperator::Set {
                op,
                authored_path,
                varies_representative,
                ..
            },
        ) => {
            if state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                disposition = QueryOperatorDisposition::Skipped;
                push_operator_termination(
                    &mut terminations,
                    QueryOperatorTermination::CancellationBeforeWork,
                );
                PlanExecution::cancelled()
            } else {
                debug_assert_eq!(
                    physical_operator,
                    match op {
                        SetOperator::Union => PhysicalQueryOperator::SequentialUnion,
                        SetOperator::Intersect => PhysicalQueryOperator::SequentialIntersection,
                        SetOperator::Except => PhysicalQueryOperator::SequentialExcept,
                    }
                );
                let dependencies = physical_node.dependencies();
                let child_has_refused_difference = |state: &QueryExecutionState<'_>, index| {
                    state.refused_differences.is_some_and(|differences| {
                        differences.keys().any(|path| {
                            path.strip_prefix(state.authored_plan_prefix.as_slice())
                                .and_then(|path| path.strip_prefix(authored_path.as_ref()))
                                .and_then(|child_path| child_path.first())
                                .is_some_and(|&child| child == index)
                        })
                    })
                };
                let applicable: Vec<_> = dependencies
                    .iter()
                    .map(|dependency| {
                        branch_has_applicable_language(plan, *dependency, &state.scanned_languages)
                    })
                    .collect();
                let mut remaining_applicable = applicable.iter().filter(|value| **value).count();
                let mut branches = Vec::with_capacity(dependencies.len());
                // Each branch's diagnostics stay in their own vector until the
                // retry pass below decides which attempt survives; they are
                // appended in branch order afterwards.
                let mut branch_diagnostics: Vec<Vec<CodeQueryDiagnostic>> =
                    Vec::with_capacity(dependencies.len());
                let mut branch_binding_receipts = Vec::new();
                let mut branch_attempts: Vec<BranchAttempt> =
                    Vec::with_capacity(dependencies.len());
                let mut cancelled_child = None;
                let mut complete_prefix = true;
                let mut empty_operand = false;
                let mut byte_refusal = false;
                for (index, dependency) in dependencies.iter().copied().enumerate() {
                    let mut branch_limits = fair_branch_limits(
                        &state.budget,
                        limits,
                        dependencies.len().saturating_sub(index),
                    );
                    if *op == SetOperator::Union && applicable[index] {
                        assert!(remaining_applicable > 0);
                        let applicable_limits =
                            fair_branch_limits(&state.budget, limits, remaining_applicable);
                        // A smaller divisor cannot shrink an applicable arm's
                        // grant. Caps are absolute cumulative counters, so
                        // rolling unused shares forward cannot spend twice.
                        debug_assert!(
                            applicable_limits.max_pipeline_rows >= branch_limits.max_pipeline_rows
                        );
                        debug_assert!(
                            applicable_limits.max_pipeline_rows <= limits.max_pipeline_rows
                        );
                        branch_limits.max_pipeline_rows = applicable_limits.max_pipeline_rows;
                        remaining_applicable -= 1;
                    }
                    let mut child_diagnostics = Vec::new();
                    if let Some(branch) = profile_branch.as_mut() {
                        branch.push(index);
                    }
                    let dependency_started = profiling.then(Instant::now);
                    let outer_depth_answers = std::mem::take(&mut state.depth_answers);
                    let outer_depth_status = state.depth_bound_status.take();
                    let outer_receipts = (*op == SetOperator::Except).then(|| {
                        state
                            .environment_cache
                            .take_binding_receipts(state.analyzer)
                    });
                    let mut child = {
                        let mut scoped = state.enter_isolated_reporting_scope();
                        execute_plan(
                            plan,
                            token,
                            dependency,
                            &mut scoped,
                            branch_limits,
                            None,
                            &mut child_diagnostics,
                            profile_branch,
                        )
                    };
                    if let Some(outer_receipts) = outer_receipts {
                        branch_binding_receipts.push(
                            state
                                .environment_cache
                                .replace_binding_receipts(state.analyzer, outer_receipts),
                        );
                    }
                    let child_depth_answers =
                        std::mem::replace(&mut state.depth_answers, outer_depth_answers);
                    let child_depth_status = state.depth_bound_status.take();
                    state.depth_bound_status = outer_depth_status;
                    debug_assert!(
                        state
                            .budget
                            .pipeline_rows
                            .max(state.budget.provenance_steps)
                            <= limits.max_pipeline_rows,
                        "union branch charges must stay inside the cumulative budget"
                    );
                    if let Some(started) = dependency_started {
                        dependency_execution_ns =
                            dependency_execution_ns.saturating_add(elapsed_ns(started));
                    }
                    if let Some(branch) = profile_branch.as_mut() {
                        let popped = branch.pop();
                        debug_assert_eq!(popped, Some(index));
                    }
                    input_rows = input_rows.saturating_add(child.rows.len());
                    rows_visited = rows_visited.saturating_add(child.rows.len());
                    let prefix_started = profiling.then(Instant::now);
                    prefix_branch_rows(&mut child, index, state, &mut child_diagnostics);
                    prefix_branch_diagnostics(&mut child_diagnostics, index);
                    if let Some(started) = prefix_started {
                        merge_ns = merge_ns.saturating_add(elapsed_ns(started));
                    }
                    // Only a branch that exhausted its share of the metered
                    // scan budget can gain from a larger share. A branch that
                    // stopped on a row cap, a relation limit, or missing
                    // analysis reports that instead, and re-running it would
                    // repeat the same work for the same result.
                    let starved = child.is_truncated()
                        && child_diagnostics.iter().any(|diagnostic| {
                            diagnostic.code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                        });
                    // An empty operand proves the whole result empty only if
                    // every evaluated operand has complete coverage. Otherwise
                    // preserve the ordinary merge and starved-branch retry.
                    complete_prefix &= !child.is_truncated()
                        && matches!(child.gap_receipt, GapReceipt::NoGap)
                        && child.withholding.is_empty()
                        && !child_has_refused_difference(state, index)
                        && !child_diagnostics.iter().any(|diagnostic| {
                            diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete
                        });
                    // A complete empty operand in a seed scope may have
                    // matches elsewhere in the workspace. Keep evaluating
                    // the other operands to report their coverage over these
                    // seeds, as a whole run with those matches would.
                    let ends_operator = complete_prefix
                        && !child.is_cancelled()
                        && child.rows.is_empty()
                        && units::empty_operand_ends_set(*op, index)
                        && match op {
                            SetOperator::Intersect => {
                                state.scope.intersect_prefix_capture().is_none()
                                    && state.scope.seed_files().is_none()
                            }
                            SetOperator::Except => state.scope.seed_files().is_none(),
                            SetOperator::Union => true,
                        };
                    byte_refusal = child_diagnostics.iter().any(is_pipeline_byte_refusal);
                    branch_diagnostics.push(child_diagnostics);
                    if child.is_cancelled() {
                        push_operator_termination(
                            &mut terminations,
                            QueryOperatorTermination::DependencyCancelled,
                        );
                        state.depth_answers.extend(child_depth_answers);
                        join_depth_bound_status(&mut state.depth_bound_status, child_depth_status);
                        cancelled_child = Some(child);
                        break;
                    }
                    branch_attempts.push(BranchAttempt {
                        limits: branch_limits,
                        truncated: child.is_truncated(),
                        starved,
                        depth_bound_status: child_depth_status,
                        depth_answers: child_depth_answers,
                    });
                    state.pin_rows_if_retaining(&child.rows);
                    branches.push(child);
                    if byte_refusal {
                        break;
                    }
                    if ends_operator {
                        empty_operand = true;
                        if index + 1 < dependencies.len() {
                            if state.scope.computes_depth_bound_status()
                                && dependencies[index + 1..].iter().any(|dependency| {
                                    subtree_has_bounded_call_step(plan, *dependency)
                                })
                            {
                                let mut pending = dependencies[index + 1..].to_vec();
                                while let Some(node) = pending.pop() {
                                    if let Some(key) = plan.logical_node(node).depth_bound_key() {
                                        let bound = match plan.logical_node(node).operator() {
                                            LogicalQueryOperator::Step {
                                                step:
                                                    QueryStep::Callers(filter)
                                                    | QueryStep::Callees(filter),
                                                ..
                                            } => filter.depth.get(),
                                            _ => unreachable!(
                                                "only bounded call steps carry traversal keys"
                                            ),
                                        };
                                        state.depth_answers.push(units::BoundedCallAnswer {
                                            traversal: state.scope.depth_bound_key(key),
                                            members: Vec::new(),
                                            frontier: Vec::new(),
                                            bound,
                                            undecided_frontier: Vec::new(),
                                            membership_unknown:
                                                units::EXACT_SHORT_CIRCUIT_DEPTH_STATUS
                                                    == DepthBoundStatus::Unknown,
                                            budget_stopped: false,
                                        });
                                    }
                                    pending.extend_from_slice(plan.node(node).dependencies());
                                }
                                // An exact short-circuit makes the skipped frontier irrelevant.
                                join_depth_bound_status(
                                    &mut state.depth_bound_status,
                                    Some(units::EXACT_SHORT_CIRCUIT_DEPTH_STATUS),
                                );
                            }
                            push_operator_termination(
                                &mut terminations,
                                QueryOperatorTermination::EmptyOperand,
                            );
                        }
                        break;
                    }
                }
                if cancelled_child.is_none() && !empty_operand && !byte_refusal {
                    // Branch 0 ran under a share of the leftovers computed
                    // before any branch had run, so a dominant first branch
                    // starves against branches that then leave their share
                    // unused. Offer every truncated branch one more attempt
                    // against the leftovers the whole first pass revealed.
                    // One pass suffices: after it each retried branch has seen
                    // the true leftovers, and a branch is retried at most once,
                    // so the pass terminates.
                    let mut retry_remaining = branch_attempts
                        .iter()
                        .filter(|attempt| attempt.starved)
                        .count();
                    if retry_remaining > 0 {
                        // A truncated seed result is cached and replayed
                        // verbatim, so a retry would re-observe the first
                        // attempt's frontier. Dropping the truncated entries
                        // makes the retry rescan; the seed scan ledger keeps
                        // the files the first attempt already charged free, so
                        // the rescan resumes at the frontier instead of paying
                        // for the whole branch again.
                        state
                            .seed_cache
                            .read_mut(&memo_attribution(state.analyzer), |cache| {
                                cache.retain(|_, cached| !cached.truncated)
                            });
                    }
                    for index in 0..branch_attempts.len() {
                        if !branch_attempts[index].starved {
                            continue;
                        }
                        let retry_limits =
                            fair_branch_limits(&state.budget, limits, retry_remaining);
                        retry_remaining = retry_remaining.saturating_sub(1);
                        if !retry_can_progress(
                            &state.budget,
                            limits,
                            retry_limits,
                            branch_attempts[index].limits,
                        ) {
                            continue;
                        }
                        let mut retry_diagnostics = Vec::new();
                        if let Some(branch) = profile_branch.as_mut() {
                            branch.push(index);
                        }
                        let dependency_started = profiling.then(Instant::now);
                        let outer_depth_answers = std::mem::take(&mut state.depth_answers);
                        let outer_depth_status = state.depth_bound_status.take();
                        let outer_receipts = (*op == SetOperator::Except).then(|| {
                            state
                                .environment_cache
                                .take_binding_receipts(state.analyzer)
                        });
                        let mut child = {
                            let mut scoped = state.enter_isolated_reporting_scope();
                            execute_plan(
                                plan,
                                token,
                                dependencies[index],
                                &mut scoped,
                                retry_limits,
                                None,
                                &mut retry_diagnostics,
                                profile_branch,
                            )
                        };
                        let retry_receipts = outer_receipts.map(|outer_receipts| {
                            state
                                .environment_cache
                                .replace_binding_receipts(state.analyzer, outer_receipts)
                        });
                        let child_depth_answers =
                            std::mem::replace(&mut state.depth_answers, outer_depth_answers);
                        let child_depth_status = state.depth_bound_status.take();
                        state.depth_bound_status = outer_depth_status;
                        if let Some(started) = dependency_started {
                            dependency_execution_ns =
                                dependency_execution_ns.saturating_add(elapsed_ns(started));
                        }
                        if let Some(branch) = profile_branch.as_mut() {
                            let popped = branch.pop();
                            debug_assert_eq!(popped, Some(index));
                        }
                        rows_visited = rows_visited.saturating_add(child.rows.len());
                        let prefix_started = profiling.then(Instant::now);
                        prefix_branch_rows(&mut child, index, state, &mut retry_diagnostics);
                        prefix_branch_diagnostics(&mut retry_diagnostics, index);
                        if let Some(started) = prefix_started {
                            merge_ns = merge_ns.saturating_add(elapsed_ns(started));
                        }
                        if child.is_cancelled() {
                            push_operator_termination(
                                &mut terminations,
                                QueryOperatorTermination::DependencyCancelled,
                            );
                            branch_diagnostics[index] = retry_diagnostics;
                            if let Some(receipts) = retry_receipts {
                                branch_binding_receipts[index] = receipts;
                            }
                            branch_attempts[index].depth_bound_status = child_depth_status;
                            branch_attempts[index].depth_answers = child_depth_answers;
                            cancelled_child = Some(child);
                            break;
                        }
                        // The seed scan ledger admits each file's scan charges
                        // once per execution, so a retry resumes at the
                        // truncation frontier; the row lanes are not deduped,
                        // so a retry against an already-spent row budget can
                        // return less than the first attempt did. Keep the
                        // attempt that saw more of the branch.
                        if retry_diagnostics.iter().any(is_pipeline_byte_refusal) {
                            byte_refusal = true;
                            branch_attempts[index].truncated = true;
                            branch_diagnostics[index].extend(retry_diagnostics);
                            break;
                        }
                        if child.is_truncated() && child.rows.len() <= branches[index].rows.len() {
                            continue;
                        }
                        input_rows = input_rows
                            .saturating_sub(branches[index].rows.len())
                            .saturating_add(child.rows.len());
                        branch_attempts[index].truncated = child.is_truncated();
                        state.pin_rows_if_retaining(&child.rows);
                        branches[index] = child;
                        branch_diagnostics[index] = retry_diagnostics;
                        if let Some(receipts) = retry_receipts {
                            branch_binding_receipts[index] = receipts;
                        }
                        branch_attempts[index].starved = false;
                        branch_attempts[index].depth_bound_status = child_depth_status;
                        branch_attempts[index].depth_answers = child_depth_answers;
                    }
                }
                // Only the authored root except is partitioned as BySeedExcept.
                // Retain operand zero's selected attempt before final exclusion.
                let mut source = plan.node(plan.root()).dependencies()[0];
                while matches!(
                    plan.node(source).operator(),
                    PhysicalQueryOperator::PipelineStep
                ) {
                    source = plan.node(source).dependencies()[0];
                }
                if *op == SetOperator::Except && node_id == source {
                    let complete_empty = branches.first().is_some_and(|arm| {
                        arm.rows.is_empty()
                            && arm.withholding.is_empty()
                            && matches!(arm.gap_receipt, GapReceipt::NoGap)
                    }) && !child_has_refused_difference(state, 0)
                        && branch_attempts
                            .first()
                            .is_some_and(|attempt| !attempt.truncated)
                        && branch_diagnostics.first().is_some_and(|diagnostics| {
                            code_query_completion(false, diagnostics)
                                == CodeQueryCompletion::Complete
                        });
                    state.scope.record_except_left(complete_empty);
                }
                for attempt in &mut branch_attempts {
                    state.depth_answers.append(&mut attempt.depth_answers);
                    join_depth_bound_status(
                        &mut state.depth_bound_status,
                        attempt.depth_bound_status,
                    );
                }
                let truncated = branch_attempts.iter().any(|attempt| attempt.truncated);
                let unaccounted_right_gap = *op == SetOperator::Except
                    && branches
                        .iter()
                        .skip(1)
                        .zip(branch_diagnostics.iter().skip(1))
                        .zip(dependencies.iter().skip(1))
                        .any(|((branch, diagnostics), &node)| {
                            !except_operand_gap_accounted(plan, node, branch, diagnostics)
                        });
                let mut proof_reservation = None;
                let incomplete_exclusion = if *op != SetOperator::Except {
                    ExceptIncompleteExclusion::None
                } else if byte_refusal
                    || unaccounted_right_gap
                    || branch_attempts
                        .iter()
                        .skip(1)
                        .any(|attempt| attempt.truncated)
                {
                    ExceptIncompleteExclusion::GlobalClear
                } else {
                    let cancellation = state.cancellation.cloned().unwrap_or_default();
                    except_incomplete_exclusion(
                        plan,
                        node_id,
                        &dependencies[1..],
                        branch_diagnostics.get(1..).unwrap_or_default(),
                        branch_binding_receipts.get(1..).unwrap_or_default(),
                        branches.get(1..).unwrap_or_default(),
                        &cancellation,
                        branches
                            .first()
                            .map_or(&[], |branch| branch.rows.as_slice()),
                        state,
                        &mut proof_reservation,
                    )
                };
                // Preserve only receipts which already prove every diagnostic path.
                // Unknown or receipt-only right gaps cannot establish this proof.
                let local_except = *op == SetOperator::Except
                    && !byte_refusal
                    && !truncated
                    && branch_attempts.len() == dependencies.len()
                    && branch_diagnostics
                        .iter()
                        .flatten()
                        .all(|d| d.impact != CodeQueryDiagnosticImpact::Invalid)
                    && !state.refused_differences.is_some_and(|differences| {
                        let prefix =
                            [&state.authored_plan_prefix[..], authored_path.as_ref()].concat();
                        differences.keys().any(|path| path.starts_with(&prefix))
                    })
                    && match &incomplete_exclusion {
                        ExceptIncompleteExclusion::None => branches
                            .iter()
                            .skip(1)
                            .all(|b| matches!(b.gap_receipt, GapReceipt::NoGap)),
                        ExceptIncompleteExclusion::WithholdPaths(_) => branches
                            .iter()
                            .skip(1)
                            .zip(branch_diagnostics.iter().skip(1))
                            .all(|(branch, diagnostics)| {
                                diagnostics
                                    .iter()
                                    .filter(|d| d.impact == CodeQueryDiagnosticImpact::Incomplete)
                                    .all(|d| {
                                        d.withheld_rows_path.as_deref().is_some_and(|path| {
                                            branch.gap_receipt.file_paths().is_some_and(|files| {
                                                files
                                                    .paths()
                                                    .iter()
                                                    .any(|file| file.as_str() == path)
                                            })
                                        })
                                    })
                                    && !branch.gap_receipt.is_unknown()
                            }),
                        _ => false,
                    };
                let local_receipts = local_except.then(|| union_branch_gaps(&branches));
                let arm_complete = |index: usize| {
                    !child_has_refused_difference(state, index)
                        && branches
                            .get(index)
                            .is_some_and(|branch| matches!(branch.gap_receipt, GapReceipt::NoGap))
                        && !branch_attempts[index].truncated
                        && code_query_completion(false, &branch_diagnostics[index])
                            == CodeQueryCompletion::Complete
                };
                let left_complete = incomplete_exclusion == ExceptIncompleteExclusion::None
                    || (!branch_attempts.is_empty() && arm_complete(0));
                let right_complete = *op == SetOperator::Except
                    && !byte_refusal
                    && branch_attempts.len() == dependencies.len()
                    && branches
                        .first()
                        .is_some_and(|arm| !arm.withholding.withheld_union_keys.is_empty())
                    && (1..branch_attempts.len()).all(arm_complete);
                let qualifying_diagnostic_start = diagnostics.len();
                for mut branch in branch_diagnostics {
                    diagnostics.append(&mut branch);
                }
                work_started = profiling.then(|| state_execution_work_snapshot(state));
                cache_started = state.cache_profile;
                own_diagnostic_start = diagnostics.len();
                if unaccounted_right_gap
                    && !diagnostics.iter().any(|diagnostic| {
                        matches!(
                            diagnostic.impact,
                            CodeQueryDiagnosticImpact::Incomplete
                                | CodeQueryDiagnosticImpact::Invalid
                        )
                    })
                {
                    diagnostics.push(incomplete_diagnostic(
                        CodeQueryDiagnosticCode::SemanticResultsOmitted,
                        Incompleteness::Content,
                        "workspace",
                        brokk_bifrost_core::bounded_output::BoundedProse::fixed("except withheld negative claims because an operand gap has no exhaustive attribution"),
                        Vec::new(),
                    ));
                }
                if let Some(mut child) = cancelled_child {
                    disposition = QueryOperatorDisposition::Skipped;
                    for branch in branches {
                        child.gap_sites.merge(branch.gap_sites);
                    }
                    if *op == SetOperator::Except {
                        child.truncate_rows(0);
                    }
                    child
                } else if node_id == plan.node(plan.root()).dependencies()[0]
                    && let Some(capture) = state.scope.intersect_prefix_capture()
                {
                    // Continuations consume only complete prefix products.
                    // Move each admitted branch with its live reservation.
                    let has_withholding = branches.iter().any(|arm| {
                        !arm.withholding.is_empty() || !matches!(arm.gap_receipt, GapReceipt::NoGap)
                    });
                    let mut samples = GapSiteContributions::default();
                    if has_withholding {
                        // The membership is withheld, but its already-observed
                        // gaps still explain why the continuation stopped.
                        for branch in branches {
                            samples.merge(branch.gap_sites);
                        }
                    } else {
                        *capture
                            .rows
                            .lock()
                            .expect("prefix capture lock is not poisoned") = Some(branches);
                    }
                    let mut result = PlanExecution::new(
                        Vec::new(),
                        truncated || has_withholding,
                        MemoryReservation::empty(),
                    );
                    result.gap_sites = samples;
                    result
                } else {
                    let merge_started = profiling.then(Instant::now);
                    if let Some(sites) = state
                        .sink_demand
                        .as_ref()
                        .and_then(|demand| demand.for_node(node_id))
                        && let Some(first) = branches.first_mut()
                    {
                        // Full dependency rows still decide identity-based
                        // intersection/exclusion. Only demanded left rows can
                        // contribute terminal endpoints to the result.
                        first.rows.retain(|row| sites.contains(&row.value));
                        first.release_discarded_rows();
                    }
                    let (mut merged, merge_measurement) = if byte_refusal
                        && *op != SetOperator::Union
                        && branches.len() < dependencies.len()
                    {
                        let mut execution = PlanExecution::truncated();
                        execution.withholding.has_unmapped_withheld_rows = *op
                            == SetOperator::Except
                            || branches.iter().any(|arm| !arm.withholding.is_empty());
                        for branch in branches {
                            execution.gap_sites.merge(branch.gap_sites);
                        }
                        (execution, None)
                    } else {
                        merge_set_executions(
                            *op,
                            branches,
                            *varies_representative,
                            right_complete,
                            profiling,
                            state,
                            diagnostics,
                        )
                    };
                    let can_discharge_receipt = *op == SetOperator::Union
                        && (matches!(
                            merged.gap_receipt,
                            GapReceipt::Gap(
                                GapAttribution::Files(_) | GapAttribution::FilesWithCauses { .. }
                            )
                        ) || merged.gap_evidence.qualifying_file_overflow())
                        && !merged.is_truncated()
                        && !merged.is_cancelled()
                        && merged
                            .gap_evidence
                            .accounts_for_diagnostics(&diagnostics[qualifying_diagnostic_start..]);
                    let rows = &mut merged.rows;
                    let withholding = &mut merged.withholding;
                    if *op == SetOperator::Union {
                        discharge_decided_qualifying_sites(
                            rows.iter().filter_map(qualifying_pipeline_site),
                            diagnostics,
                            qualifying_diagnostic_start,
                        );
                        if can_discharge_receipt {
                            (merged.gap_receipt, merged.gap_evidence) =
                                merged.gap_evidence.after_qualifying_discharge(
                                    &diagnostics[qualifying_diagnostic_start..],
                                );
                        }
                    }
                    if !left_complete && incomplete_exclusion != ExceptIncompleteExclusion::None {
                        withholding.has_unmapped_withheld_rows = true;
                    }
                    let binding_is_retained =
                        |row: &PipelineRow, retained: &HashSet<BindingKey>| {
                            matches!(&row.value, PipelineValue::Binding(binding)
                                if retained.contains(&binding.set_difference_key()))
                        };
                    let mut incomplete_rows_discarded = match incomplete_exclusion {
                        ExceptIncompleteExclusion::RetainDeclarations(retained) => withholding.retain_rows(rows, |row| matches!(&row.value, PipelineValue::Declaration(decl) if retained.contains(&decl.unit))),
                        ExceptIncompleteExclusion::RetainCompleteBindings(retained_bindings) => {
                            withholding.retain_rows(rows, |row| {
                                binding_is_retained(row, &retained_bindings)
                            })
                        }
                        ExceptIncompleteExclusion::WithholdPaths(paths) => {
                            let (discarded, cleared_globally) = withhold_except_paths_checked(
                                rows,
                                |_, path| paths.contains(path),
                                withholding,
                            );
                            // The exclusion proof already returned GlobalClear
                            // for any left row without a portable path.
                            assert!(!cleared_globally, "WithholdPaths left row lost its path");
                            discarded
                        }
                        ExceptIncompleteExclusion::WithholdPathsOrRetainBindings {
                            paths,
                            retained_bindings,
                        } => {
                            withhold_except_paths_checked(
                                rows,
                                |row, path| {
                                    paths.contains(path)
                                        && !retained_bindings.get(path).is_some_and(|retained| {
                                            binding_is_retained(row, retained)
                                        })
                                },
                                withholding,
                            )
                            .0
                        }
                        ExceptIncompleteExclusion::GlobalClear => {
                            withholding.retain_rows(rows, |_| false)
                        }
                        ExceptIncompleteExclusion::None => 0,
                    };
                    incomplete_rows_discarded +=
                        apply_refused_difference(state, authored_path, rows, withholding);
                    if let Some(started) = merge_started {
                        merge_ns = merge_ns.saturating_add(elapsed_ns(started));
                    }
                    if let Some(merge_measurement) = merge_measurement {
                        rows_discarded = Some(
                            merge_measurement
                                .rows_discarded
                                .saturating_add(incomplete_rows_discarded),
                        );
                        temporary_capacity_bytes_lower_bound =
                            merge_measurement.temporary_capacity_bytes_lower_bound;
                    }
                    if let Some(cap) = terminal_cap
                        && rows.len() > cap
                    {
                        self_truncated = true;
                        rows_discarded = Some(
                            rows_discarded
                                .unwrap_or_default()
                                .saturating_add(rows.len() - cap),
                        );
                        push_operator_termination(
                            &mut terminations,
                            QueryOperatorTermination::TerminalCap,
                        );
                        rows.truncate(cap);
                    }
                    if truncated {
                        merged.mark_truncated();
                    }
                    // Unmapped withholding lets an enclosing union drop rows
                    // in any file, so only a fully mapped except keeps paths.
                    if !merged.is_truncated()
                        && !merged.is_cancelled()
                        && !self_truncated
                        && !merged.withholding.has_unmapped_withheld_rows
                        && let Some((receipt, evidence)) = local_receipts
                    {
                        merged.gap_receipt = receipt;
                        merged.gap_evidence = evidence;
                        merged.except_file_local = true;
                    }
                    merged.release_discarded_rows();
                    merged
                }
            }
        }
        (PhysicalQueryOperator::Limit, LogicalQueryOperator::Limit { count, .. }) => {
            let PlanDependencyExecution {
                execution: mut child,
                elapsed_ns,
            } = dependency_execution.expect("limit has a completed dependency");
            dependency_execution_ns = dependency_execution_ns.saturating_add(elapsed_ns);
            input_rows = child.rows.len();
            rows_visited = input_rows;
            rows_discarded = Some(0);
            work_started = profiling.then(|| state_execution_work_snapshot(state));
            cache_started = state.cache_profile;
            own_diagnostic_start = diagnostics.len();
            let dependency_cancelled = child.is_cancelled();
            let token_cancelled = state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled);
            if dependency_cancelled || token_cancelled {
                push_operator_termination(
                    &mut terminations,
                    if dependency_cancelled {
                        QueryOperatorTermination::DependencyCancelled
                    } else {
                        QueryOperatorTermination::CancellationDuringWork
                    },
                );
                if dependency_cancelled {
                    disposition = QueryOperatorDisposition::Skipped;
                } else if token_cancelled {
                    disposition = QueryOperatorDisposition::Cancelled;
                }
                child.mark_cancelled();
                push_cancelled_diagnostic(diagnostics);
            }
            if child.rows.len() > *count
                || (child.rows.len() == *count
                    && matches!(
                        child.gap_receipt,
                        GapReceipt::Gap(
                            GapAttribution::Files(_) | GapAttribution::FilesWithCauses { .. }
                        )
                    ))
            {
                self_truncated = true;
                rows_discarded = Some(child.rows.len() - *count);
                push_operator_termination(&mut terminations, QueryOperatorTermination::ResultLimit);
                push_truncation_diagnostic(diagnostics, &state.budget, *count);
                child.truncate_rows(*count);
                child.mark_configured_cap();
            }
            child
        }
        (
            PhysicalQueryOperator::CrossDomainCorrelate
            | PhysicalQueryOperator::CrossDomainRequireBoth,
            LogicalQueryOperator::Correlate { .. } | LogicalQueryOperator::RequireBoth { .. },
        ) => {
            if state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                disposition = QueryOperatorDisposition::Skipped;
                push_operator_termination(
                    &mut terminations,
                    QueryOperatorTermination::CancellationBeforeWork,
                );
                PlanExecution::cancelled()
            } else {
                // The code input is branch 0 and the configuration input is
                // branch 1, in both row provenance and diagnostics. Each runs
                // under a fair share of the remaining budget, like a set
                // branch, and neither sees the other's rows.
                let dependencies = physical_node.dependencies();
                debug_assert_eq!(dependencies.len(), 2);
                let mut inputs = Vec::with_capacity(2);
                let mut cancelled_child = None;
                let mut code_complete = true;
                for (index, dependency) in dependencies.iter().copied().enumerate() {
                    let branch_limits = fair_branch_limits(
                        &state.budget,
                        limits,
                        dependencies.len().saturating_sub(index),
                    );
                    let mut child_diagnostics = Vec::new();
                    if let Some(branch) = profile_branch.as_mut() {
                        branch.push(index);
                    }
                    let dependency_started = profiling.then(Instant::now);
                    let mut child = {
                        let mut scoped = state.enter_isolated_reporting_scope();
                        execute_plan(
                            plan,
                            token,
                            dependency,
                            &mut scoped,
                            branch_limits,
                            None,
                            &mut child_diagnostics,
                            profile_branch,
                        )
                    };
                    if let Some(started) = dependency_started {
                        dependency_execution_ns =
                            dependency_execution_ns.saturating_add(elapsed_ns(started));
                    }
                    if let Some(branch) = profile_branch.as_mut() {
                        let popped = branch.pop();
                        debug_assert_eq!(popped, Some(index));
                    }
                    input_rows = input_rows.saturating_add(child.rows.len());
                    rows_visited = rows_visited.saturating_add(child.rows.len());
                    if index == 0 {
                        code_complete = cross_domain_code_complete(&child, &child_diagnostics);
                    }
                    prefix_branch_rows(&mut child, index, state, &mut child_diagnostics);
                    prefix_branch_diagnostics(&mut child_diagnostics, index);
                    diagnostics.append(&mut child_diagnostics);
                    if child.is_cancelled() {
                        push_operator_termination(
                            &mut terminations,
                            QueryOperatorTermination::DependencyCancelled,
                        );
                        cancelled_child = Some(child);
                        break;
                    }
                    state.pin_rows_if_retaining(&child.rows);
                    inputs.push(child);
                }
                work_started = profiling.then(|| state_execution_work_snapshot(state));
                cache_started = state.cache_profile;
                own_diagnostic_start = diagnostics.len();
                if let Some(child) = cancelled_child {
                    disposition = QueryOperatorDisposition::Skipped;
                    child
                } else {
                    let configuration = inputs.pop().expect("the configuration input ran");
                    let code = inputs.pop().expect("the code input ran");
                    let has_withholding =
                        !code.withholding.is_empty() || !configuration.withholding.is_empty();
                    let mut execution = with_cross_domain_receipts(
                        code,
                        configuration,
                        |code, configuration| match logical_operator {
                            LogicalQueryOperator::Correlate {
                                relation: CrossDomainRelation::DependencyConfiguration(relation),
                                configuration_seeds,
                                ..
                            } => execute_dependency_configuration(
                                relation,
                                configuration_seeds,
                                code,
                                configuration,
                                terminal_cap,
                                state,
                                limits,
                                diagnostics,
                            ),
                            LogicalQueryOperator::Correlate {
                                relation: CrossDomainRelation::ConfigurationKey(relation),
                                configuration_seeds,
                                ..
                            } => execute_correlate_configuration_key(
                                relation,
                                configuration_seeds,
                                code,
                                configuration,
                                terminal_cap,
                                state,
                                limits,
                                diagnostics,
                            ),
                            LogicalQueryOperator::Correlate {
                                relation: CrossDomainRelation::ConfigurationCode(relation),
                                ..
                            } => super::configuration_join::execute(
                                relation,
                                code_complete,
                                code,
                                configuration,
                                terminal_cap,
                                state,
                                limits,
                                diagnostics,
                            ),
                            LogicalQueryOperator::RequireBoth { .. } => execute_require_both(
                                code,
                                configuration,
                                terminal_cap,
                                state,
                                limits,
                                diagnostics,
                            ),
                            _ => unreachable!(
                                "cross-domain physical operators run cross-domain nodes"
                            ),
                        },
                    );
                    execution.withholding.has_unmapped_withheld_rows |= has_withholding;
                    if terminal_cap.is_some_and(|cap| execution.rows.len() >= cap) {
                        push_operator_termination(
                            &mut terminations,
                            QueryOperatorTermination::TerminalCap,
                        );
                    }
                    self_truncated = execution.is_truncated();
                    if execution.is_cancelled() {
                        disposition = QueryOperatorDisposition::Cancelled;
                    }
                    execution
                }
            }
        }
        (
            PhysicalQueryOperator::KeyedJoin,
            LogicalQueryOperator::Join {
                kind,
                on,
                left,
                right,
                ..
            },
        ) => {
            let mut join_profile = join::JoinProfile::default();
            let result = join::execute(
                plan,
                token,
                physical_node.dependencies(),
                *kind,
                on,
                [left, right],
                terminal_cap,
                state,
                limits,
                diagnostics,
                profile_branch,
                &mut join_profile,
            );
            input_rows = join_profile.input_rows;
            rows_visited = join_profile.input_rows;
            dependency_execution_ns = join_profile.dependency_execution_ns;
            if join_profile.work_started.is_some() {
                work_started = join_profile.work_started;
                cache_started = join_profile.cache_started;
            }
            self_truncated = result.is_truncated();
            if result.is_cancelled() {
                disposition = QueryOperatorDisposition::Cancelled;
            }
            result
        }
        _ => unreachable!("physical operator must implement its logical query node"),
    };

    state.set_pinned_row_artifacts(pinned_at_entry);
    if !pipeline_rows_retain_semantic_artifact(execution.rows.iter()) {
        state.release_unreferenced_semantic_artifacts();
    }

    // The rows an anchor seed emitted are the plan's candidates, counted before
    // any later step filters them. Read from the emitted rows, never from the
    // scan work, so planner pushdown into the seed or a later step cannot change
    // the count.
    if state.scope.counts_candidate_sites() && plan.is_anchor_seed(node_id) {
        state
            .candidate_sites
            .extend(execution.rows.iter().map(|row| row.value.seed_site()));
    }

    if profiling {
        append_diagnostic_terminations(
            &mut terminations,
            &diagnostics[own_diagnostic_start.min(diagnostics.len())..],
        );
        if self_truncated
            && terminations
                .as_ref()
                .is_some_and(|terminations| terminations.is_empty())
        {
            push_operator_termination(
                &mut terminations,
                QueryOperatorTermination::AnalysisIncomplete,
            );
        }
        if execution.is_cancelled() && disposition == QueryOperatorDisposition::Cancelled {
            push_operator_termination(
                &mut terminations,
                QueryOperatorTermination::CancellationDuringWork,
            );
        }
    }

    let observed_work = profiling.then(|| state_execution_work_snapshot(state));
    if let (Some(profile), Some(started)) = (&mut state.profile, invocation_started) {
        let total_elapsed_ns = elapsed_ns(started);
        let work = observed_work
            .unwrap_or_default()
            .saturating_sub(work_started.unwrap_or_default());
        let cache = state
            .cache_profile
            .unwrap_or_default()
            .saturating_sub(cache_started.unwrap_or_default());
        profile.record(QueryOperatorProfile {
            node: node_id,
            branch: profile_branch.as_deref().unwrap_or_default().to_vec(),
            operator: physical_operator,
            disposition,
            elapsed_ns: total_elapsed_ns
                .saturating_sub(dependency_execution_ns)
                .saturating_sub(dependency_wait_ns),
            total_elapsed_ns,
            dependency_execution_ns,
            dependency_wait_ns,
            merge_ns,
            scheduling_overhead_ns,
            input_rows,
            rows_visited,
            relation_expansions,
            rows_discarded,
            temporary_capacity_bytes_lower_bound,
            work,
            cache,
            terminations: terminations.unwrap_or_default(),
            output_rows: execution.rows.len(),
            operator_truncated: self_truncated,
            result_truncated: execution.is_truncated(),
            result_cancelled: execution.is_cancelled(),
        });
    }
    let own_diagnostics = &diagnostics[own_diagnostic_start.min(diagnostics.len())..];
    let mut own_evidence = gap_capture.evidence();
    own_evidence.reconcile_terminal_diagnostics(own_diagnostics);
    own_evidence.reconcile_dispatch_diagnostics(own_diagnostics, self_truncated);
    let own_receipt = GapCapture::current(
        &code_query_completion(false, own_diagnostics),
        self_truncated,
        own_diagnostics,
    );
    // The query-level owner proof admits only the branch producer and its
    // audited verdict filter. A gap in any other operator is not explained by
    // the owners seen by those producers, including replay-only gaps.
    if self_truncated
        || execution.is_cancelled()
        || (matches!(physical_operator, PhysicalQueryOperator::SeedScan)
            && !matches!(execution.gap_receipt, GapReceipt::NoGap))
        || (!matches!(own_receipt, GapReceipt::NoGap)
            && !matches!(
                logical_operator,
                LogicalQueryOperator::Step {
                    step: QueryStep::BranchRelations(_) | QueryStep::Filter(_),
                    ..
                }
            ))
    {
        GapCapture::forget_identical_body_owners();
    }
    if matches!(own_receipt, GapReceipt::Gap(GapAttribution::Unknown))
        && own_evidence
            .certified_open_candidate_sites(own_diagnostics)
            .is_none()
        && !(own_evidence.qualifying_file_overflow()
            && !self_truncated
            && own_evidence.accounts_for_qualifying_diagnostics(own_diagnostics))
    {
        own_evidence = own_evidence.unknown_preserving_dispatch();
    }
    execution.gap_receipt = execution.gap_receipt.union(own_receipt);
    if matches!(
        (physical_operator, plan.logical_node(node_id).operator()),
        (
            PhysicalQueryOperator::SeedScan,
            LogicalQueryOperator::Seed(_)
        )
    ) {
        // execute_seed snapshots this same local ledger for its memo. It is
        // not a second producer event when the node returns that snapshot.
        execution.gap_evidence = own_evidence;
        let identity = execution.seed_identity.take().unwrap_or_else(|| {
            let LogicalQueryOperator::Seed(seed) = plan.logical_node(node_id).operator() else {
                unreachable!()
            };
            if state.scope.sink_sites.is_some() {
                format!("reached-sink:{}", seed.canonical_cache_key())
            } else {
                seed.canonical_cache_key()
            }
        });
        execution.gap_sites = GapSiteContributions::default();
        execution
            .gap_sites
            .add_seed(identity, gap_capture.gap_sites());
    } else {
        execution.gap_evidence = execution.gap_evidence.union(own_evidence);
        execution.gap_sites.direct.merge(gap_capture.gap_sites());
    }
    for (key, sample) in gap_capture.memo_gap_sites() {
        execution.gap_sites.add_memo(key, sample);
    }
    if matches!(
        execution.gap_receipt,
        GapReceipt::Gap(GapAttribution::Unknown)
    ) && !execution.gap_evidence.qualifying_file_overflow()
        && execution
            .gap_evidence
            .certified_open_candidate_sites(diagnostics)
            .is_none()
    {
        execution.gap_evidence = execution.gap_evidence.unknown_preserving_dispatch();
    }
    if state.collect_consumed_coverage {
        execution
            .consumed_coverage
            .observe(&execution.rows, state, diagnostics);
    }
    #[cfg(test)]
    super::seed_memo_lifetime_tests::observe_operator(physical_operator, &execution, state);
    execution
}

/// One sequential set-operation branch's first-pass outcome, kept so the retry
/// pass can compare the leftovers against the limits the branch actually ran
/// under. `fair_branch_limits` derives its caps from the budget's usage at
/// call time, so they cannot be recomputed after the fact.
struct BranchAttempt {
    limits: CodeQueryExecutionLimits,
    truncated: bool,
    /// The branch truncated against its share of the metered scan budget,
    /// which is the only truncation a larger share can lift.
    starved: bool,
    depth_bound_status: Option<DepthBoundStatus>,
    depth_answers: Vec<units::BoundedCallAnswer>,
}

/// Whether re-running a truncated branch under `retry` can see more of it than
/// its first attempt under `first` did.
///
/// Two conditions. Every lane of the whole query's `parent` budget must still
/// have room, because a rescan walks the branch from its first file again and
/// stops at the first exhausted lane. And a *scan* lane must be raised: the
/// seed scan ledger admits each file's scan charges once per execution, so a
/// rescan reaches the truncation frontier for free and can spend the raised
/// cap on new files, while the row lanes are charged on every visit and a
/// rescan only re-spends what the first attempt already spent.
fn retry_can_progress(
    budget: &CodeQueryExecutionBudget,
    parent: CodeQueryExecutionLimits,
    retry: CodeQueryExecutionLimits,
    first: CodeQueryExecutionLimits,
) -> bool {
    let has_headroom = budget.scanned_files < parent.max_scanned_files
        && budget.scanned_source_bytes < parent.max_scanned_source_bytes
        && budget.fact_nodes.saturating_add(budget.examined_references) < parent.max_fact_nodes
        && budget.pipeline_rows.max(budget.provenance_steps) < parent.max_pipeline_rows
        && budget
            .call_declarations
            .saturating_add(budget.call_sites)
            .saturating_add(budget.call_terminals)
            < parent.max_call_answers;
    let raises_a_scan_lane = retry.max_scanned_files > first.max_scanned_files
        || retry.max_scanned_source_bytes > first.max_scanned_source_bytes
        || retry.max_fact_nodes > first.max_fact_nodes
        || retry.max_call_answers > first.max_call_answers;
    has_headroom && raises_a_scan_lane
}

#[allow(clippy::too_many_arguments)]
pub(super) fn execute_parallel_seed_union(
    plan: &PhysicalQueryPlan,
    token: QueryToken<'_>,
    node_id: PhysicalQueryNodeId,
    state: &mut QueryExecutionState<'_>,
    limits: CodeQueryExecutionLimits,
    terminal_cap: Option<usize>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    profile_branch: &Option<Vec<usize>>,
    profiling: bool,
) -> ParallelUnionExecution {
    let dependencies = plan.node(node_id).dependencies();
    let LogicalQueryOperator::Set {
        varies_representative,
        ..
    } = plan.logical_node(node_id).operator()
    else {
        unreachable!("parallel union implements a set operator");
    };
    debug_assert_eq!(dependencies.len(), 2);
    debug_assert!(dependencies.iter().all(|dependency| matches!(
        plan.node(*dependency).operator(),
        PhysicalQueryOperator::SeedScan
    )));
    debug_assert_ne!(dependencies[0], dependencies[1]);

    // The workers share this grant but have disjoint memo state.
    state.evict_seed_cache();

    let coordinator = FairSeedBudgetCoordinator::new(
        state.budget,
        limits,
        dependencies.len(),
        state.cancellation,
    );
    let analyzer = state.analyzer;
    let cancellation = state.cancellation;
    let scope = state.scope.clone();
    let scanned_languages = &state.scanned_languages;
    let receiver_budget_override = state.receiver_budget_override;
    let access_mode = state.access_mode;
    let retained_value_census = state.retained_value_census.clone();
    let structural_index_session = state.structural_index_session.clone();
    let structural_recovered_inventories = Arc::clone(&state.structural_recovered_inventories);
    let occurrence_cache = state.occurrence_cache.fork_empty();
    let environment_cache = state.environment_cache.fork_empty();
    let scheduler_workers = state.scheduler_workers;
    let base_budget = state.budget;
    let shared_memory_budget = state.memory_budget.clone();
    let memory_peak = state.memory_peak.clone();
    // A branch starts with the parent's target identity and refresh refusal.
    let import_refresh_refusal = state.import_refresh_refusal;
    let refused_differences = state.refused_differences;
    let authored_plan_prefix = &state.authored_plan_prefix;
    let capability_obligations = state.capability_obligations;
    let base_profile_branch = profile_branch.as_deref().unwrap_or_default().to_vec();
    let scheduled = BoundedReadyScheduler::new(scheduler_workers).run(
        dependencies.len(),
        cancellation,
        |branch| {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let lease = coordinator.lease(branch);
                let mut branch_state = QueryExecutionState {
                    initially_seed_sliced: state.initially_seed_sliced,
                    collect_consumed_coverage: state.collect_consumed_coverage,
                    sink_demand: None,
                    analyzer,
                    // Parallel union dependencies are seed scans only; receiver
                    // steps execute later against the parent workspace state.
                    workspace: None,
                    cancellation,
                    scope: scope.clone(),
                    refused_differences,
                    authored_plan_prefix: authored_plan_prefix.clone(),
                    capability_obligations,
                    refused_difference_global_clear: false,
                    scanned_languages: scanned_languages.clone(),
                    step_outputs: vec![0; plan.node_count()],
                    candidate_sites: HashSet::default(),
                    receiver_budget_override,
                    budget: base_budget,
                    memory_budget: shared_memory_budget.clone(),
                    memory_peak: memory_peak.clone(),
                    // Parallel union dependencies are seed scans only.
                    depth_bound_status: None,
                    depth_answers: Vec::new(),
                    seed_memo_enabled: true,
                    seed_cache: CaptureScopedMemo::default(),
                    // Parallel branches dedupe shared per-file charges
                    // through the coordinator ledger, not this one.
                    seed_scan_ledger: SeedScanLedger::default(),
                    indexed_declarations: IndexedDeclarations::default(),
                    reference_cache: ReferenceTraversalCache::default(),
                    occurrence_cache: occurrence_cache.fork_empty(),
                    environment_cache: environment_cache.fork_empty(),
                    configuration_cache: ConfigurationFactsTraversalCache::default(),
                    materialization_cache: materialization::MaterializationTraversalCache::default(
                    ),
                    edge_cache: EdgeTraversalCache::default(),
                    flow_state_cache: FlowStateTraversalCache::new(SemanticModelInput::capture(
                        state.analyzer,
                    )),
                    control_relation_cache:
                        control_relations::ControlRelationTraversalCache::default(),
                    branch_relation_cache: BranchRelationTraversalCache::default(),
                    cpp_expression_cache: HashMap::default(),
                    cpp_class_fact_cache: HashMap::default(),
                    cpp_class_declaration_cache: HashMap::default(),
                    rust_marker_impls_cache: rust_marker_impls::RustMarkerImplsCache::default(),
                    callable_metrics_cache: HashMap::default(),
                    failure_handler_state_cache: FailureHandlerStateCache::default(),
                    topology_cache: topology_rows::TopologyTraversalCache::default(),
                    rewrite_path_cache: RewritePathTraversalCache::default(),
                    path_cache: PathTraversalCache::default(),
                    call_cache: CallTraversalCache::default(),
                    call_binding_identity_request: state.call_binding_identity_request,
                    comparison_chain_operators: HashMap::default(),
                    receiver_facts: HashMap::default(),
                    receiver_service: None,
                    semantic: None,
                    pinned_row_artifacts: 0,
                    semantic_factory: Box::new(|| None),
                    call_shape_work: CodeQuerySemanticWork::default(),
                    import_graph: None,
                    import_graph_content: None,
                    import_refresh_refusal,
                    direct_import_layer: None,
                    direct_import_layer_content: None,
                    deferred_derived_builds: HashSet::default(),
                    cache_profile: profiling.then(QueryCacheProfile::default),
                    profile: profiling
                        .then(|| QueryExecutionProfile::new(plan, 0, scheduler_workers)),
                    retained_value_census: retained_value_census.clone(),
                    structural_index_session: structural_index_session.clone(),
                    structural_recovered_inventories: Arc::clone(&structural_recovered_inventories),
                    access_mode,
                    access_failure: None,
                    parallel_seed_budget: Some(lease.clone()),
                    java_write_sites: Default::default(),
                    scheduler_workers,
                    reuse: ReuseVerdict::Content,
                };
                let mut branch_diagnostics = Vec::new();
                let mut branch_path = profiling.then(|| {
                    let mut path = base_profile_branch.clone();
                    path.push(branch);
                    path
                });
                let execution = execute_plan(
                    plan,
                    token,
                    dependencies[branch],
                    &mut branch_state,
                    limits,
                    None,
                    &mut branch_diagnostics,
                    &mut branch_path,
                );
                lease.finish(branch_state.budget);
                debug_assert!(branch_state.import_graph.is_none());
                debug_assert!(branch_state.import_graph_content.is_none());
                debug_assert!(branch_state.direct_import_layer.is_none());
                debug_assert!(branch_state.direct_import_layer_content.is_none());
                debug_assert!(branch_state.deferred_derived_builds.is_empty());
                debug_assert!(
                    branch_state
                        .reference_cache
                        .inbound
                        .read(&memo_attribution(branch_state.analyzer), |cache| cache
                            .is_empty())
                );
                debug_assert!(
                    branch_state
                        .reference_cache
                        .outbound
                        .read(&memo_attribution(branch_state.analyzer), |cache| cache
                            .is_empty())
                );
                debug_assert!(
                    branch_state
                        .call_cache
                        .incoming
                        .read(&memo_attribution(branch_state.analyzer), |cache| cache
                            .is_empty())
                );
                debug_assert!(
                    branch_state
                        .call_cache
                        .outgoing
                        .read(&memo_attribution(branch_state.analyzer), |cache| cache
                            .is_empty())
                );
                let (operators, access_path) = branch_state.profile.take().map_or_else(
                    || (Vec::new(), QueryAccessPathProfile::default()),
                    |profile| (profile.operators, profile.access_path),
                );
                let reuse = branch_state.reuse.join(branch_state.cache_reuse());
                ParallelSeedBranchResult {
                    execution,
                    candidate_sites: std::mem::take(&mut branch_state.candidate_sites),
                    diagnostics: branch_diagnostics,
                    cache_profile: branch_state.cache_profile,
                    operators,
                    access_path,
                    access_failure: branch_state.access_failure,
                    reuse,
                }
            }));
            match result {
                Ok(result) => result,
                Err(payload) => {
                    coordinator.fail();
                    std::panic::resume_unwind(payload)
                }
            }
        },
    );

    let mut scheduler_profile = scheduled.profile;
    scheduler_profile.budget_wait_ns = coordinator.wait_ns();
    let dependency_wait_ns = scheduler_profile.coordinator_wait_ns;
    let scheduling_overhead_ns = scheduler_profile.dispatch_overhead_ns;
    if let Some(profile) = &mut state.profile {
        profile.record_scheduler_run(scheduler_profile);
    }

    let mut input_rows = 0usize;
    let mut branches = Vec::with_capacity(dependencies.len());
    let mut truncated = false;
    let mut cancelled_child = None;
    let prefix_started = profiling.then(Instant::now);
    let qualifying_diagnostic_start = diagnostics.len();
    for (branch, mut result) in scheduled.results.into_iter().enumerate() {
        input_rows = input_rows.saturating_add(result.execution.rows.len());
        let contributes_to_public_prefix = cancelled_child.is_none();
        if contributes_to_public_prefix {
            prefix_branch_rows(
                &mut result.execution,
                branch,
                state,
                &mut result.diagnostics,
            );
            prefix_branch_diagnostics(&mut result.diagnostics, branch);
            diagnostics.append(&mut result.diagnostics);
            truncated |= result.execution.is_truncated();
        }

        state.candidate_sites.extend(result.candidate_sites);
        if let (Some(parent), Some(branch_cache)) = (&mut state.cache_profile, result.cache_profile)
        {
            *parent = parent.saturating_add(branch_cache);
        }
        if let Some(profile) = &mut state.profile {
            profile.operators.extend(result.operators);
            profile.access_path =
                std::mem::take(&mut profile.access_path).saturating_add(result.access_path);
        }
        if state.access_failure.is_none() {
            state.access_failure = result.access_failure;
        }
        // Every branch ran under this capture, including one after a
        // cancelled branch that contributes no rows.
        state.reuse.join_in(result.reuse);
        if contributes_to_public_prefix {
            if result.execution.is_cancelled() {
                cancelled_child = Some(result.execution);
            } else {
                branches.push(result.execution);
            }
        }
    }
    state.budget = coordinator.committed_budget();
    // The coordinator's seed admissions belong to the same budget scope as
    // subsequent steps and finalization after the parallel branches join.
    let admitted = {
        let mut shared = coordinator
            .state
            .lock()
            .expect("fair seed budget lock poisoned");
        std::mem::take(&mut shared.ledger)
    };
    for (file, mut record) in admitted.scanned {
        record.seed_visible = false;
        state.seed_scan_ledger.scanned.entry(file).or_insert(record);
    }
    let mut merge_ns = prefix_started.map(elapsed_ns).unwrap_or(0);

    if let Some(mut child) = cancelled_child {
        for branch in branches {
            child.gap_sites.merge(branch.gap_sites);
        }
        return ParallelUnionExecution {
            execution: child,
            input_rows,
            rows_visited: input_rows,
            rows_discarded: None,
            temporary_capacity_bytes_lower_bound: 0,
            operator_truncated: false,
            dependency_wait_ns,
            scheduling_overhead_ns,
            merge_ns,
        };
    }

    let merge_started = profiling.then(Instant::now);
    let (mut execution, merge_measurement) = merge_set_executions(
        SetOperator::Union,
        branches,
        *varies_representative,
        false,
        profiling,
        state,
        diagnostics,
    );
    let can_discharge_receipt = (matches!(
        execution.gap_receipt,
        GapReceipt::Gap(GapAttribution::Files(_) | GapAttribution::FilesWithCauses { .. })
    ) || execution.gap_evidence.qualifying_file_overflow())
        && !execution.is_truncated()
        && !execution.is_cancelled()
        && execution
            .gap_evidence
            .accounts_for_diagnostics(&diagnostics[qualifying_diagnostic_start..]);
    let rows = &mut execution.rows;
    discharge_decided_qualifying_sites(
        rows.iter().filter_map(qualifying_pipeline_site),
        diagnostics,
        qualifying_diagnostic_start,
    );
    if can_discharge_receipt {
        (execution.gap_receipt, execution.gap_evidence) = execution
            .gap_evidence
            .after_qualifying_discharge(&diagnostics[qualifying_diagnostic_start..]);
    }
    if let Some(started) = merge_started {
        merge_ns = merge_ns.saturating_add(elapsed_ns(started));
    }
    let mut rows_discarded = merge_measurement
        .as_ref()
        .map(|measurement| measurement.rows_discarded);
    let temporary_capacity_bytes_lower_bound = merge_measurement
        .map(|measurement| measurement.temporary_capacity_bytes_lower_bound)
        .unwrap_or_default();
    let mut operator_truncated = false;
    if let Some(cap) = terminal_cap
        && rows.len() > cap
    {
        operator_truncated = true;
        rows_discarded = Some(
            rows_discarded
                .unwrap_or_default()
                .saturating_add(rows.len() - cap),
        );
        rows.truncate(cap);
    }
    if truncated {
        execution.mark_truncated();
    }
    execution.release_discarded_rows();
    ParallelUnionExecution {
        execution,
        input_rows,
        rows_visited: input_rows,
        rows_discarded,
        temporary_capacity_bytes_lower_bound,
        operator_truncated,
        dependency_wait_ns,
        scheduling_overhead_ns,
        merge_ns,
    }
}

pub(super) fn push_operator_termination(
    terminations: &mut Option<Vec<QueryOperatorTermination>>,
    termination: QueryOperatorTermination,
) {
    if let Some(terminations) = terminations
        && !terminations.contains(&termination)
    {
        terminations.push(termination);
    }
}

pub(super) fn append_diagnostic_terminations(
    terminations: &mut Option<Vec<QueryOperatorTermination>>,
    diagnostics: &[CodeQueryDiagnostic],
) {
    for diagnostic in diagnostics {
        if matches!(
            diagnostic.impact,
            CodeQueryDiagnosticImpact::DeclaredNonExhaustive | CodeQueryDiagnosticImpact::Advisory
        ) {
            continue;
        }
        let termination = match diagnostic.code {
            // Cancellation ownership is classified from the executor state
            // below. A diagnostic can be emitted or replayed by a parent that
            // only observed a cancelled dependency, so prose provenance is
            // not sufficient to call it operator-local work.
            CodeQueryDiagnosticCode::Cancelled
            | CodeQueryDiagnosticCode::RenderedCapturesTruncated => None,
            CodeQueryDiagnosticCode::ExecutionBudgetExhausted => {
                Some(QueryOperatorTermination::ExecutionBudget)
            }
            CodeQueryDiagnosticCode::PipelineBudgetExhausted
            | CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted => {
                Some(QueryOperatorTermination::PipelineBudget)
            }
            CodeQueryDiagnosticCode::ImportGraphBudgetExhausted => {
                Some(QueryOperatorTermination::ImportGraphBudget)
            }
            CodeQueryDiagnosticCode::ResultLimitReached => {
                Some(QueryOperatorTermination::ResultLimit)
            }
            CodeQueryDiagnosticCode::CallRelationBudgetExhausted
            | CodeQueryDiagnosticCode::CallRelationCandidateLimit
            | CodeQueryDiagnosticCode::ReferenceSourceBytesTruncated
            | CodeQueryDiagnosticCode::ReferenceCandidateFilesTruncated
            | CodeQueryDiagnosticCode::ReferenceCandidatesOmitted
            | CodeQueryDiagnosticCode::ReferenceCallsiteLimit
            | CodeQueryDiagnosticCode::UsesCandidateLimit
            | CodeQueryDiagnosticCode::SemanticBudgetExhausted
            | CodeQueryDiagnosticCode::ResolutionBudgetExhausted
            | CodeQueryDiagnosticCode::TypestateBindingPlanBudgetExhausted
            | CodeQueryDiagnosticCode::TypestateSolverBudgetExhausted
            | CodeQueryDiagnosticCode::TypestateFindingBudgetExhausted
            | CodeQueryDiagnosticCode::TypestateWitnessTruncated
            | CodeQueryDiagnosticCode::ValueFlowSolverBudgetExhausted
            | CodeQueryDiagnosticCode::ValueFlowWitnessTruncated
            | CodeQueryDiagnosticCode::TypeFlowWitnessTruncated => {
                Some(QueryOperatorTermination::AnalysisLimit)
            }
            CodeQueryDiagnosticCode::TaintFindingTruncated => {
                Some(QueryOperatorTermination::AnalysisLimit)
            }
            CodeQueryDiagnosticCode::UnsupportedStructuralFeature
            | CodeQueryDiagnosticCode::MissingStructuralAdapter
            | CodeQueryDiagnosticCode::UnsupportedImportAnalysis
            | CodeQueryDiagnosticCode::DynamicImportTarget
            | CodeQueryDiagnosticCode::UsesParserUnsupported
            | CodeQueryDiagnosticCode::SemanticWorkspaceRequired
            | CodeQueryDiagnosticCode::SemanticCapabilityUnsupported
            | CodeQueryDiagnosticCode::TypestateCapabilityUnsupported
            | CodeQueryDiagnosticCode::ValueFlowCapabilityUnsupported
            | CodeQueryDiagnosticCode::OccurrenceRoleUnsupported
            | CodeQueryDiagnosticCode::EnvironmentAxisUnsupported
            | CodeQueryDiagnosticCode::MaterializationAxisUnsupported
            | CodeQueryDiagnosticCode::IdentityAxisUnsupported => {
                Some(QueryOperatorTermination::UnsupportedAnalysis)
            }
            CodeQueryDiagnosticCode::OccurrenceRowBudgetExhausted
            | CodeQueryDiagnosticCode::EnvironmentRowBudgetExhausted
            | CodeQueryDiagnosticCode::MaterializationRowBudgetExhausted
            | CodeQueryDiagnosticCode::EffectBudgetExhausted => {
                Some(QueryOperatorTermination::AnalysisLimit)
            }
            CodeQueryDiagnosticCode::UsesCandidateUnavailable
            | CodeQueryDiagnosticCode::UsesCandidateIncomplete
            | CodeQueryDiagnosticCode::UsesCandidateUnresolved
            | CodeQueryDiagnosticCode::UsesReferenceProjectionMissing
            | CodeQueryDiagnosticCode::UsesDefinitionProjectionMissing
            | CodeQueryDiagnosticCode::UsesInverseUnconfirmed
            | CodeQueryDiagnosticCode::UsesIndexedSourceUnavailable
            | CodeQueryDiagnosticCode::UsesTargetRangeUnavailable
            | CodeQueryDiagnosticCode::SemanticResultsOmitted
            | CodeQueryDiagnosticCode::SourceAdmissionRefused
            | CodeQueryDiagnosticCode::SemanticAnalysisPartial
            | CodeQueryDiagnosticCode::ModelTypeIdConflict
            | CodeQueryDiagnosticCode::SemanticPackAcquisitionPending
            | CodeQueryDiagnosticCode::SemanticPackActivationFailed
            | CodeQueryDiagnosticCode::CallBindingDispatchPartial
            | CodeQueryDiagnosticCode::CallBindingSelectorRejected
            | CodeQueryDiagnosticCode::SemanticProviderFailed
            | CodeQueryDiagnosticCode::UnresolvedProtocolReference
            | CodeQueryDiagnosticCode::TypestateRegistrationStale
            | CodeQueryDiagnosticCode::TypestateHandleStale
            | CodeQueryDiagnosticCode::TypestateRootMismatch
            | CodeQueryDiagnosticCode::TypestateAnalysisPartial
            | CodeQueryDiagnosticCode::TypestateProviderFailed
            | CodeQueryDiagnosticCode::UnresolvedValueFlowPlanReference
            | CodeQueryDiagnosticCode::ValueFlowRegistrationStale
            | CodeQueryDiagnosticCode::ValueFlowHandleStale
            | CodeQueryDiagnosticCode::ValueFlowRootMismatch
            | CodeQueryDiagnosticCode::ValueFlowAnalysisPartial
            | CodeQueryDiagnosticCode::ValueFlowProviderFailed
            | CodeQueryDiagnosticCode::TypeFlowWitnessUnavailable
            | CodeQueryDiagnosticCode::UnresolvedTaintResultReference
            | CodeQueryDiagnosticCode::TaintRegistrationStale
            | CodeQueryDiagnosticCode::TaintHandleStale
            | CodeQueryDiagnosticCode::TaintRootMismatch
            | CodeQueryDiagnosticCode::TaintPlanReportMismatch
            | CodeQueryDiagnosticCode::TaintProjectionFailed
            | CodeQueryDiagnosticCode::ReceiverAnalysisPartial
            | CodeQueryDiagnosticCode::ReceiverAnalysisFailed
            | CodeQueryDiagnosticCode::CallRelationParseFailed
            | CodeQueryDiagnosticCode::CallRelationCandidatesOmitted
            | CodeQueryDiagnosticCode::CallRelationAnalysisFailed
            | CodeQueryDiagnosticCode::ReferenceAnalysisFailed
            | CodeQueryDiagnosticCode::ReferenceKindUndecided
            | CodeQueryDiagnosticCode::EnclosingPatternUndecided
            | CodeQueryDiagnosticCode::OccurrenceResolutionIncomplete
            | CodeQueryDiagnosticCode::EnvironmentDerivationIncomplete
            | CodeQueryDiagnosticCode::EnvironmentBoundedWorkLimit
            | CodeQueryDiagnosticCode::MaterializationDerivationIncomplete
            | CodeQueryDiagnosticCode::ResolutionTraceIncomplete
            | CodeQueryDiagnosticCode::PythonHierarchyDerivationIncomplete
            | CodeQueryDiagnosticCode::EdgeAxisUnsupported
            | CodeQueryDiagnosticCode::EdgeDerivationIncomplete
            | CodeQueryDiagnosticCode::FlowStateAxisUnsupported
            | CodeQueryDiagnosticCode::FlowStateDerivationIncomplete
            | CodeQueryDiagnosticCode::RewriteDomainUnsupported
            | CodeQueryDiagnosticCode::RewritePathDerivationIncomplete
            | CodeQueryDiagnosticCode::ControlRelationDerivationIncomplete
            | CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete
            | CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete
            | CodeQueryDiagnosticCode::LoopRelationDerivationIncomplete
            | CodeQueryDiagnosticCode::FailureHandlerDerivationIncomplete
            | CodeQueryDiagnosticCode::StatementReachabilityDerivationIncomplete
            | CodeQueryDiagnosticCode::PendingCleanupFlowDerivationIncomplete
            | CodeQueryDiagnosticCode::ControlRelationExitPartitionPartial
            | CodeQueryDiagnosticCode::TopologyDerivationIncomplete
            | CodeQueryDiagnosticCode::TopologyOwnershipAmbiguous
            | CodeQueryDiagnosticCode::PathDerivationIncomplete
            | CodeQueryDiagnosticCode::EffectDerivationIncomplete
            | CodeQueryDiagnosticCode::ResultContractDerivationIncomplete
            | CodeQueryDiagnosticCode::ResultObligationDerivationIncomplete
            | CodeQueryDiagnosticCode::CallShapeCoverageIncomplete
            | CodeQueryDiagnosticCode::StructuralRoleCoverageIncomplete
            | CodeQueryDiagnosticCode::QualifyingTypeUnresolved
            | CodeQueryDiagnosticCode::IdenticalCapturesOpen
            | CodeQueryDiagnosticCode::MemberFormUndecided
            | CodeQueryDiagnosticCode::RowPredicateUndecided
            | CodeQueryDiagnosticCode::JsxProjectionIncomplete
            | CodeQueryDiagnosticCode::CrossDomainBindingUnproven
            | CodeQueryDiagnosticCode::CrossDomainKeyUnsupported
            | CodeQueryDiagnosticCode::CrossDomainDocumentIncomplete => {
                Some(QueryOperatorTermination::AnalysisIncomplete)
            }
            CodeQueryDiagnosticCode::CrossDomainCorrelationAmbiguous
            | CodeQueryDiagnosticCode::InvalidPlan
            | CodeQueryDiagnosticCode::NoEnclosingProcedure
            | CodeQueryDiagnosticCode::CallRelationTargetsAmbiguous
            | CodeQueryDiagnosticCode::ReferenceTargetsAmbiguous
            | CodeQueryDiagnosticCode::UsesTargetsAmbiguous
            | CodeQueryDiagnosticCode::HierarchyIncomplete
            | CodeQueryDiagnosticCode::WorkspaceSemanticModelsNotLoaded
            | CodeQueryDiagnosticCode::PolicyDeclaredProvenSubset
            | CodeQueryDiagnosticCode::BroadQuery
            | CodeQueryDiagnosticCode::KindExcludedName
            | CodeQueryDiagnosticCode::WherePatternMatchedNoFiles
            | CodeQueryDiagnosticCode::SemanticIrStillPreparing
            | CodeQueryDiagnosticCode::SemanticIrNotPrepared
            | CodeQueryDiagnosticCode::StepProducedNoRows
            | CodeQueryDiagnosticCode::DerivedCacheRebuilt
            | CodeQueryDiagnosticCode::PresentationRowsRefused
            | CodeQueryDiagnosticCode::PresentationOwnerUnavailable => None,
        };
        if let Some(termination) = termination {
            push_operator_termination(terminations, termination);
        }
    }
}

/// Attribute the diagnostics one authored step just pushed to that step, and
/// say why the step turned a non-empty input into no rows.
///
/// Only a whole-query execution reports the empty step: one seed-file unit
/// producing nothing is normal when another file produces rows, so a unit
/// slice stays silent and the whole execution is the single reporter.
fn attribute_step_diagnostics(
    authored_step_index: Option<usize>,
    step: &QueryStep,
    advisory_input_rows: Option<usize>,
    stepped: &PlanExecution,
    state: &QueryExecutionState<'_>,
    own_diagnostic_start: usize,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) {
    let step_index = authored_step_index.expect("an authored step node records its index");
    let step_op = step.label();
    for diagnostic in &mut diagnostics[own_diagnostic_start..] {
        if diagnostic.step_index.is_none() {
            diagnostic.step_index = Some(step_index);
            diagnostic.step_op = Some(step_op.to_string());
        }
    }
    let Some(input_rows) = advisory_input_rows else {
        return;
    };
    if input_rows == 0
        || !stepped.rows.is_empty()
        || stepped.is_cancelled()
        || state.scope.seed_files().is_some()
        || state.scope.intersect_prefix_capture().is_some()
    {
        return;
    }
    let mut cause_codes = Vec::new();
    for diagnostic in &diagnostics[own_diagnostic_start..] {
        if diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete
            && !cause_codes.contains(&diagnostic.code)
        {
            cause_codes.push(diagnostic.code);
        }
    }
    // A step that stopped on its own bound without a typed reason still left
    // its answer open, so it is not a proof that nothing matched.
    let (no_rows_reason, message) = if !cause_codes.is_empty() || stepped.is_truncated() {
        (
            CodeQueryStepNoRowsReason::Incomplete,
            brokk_bifrost_core::bounded_prose!(
                "step `{step_op}` produced 0 rows from {input_rows} input row(s) after incomplete step execution"
            ),
        )
    } else if step_selects_input_rows(step) {
        (
            CodeQueryStepNoRowsReason::AllInputsFiltered,
            brokk_bifrost_core::bounded_prose!(
                "step `{step_op}` rejected all {input_rows} input row(s)"
            ),
        )
    } else {
        (
            CodeQueryStepNoRowsReason::NoMatchingRows,
            brokk_bifrost_core::bounded_prose!(
                "step `{step_op}` found no rows for {input_rows} input row(s)"
            ),
        )
    };
    diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness: Incompleteness::Content,
        code: CodeQueryDiagnosticCode::StepProducedNoRows,
        impact: CodeQueryDiagnosticImpact::Advisory,
        branch: Vec::new(),
        language: "workspace",
        message,
        source: None,
        related: Vec::new(),
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
        step_index: Some(step_index),
        step_op: Some(step_op.to_string()),
        no_rows_reason: Some(no_rows_reason),
        cause_codes: if no_rows_reason == CodeQueryStepNoRowsReason::Incomplete {
            cause_codes
        } else {
            Vec::new()
        },
    }));
}

/// A step whose own predicate keeps or rejects each input row, so its input
/// rows are exactly the candidates it can reject. Relation steps expand their
/// input into candidates internally and report no pre-filter count.
fn step_selects_input_rows(step: &QueryStep) -> bool {
    matches!(
        step,
        QueryStep::Filter(_)
            | QueryStep::IdenticalCaptures { .. }
            | QueryStep::ResolvedCall(_)
            | QueryStep::ResolvedValue(_)
            | QueryStep::CallArgument(_)
            | QueryStep::SiblingArgument { .. }
    )
}

/// A transient row-equivalence proof shared by whole and seed-unit unions.
/// It never enters a memo or serialized unit product.
pub(super) struct QualifyingDischargeSite {
    pub path: String,
    pub start_byte: usize,
    pub end_byte: usize,
    pub empty_captures: bool,
    pub first_branch: Option<Vec<usize>>,
}

fn qualifying_pipeline_site(row: &PipelineRow) -> Option<QualifyingDischargeSite> {
    let PipelineValue::StructuralMatch(value) = &row.value else {
        return None;
    };
    if value.fact_match.reported_range.is_some() {
        return None;
    }
    let span = value.fact_match.display_span(&value.facts);
    Some(QualifyingDischargeSite {
        path: crate::path_utils::workspace_relative_slash_path(value.file.rel_path()),
        start_byte: span.start_byte,
        end_byte: span.end_byte,
        empty_captures: value.fact_match.captures.is_empty(),
        first_branch: row.traces.iter().map(|trace| &trace.branch).min().cloned(),
    })
}

/// A union is complete at a site if one of its branches proves a match there.
/// Other sites and unrelated diagnostics retain their incompleteness.
pub(super) fn discharge_decided_qualifying_sites(
    sites: impl IntoIterator<Item = QualifyingDischargeSite>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    start: usize,
) {
    if !diagnostics[start..]
        .iter()
        .any(|diagnostic| diagnostic.code == CodeQueryDiagnosticCode::QualifyingTypeUnresolved)
    {
        return;
    }
    let mut decided = std::collections::HashMap::new();
    for site in sites {
        decided
            .entry((site.path, site.start_byte, site.end_byte))
            .or_insert_with(Vec::new)
            .push((site.empty_captures, site.first_branch));
    }
    let mut index = 0;
    diagnostics.retain(|diagnostic| {
        let current = index;
        index += 1;
        current < start
            || diagnostic.code != CodeQueryDiagnosticCode::QualifyingTypeUnresolved
            || diagnostic.source.as_ref().is_none_or(|source| {
                diagnostic.withheld_rows_path.as_deref() != Some(source.path.as_str())
                    || !decided
                        .get(&(source.path.clone(), source.start_byte, source.end_byte))
                        .is_some_and(|proofs| {
                            proofs.iter().any(|(empty_captures, first_branch)| {
                                // A capture-free unknown cannot change a capture-free
                                // winner. A captured winner is stable only if it is
                                // already earlier than the unknown branch.
                                *empty_captures
                                    || first_branch
                                        .as_ref()
                                        .is_some_and(|branch| branch < &diagnostic.branch)
                            })
                        })
            })
    });
}

#[cfg(test)]
mod diagnostic_origin_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#15246: clearing withheld row attribution must preserve the diagnostic origin")]
    fn forgetting_withheld_paths_preserves_origins() {
        let mut diagnostic: CodeQueryDiagnostic = serde_json::from_value(serde_json::json!({
            "code": "semantic_analysis_partial", "impact": "incomplete",
            "incompleteness": "content", "language": "python",
            "message": "partial source",
            "withheld_rows_path": "f.py"
        }))
        .unwrap();
        diagnostic = CodeQueryDiagnostic::new(diagnostic);
        let origin_paths = DiagnosticOriginPaths::single_portable_path("f.py");
        assert_eq!(diagnostic.origin_paths(), &origin_paths);
        forget_withheld_rows_paths(std::slice::from_mut(&mut diagnostic));
        assert_eq!(diagnostic.withheld_rows_path, None);
        assert_eq!(diagnostic.origin_paths(), &origin_paths);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22034: Python member occurrence spelling is the attribute token"
    )]
    fn python_member_position_raw_spelling_is_the_attribute_token() {
        use crate::analyzer::TestProject;
        use crate::analyzer::structural::occurrence_rows::occurrences_for_file;
        use brokk_bifrost_python_analysis::PythonAnalyzer;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let file = ProjectFile::new(root.clone(), "main.py");
        let source = "obj.foo\nobj.__x\n";
        file.write(source).unwrap();
        let analyzer = PythonAnalyzer::from_project(TestProject::new(root, Language::Python));
        let rows = occurrences_for_file(&analyzer, &file, &CancellationToken::default())
            .unwrap()
            .rows;
        for expected in ["foo", "__x"] {
            let row = rows
                .iter()
                .find(|row| {
                    row.role == OccurrenceRole::MemberPosition && row.raw_spelling == expected
                })
                .expect("member occurrence");
            assert_eq!(&source[row.range.start_byte..row.range.end_byte], expected);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22034: open Python member candidates preserve disjoint class fields"
    )]
    fn except_22034_preserves_disjoint_python_class_fields() {
        use crate::structural::search::tests::inline_project::InlineTestProject;
        let fixture = InlineTestProject::with_language(Language::Python)
            .with_git()
            .file(".gitignore", ".bifrost/cache/\n")
            .file("app.py", "from missing import *\nclass Router:\n    routes = []\n    def add(self, route):\n        self.__dict__.update(state)\n        setattr(obj, name, 1)\n        self.routes.append(route)\n")
            .file("sheet.py", "class SameFileOther:\n    items = []\nclass Sheet:\n    cells = []\n    class Cursor:\n        @property\n        @vendor.hook\n        def setup(self):\n            self.cells = []\n")
            .build();
        let project = fixture.project_dyn();
        let workspace = WorkspaceAnalyzer::build_persisted(project.clone(), Default::default())
            .expect("cold persisted workspace");
        let query = CodeQuery::from_sexp(r#"(except
          (enclosing-decl (language python (assignment :left (identifier) :right (collection_literal))))
          (candidate-target (filter :where ((outcome eq selected)) (candidates-of
            (occurrences-in :class reference :role member_position (language python
              (inside (assignment :left (field_access :object (identifier (name "self"))))
                      (field_access :object (identifier (name "self"))))))))))"#).unwrap();
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        let names: Vec<_> = result
            .results
            .iter()
            .filter_map(|row| match &row.value {
                CodeQueryResultValue::Declaration { value } => Some(value.fq_name.as_str()),
                _ => None,
            })
            .collect();
        assert!(
            names.iter().any(|s| s.ends_with("Router.routes")),
            "{result:#?}"
        );
        assert!(
            names.iter().any(|s| s.ends_with("SameFileOther.items")),
            "{result:#?}"
        );
        assert!(
            !names.iter().any(|s| s.ends_with("Sheet.cells")),
            "{result:#?}"
        );
        assert!(
            matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
            "{result:#?}"
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code() == CodeQueryDiagnosticCode::ResolutionTraceIncomplete),
            "{result:#?}"
        );
        let cold_names: Vec<_> = names.iter().map(|s| (*s).to_owned()).collect();
        let cold_diagnostics: Vec<_> = result.diagnostics.iter().map(|d| d.code()).collect();
        drop(workspace);
        let reopened = WorkspaceAnalyzer::build_persisted(project, Default::default())
            .expect("reopen persisted workspace");
        let warm = execute_workspace(
            &reopened,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        let warm_names: Vec<_> = warm
            .results
            .iter()
            .filter_map(|row| match &row.value {
                CodeQueryResultValue::Declaration { value } => Some(value.fq_name.clone()),
                _ => None,
            })
            .collect();
        let warm_diagnostics: Vec<_> = warm.diagnostics.iter().map(|d| d.code()).collect();
        assert_eq!(cold_names, warm_names);
        assert_eq!(cold_diagnostics, warm_diagnostics);
        assert!(matches!(
            warm.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ));

        let multiple = InlineTestProject::with_language(Language::Python)
            .file("app.py", "class Router:\n    routes = []\nclass Sheet:\n    cells = []\nclass Other:\n    items = []\n")
            .file("first.py", "class Cursor:\n    @property\n    @vendor.hook\n    def f(self):\n        self.cells = []\n")
            .file("second.py", "class Cursor:\n    @property\n    @vendor.hook\n    def f(self):\n        self.items = []\n")
            .build();
        let multiple_workspace = multiple.workspace_analyzer(Default::default());
        let union = execute_workspace(
            &multiple_workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        let union_names: Vec<_> = union
            .results
            .iter()
            .filter_map(|row| match &row.value {
                CodeQueryResultValue::Declaration { value } => Some(value.fq_name.as_str()),
                _ => None,
            })
            .collect();
        assert!(
            union_names
                .iter()
                .any(|name| name.ends_with("Router.routes")),
            "{union:#?}"
        );
        assert!(
            !union_names
                .iter()
                .any(|name| name.ends_with("Sheet.cells") || name.ends_with("Other.items")),
            "{union:#?}"
        );
        assert!(
            matches!(union.completion(), CodeQueryCompletion::Incomplete { .. }),
            "{union:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22034: optional proof memory refusal stays incomplete without truncation and does not poison a later query"
    )]
    fn except_22034_optional_memory_refusal_recovers() {
        use crate::structural::search::tests::inline_project::InlineTestProject;
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        let mut app = String::from("class Router:\n");
        for n in 0..32 {
            app.push_str(&format!("    field_{n} = []\n"));
        }
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("app.py", app)
            .file("sheet.py", "class Sheet:\n    cells = []\n    class Cursor:\n        @property\n        @vendor.hook\n        def setup(self):\n            self.cells = []\n")
            .build();
        let workspace = fixture.workspace_analyzer(Default::default());
        let query = CodeQuery::from_sexp(r#"(except
          (enclosing-decl (language python (assignment :left (identifier) :right (collection_literal))))
          (candidate-target (filter :where ((outcome eq selected)) (candidates-of
            (occurrences-in :class reference :role member_position (language python
              (inside (assignment :left (field_access :object (identifier (name "self"))))
                      (field_access :object (identifier (name "self"))))))))))"#).unwrap();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
        let run = |budget| {
            execute_code_query_unit(
                workspace.analyzer(),
                &flow,
                Some(&workspace),
                &query,
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::whole_workspace().with_execution_memory_budget(budget),
            )
        };
        let roomy = ExecutionMemoryBudget::new(64 * 1024 * 1024, None);
        let baseline = run(roomy);
        assert_eq!(baseline.rows.len(), 32, "{baseline:#?}");
        drop(baseline);
        let budget = ExecutionMemoryBudget::new(64 * 1024 * 1024, None);
        TEST_EXCEPT_OPTIONAL_PRESSURE.with(|enabled| enabled.set(true));
        let tight = run(budget.clone());
        TEST_EXCEPT_OPTIONAL_PRESSURE.with(|enabled| enabled.set(false));
        assert!(!tight.truncated && tight.rows.is_empty(), "{tight:#?}");
        assert_eq!(tight.reuse, EXECUTION_DEPENDENT);
        assert!(
            !tight
                .diagnostics
                .iter()
                .any(|d| d.code == CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted),
            "{tight:#?}"
        );
        drop(tight);
        assert_eq!(budget.local_live_bytes(), 0);
        let recovered = run(ExecutionMemoryBudget::new(64 * 1024 * 1024, None));
        assert_eq!(recovered.rows.len(), 32, "{recovered:#?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22034: unsupported Python member spellings keep differences globally open"
    )]
    fn except_22034_nonordinary_members_fail_closed() {
        use crate::structural::search::tests::inline_project::InlineTestProject;
        let query = CodeQuery::from_sexp(r#"(except
          (enclosing-decl (language python (assignment :left (identifier) :right (collection_literal))))
          (candidate-target (filter :where ((outcome eq selected)) (candidates-of
            (occurrences-in :class reference :role member_position (language python
              (inside (assignment :left (field_access :object (identifier (name "self"))))
                      (field_access :object (identifier (name "self"))))))))))"#).unwrap();
        for spelling in ["\u{1d4b8}\u{1d452}\u{1d4c1}\u{1d4c1}\u{1d4c8}", "__x"] {
            let sheet = format!(
                "class \u{1d49e}:\n    @property\n    @vendor.hook\n    def setup(self):\n        self.{spelling} = []\n"
            );
            let fixture = InlineTestProject::with_language(Language::Python)
                .file("app.py", "class Router:\n    routes = []\n")
                .file("sheet.py", sheet)
                .build();
            let workspace = fixture.workspace_analyzer(Default::default());
            let result = execute_workspace(
                &workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::new(),
                &query,
            );
            assert!(result.results.is_empty(), "{spelling}: {result:#?}");
            assert!(
                result
                    .diagnostics
                    .iter()
                    .any(|d| d.code() == CodeQueryDiagnosticCode::ResolutionTraceIncomplete),
                "{spelling}: {result:#?}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22034: selected target branches cannot certify nested candidate traces"
    )]
    fn except_22034_branch_shapes_require_selected_non_nested_candidates() {
        let seed = "(occurrences-in :class reference :role member_position (language python (field_access)))";
        let selected = format!(
            "(candidate-target (filter :where ((outcome eq selected)) (candidates-of {seed})))"
        );
        let without_selection = format!("(candidate-target (candidates-of {seed}))");
        let nested = format!(
            "(candidate-target (filter :where ((outcome eq selected)) (candidates-of (occurrences-in :class reference :role member_position (file-of {selected})))))"
        );
        for (source, expected) in [
            (selected, true),
            (without_selection, false),
            (nested, false),
        ] {
            let query = CodeQuery::from_sexp(&source).unwrap();
            let plan = PhysicalQueryPlan::select(LogicalQueryPlan::lower(&query).unwrap());
            let mut root = plan.root();
            while matches!(
                plan.logical_node(root).operator(),
                LogicalQueryOperator::Limit { .. }
            ) {
                root = plan.node(root).dependencies()[0];
            }
            assert_eq!(
                branch_maps_open_candidates_to_target_declarations(&plan, root),
                expected,
                "{source}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22034: unsupported open candidate branches cannot retain declarations"
    )]
    fn except_22034_unsupported_branches_clear_results() {
        use crate::structural::search::tests::inline_project::InlineTestProject;
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("app.py", "class Router:\n    routes = []\n")
            .file("sheet.py", "class Sheet:\n    cells = []\n    class Cursor:\n        @property\n        @vendor.hook\n        def setup(self):\n            self.cells = []\n")
            .build();
        let workspace = fixture.workspace_analyzer(Default::default());
        let left = "(enclosing-decl (language python (assignment :left (identifier) :right (collection_literal))))";
        let seed = "(occurrences-in :class reference :role member_position (language python (inside (assignment :left (field_access :object (identifier (name \"self\")))) (field_access :object (identifier (name \"self\"))))))";
        let selected = format!(
            "(candidate-target (filter :where ((outcome eq selected)) (candidates-of {seed})))"
        );
        let unsupported = [
            format!("(occurrence-target {seed})"),
            format!(
                "(candidate-target (filter :where ((outcome eq selected)) (candidates-of (occurrences-in :class reference :role member_position (file-of {selected})))))"
            ),
        ];
        for right in unsupported {
            let query = CodeQuery::from_sexp(&format!("(except {left} {right})")).unwrap();
            let result = execute_workspace(
                &workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::new(),
                &query,
            );
            assert!(result.results.is_empty(), "{right}: {result:#?}");
            assert!(
                matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
                "{right}: {result:#?}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22034: more than 256 open member sites cannot certify exclusions"
    )]
    fn except_22034_open_site_overflow_clears_results() {
        use crate::structural::search::tests::inline_project::InlineTestProject;
        let mut sheet = String::from(
            "class Sheet:\n    cells = []\n    class Cursor:\n        @property\n        @vendor.hook\n        def setup(self):\n",
        );
        for _ in 0..257 {
            sheet.push_str("            self.cells = []\n");
        }
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("app.py", "class Router:\n    routes = []\n")
            .file("sheet.py", sheet)
            .build();
        let workspace = fixture.workspace_analyzer(Default::default());
        let query = CodeQuery::from_sexp(r#"(except
          (enclosing-decl (language python (assignment :left (identifier) :right (collection_literal))))
          (candidate-target (filter :where ((outcome eq selected)) (candidates-of
            (occurrences-in :class reference :role member_position (language python
              (inside (assignment :left (field_access :object (identifier (name "self"))))
                      (field_access :object (identifier (name "self"))))))))))"#).unwrap();
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        assert!(result.results.is_empty(), "{result:#?}");
        assert!(
            matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
            "{result:#?}"
        );
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code() == CodeQueryDiagnosticCode::ResolutionTraceIncomplete),
            "{result:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22034: value reference gaps cannot certify member candidates"
    )]
    fn except_22034_non_member_reference_gap_clears_results() {
        use crate::structural::search::tests::inline_project::InlineTestProject;
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("app.py", "class Router:\n    routes = []\n")
            .file(
                "site.py",
                "from missing import *\ndef f():\n    return missing_name\n",
            )
            .build();
        let workspace = fixture.workspace_analyzer(Default::default());
        let query = CodeQuery::from_sexp(r#"(except
          (enclosing-decl (language python (assignment :left (identifier) :right (collection_literal))))
          (candidate-target (filter :where ((outcome eq selected)) (candidates-of
            (occurrences-in :class reference :role value_reference
              (language python (identifier (name "missing_name"))))))))"#).unwrap();
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        assert!(result.results.is_empty(), "{result:#?}");
        assert!(
            matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
            "{result:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22034: reexported function aliases are not excluded by an open member site"
    )]
    fn except_22034_reexport_alias_is_withheld() {
        use crate::structural::search::tests::inline_project::InlineTestProject;
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("other.py", "def real_name():\n    return sentinel\n")
            .file("m.py", "from other import real_name as alias\n")
            .file("app.py", "import m\nm.alias()\nclass Sheet:\n    cells = []\n    class Cursor:\n        @property\n        @vendor.hook\n        def setup(self):\n            self.cells = []\n")
            .build();
        let workspace = fixture.workspace_analyzer(Default::default());
        let left = "(enclosing-decl (language python (identifier (name \"sentinel\"))))";
        let baseline = CodeQuery::from_sexp(left).unwrap();
        let before = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &baseline,
        );
        assert!(before.results.iter().any(|r| matches!(&r.value, CodeQueryResultValue::Declaration { value } if value.fq_name.ends_with("other.real_name"))), "{before:#?}");
        let query = CodeQuery::from_sexp(&format!(r#"(except {left}
          (candidate-target (filter :where ((outcome eq selected)) (candidates-of
            (occurrences-in :class reference :role member_position (language python (field_access)))))))"#)).unwrap();
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        assert!(!result.results.iter().any(|r| matches!(&r.value, CodeQueryResultValue::Declaration { value } if value.fq_name.ends_with("other.real_name"))), "{result:#?}");
        assert!(
            matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
            "{result:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19859: branch owner attribution must not certify value locality or unsupported relations"
    )]
    fn branch_owner_attribution_is_not_value_locality() {
        use brokk_bifrost_rql_api::query::{BranchRelationFilter, BranchRelationKind};
        let languages = Some(BTreeSet::from([(Language::TypeScript, true)]));
        let step = |relations| QueryStep::BranchRelations(BranchRelationFilter { relations });
        let supported = step(vec![BranchRelationKind::RepeatedCondition]);
        assert!(step_preserves_input_row_owner_file(
            &supported,
            languages.as_ref()
        ));
        assert!(!step_is_value_local(&supported, || vec![
            Language::TypeScript
        ]));
        for relations in [
            vec![],
            vec![BranchRelationKind::SubsumedCondition],
            vec![BranchRelationKind::EmptyArm],
        ] {
            assert!(!step_preserves_input_row_owner_file(
                &step(relations),
                languages.as_ref()
            ));
        }
        assert!(!step_preserves_input_row_owner_file(&supported, None));
    }

    #[test]
    fn diagnostic_terminations_exclude_advisory_analysis_uncertainty() {
        let mut diagnostic = incomplete_diagnostic(
            CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            Incompleteness::Content,
            "workspace",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                "guard conjunction feasibility is not SMT-decided",
            ),
            Vec::new(),
        );
        let mut terminations = Some(Vec::new());
        for impact in [
            CodeQueryDiagnosticImpact::Advisory,
            CodeQueryDiagnosticImpact::DeclaredNonExhaustive,
        ] {
            diagnostic.impact = impact;
            append_diagnostic_terminations(&mut terminations, std::slice::from_ref(&diagnostic));
            assert!(terminations.as_ref().unwrap().is_empty());
        }
        diagnostic.impact = CodeQueryDiagnosticImpact::Incomplete;
        append_diagnostic_terminations(&mut terminations, &[diagnostic]);
        assert_eq!(
            terminations.unwrap(),
            vec![QueryOperatorTermination::AnalysisIncomplete]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15379: a limit can hide a candidate from a binding seed"
    )]
    fn binding_seed_exclusion_rejects_a_physical_limit() {
        // The authoring surface only allows Limit at the root. Exercise its
        // effect directly on the physical chain recognized by Except.
        let query = CodeQuery::from_sexp("(limit 1 (bindings))").unwrap();
        let plan = PhysicalQueryPlan::select(LogicalQueryPlan::lower(&query).unwrap());
        assert!(matches!(
            plan.logical_node(plan.root()).operator(),
            LogicalQueryOperator::Limit { .. }
        ));
        let [seed] = plan.node(plan.root()).dependencies() else {
            panic!("Limit has one input");
        };
        assert!(branch_binding_seed_filter_chain(&plan, *seed).is_some());
        assert!(branch_binding_seed_filter_chain(&plan, plan.root()).is_none());
    }
}
