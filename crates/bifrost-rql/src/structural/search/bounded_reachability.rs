use super::pipeline::{
    RowPredicateMatch, native_conjunct_rejects_recursion_row, row_predicates_match,
};
use super::relations::{SourceCallInventoryMode, source_call_site_expansions};
use super::*;
use crate::analyzer::common::language_for_file;
use crate::query::QueryRowPredicateOperand;
use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;

#[cfg(test)]
thread_local! {
    static PROBE_RECURSION_WINDOWS: std::cell::RefCell<Vec<bool>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum LegacyCalls {
    #[default]
    None,
    Ordinary,
    RustMacro,
}

#[derive(Default)]
struct LegacyCallInventory {
    by_ancestor: HashMap<(usize, usize), LegacyCalls>,
    // Sorted by start byte. The end bytes are suffix minima for all calls
    // and for macros, allowing containment checks even for non-fact ranges.
    unscoped: Vec<(usize, usize, usize)>,
}

impl LegacyCallInventory {
    fn build(facts: &FileFacts, cancelled: impl Fn() -> bool) -> Result<Self, &'static str> {
        let mut inventory = Self::default();
        let mut descendants = vec![LegacyCalls::None; facts.nodes().len()];
        let mut unscoped = Vec::new();
        for (id, node) in facts.nodes().iter().enumerate().rev() {
            if cancelled() {
                return Err("probe cancelled");
            }
            let owned = descendants[id];
            let start = node.range.start_byte;
            let end = node.range.end_byte;
            let mut inherited = owned;
            // Legacy compares ancestor spans before testing the callable
            // barrier. Calls cross lambdas, and a named callable owns its
            // descendants but passes only its own call kind to its parent.
            if node.kind != NormalizedKind::Lambda && node.kind.satisfies(NormalizedKind::Callable)
            {
                while unscoped
                    .last()
                    .is_some_and(|&(child, _, _, _)| child < node.subtree_end as usize)
                {
                    unscoped.pop();
                }
                inherited = LegacyCalls::None;
            }
            if owned != LegacyCalls::None {
                let entry = inventory.by_ancestor.entry((start, end)).or_default();
                *entry = (*entry).max(owned);
            }
            if node.kind.satisfies(NormalizedKind::Call) {
                let call = if node.construct.as_deref() == Some("rust_macro_invocation") {
                    LegacyCalls::RustMacro
                } else {
                    LegacyCalls::Ordinary
                };
                unscoped.push((id, start, end, call));
                inherited = inherited.max(call);
            }
            if let Some(parent_id) = node.parent
                && inherited != LegacyCalls::None
            {
                // Rust facts inherit enclosing syntax spans. If a provider
                // cannot prove containment, abandon the advisory probe.
                let parent = facts.node(parent_id);
                if parent.range.start_byte > start || parent.range.end_byte < end {
                    return Err("probe call ancestry has non-enclosing fact spans");
                }
                let pending = &mut descendants[parent_id as usize];
                *pending = (*pending).max(inherited);
            }
        }

        // Legacy also accepts any contained call whose walk reaches the
        // root without a callable barrier, even with no exact span match.
        unscoped.sort_unstable_by_key(|&(_, start, _, _)| start);
        let mut min_end = usize::MAX;
        let mut min_macro_end = usize::MAX;
        inventory.unscoped = unscoped
            .into_iter()
            .rev()
            .map(|(_, start, end, call)| {
                min_end = min_end.min(end);
                if call == LegacyCalls::RustMacro {
                    min_macro_end = min_macro_end.min(end);
                }
                (start, min_end, min_macro_end)
            })
            .collect();
        inventory.unscoped.reverse();
        Ok(inventory)
    }

    fn calls_in(&self, range: Range) -> LegacyCalls {
        let by_ancestor = self
            .by_ancestor
            .get(&(range.start_byte, range.end_byte))
            .copied()
            .unwrap_or_default();
        let index = self
            .unscoped
            .partition_point(|&(start, _, _)| start < range.start_byte);
        let by_containment = match self.unscoped.get(index) {
            Some(&(_, _, macro_end)) if macro_end <= range.end_byte => LegacyCalls::RustMacro,
            Some(&(_, end, _)) if end <= range.end_byte => LegacyCalls::Ordinary,
            _ => LegacyCalls::None,
        };
        by_ancestor.max(by_containment)
    }
}

/// Find Rust declarations whose call-site suffix may contribute a row or an
/// incomplete diagnostic. The authored query still decides reachability and
/// emits its own rows and diagnostics.
pub(crate) fn probe_bounded_reachability_candidates_in_files_backend(
    workspace: &WorkspaceAnalyzer,
    workspace_files: &[ProjectFile],
    seed_files: &[ProjectFile],
    suffix_steps: &[QueryStep],
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    memory_budget: &Arc<ExecutionMemoryBudget>,
) -> BoundedReachabilityProbeOutcome {
    // Direct API callers also need a pinned model input for the whole probe.
    let analyzer = workspace.analyzer();
    let models =
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::capture(analyzer);
    let _models_scope = AnalyzerQueryScope::with_semantic_model_input(analyzer, models);
    let stamp = workspace.bounded_reachability_stamp();
    // The probe builds its own semantic context, which reads Rust candidate
    // macros and dispatch rows, before the authored execution reaches the
    // query choke point. Ensure Rust IR here first. A view that cannot provide
    // it falls back (an `Incomplete` probe) instead of reporting no candidates,
    // which would change the executed seed set.
    let semantic_ir_build_cancellation = CancellationToken::default();
    let semantic_ir_wait_cancellation = cancellation.cloned().unwrap_or_default();
    match workspace.ensure_resolution_for_languages(
        &[Language::Rust],
        &semantic_ir_build_cancellation,
        &semantic_ir_wait_cancellation,
    ) {
        Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)) => {}
        Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::StillPreparing {
            ..
        }) => {
            return BoundedReachabilityProbeOutcome::Incomplete(
                "resolution is still being prepared".to_owned(),
            );
        }
        Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::NotPrepared { .. }) => {
            return BoundedReachabilityProbeOutcome::Incomplete(
                "resolution is not prepared for this snapshot".to_owned(),
            );
        }
        Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Cancelled) => {
            return BoundedReachabilityProbeOutcome::Incomplete(
                "resolution preparation was cancelled".to_owned(),
            );
        }
        Err(error) => {
            return BoundedReachabilityProbeOutcome::Incomplete(format!(
                "resolution preparation failed: {error}"
            ));
        }
    }
    match workspace.ensure_semantic_ir_for_languages(
        &[Language::Rust],
        &semantic_ir_build_cancellation,
        &semantic_ir_wait_cancellation,
    ) {
        Ok(brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Ready(_report)) => {
            #[cfg(test)]
            PROBE_IR_PUBLISHED.with(|published| published.set(_report.published));
        }
        Ok(brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::StillPreparing {
            ..
        }) => {
            return BoundedReachabilityProbeOutcome::Incomplete(
                "semantic IR is still being prepared".to_owned(),
            );
        }
        Ok(brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::NotPrepared { .. }) => {
            return BoundedReachabilityProbeOutcome::Incomplete(
                "semantic IR is not prepared for this snapshot".to_owned(),
            );
        }
        Ok(brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Cancelled) => {
            return BoundedReachabilityProbeOutcome::Incomplete(
                "semantic IR preparation was cancelled".to_owned(),
            );
        }
        Err(error) => {
            return BoundedReachabilityProbeOutcome::Incomplete(format!(
                "semantic IR preparation failed: {error}"
            ));
        }
    }
    let outcome = probe_candidates(
        workspace,
        workspace_files,
        seed_files,
        suffix_steps,
        limits,
        cancellation,
        memory_budget,
    );
    #[cfg(test)]
    PROBE_TEST_HOOK.with(|hook| {
        if let Some(f) = hook.borrow_mut().take() {
            f();
        }
    });
    if !workspace.bounded_reachability_stamp_is_current(stamp) {
        return BoundedReachabilityProbeOutcome::Incomplete(
            "probe workspace source stamp changed".to_owned(),
        );
    }
    outcome
}

fn probe_candidates(
    workspace: &WorkspaceAnalyzer,
    workspace_files: &[ProjectFile],
    seed_files: &[ProjectFile],
    suffix_steps: &[QueryStep],
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    memory_budget: &Arc<ExecutionMemoryBudget>,
) -> BoundedReachabilityProbeOutcome {
    use BoundedReachabilityProbeOutcome::{Complete, Incomplete};

    let analyzer = workspace.analyzer();
    let Some((QueryStep::CallSitesFrom(call_sites_filter), trailing)) = suffix_steps.split_first()
    else {
        return Incomplete("probe suffix must start with call-sites-from".to_owned());
    };
    let Some(filters) = trailing
        .iter()
        .map(|step| match step {
            QueryStep::Filter(predicates) => Some(predicates.as_slice()),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()
    else {
        return Incomplete("probe suffix only supports filters after call-sites-from".to_owned());
    };
    let wants_recursion = filters.iter().flat_map(|predicates| predicates.iter()).any(|predicate| {
        predicate.field == "self_recursion_bound"
            || matches!(&predicate.operand, QueryRowPredicateOperand::Field(field) if field == "self_recursion_bound")
    });
    let cancelled = || cancellation.is_some_and(CancellationToken::is_cancelled);
    if cancelled() {
        return Incomplete("probe cancelled".to_owned());
    }
    let _cancellation_scope =
        cancellation.map(|token| AnalyzerQueryScope::with_cancellation(analyzer, token));
    let generation = analyzer.project().analysis_generation();
    let Some(provider) = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == Language::Rust)
    else {
        return Incomplete("probe requires a Rust structural fact provider".to_owned());
    };
    let ordered_files = seed_files.iter().collect::<BTreeSet<_>>();
    if ordered_files.len() > limits.max_scanned_files {
        return Incomplete("probe file budget exhausted".to_owned());
    }
    let workspace_files = workspace_files.iter().collect::<HashSet<_>>();
    let mut files = Vec::with_capacity(ordered_files.len());
    let mut source_bytes = 0usize;
    let mut budget = CodeQueryExecutionBudget::default();
    for file in ordered_files {
        if cancelled() {
            return Incomplete("probe cancelled".to_owned());
        }
        // Rust-only seeds and provider cannot read Python runtime snapshots.
        if !workspace_files.contains(file) || language_for_file(file) != Language::Rust {
            return Incomplete(format!(
                "probe seed is outside the Rust scope: {}",
                rel_path_string(file)
            ));
        }
        let read_scope = AnalyzerQueryScope::for_advisory_read(analyzer);
        let Some(facts) = provider.structural_facts(file) else {
            return Incomplete(format!(
                "probe could not read facts for {}",
                rel_path_string(file)
            ));
        };
        if !facts.recovered_regions().is_empty()
            || !read_scope.captured_read_incompleteness().is_empty()
        {
            return Incomplete(format!(
                "probe has incomplete facts for {}",
                rel_path_string(file)
            ));
        }
        source_bytes = source_bytes.saturating_add(facts.source().len());
        if source_bytes > limits.max_scanned_source_bytes {
            return Incomplete("probe source byte budget exhausted".to_owned());
        }
        budget.fact_nodes = budget.fact_nodes.saturating_add(facts.nodes().len());
        if budget.fact_nodes > limits.max_fact_nodes {
            return Incomplete("probe fact node budget exhausted".to_owned());
        }
        let inventory = match LegacyCallInventory::build(&facts, cancelled) {
            Ok(inventory) => inventory,
            Err(reason) => return Incomplete(reason.to_owned()),
        };
        files.push((file, inventory));
    }
    if files.is_empty() {
        return Complete(Vec::new());
    }
    if !limits.semantic.all_positive() {
        return Incomplete("probe requires positive semantic limits".to_owned());
    }
    let models =
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::capture(analyzer);
    let _models_scope = AnalyzerQueryScope::with_semantic_model_input(analyzer, models.clone());
    let make_semantic = || {
        SemanticQueryContext::new_with_analysis(
            workspace,
            cancellation,
            limits.semantic,
            limits.typestate,
            limits.value_flow,
            limits.taint,
            generation,
            None,
            models.clone(),
            None,
            None,
            CodeQueryRootAllotment::from_execution_limits(&limits),
            Arc::clone(memory_budget),
        )
    };
    let mut semantic = None;
    let mut flow_cache = FlowStateTraversalCache::new(models.clone());
    let mut cache = CallTraversalCache::default();
    let mut candidates = BTreeSet::new();
    for (file, inventory) in files {
        let mut file_window = false;
        if cancelled() {
            return Incomplete("probe cancelled".to_owned());
        }
        let declarations = {
            let read_scope = AnalyzerQueryScope::for_advisory_read(analyzer);
            let declarations = analyzer.get_declarations(file);
            if !read_scope.captured_read_incompleteness().is_empty() {
                return Incomplete(format!(
                    "probe could not read all declarations for {}",
                    rel_path_string(file)
                ));
            }
            declarations
        };
        'declarations: for unit in declarations {
            if cancelled() {
                return Incomplete("probe cancelled".to_owned());
            }
            let range_scope = AnalyzerQueryScope::for_advisory_read(analyzer);
            let ranges = analyzer.ranges(&unit);
            if ranges.is_empty() || !range_scope.captured_read_incompleteness().is_empty() {
                return Incomplete(format!(
                    "probe could not read all ranges for {}",
                    unit.declaration_id()
                ));
            }
            drop(range_scope);
            // Legacy emits an incomplete diagnostic for every owned Rust
            // macro before checking call shape, dispatch or suffix filters.
            // The authored execution still applies those steps and budgets.
            for &range in &ranges {
                if cancelled() {
                    return Incomplete("probe cancelled".to_owned());
                }
                if inventory.calls_in(range) == LegacyCalls::RustMacro {
                    candidates.insert(unit);
                    continue 'declarations;
                }
            }
            let mut candidate = false;
            for range in ranges {
                if cancelled() {
                    return Incomplete("probe cancelled".to_owned());
                }
                if inventory.calls_in(range) == LegacyCalls::None {
                    continue;
                }
                let context = semantic.get_or_insert_with(make_semantic);
                if wants_recursion && !file_window && context.can_start_artifact_windows() {
                    context.start_artifact_window(file.clone());
                    file_window = true;
                    #[cfg(test)]
                    PROBE_RECURSION_WINDOWS.with(|events| events.borrow_mut().push(true));
                }
                let declaration = DeclarationValue {
                    unit: unit.clone(),
                    range,
                    structural_kind: None,
                };
                let mut diagnostics = Vec::new();
                let read_scope = AnalyzerQueryScope::for_advisory_read(analyzer);
                let max_outputs = limits
                    .max_pipeline_rows
                    .saturating_sub(budget.pipeline_rows);
                let (expansions, completion) = source_call_site_expansions(
                    analyzer,
                    &declaration,
                    call_sites_filter,
                    &mut cache,
                    &mut budget,
                    limits,
                    max_outputs,
                    cancellation,
                    &mut diagnostics,
                    &mut semantic,
                    SourceCallInventoryMode::Legacy,
                    None,
                );
                if let Err(causes) = completion {
                    return Incomplete(format!(
                        "probe call-sites-from failed for {}: {causes:?}",
                        unit.declaration_id()
                    ));
                }
                let context = semantic
                    .as_mut()
                    .expect("probe has workspace semantic analysis");
                diagnostics.extend(context.take_diagnostics());
                super::fold_query_read_incompleteness(
                    &mut diagnostics,
                    read_scope.captured_read_incompleteness(),
                );
                // A site that used its own native resolution allowance makes
                // only its declaration incomplete: the walk goes on and the
                // declaration is a conservative candidate below. Any other
                // budget or cancellation stop in the same query is global and
                // wins, as does an elapsed soft deadline (#16074).
                let site_limit = |diagnostic: &&CodeQueryDiagnostic| {
                    diagnostic.code == CodeQueryDiagnosticCode::ResolutionBudgetExhausted
                };
                if context.work().budget_exhausted
                    || diagnostics
                        .iter()
                        .filter(|diagnostic| !site_limit(diagnostic))
                        .flat_map(CodeQueryDiagnostic::incompleteness_inventory)
                        .any(|incompleteness| {
                            matches!(
                                incompleteness,
                                Incompleteness::Operational(
                                    DiagnosticExecutionCause::Budget
                                        | DiagnosticExecutionCause::Cancelled
                                )
                            )
                        })
                    || (diagnostics.iter().any(|diagnostic| site_limit(&diagnostic))
                        && cancellation.is_some_and(CancellationToken::soft_deadline_passed))
                {
                    return Incomplete(format!(
                        "probe call-sites-from stopped for {}",
                        unit.declaration_id()
                    ));
                }
                budget.pipeline_rows += expansions.len();
                if diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete)
                {
                    candidate = true;
                    continue;
                }
                let expansion_bytes = expansions.iter().fold(
                    expansions
                        .capacity()
                        .saturating_mul(size_of::<PipelineExpansion>()),
                    |bytes, expansion| {
                        bytes
                            .saturating_add(super::memory_accounting::pipeline_value_heap_bytes(
                                &expansion.value,
                            ))
                            .saturating_add(super::memory_accounting::expansion_step_bytes(
                                0,
                                &expansion.trace,
                            ))
                            .saturating_add(
                                expansion
                                    .call_path_evidence
                                    .as_ref()
                                    .map_or(0, super::memory_accounting::call_path_evidence_bytes),
                            )
                    },
                );
                let Ok(_expansion_memory) = memory_budget.try_reserve(expansion_bytes) else {
                    return Incomplete("probe pipeline byte budget exhausted".to_owned());
                };
                for expansion in expansions {
                    let mut row = PipelineRow {
                        call_path_evidence: expansion.call_path_evidence,
                        value: expansion.value,
                        traces: Vec::new(),
                        provenance_truncated: false,
                        row_projection: Vec::new(),
                        tracked_bytes: 0,
                    };
                    let mut passed = true;
                    for predicates in &filters {
                        if cancelled() {
                            return Incomplete("probe cancelled".to_owned());
                        }
                        let reads_bound = predicates.iter().any(|predicate| {
                            predicate.field == "self_recursion_bound"
                                || matches!(&predicate.operand, QueryRowPredicateOperand::Field(field) if field == "self_recursion_bound")
                        });
                        if reads_bound
                            && native_conjunct_rejects_recursion_row(analyzer, &row, predicates)
                        {
                            passed = false;
                            break;
                        }
                        if reads_bound && let PipelineValue::CallSite(site) = &mut row.value {
                            if let Err(cause) = super::self_recursion::prepare(
                                analyzer,
                                workspace,
                                site,
                                &mut cache,
                                &mut flow_cache,
                                &mut semantic,
                                &mut budget,
                                limits,
                                cancellation,
                                &mut diagnostics,
                                memory_budget,
                            ) {
                                return Incomplete(format!(
                                    "probe recursion bound stopped for {}: {cause:?}",
                                    unit.declaration_id()
                                ));
                            }
                            let context = semantic.as_mut().expect("probe semantic context exists");
                            diagnostics.extend(context.take_diagnostics());
                            if context.work().budget_exhausted
                                || cancelled()
                                || diagnostics
                                    .iter()
                                    .flat_map(CodeQueryDiagnostic::incompleteness_inventory)
                                    .any(|item| {
                                        matches!(
                                            item,
                                            Incompleteness::Operational(
                                                DiagnosticExecutionCause::Budget
                                                    | DiagnosticExecutionCause::Cancelled
                                            )
                                        )
                                    })
                            {
                                return Incomplete(format!(
                                    "probe recursion bound stopped for {}",
                                    unit.declaration_id()
                                ));
                            }
                            if diagnostics.iter().any(|diagnostic| {
                                diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete
                            }) {
                                candidate = true;
                            }
                        }
                        match row_predicates_match(analyzer, &row, predicates) {
                            Ok(RowPredicateMatch::Match) => {
                                if budget.pipeline_rows == limits.max_pipeline_rows {
                                    return Incomplete(
                                        "probe pipeline row budget exhausted".to_owned(),
                                    );
                                }
                                budget.pipeline_rows += 1;
                            }
                            Ok(RowPredicateMatch::NoMatch) => {
                                passed = false;
                                break;
                            }
                            Ok(RowPredicateMatch::Undecided(_)) | Err(_) => {
                                // The authored filter withholds this row and
                                // emits an incomplete diagnostic.
                                candidate = true;
                                passed = false;
                                break;
                            }
                        }
                    }
                    candidate |= passed;
                }
                // A typed predicate can itself read declaration evidence.
                let filter_reads = read_scope.captured_read_incompleteness();
                if filter_reads.iter().any(|read| {
                    matches!(
                        read.execution_cause(),
                        Some(
                            DiagnosticExecutionCause::Budget | DiagnosticExecutionCause::Cancelled
                        )
                    )
                }) {
                    return Incomplete(format!(
                        "probe filter stopped for {}",
                        unit.declaration_id()
                    ));
                }
                candidate |= !filter_reads.is_empty();
            }
            if candidate {
                candidates.insert(unit);
            }
        }
        if file_window {
            let context = semantic.as_mut().expect("probe file window exists");
            context.retain_artifact_window_dependencies();
            context.release_artifact_window();
            flow_cache.release_file_window();
            #[cfg(test)]
            PROBE_RECURSION_WINDOWS.with(|events| events.borrow_mut().push(false));
        }
    }
    if cancelled() {
        return Incomplete("probe cancelled".to_owned());
    }
    if generation != analyzer.project().analysis_generation() {
        return Incomplete("probe workspace generation changed".to_owned());
    }
    Complete(candidates.into_iter().collect())
}

#[cfg(test)]
thread_local! { static PROBE_IR_PUBLISHED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; static PROBE_TEST_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None); }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::{AnalyzerConfig, TestProject};
    use brokk_bifrost_test_macros::hardwon;

    fn prepare_rust_for_test(workspace: &crate::analyzer::WorkspaceAnalyzer) {
        let token = crate::cancellation::CancellationToken::new();
        let outcome = workspace
            .ensure_resolution_for_languages(&[crate::analyzer::Language::Rust], &token, &token)
            .unwrap();
        assert!(
            matches!(
                outcome,
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
            ),
            "{outcome:?}"
        );
    }

    fn rust_fixture(source: &str) -> (tempfile::TempDir, WorkspaceAnalyzer, ProjectFile) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        ProjectFile::new(root.clone(), "Cargo.toml")
            .write("[package]\nname = 'probe'\nversion = '0.1.0'\nedition = '2021'\n")
            .unwrap();
        let file = ProjectFile::new(root.clone(), "src/lib.rs");
        file.write(source).unwrap();
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(TestProject::new(root, Language::Rust)),
            AnalyzerConfig::default(),
        )
        .unwrap();
        prepare_rust_for_test(&workspace);
        (temp, workspace, file)
    }

    fn rust_facts(workspace: &WorkspaceAnalyzer, file: &ProjectFile) -> Arc<FileFacts> {
        workspace
            .analyzer()
            .structural_fact_providers()
            .into_iter()
            .find(|provider| provider.structural_language() == Language::Rust)
            .unwrap()
            .structural_facts(file)
            .unwrap()
    }

    #[test]
    fn recursion_bound_is_demanded_once_and_absent_from_default_rows() {
        use super::super::self_recursion::{
            RECURSION_DOMINANCE_WALKS, RECURSION_GUARDS_SCANNED, RECURSION_INVENTORIES,
            RECURSION_SOLVES,
        };
        let (_temp, workspace, _file) = rust_fixture(
            "pub fn walk(depth: usize) { if depth > 8 { return; } walk(depth + 1); walk(depth + 2); }",
        );
        let flow = brokk_bifrost_flow_lib::engine::FlowWorkspaceState::new();
        let query = |source| CodeQuery::from_sexp(source).unwrap();
        let reset = || {
            RECURSION_INVENTORIES.with(|c| c.set(0));
            RECURSION_SOLVES.with(|c| c.set(0));
            RECURSION_GUARDS_SCANNED.with(|c| c.set(0));
            RECURSION_DOMINANCE_WALKS.with(|c| c.set(0));
        };
        let counts = || {
            (
                RECURSION_INVENTORIES.with(|c| c.get()),
                RECURSION_SOLVES.with(|c| c.get()),
            )
        };
        reset();
        let plain = super::super::execute_workspace(
            &workspace,
            &flow,
            &query("(call-sites-from :proof proven (enclosing-decl (function :name \"walk\")))"),
        );
        assert_eq!(plain.results.len(), 2, "the source expansion must execute");
        assert_eq!(
            counts(),
            (0, 0),
            "unread rows must not run recursion proofs"
        );
        for item in &plain.results {
            let row = UnitRowItem::project(item);
            assert!(
                row.fields
                    .iter()
                    .all(|field| field.name.as_ref() != "self_recursion_bound")
            );
            assert_eq!(
                row.field("self_recursion_bound")
                    .unwrap_err()
                    .unknown_reason(),
                Some(CodeQueryRowFieldUnknownReason::SelfRecursionBoundUnavailable)
            );
            assert!(!row.field_is_unknown("self_recursion_bound"));
            assert!(
                !serde_json::to_string(item)
                    .unwrap()
                    .contains("self_recursion_bound")
            );
        }
        reset();
        let demanded = super::super::execute_workspace(
            &workspace,
            &flow,
            &query(
                "(project :columns (self_recursion_bound) (call-sites-from :proof proven (enclosing-decl (function :name \"walk\"))))",
            ),
        );
        assert_eq!(
            demanded.results.len(),
            2,
            "both direct call rows must be evaluated"
        );
        assert_eq!(
            counts(),
            (1, 1),
            "the function proof is shared by repeated sites"
        );
        assert_eq!(
            RECURSION_GUARDS_SCANNED.with(|count| count.get()),
            1,
            "the guard inventory is scanned once for both recursive calls"
        );
        assert_eq!(
            RECURSION_DOMINANCE_WALKS.with(|count| count.get()),
            1,
            "both calls with the same edge set share one dominance walk"
        );
        assert!(demanded.results.iter().all(|item| UnitRowItem::project(item).fields.iter().any(|field|
            field.name.as_ref() == "self_recursion_bound" && matches!(&field.value, UnitRowScalar::ConstrainedEnum(value) if value.as_ref() == "proven")
        )), "{demanded:?}");
        for item in &demanded.results {
            assert!(matches!(
                UnitRowItem::project(item).field("self_recursion_bound"),
                Ok(Some(CodeQueryRowScalarRef::ConstrainedEnum("proven")))
            ));
        }

        let run_unit = |source| {
            execute_code_query_unit_only_in_scope(
                workspace.analyzer(),
                SemanticFlowResources::from_workspace_state(&flow),
                Some(&workspace),
                &query(source),
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::whole_workspace(),
            )
        };
        let plain_unit =
            run_unit("(call-sites-from :proof proven (enclosing-decl (function :name \"walk\")))");
        assert_eq!(plain_unit.rows.len(), 2);
        for row in &plain_unit.rows {
            assert_eq!(
                row.item
                    .field("self_recursion_bound")
                    .unwrap_err()
                    .unknown_reason(),
                Some(CodeQueryRowFieldUnknownReason::SelfRecursionBoundUnavailable)
            );
            assert!(!row.item.field_is_unknown("self_recursion_bound"));
            assert!(
                row.item
                    .fields
                    .iter()
                    .all(|field| field.name.as_ref() != "self_recursion_bound")
            );
        }
        let projected_unit = run_unit(
            "(project :columns (self_recursion_bound) (call-sites-from :proof proven (enclosing-decl (function :name \"walk\"))))",
        );
        assert_eq!(projected_unit.rows.len(), 2);
        for row in &projected_unit.rows {
            assert!(matches!(
                row.item.field("self_recursion_bound"),
                Ok(Some(CodeQueryRowScalarRef::ConstrainedEnum("proven")))
            ));
        }
    }

    #[test]
    #[hardwon("#17684: the minimum pointer width cannot establish overflow on wider targets")]
    fn recursion_pointer_sized_range_overflow_is_unknown() {
        let (_temp, workspace, _file) = rust_fixture(
            r#"
            fn usize_increment(n: usize) { if n > 8 { return; } usize_increment(n + 65_536); }
            fn u16_increment(n: u16) { if n > 8 { return; } u16_increment(n + 65_536); }
            fn isize_increment(n: isize) { if n > 8 { return; } isize_increment(n + 32_768); }
            fn i16_increment(n: i16) { if n > 8 { return; } i16_increment(n + 32_768); }
            fn usize_limit(n: usize) { if n > 65_536 { return; } usize_limit(n + 1); }
            fn usize_sum(n: usize) { if n > 65_535 { return; } usize_sum(n + 1); }
            fn isize_limit(n: isize) { if n > 32_768 { return; } isize_limit(n + 1); }
            fn isize_sum(n: isize) { if n > 32_767 { return; } isize_sum(n + 1); }
            fn usize_small(n: usize) { if n > 8 { return; } usize_small(n + 1); }
            "#,
        );
        let flow = brokk_bifrost_flow_lib::engine::FlowWorkspaceState::new();
        for (name, expected) in [
            ("usize_increment", "unknown"),
            ("u16_increment", "not-proven"),
            ("isize_increment", "unknown"),
            ("i16_increment", "not-proven"),
            ("usize_limit", "unknown"),
            ("usize_sum", "unknown"),
            ("isize_limit", "unknown"),
            ("isize_sum", "unknown"),
            ("usize_small", "proven"),
        ] {
            let query = CodeQuery::from_sexp(&format!(
                "(project :columns (self_recursion_bound) (call-sites-from :proof proven (enclosing-decl (function :name \"{name}\"))))"
            )).unwrap();
            let result = super::super::execute_workspace(&workspace, &flow, &query);
            assert_eq!(result.results.len(), 1, "{name}: {result:?}");
            let row = UnitRowItem::project(&result.results[0]);
            assert!(
                matches!(row.field("self_recursion_bound"),
                    Ok(Some(CodeQueryRowScalarRef::ConstrainedEnum(value))) if value == expected
                ),
                "{name}: {result:?}"
            );
        }
    }

    #[test]
    fn recursion_preparation_closes_each_file_window() {
        use super::super::pipeline::RECURSION_WINDOWS;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        ProjectFile::new(root.clone(), "Cargo.toml")
            .write("[package]\nname = 'probe'\nversion = '0.1.0'\nedition = '2021'\n")
            .unwrap();
        ProjectFile::new(root.clone(), "src/lib.rs")
            .write("mod a; mod b;")
            .unwrap();
        let file_a = ProjectFile::new(root.clone(), "src/a.rs");
        file_a
            .write("pub fn first(d: usize) { if d > 8 { return; } first(d + 1); }")
            .unwrap();
        let file_b = ProjectFile::new(root.clone(), "src/b.rs");
        file_b
            .write("pub fn second(d: usize) { if d > 8 { return; } second(d + 1); }")
            .unwrap();
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(TestProject::new(root, Language::Rust)),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let flow = brokk_bifrost_flow_lib::engine::FlowWorkspaceState::new();
        let plain_query = CodeQuery::from_sexp("(filter :where ((caller_id eq (field callee_id))) (call-sites-from :proof proven (enclosing-decl (language rust (function)))))").unwrap();
        let plain = super::super::execute_workspace(&workspace, &flow, &plain_query);
        let original_order: Vec<_> = plain
            .results
            .iter()
            .map(|item| UnitRowItem::project(item).path)
            .collect();
        let query = CodeQuery::from_sexp("(project :columns (self_recursion_bound) (filter :where ((caller_id eq (field callee_id))) (call-sites-from :proof proven (enclosing-decl (language rust (function))))))").unwrap();
        RECURSION_WINDOWS.with(|events| events.borrow_mut().clear());
        let result = super::super::execute_workspace(&workspace, &flow, &query);
        assert_eq!(result.results.len(), 2, "{result:?}");
        assert_eq!(
            result
                .results
                .iter()
                .map(|item| UnitRowItem::project(item).path)
                .collect::<Vec<_>>(),
            original_order
        );
        for item in &result.results {
            assert!(UnitRowItem::project(item).fields.iter().any(|field| field.name.as_ref() == "self_recursion_bound" && matches!(&field.value, UnitRowScalar::ConstrainedEnum(value) if value.as_ref() == "proven")), "{result:?}");
        }
        RECURSION_WINDOWS.with(|events| assert_eq!(&*events.borrow(), &[true, false, true, false]));

        let query = CodeQuery::from_sexp("(filter :where ((self_recursion_bound eq proven)) (call-sites-from :proof proven (enclosing-decl (language rust (function)))))").unwrap();
        let start = query
            .plan
            .steps
            .iter()
            .position(|step| matches!(step, QueryStep::CallSitesFrom(_)))
            .unwrap();
        let files = [file_a, file_b];
        let limits = CodeQueryExecutionLimits::default();
        PROBE_RECURSION_WINDOWS.with(|events| events.borrow_mut().clear());
        let probe = probe_bounded_reachability_candidates_in_files(
            &workspace,
            &files,
            &files,
            &query.plan.steps[start..],
            limits,
            None,
            &ExecutionMemoryBudget::new(limits.max_pipeline_bytes, None),
        );
        assert!(
            matches!(&probe, BoundedReachabilityProbeOutcome::Complete(candidates) if candidates.len() == 2),
            "{probe:?}"
        );
        PROBE_RECURSION_WINDOWS
            .with(|events| assert_eq!(&*events.borrow(), &[true, false, true, false]));
    }

    #[test]
    fn recursion_open_macro_result_is_memoized_across_self_calls() {
        use super::super::self_recursion::RECURSION_EXCLUSION_SCANS;
        let (_temp, workspace, _file) = rust_fixture(
            "macro_rules! ping { () => {} } pub fn walk(d: usize) { if d > 8 { return; } ping!(); walk(d + 1); walk(d + 2); walk(d + 3); }",
        );
        let flow = brokk_bifrost_flow_lib::engine::FlowWorkspaceState::new();
        let query = CodeQuery::from_sexp(
            "(project :columns (self_recursion_bound) (filter :where ((caller_id eq (field callee_id))) (call-sites-from :proof proven (enclosing-decl (function :name \"walk\")))))",
        ).unwrap();
        RECURSION_EXCLUSION_SCANS.with(|count| count.set(0));
        let result = super::super::execute_workspace(&workspace, &flow, &query);
        assert_eq!(result.results.len(), 3, "{result:?}");
        for item in &result.results {
            let row = UnitRowItem::project(item);
            assert!(row.fields.iter().any(|field| field.name.as_ref() == "self_recursion_bound"
                && matches!(&field.value, UnitRowScalar::ConstrainedEnum(value) if value.as_ref() == "unknown")), "{result:?}");
        }
        assert_eq!(RECURSION_EXCLUSION_SCANS.with(|count| count.get()), 1);
    }

    #[test]
    fn unrelated_filter_and_project_do_not_visit_recursion_preparation() {
        use super::super::pipeline::RECURSION_PREPARATION_ROWS;
        let calls = "walk(depth + 1);".repeat(30);
        let source = format!("pub fn walk(depth: usize) {{ if depth > 8 {{ return; }} {calls} }}");
        let (_temp, workspace, _file) = rust_fixture(&source);
        let flow = brokk_bifrost_flow_lib::engine::FlowWorkspaceState::new();
        let query = CodeQuery::from_sexp("(project :columns (site_id) (filter :where ((caller_id eq (field callee_id))) (call-sites-from :proof proven (enclosing-decl (function :name \"walk\")))))").unwrap();
        RECURSION_PREPARATION_ROWS.with(|count| count.set(0));
        let result = super::super::execute_workspace(&workspace, &flow, &query);
        assert_eq!(result.results.len(), 30, "{result:?}");
        assert_eq!(RECURSION_PREPARATION_ROWS.with(|count| count.get()), 0);
    }

    #[test]
    fn recursion_bound_tracks_raw_parameter_names_in_guards_and_borrows() {
        let (_temp, workspace, _file) = rust_fixture(
            "pub fn raw_bound(r#depth: usize) { if depth > 8 { return; } raw_bound(r#depth + 1); } pub fn raw_borrow(r#depth: usize) { let _borrow = &depth; if depth > 8 { return; } raw_borrow(depth + 1); }",
        );
        let flow = brokk_bifrost_flow_lib::engine::FlowWorkspaceState::new();
        for (name, expected) in [("raw_bound", "proven"), ("raw_borrow", "unknown")] {
            let query = CodeQuery::from_sexp(&format!(
                "(project :columns (self_recursion_bound) (call-sites-from :proof proven (enclosing-decl (function :name \"{name}\"))))"
            )).unwrap();
            let result = super::super::execute_workspace(&workspace, &flow, &query);
            assert_eq!(result.results.len(), 1, "{name}: {result:?}");
            let row = UnitRowItem::project(&result.results[0]);
            assert!(row.fields.iter().any(|field| field.name.as_ref() == "self_recursion_bound"
                && matches!(&field.value, UnitRowScalar::ConstrainedEnum(value) if value.as_ref() == expected)), "{name}: {row:?}");
        }
    }

    #[test]
    #[hardwon("20c05cc4767d: comments shifted syntax arguments away from semantic ordinals")]
    fn recursion_bound_skips_comments_between_arguments() {
        let (_temp, workspace, _file) = rust_fixture(
            "pub fn walk(other: usize, depth: usize) { if depth > 8 { return; } walk(/* first */ other, /* next */ depth + 1 /* end */); }",
        );
        let flow = brokk_bifrost_flow_lib::engine::FlowWorkspaceState::new();
        let query = CodeQuery::from_sexp(
            "(project :columns (self_recursion_bound) (call-sites-from :proof proven (enclosing-decl (function :name \"walk\"))))",
        )
        .unwrap();
        let result = super::super::execute_workspace(&workspace, &flow, &query);
        assert_eq!(result.results.len(), 1, "{result:?}");
        let row = UnitRowItem::project(&result.results[0]);
        assert!(row.fields.iter().any(|field| field.name.as_ref() == "self_recursion_bound"
            && matches!(&field.value, UnitRowScalar::ConstrainedEnum(value) if value.as_ref() == "proven")), "{result:?}");
    }

    #[test]
    #[hardwon("0fdb1f3ec31c: every integer formal rescanned the entire function")]
    fn recursion_bound_scans_stability_once_for_wide_formals() {
        use brokk_bifrost_rust_analysis::analyzer::rust::{
            recursion_stability_scans_for_test, reset_recursion_stability_scans_for_test,
        };
        let parameters = (0..24)
            .map(|i| format!("p{i}: usize"))
            .collect::<Vec<_>>()
            .join(", ");
        let actuals = (0..24)
            .map(|i| format!("p{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let source = format!(
            "pub fn walk({parameters}, depth: usize) {{ if depth > 8 {{ return; }} walk({actuals}, depth + 1); }} pub fn two(a: usize, b: usize) {{ let _borrow = &a; if b > 8 {{ return; }} two(a + 1, b + 1); }}"
        );
        let (_temp, workspace, _file) = rust_fixture(&source);
        let flow = brokk_bifrost_flow_lib::engine::FlowWorkspaceState::new();
        let query = CodeQuery::from_sexp(
            "(project :columns (self_recursion_bound) (call-sites-from :proof proven (enclosing-decl (function :name \"walk\"))))",
        )
        .unwrap();
        reset_recursion_stability_scans_for_test();
        let result = super::super::execute_workspace(&workspace, &flow, &query);
        assert_eq!(result.results.len(), 1, "{result:?}");
        let row = UnitRowItem::project(&result.results[0]);
        assert!(row.fields.iter().any(|field| field.name.as_ref() == "self_recursion_bound"
            && matches!(&field.value, UnitRowScalar::ConstrainedEnum(value) if value.as_ref() == "proven")), "{result:?}");
        assert_eq!(recursion_stability_scans_for_test(), (1, 1));

        let query = CodeQuery::from_sexp(
            "(project :columns (self_recursion_bound) (call-sites-from :proof proven (enclosing-decl (function :name \"two\"))))",
        )
        .unwrap();
        reset_recursion_stability_scans_for_test();
        let result = super::super::execute_workspace(&workspace, &flow, &query);
        assert_eq!(result.results.len(), 1, "{result:?}");
        let row = UnitRowItem::project(&result.results[0]);
        assert!(row.fields.iter().any(|field| field.name.as_ref() == "self_recursion_bound"
            && matches!(&field.value, UnitRowScalar::ConstrainedEnum(value) if value.as_ref() == "proven")), "{result:?}");
        assert_eq!(recursion_stability_scans_for_test(), (1, 1));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17684: an undecided call-site filter looked up a nonexistent id instead of site_id"
    )]
    fn recursion_bound_filter_proves_only_rows_surviving_native_predicates() {
        use super::super::self_recursion::RECURSION_SOLVES;
        let (_temp, workspace, _file) = rust_fixture(
            "pub fn keep(d: usize) { if d > 8 { return; } keep(d + 1); keep(d + 2); } pub fn other(d: usize) { if d > 8 { return; } other(d + 1); } pub fn another(d: usize) { if d > 8 { return; } another(d + 1); } pub fn uncertain(d: usize, limit: usize) { if d > limit { return; } uncertain(d + 1, limit); }",
        );
        let flow = brokk_bifrost_flow_lib::engine::FlowWorkspaceState::new();
        for (name, predicate) in [
            ("keep", "eq proven"),
            ("uncertain", "eq unknown"),
            ("uncertain", "ne proven"),
        ] {
            let source = format!(
                "(call-sites-from :proof proven (enclosing-decl (function :name \"{name}\")))"
            );
            let plain = super::super::execute_workspace(
                &workspace,
                &flow,
                &CodeQuery::from_sexp(&source).unwrap(),
            );
            assert!(!plain.results.is_empty(), "{name}: {plain:?}");
            let row = UnitRowItem::project(&plain.results[0]);
            let site = row
                .fields
                .iter()
                .find_map(|field| (field.name.as_ref() == "site_id").then_some(&field.value))
                .and_then(|value| match value {
                    UnitRowScalar::StableId(id) => Some(id.as_ref()),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("the selected call has a site identity: {row:?}"));
            let site_literal = serde_json::to_string(site).unwrap();
            let reference_query = format!(
                "(filter :where ((site_id eq {site_literal}) (self_recursion_bound {predicate})) {source})"
            );
            let reference = super::super::execute_workspace(
                &workspace,
                &flow,
                &CodeQuery::from_sexp(&reference_query).unwrap(),
            );
            let query = format!(
                "(filter :where ((caller_id eq (field callee_id)) (site_id eq {site_literal}) (self_recursion_bound {predicate})) (call-sites-from :proof proven (enclosing-decl (language rust (function)))))"
            );
            RECURSION_SOLVES.with(|count| count.set(0));
            let result = super::super::execute_workspace(
                &workspace,
                &flow,
                &CodeQuery::from_sexp(&query).unwrap(),
            );
            assert_eq!(
                RECURSION_SOLVES.with(|count| count.get()),
                1,
                "{name} {predicate}: {result:?}"
            );
            assert_eq!(
                result.results.len(),
                reference.results.len(),
                "{name} {predicate}: {result:?}"
            );
            assert_eq!(
                result
                    .diagnostics
                    .iter()
                    .map(|diagnostic| (diagnostic.code(), diagnostic.impact()))
                    .collect::<Vec<_>>(),
                reference
                    .diagnostics
                    .iter()
                    .map(|diagnostic| (diagnostic.code(), diagnostic.impact()))
                    .collect::<Vec<_>>(),
                "{name} {predicate}"
            );
        }
    }

    #[test]
    fn recursion_filter_reports_unavailable_context_as_provider_incompleteness() {
        use super::super::self_recursion::{
            RECURSION_CONTEXT_MISSES, RECURSION_CONTEXT_UNAVAILABLE,
        };
        let (_temp, workspace, _file) =
            rust_fixture("pub fn walk(depth: usize) { if depth > 8 { return; } walk(depth + 1); }");
        let flow = brokk_bifrost_flow_lib::engine::FlowWorkspaceState::new();
        let source = "(call-sites-from :proof proven (enclosing-decl (function :name \"walk\")))";
        let plain = super::super::execute_workspace(
            &workspace,
            &flow,
            &CodeQuery::from_sexp(source).unwrap(),
        );
        assert_eq!(
            plain.results.len(),
            1,
            "the call-site source must run: {plain:?}"
        );
        let query = CodeQuery::from_sexp(&format!(
            "(filter :where ((self_recursion_bound ne proven)) {source})"
        ))
        .unwrap();
        RECURSION_CONTEXT_MISSES.with(|count| count.set(0));
        RECURSION_CONTEXT_UNAVAILABLE.with(|flag| flag.set(true));
        let result = super::super::execute_workspace(&workspace, &flow, &query);
        RECURSION_CONTEXT_UNAVAILABLE.with(|flag| flag.set(false));
        assert_eq!(RECURSION_CONTEXT_MISSES.with(|count| count.get()), 1);
        assert!(
            result.results.is_empty(),
            "the unknown row is withheld: {result:?}"
        );
        assert!(
            result.diagnostics.iter().any(|diagnostic| {
                diagnostic.code() == CodeQueryDiagnosticCode::RowPredicateUndecided
                    && diagnostic.incompleteness()
                        == Incompleteness::Operational(DiagnosticExecutionCause::Provider)
            }),
            "{result:?}"
        );
        let explicit_unknown = CodeQuery::from_sexp(&format!(
            "(filter :where ((self_recursion_bound eq unknown)) {source})"
        ))
        .unwrap();
        RECURSION_CONTEXT_UNAVAILABLE.with(|flag| flag.set(true));
        let result = super::super::execute_workspace(&workspace, &flow, &explicit_unknown);
        RECURSION_CONTEXT_UNAVAILABLE.with(|flag| flag.set(false));
        assert_eq!(result.results.len(), 1, "{result:?}");
    }

    #[test]
    fn recursion_projection_provider_unknown_is_not_reusable() {
        use super::super::self_recursion::RECURSION_CONTEXT_UNAVAILABLE;
        let (_temp, workspace, _file) = rust_fixture(
            "pub fn walk(depth: usize) { if depth > 8 { return; } walk(depth + 1); } pub fn uncertain(d: usize, limit: usize) { let _f = uncertain; if d > limit { return; } uncertain(d + 1, limit); }",
        );
        let flow = brokk_bifrost_flow_lib::engine::FlowWorkspaceState::new();
        let run = |name: &str| {
            let query = CodeQuery::from_sexp(&format!(
                "(project :columns (self_recursion_bound) (filter :where ((caller_id eq (field callee_id))) (call-sites-from :proof proven (enclosing-decl (function :name \"{name}\")))))"
            )).unwrap();
            execute_code_query_unit_only_in_scope(
                workspace.analyzer(),
                SemanticFlowResources::from_workspace_state(&flow),
                Some(&workspace),
                &query,
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::whole_workspace(),
            )
        };
        RECURSION_CONTEXT_UNAVAILABLE.with(|flag| flag.set(true));
        let unavailable = run("walk");
        RECURSION_CONTEXT_UNAVAILABLE.with(|flag| flag.set(false));
        assert_eq!(unavailable.rows.len(), 1, "{unavailable:?}");
        assert!(matches!(
            unavailable.rows[0].item.field("self_recursion_bound"),
            Ok(Some(CodeQueryRowScalarRef::ConstrainedEnum("unknown")))
        ));
        assert!(!unavailable.reuse.is_content(), "{unavailable:?}");
        let content = run("uncertain");
        assert_eq!(content.rows.len(), 1, "{content:?}");
        assert!(matches!(
            content.rows[0].item.field("self_recursion_bound"),
            Ok(Some(CodeQueryRowScalarRef::ConstrainedEnum("unknown")))
        ));
        assert_eq!(content.reuse, ReuseVerdict::Content, "{content:?}");
    }

    #[test]
    fn bounded_reachability_recursion_bound_keeps_unknown_and_reports_stops() {
        let (_temp, workspace, file) = rust_fixture(
            "pub fn bounded(d: usize) { if d > 8 { return; } bounded(d + 1); } pub fn unknown(d: usize, limit: usize) { if d > limit { return; } unknown(d + 1, limit); } pub fn unchanged(d: usize) { if d > 8 { return; } unchanged(d); }",
        );
        let query = CodeQuery::from_sexp("(filter :where ((self_recursion_bound ne proven)) (call-sites-from :proof proven (enclosing-decl (language rust (function)))))").unwrap();
        let start = query
            .plan
            .steps
            .iter()
            .position(|step| matches!(step, QueryStep::CallSitesFrom(_)))
            .unwrap();
        let suffix = &query.plan.steps[start..];
        let files = &[file];
        let limits = CodeQueryExecutionLimits::default();
        let run = |limits, cancellation| {
            probe_bounded_reachability_candidates_in_files(
                &workspace,
                files,
                files,
                suffix,
                limits,
                cancellation,
                &ExecutionMemoryBudget::new(limits.max_pipeline_bytes, None),
            )
        };
        let outcome = run(limits, None);
        let BoundedReachabilityProbeOutcome::Complete(candidates) = outcome else {
            panic!("{outcome:?}")
        };
        assert!(
            candidates
                .iter()
                .any(|unit| unit.fq_name().ends_with("unknown")),
            "{candidates:?}"
        );
        assert!(
            candidates
                .iter()
                .any(|unit| unit.fq_name().ends_with("unchanged")),
            "{candidates:?}"
        );
        assert!(
            !candidates
                .iter()
                .any(|unit| unit.fq_name().ends_with("bounded")),
            "{candidates:?}"
        );
        let token = CancellationToken::new();
        token.cancel();
        assert!(matches!(
            run(limits, Some(&token)),
            BoundedReachabilityProbeOutcome::Incomplete(_)
        ));
        let exhausted = CodeQueryExecutionLimits {
            max_pipeline_bytes: 0,
            ..limits
        };
        assert!(matches!(
            run(exhausted, None),
            BoundedReachabilityProbeOutcome::Incomplete(_)
        ));
    }

    #[test]
    fn bounded_reachability_skips_recursion_proof_for_rejected_site() {
        use super::super::self_recursion::RECURSION_SOLVES;
        let (_temp, workspace, file) =
            rust_fixture("pub fn walk(depth: usize) { if depth > 8 { return; } walk(depth + 1); }");
        let flow = brokk_bifrost_flow_lib::engine::FlowWorkspaceState::new();
        let plain = CodeQuery::from_sexp(
            "(call-sites-from :proof proven (enclosing-decl (function :name \"walk\")))",
        )
        .unwrap();
        assert_eq!(
            super::super::execute_workspace(&workspace, &flow, &plain)
                .results
                .len(),
            1
        );
        let query = CodeQuery::from_sexp("(filter :where ((site_id eq \"0000000000000000000000000000000000000000000000000000000000000000\") (self_recursion_bound ne proven)) (call-sites-from :proof proven (enclosing-decl (language rust (function)))))").unwrap();
        let start = query
            .plan
            .steps
            .iter()
            .position(|step| matches!(step, QueryStep::CallSitesFrom(_)))
            .unwrap();
        let limits = CodeQueryExecutionLimits::default();
        RECURSION_SOLVES.with(|count| count.set(0));
        let outcome = probe_bounded_reachability_candidates_in_files(
            &workspace,
            std::slice::from_ref(&file),
            std::slice::from_ref(&file),
            &query.plan.steps[start..],
            limits,
            None,
            &ExecutionMemoryBudget::new(limits.max_pipeline_bytes, None),
        );
        let BoundedReachabilityProbeOutcome::Complete(candidates) = outcome else {
            panic!("{outcome:?}");
        };
        assert!(candidates.is_empty(), "{candidates:?}");
        assert_eq!(RECURSION_SOLVES.with(|count| count.get()), 0);
    }

    #[test]
    #[hardwon("#16206: CallBindingCache replayed an earlier site's gap into later consumers")]
    fn bounded_reachability_independent_site_receipts() {
        let bad_source = "#[cfg(feature = \"maybe\")] use std::collections::*;\npub fn bad() { let _ = Vec::<u8>::new(); }\n";
        for bad_first in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().canonicalize().unwrap();
            ProjectFile::new(root.clone(), "Cargo.toml")
                .write("[package]\nname = 'probe'\nversion = '0.1.0'\nedition = '2021'\nbuild = 'build.rs'\n")
                .unwrap();
            ProjectFile::new(root.clone(), "build.rs")
                .write("fn main() {}\n")
                .unwrap();
            ProjectFile::new(root.clone(), "src/lib.rs")
                .write("pub mod a; pub mod b; pub fn target() {}\n")
                .unwrap();
            let bad = if bad_first { "a" } else { "b" };
            let good = if bad_first { "b" } else { "a" };
            let bad_file = ProjectFile::new(root.clone(), format!("src/{bad}.rs"));
            let good_file = ProjectFile::new(root.clone(), format!("src/{good}.rs"));
            bad_file.write(bad_source).unwrap();
            good_file
                .write("pub fn good() { crate::target(); }\n")
                .unwrap();
            let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
                Arc::new(TestProject::new(root, Language::Rust)),
                AnalyzerConfig::default(),
            )
            .unwrap();
            let files = workspace.analyzer().analyzed_files();
            let query = CodeQuery::from_sexp(
                r#"(filter :where ((target_fq_name eq "never.matches")) (call-sites-from (enclosing-decl (language rust (function)))))"#,
            ).unwrap();
            let start = query
                .plan
                .steps
                .iter()
                .position(|step| matches!(step, QueryStep::CallSitesFrom(_)))
                .unwrap();
            let suffix = &query.plan.steps[start..];
            let limits = CodeQueryExecutionLimits::default();
            let run = |seeds: &[ProjectFile]| {
                probe_bounded_reachability_candidates_in_files(
                    &workspace,
                    &files,
                    seeds,
                    suffix,
                    limits,
                    None,
                    &ExecutionMemoryBudget::new(limits.max_pipeline_bytes, None),
                )
            };
            let combined = run(&[bad_file.clone(), good_file.clone()]);
            let reversed = run(&[good_file.clone(), bad_file.clone()]);
            let warm = run(&[bad_file.clone(), good_file.clone()]);
            let cold_bad = run(std::slice::from_ref(&bad_file));
            let cold_good = run(std::slice::from_ref(&good_file));
            assert_eq!(
                format!("{combined:?}"),
                format!("{reversed:?}"),
                "site order"
            );
            assert_eq!(
                format!("{combined:?}"),
                format!("{warm:?}"),
                "warm resident"
            );
            let BoundedReachabilityProbeOutcome::Complete(bad_units) = cold_bad else {
                panic!("{cold_bad:?}")
            };
            let BoundedReachabilityProbeOutcome::Complete(good_units) = cold_good else {
                panic!("{cold_good:?}")
            };
            let BoundedReachabilityProbeOutcome::Complete(combined_units) = combined else {
                panic!("{combined:?}")
            };
            assert!(bad_units.iter().any(|unit| unit.fq_name().ends_with("bad")));
            assert!(good_units.is_empty(), "{good_units:?}");
            assert_eq!(combined_units, bad_units, "bad_first={bad_first}");
        }
    }

    #[test]
    #[hardwon("#17647: unrelated workspace publication must not invalidate a bounded probe")]
    fn bounded_reachability_unrelated_input_epoch() {
        let (_temp, workspace, file) =
            rust_fixture("pub fn pick(x: i32) -> bool { matches!(x, 1) }");
        let files = &[file];
        let limits = CodeQueryExecutionLimits::default();
        let run = || {
            probe_bounded_reachability_candidates_in_files(
                &workspace,
                files,
                files,
                &[QueryStep::CallSitesFrom(CallSiteTraversalFilter::default())],
                limits,
                None,
                &ExecutionMemoryBudget::new(limits.max_pipeline_bytes, None),
            )
        };
        let expected = run();
        PROBE_IR_PUBLISHED.with(|published| {
            assert!(
                published.get() > 0,
                "first probe must publish cold semantic IR"
            )
        });
        assert!(
            matches!(&expected, BoundedReachabilityProbeOutcome::Complete(units) if units.len() == 1),
            "{expected:?}"
        );
        PROBE_TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(|| {
                brokk_bifrost_core::analyzer::project::advance_analyzer_input_epoch();
            }))
        });
        assert_eq!(format!("{expected:?}"), format!("{:?}", run()));
    }

    #[test]
    #[hardwon("#17647: a withdrawal after a negative proof cannot report complete")]
    fn bounded_reachability_source_withdrawal_after_proof() {
        let (_temp, workspace, file) =
            rust_fixture("pub fn pick(x: i32) -> bool { matches!(x, 1) }");
        let files = &[file];
        let limits = CodeQueryExecutionLimits::default();
        let store = Arc::clone(workspace.store().expect("store"));
        PROBE_TEST_HOOK.with(|hook| *hook.borrow_mut() = Some(Box::new(move || {
            use brokk_bifrost_analysis::analyzer::store::{concrete_store_for_test, BlobKey, Oid, StoreError};
            let store = concrete_store_for_test(&*store);
            let oid: String = store.conn.execute(|conn| conn.query_row(
                "SELECT b.blob_oid FROM blobs b JOIN blob_meta m ON m.blob_id=b.id WHERE b.lang='rust' AND length(b.parse_variant)=0 AND m.is_complete=1 LIMIT 1", [], |row| row.get(0)).unwrap());
            let key = BlobKey::unvaried(oid.parse::<Oid>().unwrap(), "rust");
            let generation = store.current_generation("rust").unwrap();
            assert!(store.read_blob_source_transaction::<()>(&key, generation, |_| Err(StoreError::corrupt("test withdrawal"))).unwrap_err().is_corrupt());
        })));
        let outcome = probe_bounded_reachability_candidates_in_files(
            &workspace,
            files,
            files,
            &[QueryStep::CallSitesFrom(CallSiteTraversalFilter::default())],
            limits,
            None,
            &ExecutionMemoryBudget::new(limits.max_pipeline_bytes, None),
        );
        assert!(
            matches!(outcome, BoundedReachabilityProbeOutcome::Incomplete(ref reason) if reason.contains("workspace source stamp")),
            "{outcome:?}"
        );
    }

    #[test]
    #[hardwon("#15246: a macro is already a candidate before dispatch spends any row budget")]
    fn bounded_reachability_macro_candidates_without_dispatch() {
        let (_temp, workspace, file) =
            rust_fixture("pub fn pick(x: i32) -> bool { matches!(x, 1) }");
        // Legacy must attempt to emit a row for a shaped call with no proof
        // filter. A zero row limit makes that path fail the probe.
        let limits = CodeQueryExecutionLimits {
            max_pipeline_rows: 0,
            ..CodeQueryExecutionLimits::default()
        };
        let files = &[file];
        let outcome = probe_bounded_reachability_candidates_in_files(
            &workspace,
            files,
            files,
            &[QueryStep::CallSitesFrom(CallSiteTraversalFilter::default())],
            limits,
            None,
            &ExecutionMemoryBudget::new(limits.max_pipeline_bytes, None),
        );
        let BoundedReachabilityProbeOutcome::Complete(candidates) = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(candidates.len(), 1);
        assert!(candidates[0].fq_name().ends_with("pick"));
    }

    #[test]
    #[hardwon("#15246: call-free declarations must share one file-wide fact budget charge")]
    fn bounded_reachability_no_calls_with_one_fact_scan() {
        let (_temp, workspace, file) = rust_fixture(
            "struct Record { field: i32 } enum Choice { One, Two } fn empty() {} fn also_empty() {}",
        );
        prepare_rust_for_test(&workspace);
        assert!(workspace.analyzer().get_declarations(&file).len() > 1);
        let limits = CodeQueryExecutionLimits {
            max_fact_nodes: rust_facts(&workspace, &file).nodes().len(),
            max_pipeline_rows: 0,
            ..CodeQueryExecutionLimits::default()
        };
        let files = &[file];
        let suffix = &[QueryStep::CallSitesFrom(CallSiteTraversalFilter::default())];
        let probe = |limits| {
            probe_bounded_reachability_candidates_in_files(
                &workspace,
                files,
                files,
                suffix,
                limits,
                None,
                &ExecutionMemoryBudget::new(limits.max_pipeline_bytes, None),
            )
        };
        let outcome = probe(limits);
        assert!(
            matches!(outcome, BoundedReachabilityProbeOutcome::Complete(ref units) if units.is_empty()),
            "{outcome:?}"
        );
        let exhausted = probe(CodeQueryExecutionLimits {
            max_fact_nodes: limits.max_fact_nodes - 1,
            ..limits
        });
        assert!(
            matches!(exhausted, BoundedReachabilityProbeOutcome::Incomplete(ref reason) if reason.contains("fact node budget")),
            "{exhausted:?}"
        );
    }

    #[test]
    #[hardwon(
        "#15246: Legacy ownership crosses closures and initializer ranges but stops at named callables"
    )]
    fn bounded_reachability_legacy_inventory_ownership() {
        let (_temp, workspace, file) = rust_fixture(
            "mod scope {
                const C: i32 = compute();
                static S: i32 = compute();
                const M: bool = matches!(1, 1);
                fn outer() {
                    matches!(1, 1);
                    fn inner() { compute(); }
                }
                fn closure_owner() { let f = || { let inner = || compute(); }; }
                struct Record;
                impl Record { fn method() { compute(); } }
            }",
        );
        let facts = rust_facts(&workspace, &file);
        let inventory = LegacyCallInventory::build(&facts, || false).unwrap();

        // Compare the indexed answers to Legacy's literal per-call walk. Include
        // fact spans, published ranges, and subspans that can miss an exact
        // ancestor, even when they enclose the call.
        let analyzer = workspace.analyzer();
        let ranges = analyzer
            .get_declarations(&file)
            .into_iter()
            .flat_map(|unit| analyzer.ranges(&unit))
            .chain(facts.nodes().iter().flat_map(|node| {
                [
                    node.range,
                    Range {
                        start_byte: node.range.start_byte.saturating_sub(1),
                        ..node.range
                    },
                ]
            }));
        for range in ranges {
            let expected = facts
                .nodes()
                .iter()
                .filter(|node| {
                    if !node.kind.satisfies(NormalizedKind::Call)
                        || node.range.start_byte < range.start_byte
                        || node.range.end_byte > range.end_byte
                    {
                        return false;
                    }
                    let mut parent = node.parent;
                    while let Some(id) = parent {
                        let owner = facts.node(id);
                        if owner.range.start_byte == range.start_byte
                            && owner.range.end_byte == range.end_byte
                        {
                            return true;
                        }
                        if owner.kind.satisfies(NormalizedKind::Callable)
                            && owner.kind != NormalizedKind::Lambda
                        {
                            return false;
                        }
                        parent = owner.parent;
                    }
                    true
                })
                .map(|node| {
                    if node.construct.as_deref() == Some("rust_macro_invocation") {
                        LegacyCalls::RustMacro
                    } else {
                        LegacyCalls::Ordinary
                    }
                })
                .max()
                .unwrap_or_default();
            assert_eq!(inventory.calls_in(range), expected, "{range:?}");
        }
    }
}
