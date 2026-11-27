use super::pipeline::{RowPredicateMatch, row_predicates_match};
use super::relations::{SourceCallInventoryMode, source_call_site_expansions};
use super::*;
use crate::analyzer::common::language_for_file;
use brokk_bifrost_core::analyzer::project::analyzer_input_epoch;
use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;

#[derive(Debug, Clone)]
pub enum BoundedReachabilityProbeOutcome {
    Complete(Vec<CodeUnit>),
    Incomplete(String),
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
pub fn probe_bounded_reachability_candidates_in_files(
    workspace: &WorkspaceAnalyzer,
    workspace_files: &[ProjectFile],
    seed_files: &[ProjectFile],
    suffix_steps: &[QueryStep],
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    memory_budget: &Arc<ExecutionMemoryBudget>,
) -> BoundedReachabilityProbeOutcome {
    let input_epoch = analyzer_input_epoch();
    let outcome = probe_candidates(
        workspace,
        workspace_files,
        seed_files,
        suffix_steps,
        limits,
        cancellation,
        memory_budget,
    );
    if input_epoch != analyzer_input_epoch() {
        return BoundedReachabilityProbeOutcome::Incomplete(
            "probe analyzer input epoch changed".to_owned(),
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
    let models = analyzer.active_semantic_model_snapshot();
    let _models_scope =
        AnalyzerQueryScope::with_active_semantic_model_snapshot(analyzer, models.clone());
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
        )
    };
    let mut semantic = None;
    let mut cache = CallTraversalCache::default();
    let mut candidates = BTreeSet::new();
    for (file, inventory) in files {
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
                semantic.get_or_insert_with(make_semantic);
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
                );
                if let Err(causes) = completion {
                    return Incomplete(format!(
                        "probe call-sites-from failed for {}: {causes:?}",
                        unit.declaration_id()
                    ));
                }
                let semantic = semantic
                    .as_mut()
                    .expect("probe has workspace semantic analysis");
                diagnostics.extend(semantic.take_diagnostics());
                super::fold_query_read_incompleteness(
                    &mut diagnostics,
                    read_scope.captured_read_incompleteness(),
                );
                if semantic.work().budget_exhausted
                    || diagnostics
                        .iter()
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
                    let row = PipelineRow {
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
mod tests {
    use super::*;
    use crate::analyzer::{AnalyzerConfig, TestProject};
    use brokk_bifrost_test_macros::hardwon;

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
