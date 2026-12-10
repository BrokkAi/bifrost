use super::*;

#[test]
fn branch_evidence_names_the_selected_if_owner() {
    let project = InlineTestProject::new()
        .file("Sample.java", "class Sample { int f(boolean x) { if (x) { return 1; } else if (x) { return 1; } return 0; } }")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let owners = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &CodeQuery::from_json(&json!({"match":{"kind":"if"},"result_detail":"full"})).unwrap(),
        CodeQueryExecutionLimits::default(),
        None,
    );
    let owner_ids = owners
        .result
        .results
        .iter()
        .map(|item| {
            let CodeQueryResultValue::StructuralMatch { value } = &item.value else {
                panic!("selected if");
            };
            value.ast_id.as_ref().expect("full AST identity")
        })
        .collect::<Vec<_>>();
    assert!(!owner_ids.is_empty());
    let detailed = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &CodeQuery::from_sexp(
            "(branch-relations :relation [identical-bodies repeated-condition] (if))",
        )
        .unwrap(),
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(detailed.evidence.len() >= 2, "{detailed:#?}");
    for evidence in &detailed.evidence {
        let DetailedCodeQueryKey::BranchRelation { id, owner_id, .. } = &evidence.key else {
            panic!("branch evidence");
        };
        assert!(owner_ids.contains(&owner_id), "{evidence:#?}");
        assert_ne!(id, owner_id);
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17909: owner budget evidence was reclassified by a synthetic diagnostic"
)]
fn identical_body_owner_gaps_survive_dedup_and_proven_filter() {
    let project = InlineTestProject::with_language(Language::Java)
        .file(
            "Sample.java",
            "class Sample { \
             java.util.function.IntSupplier f(boolean x) { if (x) { int a = 1; return () -> a; } else { int a = 1; return () -> a; } } \
             java.util.function.IntSupplier g(boolean x) { if (x) { int a = 2; return () -> a; } else { int a = 2; return () -> a; } } \
             }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let sites = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &flow,
        &CodeQuery::from_json(&json!({"match":{"kind":"if"},"result_detail":"full"})).unwrap(),
        CodeQueryExecutionLimits::default(),
        None,
    );
    let ids = sites
        .result
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::StructuralMatch { value } => value.ast_id.clone().unwrap(),
            _ => panic!("expected structural match"),
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(ids.len(), 2);

    let mut query = CodeQuery::from_sexp(
        "(filter :where ((verdict eq proven)) (branch-relations :relation [identical-bodies] (if)))",
    )
    .unwrap();
    let run = |query: &CodeQuery| {
        execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &flow,
            query,
            CodeQueryExecutionLimits::default(),
            None,
        )
    };
    let detailed = run(&query);
    assert!(detailed.result.results.is_empty());
    assert_eq!(detailed.gap_receipt.affected_branch_owners(), Some(&ids));

    // The effective query limit also bounds owner evidence, even when the
    // post-expansion filter leaves fewer rows than that limit.
    query.limit = 1;
    let (limited, receipt) =
        brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture(
            workspace.analyzer(),
            || run(&query),
        );
    assert!(matches!(
        limited.result.completion(),
        CodeQueryCompletion::Incomplete { .. }
    ));
    assert!(!receipt.reusable_closed_component());
    assert_eq!(receipt.reuse_verdict(), limited.reuse);
    assert!(limited.gap_receipt.affected_branch_owners().is_none());
    assert_eq!(
        limited.reuse,
        brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
            brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause::BudgetRefusal
        )
    );
    {
        use brokk_bifrost_core::analyzer::carried_context::EvaluationExecution;
        use brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete;
        use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        use std::sync::Arc;
        let scope = crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(
            workspace.analyzer(),
        );
        assert!(workspace.analyzer().current_thread_read_ledger().is_none());
        let evaluation = Arc::new(EvaluationExecution::default());
        let _evaluation = evaluation.install();
        let rendered = run(&query);
        let budget = ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal);
        assert!(matches!(
            rendered.result.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ));
        assert_eq!(rendered.reuse, budget);
        assert_eq!(evaluation.verdict(), budget);
        assert!(
            !scope
                .captured_read_incompleteness()
                .contains(&QueryReadIncomplete::BudgetRefusal)
        );
        for code in [
            CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete,
            CodeQueryDiagnosticCode::RowPredicateUndecided,
        ] {
            assert_eq!(
                rendered
                    .result
                    .diagnostics
                    .semantic()
                    .iter()
                    .filter(|diagnostic| diagnostic.code == code)
                    .count(),
                1
            );
        }
    }
    query.limit = 2;
    assert_eq!(run(&query).gap_receipt.affected_branch_owners(), Some(&ids));

    let mixed = CodeQuery::from_sexp(
        "(branch-relations :relation [identical-bodies repeated-condition] (if))",
    )
    .unwrap();
    assert!(run(&mixed).gap_receipt.affected_branch_owners().is_none());
}

#[test]
fn remaining_pipeline_allowance_does_not_narrow_the_query_owner_limit() {
    use crate::structural::search::{
        CodeQueryExecutionScope, execute_code_query_unit, merge_unit_rows,
        structural_seed_file_order,
    };

    let mut first = String::new();
    for n in 0..10 {
        first.push_str(&format!(
            "function open{n}(x) {{ if (x === {n}) return () => x; else return () => x; }}\n"
        ));
    }
    first.push_str("function proven(x) { if (x) return 7; else return 7; }");
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("a.js", first)
        .file(
            "b.js",
            "function last(x) { if (x) return () => x; else return () => x; }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let mut files = analyzer.analyzed_files();
    files.sort_by(structural_seed_file_order);
    assert_eq!(files.len(), 2);
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let mut query = CodeQuery::from_sexp(
        "(filter :where ((verdict eq proven)) (branch-relations :relation [identical-bodies] (language javascript (if))))",
    )
    .unwrap();
    query.limit = 64;
    let run = |scope, limits| {
        execute_code_query_unit(
            analyzer,
            &flow,
            Some(&workspace),
            &query,
            limits,
            None,
            scope,
        )
    };
    let whole = run(
        CodeQueryExecutionScope::whole_workspace(),
        CodeQueryExecutionLimits::default(),
    );
    let first_unit = run(
        CodeQueryExecutionScope::for_seed_files(&files[..1], &files),
        CodeQueryExecutionLimits::default(),
    );
    // Enough for the single seed and its expansion, but less than the ten
    // owners already collected by the first unit.
    let remaining = CodeQueryExecutionLimits {
        max_pipeline_rows: 8,
        ..Default::default()
    };
    let last_unit = run(
        CodeQueryExecutionScope::for_seed_files(&files[1..], &files),
        remaining,
    );
    assert!(!last_unit.truncated, "{last_unit:?}");
    assert_eq!(
        last_unit
            .gap_receipt
            .affected_branch_owners()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        first_unit
            .gap_receipt
            .affected_branch_owners()
            .unwrap()
            .len(),
        10
    );
    let merged = merge_unit_rows(&query, [first_unit.clone(), last_unit.clone()]);
    assert_eq!(whole.rows.len(), 1, "{whole:?}");
    assert_eq!(merged.items.len(), 1, "{merged:?}");
    assert_eq!(
        whole.gap_receipt.affected_branch_owners().unwrap().len(),
        11
    );
    assert_eq!(
        whole.gap_receipt.affected_branch_owners(),
        merged.gap_receipt.affected_branch_owners()
    );
    let Some(CodeQueryRowScalarRef::StableId(finding_owner)) =
        merged.items[0].field("owner_id").unwrap()
    else {
        panic!("the proven finding has an owner");
    };
    assert!(
        !merged
            .gap_receipt
            .affected_branch_owners()
            .unwrap()
            .contains(finding_owner)
    );
    let mut whole_item = whole.rows[0].item.clone();
    let mut merged_item = merged.items[0].clone();
    whole_item.provenance.clear();
    merged_item.provenance.clear();
    assert_eq!(whole_item, merged_item);

    let exhausted = CodeQueryExecutionLimits {
        max_pipeline_rows: 1,
        ..Default::default()
    };
    let truncated = run(
        CodeQueryExecutionScope::for_seed_files(&files[..1], &files),
        exhausted,
    );
    assert!(truncated.truncated, "{truncated:?}");
    assert!(truncated.gap_receipt.affected_branch_owners().is_none());

    // Replaying the same complete unit certificates under a smaller global
    // allowance must not return the 11-owner certificate.
    query.limit = 10;
    let over_limit = merge_unit_rows(&query, [first_unit, last_unit]);
    assert!(over_limit.gap_receipt.affected_branch_owners().is_none());
}

#[test]
fn exact_result_limit_keeps_whole_and_merged_owner_gaps_in_agreement() {
    use crate::structural::search::{
        CodeQueryExecutionScope, execute_code_query_unit, merge_unit_rows,
    };

    // The open unit contributes only a gap; the other unit contributes exactly
    // one proven row. Neither individual unit reaches the cap with an owner
    // gap, but their merge does.
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file(
            "a.js",
            "function open(x) { if (x === 1) return () => x; else return () => x; }",
        )
        .file(
            "b.js",
            "function identical(x) { if (x === 1) return 7; else return 7; }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let files = analyzer.analyzed_files();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let mut query = CodeQuery::from_sexp(
        "(filter :where ((verdict eq proven)) (branch-relations :relation [identical-bodies] (language javascript (if))))",
    )
    .unwrap();

    for limit in [1, 2] {
        query.limit = limit;
        let run = |scope| {
            execute_code_query_unit(
                analyzer,
                &flow,
                Some(&workspace),
                &query,
                CodeQueryExecutionLimits::default(),
                None,
                scope,
            )
        };
        let whole = run(CodeQueryExecutionScope::whole_workspace());
        let units = files.iter().map(|file| {
            run(CodeQueryExecutionScope::for_seed_files(
                std::slice::from_ref(file),
                &files,
            ))
        });
        let mut merged = merge_unit_rows(&query, units);
        assert_eq!(whole.rows.len(), 1, "limit={limit}: {whole:?}");
        assert_eq!(merged.items.len(), 1, "limit={limit}: {merged:?}");
        assert!(
            merged.gap_receipt.affected_branch_owners().is_some(),
            "the unbounded merge must retain the open owner's proof: {merged:?}"
        );
        merged.apply_result_limit(limit);

        assert_eq!(whole.truncated, merged.truncated, "limit={limit}");
        assert_eq!(whole.truncated, limit == 1, "limit={limit}: {whole:?}");
        assert_eq!(whole.completion, merged.completion(), "limit={limit}");
        let mut whole_item = whole.rows[0].item.clone();
        let mut merged_item = merged.items[0].clone();
        whole_item.provenance.clear();
        merged_item.provenance.clear();
        assert_eq!(whole_item, merged_item);
        assert_eq!(
            whole.gap_receipt.affected_branch_owners(),
            merged.gap_receipt.affected_branch_owners(),
            "limit={limit}"
        );
        assert_eq!(
            whole.gap_receipt.affected_branch_owners().is_some(),
            limit > 1
        );
        let has_limit = |diagnostics: &[CodeQueryDiagnostic]| {
            diagnostics
                .iter()
                .any(|d| d.code == CodeQueryDiagnosticCode::ResultLimitReached)
        };
        assert_eq!(has_limit(&whole.diagnostics), limit == 1, "limit={limit}");
        assert_eq!(has_limit(&merged.diagnostics), limit == 1, "limit={limit}");
        if limit == 1 {
            assert!(whole.gap_receipt.is_unknown());
            assert!(merged.gap_receipt.is_unknown());
        }
    }

    // Without the proven-only filter the open pair itself is a row. Its unit
    // stays below the cap, while the merged and whole result reach it exactly.
    let mut unfiltered = CodeQuery::from_sexp(
        "(branch-relations :relation [identical-bodies] (language javascript (if)))",
    )
    .unwrap();
    unfiltered.limit = 2;
    let run_unfiltered = |scope| {
        execute_code_query_unit(
            analyzer,
            &flow,
            Some(&workspace),
            &unfiltered,
            CodeQueryExecutionLimits::default(),
            None,
            scope,
        )
    };
    let whole = run_unfiltered(CodeQueryExecutionScope::whole_workspace());
    let units = files.iter().map(|file| {
        run_unfiltered(CodeQueryExecutionScope::for_seed_files(
            std::slice::from_ref(file),
            &files,
        ))
    });
    let mut merged = merge_unit_rows(&unfiltered, units);
    assert_eq!(whole.rows.len(), 2, "{whole:?}");
    assert_eq!(merged.items.len(), 2, "{merged:?}");
    assert!(merged.gap_receipt.affected_branch_owners().is_some());
    merged.apply_result_limit(unfiltered.limit);
    assert!(whole.truncated && merged.truncated);
    assert!(whole.gap_receipt.is_unknown() && merged.gap_receipt.is_unknown());
    assert!(whole.gap_receipt.affected_branch_owners().is_none());
    assert!(merged.gap_receipt.affected_branch_owners().is_none());
    assert_eq!(whole.completion, merged.completion());
    assert!(
        whole
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code == CodeQueryDiagnosticCode::ResultLimitReached })
    );
    assert!(
        merged
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code == CodeQueryDiagnosticCode::ResultLimitReached })
    );

    // A mixed-relation query is outside the owner proof; its existing global
    // coverage and cap reporting must agree between execution paths.
    let mut global_query = CodeQuery::from_sexp(
        "(filter :where ((verdict eq proven)) (branch-relations :relation [identical-bodies repeated-condition] (language javascript (if))))",
    )
    .unwrap();
    global_query.limit = 1;
    let run_global = |scope| {
        execute_code_query_unit(
            analyzer,
            &flow,
            Some(&workspace),
            &global_query,
            CodeQueryExecutionLimits::default(),
            None,
            scope,
        )
    };
    let whole = run_global(CodeQueryExecutionScope::whole_workspace());
    let units = files.iter().map(|file| {
        run_global(CodeQueryExecutionScope::for_seed_files(
            std::slice::from_ref(file),
            &files,
        ))
    });
    let mut merged = merge_unit_rows(&global_query, units);
    merged.apply_result_limit(global_query.limit);
    assert_eq!(whole.rows.len(), 1, "{whole:?}");
    assert_eq!(merged.items.len(), 1, "{merged:?}");
    assert!(whole.gap_receipt.is_unknown());
    assert!(merged.gap_receipt.is_unknown());
    assert_eq!(whole.truncated, merged.truncated);
    assert_eq!(whole.completion, merged.completion());
    let mut whole_item = whole.rows[0].item.clone();
    let mut merged_item = merged.items[0].clone();
    whole_item.provenance.clear();
    merged_item.provenance.clear();
    assert_eq!(whole_item, merged_item);
    let has_limit = |diagnostics: &[CodeQueryDiagnostic]| {
        diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == CodeQueryDiagnosticCode::ResultLimitReached)
    };
    assert_eq!(
        has_limit(&whole.diagnostics),
        has_limit(&merged.diagnostics)
    );
}
