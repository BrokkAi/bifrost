use super::*;

#[test]
fn scope_sessions_distinguish_cold_derivation_from_reuse() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("example.py", "value = 1\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let file = project.file("example.py");
    let files = [file];
    let query = CodeQuery::from_source("(scopes)").expect("scope query");
    let mut session = CodeQueryRowFamilySession::default();
    for expected_reuses in 0..3 {
        let result = execute_code_query_detailed_eager_index_with_row_family_session_in_scope(
            workspace.analyzer(),
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            &mut session,
            CodeQueryExecutionScope::for_seed_files(&files, &files),
        );
        assert_eq!(result.result.completion(), CodeQueryCompletion::Complete);
        assert_eq!(result.result.results.len(), 1, "one module scope");
        let stats = row_family_state(&mut session)
            .environment
            .lock()
            .unwrap()
            .stats();
        assert_eq!((stats.0, stats.1), (1, expected_reuses));
    }
}

#[test]
fn recovered_python_withholds_constant_comparison_proofs() {
    for (suffix, expected_rows) in [("", 1), ("\ndef broken(:\n", 0)] {
        let source = format!("answer = 1 == 1\n{suffix}");
        let (_project, workspace) = inline_project::python_workspace(&[("sample.py", &source)]);
        let query =
            CodeQuery::from_source("(python-comparison-constants (language python (comparison)))")
                .expect("comparison query");
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
        );
        assert_eq!(
            result.results.len(),
            expected_rows,
            "{}",
            result.render_text()
        );
        if suffix.is_empty() {
            assert_eq!(result.completion(), CodeQueryCompletion::Complete);
        } else {
            assert!(
                result
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.message().contains("recovered syntax")),
                "{}",
                result.render_text()
            );
        }
    }
}

#[brokk_bifrost_test_macros::hardwon(
    "#17699: python-call-relations resolved every reference target in the file per request, 87.7% of rule time"
)]
#[test]
fn python_call_relations_resolves_only_consulted_occurrence_targets() {
    let mut source = String::from(
        "class Wrong:\n    pass\nclass C:\n    def run(self):\n        super(Wrong, self).run()\n",
    );
    for i in 0..200 {
        source.push_str(&format!("        unused_{i} = external_{i}\n"));
    }
    let project = InlineTestProject::with_language(Language::Python)
        .file("example.py", &source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let file = project.file("example.py");
    let files = [file];
    let query = CodeQuery::from_source(
        "(python-call-relations (enclosing-decl (language python (identifier))))",
    )
    .expect("query");
    let mut session = CodeQueryRowFamilySession::default();
    let limits = CodeQueryExecutionLimits::default();
    let leases = crate::analyzer::semantic::SemanticArtifactLeaseSet::new(usize::MAX);
    let result = execute_code_query_detailed_eager_index_workspace_with_semantic_receipt_and_row_family_session(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        limits,
        CodeQueryRootAllotment::from_execution_limits(&limits),
        None,
        &SemanticBudget::default(),
        &SemanticExecutionBudget::new(usize::MAX),
        leases.snapshot(),
        CodeQueryExecutionScope::for_seed_files(&files, &files),
        &mut session,
    );
    assert!(
        result.result.results.iter().any(|row| matches!(&row.value,
            CodeQueryResultValue::PythonHierarchyFact { value } if value.outcome == "super_mismatch"
        )),
        "{}",
        result.result.render_text()
    );
    let count = row_family_state(&mut session)
        .occurrence
        .lock()
        .unwrap()
        .target_count();
    assert!(
        count > 0 && count < 20,
        "derived {count} targets for 200 unrelated references"
    );
}
