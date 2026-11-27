//! Structural seeds over files with syntax that parser error recovery
//! produced (#3777), under both access paths. The posting index has no entry
//! for a node recovery removed, so the indexed path must report the file
//! before it skips it for having no candidates.

use super::*;
use brokk_bifrost_test_macros::hardwon;

fn kotlin_workspace(source: &str) -> (tempfile::TempDir, WorkspaceAnalyzer) {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "Sample.kt")
        .write(source)
        .expect("write Kotlin source");
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        Arc::new(TestProject::new(root, Language::Kotlin)),
        AnalyzerConfig::default(),
    )
    .expect("ephemeral workspace should build");
    (temp, workspace)
}

/// The completion and row count of a kind selection under scan and indexed
/// access, which must agree.
fn select_kind(workspace: &WorkspaceAnalyzer, kind: &str) -> (CodeQueryCompletion, usize) {
    let query = CodeQuery::from_json(&json!({
        "languages": ["kotlin"],
        "match": { "kind": kind },
    }))
    .expect("kind query");
    let [scan, indexed] = [
        StructuralAccessMode::ScanOnly,
        StructuralAccessMode::IndexedRequired,
    ]
    .map(|mode| {
        let result = execute_code_query_with_access_mode(
            workspace.analyzer(),
            &query,
            CodeQueryExecutionLimits::default(),
            mode,
            false,
        )
        .unwrap_or_else(|_| panic!("{mode:?} access"))
        .result;
        (result.completion(), result.results.len())
    });
    assert_eq!(scan, indexed, "`{kind}` must not depend on the access path");
    scan
}

#[test]
#[hardwon("#3777: syntax recovery that removes a selected node must not report complete")]
fn a_region_inside_a_callable_leaves_a_statement_selection_incomplete() {
    // The ERROR region `if c return true else` swallows the `if`.
    let (_temp, workspace) = kotlin_workspace(
        "fun f(c: Boolean): Boolean {\n    if c return true else return false\n}\n",
    );
    assert_eq!(
        select_kind(&workspace, "if"),
        (
            CodeQueryCompletion::Incomplete {
                codes: vec![CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete],
            },
            0
        )
    );
}

#[test]
#[hardwon("#3777: recovery gaps must stay scoped to the affected structural axis")]
fn a_region_outside_every_callable_hides_expressions_but_not_statements() {
    // The only region is the `+` of a class-body initializer.
    let (_temp, workspace) = kotlin_workspace(
        "class A {\n    val x: Int = 1 +\n}\n\nfun f(c: Boolean): Boolean {\n    if (c) return true\n    return false\n}\n",
    );
    assert_eq!(
        select_kind(&workspace, "if"),
        (CodeQueryCompletion::Complete, 1)
    );
    // An initializer holds expressions, so a literal selection is incomplete
    // and still returns the literals the file does have.
    let (completion, rows) = select_kind(&workspace, "literal");
    assert_eq!(
        completion,
        CodeQueryCompletion::Incomplete {
            codes: vec![CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete],
        }
    );
    assert!(rows > 0);
}

#[test]
#[hardwon("#3777: candidate-only indexing must visit files whose recovery could hide a match")]
fn a_ready_index_still_reports_a_file_whose_recovery_may_hide_the_selection() {
    // Once the snapshot index is ready, a query with explicit languages and
    // no path globs visits only the files that have candidate postings. The
    // swallowed `if` has no posting, so the file has to be visited for its
    // recovered regions instead.
    let (_temp, workspace) = kotlin_workspace(
        "fun f(c: Boolean): Boolean {\n    if c return true else return false\n}\n",
    );
    let query = CodeQuery::from_json(&json!({
        "languages": ["kotlin"],
        "match": { "kind": "if" },
    }))
    .expect("if query");
    for run in ["builds the index", "reuses the ready index"] {
        let detailed = execute_code_query_with_access_mode(
            workspace.analyzer(),
            &query,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::IndexedRequired,
            true,
        )
        .expect("indexed access");
        assert_eq!(
            detailed.result.completion(),
            CodeQueryCompletion::Incomplete {
                codes: vec![CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete],
            },
            "{run}: {:?}",
            detailed.result.diagnostics
        );
        if run == "reuses the ready index" {
            let access = &detailed.profile.expect("profile").access_path;
            assert_eq!(access.index_hits, 1, "{run}: {access:?}");
        }
    }
}

#[test]
fn syntax_error_facts_are_selectable_without_recovered_syntax_incomplete() {
    let (_temp, workspace) = kotlin_workspace(
        "fun broken(c: Boolean): Boolean {\n    if c return true else return false\n}\n",
    );
    let (completion, rows) = select_kind(&workspace, "syntax_error");

    assert_eq!(completion, CodeQueryCompletion::Complete);
    assert!(
        rows > 0,
        "a recovered parser span must be a syntax_error fact"
    );
}

#[test]
#[hardwon("#11673: a recovered-syntax gap lost the file whose rows it withheld")]
fn a_recovered_gap_names_its_file_until_a_later_operator_crosses_files() {
    let (_temp, workspace) = kotlin_workspace(
        "fun f(c: Boolean): Boolean {\n    if c return true else return false\n}\n",
    );
    let seed = json!({ "languages": ["kotlin"], "match": { "kind": "if" } });
    let withheld = |query: serde_json::Value| {
        let result = execute_code_query_with_access_mode(
            workspace.analyzer(),
            &CodeQuery::from_json(&query).expect("query"),
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::ScanOnly,
            false,
        )
        .expect("scan access")
        .result;
        result
            .diagnostics
            .iter()
            .filter(|diagnostic| {
                diagnostic.code() == CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete
            })
            .map(|diagnostic| diagnostic.withheld_rows_path().map(str::to_owned))
            .collect::<Vec<_>>()
    };
    assert_eq!(withheld(seed.clone()), [Some("Sample.kt".to_owned())]);
    // An intersection derives its rows from both operands, so the executor
    // withdraws the attribution rather than let a reader trust it.
    assert!(
        withheld(json!({ "intersect": [seed.clone(), seed] }))
            .iter()
            .all(Option::is_none)
    );
}

#[test]
#[hardwon("#15246: recovered syntax in one exclusion file erased definite URL rows in another")]
fn except_keeps_urls_outside_the_recovered_file() {
    let project = InlineTestProject::new()
        .file("good.rs", r#"fn good() { let url = "http://example.com"; }"#)
        .file("broken.rs", r#"fn broken() { let url = "http://broken.example"; safe("https://example.org"); let x = @; }"#)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let seed = r#"(language rust (string_literal (value/regex "^http://")))"#;
    let right = format!(r#"(inside (call :callee "safe") {seed})"#);
    for (subtrahend, expected) in [
        (right.clone(), vec![project.file("good.rs")]),
        (format!("(intersect {right} {right})"), vec![]),
    ] {
        let query = CodeQuery::from_sexp(&format!("(except {seed} {subtrahend})")).unwrap();
        let detailed = execute_code_query_detailed(
            workspace.analyzer(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        );
        assert_eq!(
            detailed.result.completion(),
            CodeQueryCompletion::Incomplete {
                codes: vec![CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete],
            },
            "{subtrahend}: {detailed:#?}"
        );
        assert!(
            detailed
                .result
                .diagnostics
                .iter()
                .any(|gap| gap.branch().first() == Some(&1) && gap.message().contains("broken.rs"))
        );
        assert_eq!(
            detailed
                .evidence
                .iter()
                .map(|row| row.file.clone())
                .collect::<Vec<_>>(),
            expected,
            "{subtrahend}: {detailed:#?}"
        );
    }
}

#[test]
#[hardwon("#15246: an audited AST-local step erased recovery gaps' file attribution")]
fn except_preserves_recovery_file_through_identical_operands() {
    let project = InlineTestProject::new()
        .file("good.py", "def good(x):\n    return x == x\n")
        .file("broken.py", "def broken(x):\n    return x == @\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let lhs = r#"(where "good.py" (identical-operands (language python (comparison))))"#;
    let rhs = r#"(where "broken.py" (identical-operands (language python (comparison))))"#;
    let execute = |source: &str| {
        let query = CodeQuery::from_sexp(source).unwrap();
        execute_code_query_detailed(
            workspace.analyzer(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        )
    };
    let right = execute(rhs);
    assert!(
        right.result.diagnostics.iter().any(|gap| {
            gap.code() == CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete
                && gap.withheld_rows_path() == Some("broken.py")
        }),
        "{right:#?}"
    );
    let difference = execute(&format!("(except {lhs} {rhs})"));
    assert_eq!(difference.evidence.len(), 1, "{difference:#?}");
    assert_eq!(difference.evidence[0].file, project.file("good.py"));
}

#[test]
#[hardwon(
    "#15246: a scoped intersection with an empty first branch hid recovery in another branch"
)]
fn scoped_intersect_reports_recovery_after_empty_first_branch() {
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file(
            "selected.kt",
            "fun f(c: Boolean): Boolean {\n    if c return true else return false\n}\n",
        )
        .file("outside.kt", "fun outside(): Int = 1\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let selected = [project.file("selected.kt")];
    let universe = workspace.analyzer().analyzed_files();
    let query = CodeQuery::from_sexp(
        r#"(language kotlin (intersect (where "outside.kt" (function)) (if)))"#,
    )
    .unwrap();
    let result = execute_code_query_detailed_eager_index_in_scope(
        workspace.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(&selected, &universe),
    )
    .result;
    assert!(result.results.is_empty(), "{result:?}");
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Incomplete {
            codes: vec![CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete],
        },
        "{result:?}"
    );
    assert!(result.diagnostics.iter().any(|diagnostic| {
        diagnostic.branch() == [1] && diagnostic.message().contains("selected.kt")
    }));
}
