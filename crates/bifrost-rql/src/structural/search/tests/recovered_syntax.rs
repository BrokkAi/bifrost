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
            let access = &detailed.execution_profile().expect("profile").access_path;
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

#[test]
fn excluded_rust_method_rows_preserve_incomplete_file_facts() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "fn target() {} fn run() { x.other(); let = ; }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    crate::structural::search::tests::prepare_rust_resolution_for_test(&workspace);
    let file = project.file("src/lib.rs");
    let facts = workspace
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .find_map(|provider| provider.structural_facts(&file))
        .unwrap();
    assert!(!facts.recovered_regions().is_empty());
    let visible = facts
        .nodes()
        .iter()
        .filter(|node| node.kind.satisfies(NormalizedKind::Call))
        .collect::<Vec<_>>();
    assert_eq!(visible.len(), 1);
    assert!(
        visible[0]
            .call_site
            .as_ref()
            .unwrap()
            .callee_name_fixed_by_method_syntax
    );
    let query = CodeQuery::from_sexp("(language rust (resolved-call :resolves-to \"target\" :proof exact (call-bindings (call-shape (call)))))").unwrap();
    let mut json = query.to_canonical_json();
    let target = workspace
        .analyzer()
        .get_declarations(&file)
        .into_iter()
        .find(|unit| unit.identifier() == "target")
        .unwrap();
    json["steps"].as_array_mut().unwrap().last_mut().unwrap()["resolves_to"] = json!({
        "workspace_declaration": target.declaration_id().to_string(), "callable_name": "target"
    });
    let query = CodeQuery::from_json(&json).unwrap();
    let QueryStep::ResolvedCall(filter) = query.plan.steps.last().unwrap() else {
        panic!("resolved call")
    };
    assert!(
        pipeline::attested_callable_name(workspace.analyzer(), &filter.resolves_to).is_some(),
        "the certified .other() row must actually be excluded against an attested target"
    );
    for mode in [
        StructuralAccessMode::ScanOnly,
        StructuralAccessMode::IndexedRequired,
    ] {
        let result = execute_code_query_with_access_mode(
            workspace.analyzer(),
            &query,
            CodeQueryExecutionLimits::default(),
            mode,
            false,
        )
        .unwrap()
        .result;
        assert!(result.results.is_empty());
        assert!(
            result.diagnostics.iter().any(|diagnostic| diagnostic.code()
                == CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete),
            "{mode:?}: {:?}",
            result.diagnostics
        );
        assert!(!matches!(
            result.completion(),
            CodeQueryCompletion::Complete
        ));
    }
}

#[test]
#[hardwon("#17115: PHP recovery outside callables can hide ternaries and file-scope statements")]
fn php_file_scope_recovery_keeps_statement_selections_incomplete() {
    for source in [
        "<?php $result = $ready ? 1 : ;",
        "<?php if ($ready) { echo ; }",
    ] {
        let project = InlineTestProject::with_language(Language::Php)
            .file("sample.php", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        for kind in ["if", "while_loop"] {
            let query = CodeQuery::from_json(&json!({
                "languages": ["php"], "match": {"kind": kind}
            }))
            .unwrap();
            for mode in [
                StructuralAccessMode::ScanOnly,
                StructuralAccessMode::IndexedRequired,
            ] {
                let result = execute_code_query_with_access_mode(
                    workspace.analyzer(),
                    &query,
                    CodeQueryExecutionLimits::default(),
                    mode,
                    false,
                )
                .unwrap()
                .result;
                assert!(
                    result
                        .diagnostics
                        .iter()
                        .any(|d| d.code() == CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete),
                    "{source:?} {kind} {mode:?}: {result:#?}"
                );
            }
        }
    }
}

#[test]
#[hardwon("#17115: a recovered PHP foreach header cannot prove its operands absent")]
fn php_foreach_role_absence_is_unknown_only_when_recovery_withholds_it() {
    for (source, damaged) in [
        ("<?php foreach ($xs as $key => /*gap*/ ) {}", true),
        ("<?php foreach ($xs as $key => &$value) { $x = ; }", false),
        ("<?php foreach ($xs as $key => &$value) {}", false),
    ] {
        let project = InlineTestProject::with_language(Language::Php)
            .file("sample.php", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        for role in ["iterable", "binding"] {
            let positive = CodeQuery::from_json(&json!({
                "languages": ["php"],
                "match": {"kind": "for_loop", (role): {}}
            }))
            .unwrap();
            let result = execute_code_query_with_access_mode(
                workspace.analyzer(),
                &positive,
                CodeQueryExecutionLimits::default(),
                StructuralAccessMode::ScanOnly,
                false,
            )
            .unwrap()
            .result;
            assert_eq!(
                result.results.len(),
                usize::from(!damaged),
                "{source} {role}: {result:#?}"
            );
            for nested in [false, true] {
                let predicate = json!({"kind": "for_loop", (role): {"kind": "numeric_literal"}});
                let predicate = if nested {
                    json!({"not": {"not": predicate}})
                } else {
                    predicate
                };
                let query = CodeQuery::from_json(&json!({
                    "languages": ["php"],
                    "match": {"kind": "for_loop", "not": predicate}
                }))
                .unwrap();
                for mode in [
                    StructuralAccessMode::ScanOnly,
                    StructuralAccessMode::IndexedRequired,
                ] {
                    let result = execute_code_query_with_access_mode(
                        workspace.analyzer(),
                        &query,
                        CodeQueryExecutionLimits::default(),
                        mode,
                        false,
                    )
                    .unwrap()
                    .result;
                    assert_eq!(
                        result.results.len(),
                        usize::from(!damaged),
                        "{source} {role} {nested} {mode:?}: {result:#?}"
                    );
                    if damaged {
                        assert!(
                            result.diagnostics.iter().any(|d| d.code()
                                == CodeQueryDiagnosticCode::StructuralRoleCoverageIncomplete),
                            "{result:#?}"
                        );
                    }
                }
            }
        }
    }
}

fn assert_php_recovery_rows(source: &str, pattern: serde_json::Value, expected: usize, gap: bool) {
    let project = InlineTestProject::with_language(Language::Php)
        .file("sample.php", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({"languages": ["php"], "match": pattern})).unwrap();
    for mode in [
        StructuralAccessMode::ScanOnly,
        StructuralAccessMode::IndexedRequired,
    ] {
        let result = execute_code_query_with_access_mode(
            workspace.analyzer(),
            &query,
            CodeQueryExecutionLimits::default(),
            mode,
            false,
        )
        .unwrap()
        .result;
        assert_eq!(
            result.results.len(),
            expected,
            "{source}: {mode:?}: {result:#?}"
        );
        assert_eq!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code() == CodeQueryDiagnosticCode::StructuralRoleCoverageIncomplete),
            gap,
            "{source}: {mode:?}: {result:#?}"
        );
    }
}

#[test]
fn php_recovered_for_condition_cannot_prove_test_absent() {
    let negative = json!({"kind": "loop", "not": {"kind": "loop", "test": {}}});
    assert_php_recovery_rows(
        "<?php for (; ($x + ); ) {}",
        json!({"kind": "loop"}),
        1,
        false,
    );
    assert_php_recovery_rows("<?php for (; ($x + ); ) {}", negative.clone(), 0, true);
    assert_php_recovery_rows("<?php for (;;) {}", negative.clone(), 1, false);
    assert_php_recovery_rows("<?php for (; $x; ) { $z = ; }", negative, 0, false);
    // A foreach has no test even when its header or body recovers.
    assert_php_recovery_rows(
        "<?php foreach ($xs as $v) { $z = ; }",
        json!({"kind": "for_loop", "not": {"kind": "for_loop", "test": {}}}),
        1,
        false,
    );
}

#[test]
fn php_recovered_collection_roles_cannot_prove_absence() {
    let source = "<?php $a = ['k' => ($v + )];";
    assert_php_recovery_rows(source, json!({"kind": "collection_entry"}), 1, false);
    for role in ["key", "value"] {
        assert_php_recovery_rows(
            source,
            json!({"kind": "collection_entry", "not": {"kind": "collection_entry", (role): {}}}),
            0,
            true,
        );
    }
    let source = "<?php $a = [1, $v + ];";
    assert_php_recovery_rows(source, json!({"kind": "collection_literal"}), 1, false);
    assert_php_recovery_rows(
        source,
        json!({"kind": "collection_literal", "not": {"kind": "collection_literal", "elements": [{"kind": "boolean_literal"}]}}),
        0,
        true,
    );
    assert_php_recovery_rows(
        source,
        json!({"kind": "collection_literal", "elements": [{"kind": "collection_entry"}]}),
        1,
        false,
    );
}

#[test]
fn php_recovered_multiple_scalar_roles_do_not_prove_absence() {
    // Pinned grammar keeps the elseif and recovers `echo` within else_clause;
    // the recovered else body's `empty_statement` is a different target.
    let source = "<?php if ($x) {} elseif ($y) {} else echo ;";
    assert_php_recovery_rows(
        source,
        json!({"kind":"if", "text":{"regex":"^if "}, "not":{"kind":"if", "alternative":{"kind":"output"}}}),
        0,
        true,
    );
    assert_php_recovery_rows(
        source,
        json!({"kind":"if", "alternative":{"kind":"if"}}),
        1,
        false,
    );
    // This If's test is an intact singleton, so the unrelated else error
    // cannot make its mismatch with a numeric literal unknown.
    assert_php_recovery_rows(
        source,
        json!({"kind":"if", "not":{"kind":"if", "test":{"kind":"numeric_literal"}}}),
        2,
        false,
    );

    // Both echo and a recovered expression statement remain in the case.
    let source = "<?php switch ($x) { case 1: echo 1; $z = ; }";
    assert_php_recovery_rows(
        source,
        json!({"kind":"case", "not":{"kind":"case", "body":{"kind":"return"}}}),
        0,
        true,
    );
    assert_php_recovery_rows(
        source,
        json!({"kind":"case", "body":{"kind":"output"}}),
        1,
        false,
    );
    assert_php_recovery_rows(
        source,
        json!({"kind":"case", "not":{"kind":"case", "test":{"kind":"boolean_literal"}}}),
        1,
        false,
    );

    // The first import survives while recovery consumes a trailing comma.
    let source = "<?php use A\\B, ;";
    assert_php_recovery_rows(
        source,
        json!({"kind":"import", "not":{"kind":"import", "module":{"name":"Missing"}}}),
        0,
        true,
    );
    assert_php_recovery_rows(source, json!({"kind":"import", "module":{}}), 1, false);
}
