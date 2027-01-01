use super::*;

#[test]
fn call_results_correlate_with_call_shape_sites() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname='site_identity'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "fn acquire() -> u32 { 1 } pub fn root() { let a = acquire(); let b = acquire(); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let execute = |source| {
        execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &CodeQuery::from_sexp(source).expect("query"),
        )
    };
    let results = execute("(call-results (call-shape (call :callee \"acquire\")))");
    let shapes = execute("(call-shape (call :callee \"acquire\"))");
    let values: Vec<_> = results
        .results
        .iter()
        .filter_map(|row| match &row.value {
            CodeQueryResultValue::CallResult { value } => Some(value),
            _ => None,
        })
        .collect();
    let sites: Vec<_> = shapes
        .results
        .iter()
        .filter_map(|row| match &row.value {
            CodeQueryResultValue::CallShape { value } => Some(value),
            _ => None,
        })
        .collect();
    assert_eq!(values.len(), 2, "{results:#?}");
    assert_eq!(sites.len(), 2, "{shapes:#?}");
    assert_ne!(values[0].site_id, values[1].site_id);
    for value in values {
        let site = sites
            .iter()
            .find(|site| site.range == value.range)
            .expect("call shape at result range");
        assert_eq!(value.site_id, site.site_id);
        assert_eq!(value.site_ast_id, site.site_ast_id);
        assert_ne!(value.site_id, value.site_ast_id);
    }
}

#[test]
fn invoked_callback_retains_proof_with_open_coverage() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname='callback_quality'\nversion='0.1.0'\nedition='2021'\n")
        .file("src/lib.rs", "fn invoke<F: FnOnce()>(callback: F) { callback(); }\nfn store<F>(callback: F) { let _stored = callback; }\npub fn root() { invoke(|| {}); store(|| {}); }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "languages": ["rust"],
        "match": { "kind": "function", "name": "root" },
        "steps": [{ "op": "procedure_of" }, { "op": "callees" }],
        "result_detail": "full"
    }))
    .expect("callback query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let closures: Vec<_> = result
        .results
        .iter()
        .filter_map(|row| match &row.value {
            CodeQueryResultValue::Procedure { value } if value.procedure_kind == "closure" => {
                Some(value)
            }
            _ => None,
        })
        .collect();
    assert_eq!(closures.len(), 1, "{result:#?}");
    assert_eq!(
        closures[0].evidence.proof,
        CodeQuerySemanticProof::Proven,
        "{result:#?}"
    );
    assert_eq!(
        closures[0].evidence.completeness,
        CodeQuerySemanticCompleteness::Partial,
        "{result:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#23579: repeated creation of a lambda on finally exits panicked in callback traversal"
)]
fn finally_copies_preserve_the_invoked_callback() {
    for (path, selector, expected_kind, source) in [
        (
            "example.py",
            "function",
            Some("lambda"),
            r#"def invoke(cb):
    (cb)()

def final_lambda(c):
    try:
        if c:
            return 1
    finally:
        f = lambda: 1
        invoke(f)
"#,
        ),
        (
            "example.js",
            "function",
            Some("lambda"),
            r#"function invoke(cb) { return cb(); }
function final_lambda(c) {
    try {
        if (c) return 1;
    } finally {
        invoke(() => c);
    }
}
"#,
        ),
        (
            "example.ts",
            "function",
            Some("lambda"),
            r#"function invoke(cb: () => boolean) { return cb(); }
function final_lambda(c: boolean) {
    try { if (c) return 1; }
    finally { invoke(() => c); }
}"#,
        ),
        (
            "Example.java",
            "method",
            None,
            r#"class Example {
    boolean invoke(java.util.function.BooleanSupplier cb) { return cb.getAsBoolean(); }
    int final_lambda(boolean c) {
        try { if (c) return 1; }
        finally { invoke(() -> c); }
        return 0;
    }
}"#,
        ),
        (
            "Example.kt",
            "function",
            None,
            r#"fun invoke(cb: () -> Boolean) = cb()
fun final_lambda(c: Boolean): Int {
    try { if (c) return 1 }
    finally { invoke({ c }) }
    return 0
}"#,
        ),
        (
            "Example.cs",
            "method",
            None,
            r#"class Example {
    bool invoke(System.Func<bool> cb) { return cb(); }
    int final_lambda(bool c) {
        try { if (c) return 1; }
        finally { invoke(() => c); }
        return 0;
    }
}"#,
        ),
        (
            "test.php",
            "function",
            None,
            r#"<?php
function invoke($cb) { return $cb(); }
function final_lambda($c) {
    try { if ($c) return 1; }
    finally { invoke(function () use ($c) { return $c; }); }
}"#,
        ),
    ] {
        let project = InlineTestProject::new().file(path, source).build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let procedure = format!(r#"(procedure-of ({selector} :name "final_lambda"))"#);
        let query =
            CodeQuery::from_sexp(&format!("(callees {procedure})")).expect("callback query");
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        if let Some(kind) = expected_kind {
            assert_eq!(result.results.len(), 1, "{path}: {result:#?}");
            assert!(
                matches!(&result.results[0].value, CodeQueryResultValue::Procedure { value }
                    if value.procedure_kind == kind && value.evidence.proof == CodeQuerySemanticProof::Proven),
                "{path}: {result:#?}"
            );
        } else {
            // These adapters reach the callback body without proving the invocation edge.
            assert!(result.results.is_empty(), "{path}: {result:#?}");
            assert!(
                result
                    .diagnostics
                    .semantic()
                    .iter()
                    .any(|diagnostic| diagnostic.code
                        == CodeQueryDiagnosticCode::SemanticAnalysisPartial
                        && diagnostic.message == "callback body value-flow coverage is open"),
                "{path}: {result:#?}"
            );
            let selection = CodeQuery::from_sexp(&procedure).expect("procedure query");
            let selected = execute_workspace(
                &workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::new(),
                &selection,
            );
            assert_eq!(selected.results.len(), 1, "{path}: {selected:#?}");
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#23579: capturing C# local functions shared an environment locator and panicked in callees"
)]
fn local_functions_can_share_an_environment_locator() {
    let project = InlineTestProject::new()
        .file(
            "Example.cs",
            r#"class C {
    int Root(int x, int y) {
        int A() { return x; }
        int B() { return y; }
        return A() + B();
    }
}"#,
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(r#"(callees (procedure-of (method :name "Root")))"#)
        .expect("callback query");
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    // These are direct calls, not callbacks passed through an argument.
    assert!(result.results.is_empty(), "{result:#?}");
    assert!(
        result
            .diagnostics
            .semantic()
            .iter()
            .any(
                |diagnostic| diagnostic.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial
                    && diagnostic.message.contains("callback dispatch")
            ),
        "{result:#?}"
    );
}
