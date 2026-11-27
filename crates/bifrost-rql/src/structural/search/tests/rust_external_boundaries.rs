use super::*;
use brokk_bifrost_test_macros::hardwon;

fn has_incomplete_semantic_diagnostic(result: &DetailedCodeQueryResult) -> bool {
    result
        .result
        .diagnostics
        .semantic()
        .iter()
        .any(|diag| diag.impact == CodeQueryDiagnosticImpact::Incomplete)
}

fn has_semantic_analysis_partial_diagnostic(result: &DetailedCodeQueryResult) -> bool {
    result.result.diagnostics.semantic().iter().any(|diag| {
        diag.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial
            && diag.impact == CodeQueryDiagnosticImpact::Incomplete
    })
}

#[hardwon("#14989: mounted unmodeled external-crate call via use-alias must not fail open")]
#[test]
fn rust_mounted_unmodeled_external_call_is_named_and_complete() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde_json = \"1\"\n",
        )
        .file(
            "src/lib.rs",
            "pub fn external_probe() { let _ = serde_json::to_value(1); }\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());

    let call_sites_query = CodeQuery::from_sexp(
        r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "external_probe")))))"#,
    )
    .expect("parse call-sites-from query");
    let call_sites_result = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &call_sites_query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(
        !call_sites_result.result.truncated
            && !has_incomplete_semantic_diagnostic(&call_sites_result),
        "expected Complete for mounted external_call(1), got diagnostics: {:?}",
        call_sites_result.result.diagnostics
    );
    let sites = call_sites_result
        .result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::CallSite { value } => Some(value.as_ref()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        sites.len(),
        1,
        "expected 1 proven call site for external_call(1), got: {:?}",
        call_sites_result.result.results
    );
    assert_eq!(
        sites[0].target_fq_name.as_deref(),
        Some("serde_json.to_value")
    );

    let dispatch_query = CodeQuery::from_sexp(
        r#"(filter :where ((target_fq_name eq "serde_json.to_value")) (dispatch-targets (language rust (call))))"#,
    )
    .expect("parse dispatch");
    let dispatch_result = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &dispatch_query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(
        !dispatch_result.result.truncated && !has_incomplete_semantic_diagnostic(&dispatch_result),
        "expected Complete for dispatch-targets on external_call(1), got diagnostics: {:?}",
        dispatch_result.result.diagnostics
    );
    assert_eq!(
        dispatch_result.result.results.len(),
        1,
        "expected 1 dispatch target naming serde_json.to_value for external_call(1), got: {:?}",
        dispatch_result.result.results
    );

    // Verify call-bindings and resolved-call cannot return Complete with 0 findings.
    let call_bindings_query =
        CodeQuery::from_sexp(r#"(call-bindings (call-shape (language rust (call))))"#)
            .expect("parse call-bindings");
    let call_bindings_result = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &call_bindings_query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(
        !call_bindings_result.result.results.is_empty()
            || has_incomplete_semantic_diagnostic(&call_bindings_result),
        "call-bindings must not return Complete with 0 findings on external_call(1), got: {:?}",
        call_bindings_result.result.diagnostics
    );

    let resolved_call_query = CodeQuery::from_sexp(
        r#"(resolved-call :resolves-to "serde_json.to_value" :proof exact (call-bindings (call-shape (language rust (call)))))"#,
    )
    .expect("parse resolved-call");
    let resolved_call_result = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &resolved_call_query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(
        !resolved_call_result.result.results.is_empty()
            || has_incomplete_semantic_diagnostic(&resolved_call_result),
        "resolved-call must not return Complete with 0 findings on external_call(1), got: {:?}",
        resolved_call_result.result.diagnostics
    );
}

#[hardwon("#14989: unplaced Rust file external call reports Incomplete with typed diagnostic")]
#[test]
fn rust_unplaced_external_call_is_incomplete_with_diagnostic() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde_json = \"1\"\n",
        )
        .file("src/lib.rs", "pub fn mounted_marker() {}\n")
        .file(
            "src/outside.rs",
            "pub fn external_probe() { let _ = serde_json::to_value(1); }\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());

    let query = CodeQuery::from_sexp(
        r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "external_probe")))))"#,
    )
    .expect("parse call-sites-from query");
    let result = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(
        has_incomplete_semantic_diagnostic(&result),
        "expected Incomplete with typed diagnostic for unplaced outside.rs, got diagnostics: {:?}",
        result.result.diagnostics
    );
}

#[hardwon(
    "#14989: mounted glob-imported external call hits External(None) and reports SemanticAnalysisPartial"
)]
#[test]
fn rust_mounted_glob_external_call_reports_semantic_analysis_partial() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde_json = \"1\"\n",
        )
        .file(
            "src/lib.rs",
            "use serde_json::*;\npub fn glob_probe() { let _ = to_value(1); }\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());

    let call_sites_query = CodeQuery::from_sexp(
        r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "glob_probe")))))"#,
    )
    .expect("parse call-sites-from query");
    let call_sites_result = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &call_sites_query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(
        has_semantic_analysis_partial_diagnostic(&call_sites_result),
        "expected SemanticAnalysisPartial on glob-imported external call, got diagnostics: {:?}",
        call_sites_result.result.diagnostics
    );

    let dispatch_query = CodeQuery::from_sexp(r#"(dispatch-targets (language rust (call)))"#)
        .expect("parse dispatch-targets");
    let dispatch_result = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &dispatch_query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(
        has_semantic_analysis_partial_diagnostic(&dispatch_result),
        "expected SemanticAnalysisPartial on dispatch-targets for glob-imported external call, got diagnostics: {:?}",
        dispatch_result.result.diagnostics
    );
}

#[hardwon(
    "#14989: path-qualified external call with no use must never be Complete with 0 findings"
)]
#[test]
fn rust_path_qualified_external_call_without_use_never_fails_open() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde_json = \"1\"\n",
        )
        .file(
            "src/lib.rs",
            "pub fn qualified_probe() { let _ = serde_json::to_value(1); let _ = ::serde_json::to_value(1); let _ = serde_json::de::from_str::<String>(\"x\"); }\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());

    let query = CodeQuery::from_sexp(
        r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "qualified_probe")))))"#,
    )
    .expect("parse call-sites-from query");
    let result = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    let mut call_site_targets = result
        .result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::CallSite { value } => value.target_fq_name.as_deref(),
            _ => None,
        })
        .collect::<Vec<_>>();
    call_site_targets.sort_unstable();
    assert!(
        !result.result.truncated && !has_incomplete_semantic_diagnostic(&result),
        "mounted path-qualified serde_json calls should be Complete; diagnostics={:?}",
        result.result.diagnostics
    );
    assert_eq!(
        call_site_targets,
        [
            "serde_json.de.from_str",
            "serde_json.to_value",
            "serde_json.to_value"
        ],
        "expected proven external target names for all 3 path-qualified calls, got: {:?}",
        result.result.results
    );
    let dispatch_query = CodeQuery::from_sexp(r#"(dispatch-targets (language rust (call)))"#)
        .expect("parse dispatch-targets");
    let dispatch_result = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &dispatch_query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    let rendered = format!("{:?}", dispatch_result.result.results);
    assert!(
        !dispatch_result.result.truncated
            && !has_incomplete_semantic_diagnostic(&dispatch_result)
            && dispatch_result.result.results.len() == 3
            && rendered.contains("serde_json.to_value")
            && rendered.contains("serde_json.de.from_str"),
        "dispatch-targets must name all 3 path-qualified calls cleanly: results={:?}, diagnostics={:?}",
        dispatch_result.result.results,
        dispatch_result.result.diagnostics
    );
}

#[hardwon("#14989: calls through Rust prelude names have canonical standard-library identities")]
#[test]
fn rust_prelude_calls_are_named_and_complete() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
        .file("src/lib.rs", "pub fn probe() { let _ = Vec::new(); let _ = Vec::<u8>::with_capacity(4); let _ = String::new(); let _ = String::from(\"a\"); let _ = Box::new(1); let _ = Some(1); let _ = Ok::<i32, ()>(1); let _ = Err::<(), i32>(1); drop(1); }\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(r#"(dispatch-targets (language rust (call)))"#)
        .expect("parse dispatch");
    let result = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    let rendered = format!("{:?}", result.result.results);
    assert!(
        !result.result.truncated && !has_incomplete_semantic_diagnostic(&result),
        "prelude dispatch should be complete: {:?}",
        result.result.diagnostics
    );
    for target in [
        "std.vec.Vec.new",
        "std.vec.Vec.with_capacity",
        "std.string.String.new",
        "std.string.String.from",
        "std.boxed.Box.new",
        "std.option.Option.Some",
        "std.result.Result.Ok",
        "std.result.Result.Err",
        "std.mem.drop",
    ] {
        assert!(rendered.contains(target), "missing {target} in {rendered}");
    }
}

#[hardwon("#14989: lexical bindings shadow prelude call names")]
#[test]
fn rust_shadowed_prelude_name_is_not_named_as_std() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
        .file("src/lib.rs", "pub struct Vec; impl Vec { pub fn new() -> Self { Vec } } pub fn shadowed_vec() -> Vec { Vec::new() }\npub struct String; pub fn missing_shadowed_string() { let _ = String::new(); }\npub fn Some(x: i32) -> i32 { x } pub fn shadowed_some() { let _ = Some(1); }\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(r#"(dispatch-targets (language rust (call)))"#)
        .expect("parse dispatch");
    let result = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    let rendered = format!("{:?}", result.result.results);
    assert!(
        !rendered.contains("std.vec.Vec.new") && !rendered.contains("std.option.Option.Some"),
        "shadowed names must resolve locally: {rendered}"
    );
    assert!(
        rendered.contains("Vec.new"),
        "local Vec::new must resolve to the workspace declaration: {rendered}"
    );
    assert!(
        rendered.contains("Some"),
        "local Some must resolve to the workspace declaration: {rendered}"
    );
    assert!(
        has_semantic_analysis_partial_diagnostic(&result),
        "missing local String::new must remain incomplete: {:?}",
        result.result.diagnostics
    );
}

#[hardwon("#14989: extern-prelude naming requires a declared, unshadowed and placed crate root")]
#[test]
fn rust_external_crate_root_requires_dependency_and_placement() {
    let manifest = "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde_json = \"1\"\n";
    let query = CodeQuery::from_sexp(r#"(dispatch-targets (language rust (call)))"#)
        .expect("parse dispatch");

    let shadowed = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", manifest)
        .file(
            "src/lib.rs",
            "mod serde_json {} pub fn probe() { let _ = serde_json::to_value(1); }\n",
        )
        .build();
    let shadowed_workspace = shadowed.certified_workspace_analyzer(AnalyzerConfig::default());
    let shadowed_result = execute_code_query_detailed_eager_index_workspace(
        &shadowed_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(
        !format!("{:?}", shadowed_result.result.results).contains("serde_json.to_value"),
        "local module must not be named as the Cargo dependency: {:?}",
        shadowed_result.result.results
    );

    let shadowed_type = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", manifest)
        .file(
            "src/lib.rs",
            "struct serde_json; pub fn probe() { let _ = serde_json::to_value(1); }\n",
        )
        .build();
    let shadowed_type_workspace =
        shadowed_type.certified_workspace_analyzer(AnalyzerConfig::default());
    let shadowed_type_result = execute_code_query_detailed_eager_index_workspace(
        &shadowed_type_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(
        !format!("{:?}", shadowed_type_result.result.results).contains("serde_json.to_value"),
        "local type must not be named as the Cargo dependency: {:?}",
        shadowed_type_result.result.results
    );

    let undeclared = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "pub fn probe() { let _ = undeclared_dep::to_value(1); }\n",
        )
        .build();
    let undeclared_workspace = undeclared.certified_workspace_analyzer(AnalyzerConfig::default());
    let undeclared_result = execute_code_query_detailed_eager_index_workspace(
        &undeclared_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(!format!("{:?}", undeclared_result.result.results).contains("undeclared_dep.to_value"));
    assert!(
        has_semantic_analysis_partial_diagnostic(&undeclared_result),
        "undeclared crate must remain incomplete: {:?}",
        undeclared_result.result.diagnostics
    );

    let unplaced = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", manifest)
        .file("src/lib.rs", "pub fn mounted_marker() {}\n")
        .file(
            "src/outside.rs",
            "pub fn probe() { let _ = serde_json::to_value(1); }\n",
        )
        .build();
    let unplaced_workspace = unplaced.certified_workspace_analyzer(AnalyzerConfig::default());
    let unplaced_result = execute_code_query_detailed_eager_index_workspace(
        &unplaced_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(!format!("{:?}", unplaced_result.result.results).contains("serde_json.to_value"));
    assert!(
        has_semantic_analysis_partial_diagnostic(&unplaced_result),
        "unplaced path-qualified call must remain incomplete: {:?}",
        unplaced_result.result.diagnostics
    );
}

#[hardwon(
    "#14989: receiver/method call on external type stays out of scope and does not fabricate External(Some)"
)]
#[test]
fn rust_receiver_method_call_on_external_type_control() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde_json = \"1\"\n",
        )
        .file(
            "src/lib.rs",
            "use serde_json::Value;\npub fn receiver_probe(v: &Value) { let _ = v.is_null(); }\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());

    let dispatch_query = CodeQuery::from_sexp(r#"(dispatch-targets (language rust (call)))"#)
        .expect("parse dispatch-targets");
    let dispatch_result = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &dispatch_query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    // Receiver/method call on an external type must not fabricate a named target from `use serde_json::Value`.
    assert!(
        dispatch_result.result.results.is_empty(),
        "expected no fabricated dispatch target for receiver call v.is_null(), got: {:?}",
        dispatch_result.result.results
    );
    assert!(
        !has_incomplete_semantic_diagnostic(&dispatch_result),
        "receiver/method call must not report an incomplete semantic diagnostic: {:?}",
        dispatch_result.result.diagnostics
    );
    let call_sites_query = CodeQuery::from_sexp(
        r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "receiver_probe")))))"#,
    )
    .expect("parse call-sites-from");
    let call_sites_result = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &call_sites_query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(call_sites_result.result.results.is_empty());
    assert!(!has_incomplete_semantic_diagnostic(&call_sites_result));
}

#[hardwon("#14989: scoped alias call never fabricates its imported module as the callee")]
#[test]
fn rust_scoped_alias_external_call_does_not_fabricate_module_as_callee() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde_json = \"1\"\n")
        .file("src/lib.rs", "use serde_json::de as serde_de; pub fn scoped_alias_probe() { let _ = serde_de::from_str(\"x\"); }\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let queries = [
        r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "scoped_alias_probe")))))"#,
        r#"(dispatch-targets (language rust (call)))"#,
    ];
    for source in queries {
        let query = CodeQuery::from_sexp(source).expect("parse query");
        let result = execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        );
        assert!(
            !format!("{:?}", result.result.results).contains("serde_json.de"),
            "fabricated serde_json.de: {:?}",
            result.result.results
        );
        assert!(
            has_semantic_analysis_partial_diagnostic(&result),
            "expected partial diagnostic: {:?}",
            result.result.diagnostics
        );
    }
}

#[hardwon("#14989: generic use-alias external call retains its canonical name")]
#[test]
fn rust_generic_use_alias_external_call_is_named_and_complete() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde_json = \"1\"\n")
        .file("src/lib.rs", "use serde_json::to_value as external_call; pub fn generic_probe() { let _ = external_call::<i32>(1); }\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "generic_probe")))))"#).expect("parse query");
    let result = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    let names = result
        .result
        .results
        .iter()
        .filter_map(|row| match &row.value {
            CodeQueryResultValue::CallSite { value } => value.target_fq_name.as_deref(),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(
        !has_incomplete_semantic_diagnostic(&result),
        "expected complete: {:?}",
        result.result.diagnostics
    );
    assert_eq!(names, ["serde_json.to_value"]);
}
