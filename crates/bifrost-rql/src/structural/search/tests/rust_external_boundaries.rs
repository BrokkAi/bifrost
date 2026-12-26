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

#[hardwon("#16739: a prelude item under an unindexed glob was proven std")]
#[test]
fn rust_prelude_items_under_unindexed_glob_are_unproven() {
    const CALLS: &str = "pub fn probe() { let _ = Vec::<u8>::new(); let _ = String::new(); let _ = Box::new(1); let _ = Some(1); let _ = Ok::<i32, ()>(1); drop(1); }";
    const TYPES: [&str; 3] = [
        "std.vec.Vec.new",
        "std.string.String.new",
        "std.boxed.Box.new",
    ];
    const VALUES: [&str; 3] = [
        "std.option.Option.Some",
        "std.result.Result.Ok",
        "std.mem.drop",
    ];
    let query = CodeQuery::from_sexp(r#"(dispatch-targets (language rust (call)))"#)
        .expect("parse dispatch-targets");
    let run_dispatch = |lib_rs: &str| {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[workspace]\nmembers = [\"facade\"]\n\n[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\next = \"1\"\nfacade = { path = \"facade\" }\n\n[features]\nmaybe = []\n",
            )
            .file("src/lib.rs", lib_rs)
            .file(
                "facade/Cargo.toml",
                "[package]\nname = \"facade\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\next = \"1\"\n",
            )
            .file(
                "facade/src/lib.rs",
                "pub mod open { pub use ext::*; }\npub mod closed { pub struct Local; }\n",
            )
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        )
    };

    for (label, source) in [
        ("direct glob", format!("use ext::*;\n{CALLS}\n")),
        (
            "parent glob through super",
            format!("use ext::*;\nmod tests {{ use super::*; {CALLS} }}\n"),
        ),
        (
            "cfg-gated glob",
            format!("#[cfg(feature = \"maybe\")] use ext::*;\n{CALLS}\n"),
        ),
        // #16825: the glob is open only in the indexed dependency.
        (
            "indexed facade re-exporting an unindexed glob",
            format!("use facade::open::*;\n{CALLS}\n"),
        ),
    ] {
        let result = run_dispatch(&source);
        let rendered = format!("{:?}", result.result.results);
        for target in TYPES.iter().chain(&VALUES) {
            assert!(
                !rendered.contains(target),
                "{label}: {target} in {rendered}"
            );
        }
        assert!(
            has_semantic_analysis_partial_diagnostic(&result),
            "{label}: held prelude items must report SemanticAnalysisPartial: {:?}",
            result.result.diagnostics
        );
    }

    for (label, source) in [
        (
            "glob in a child module",
            format!("mod other {{ use ext::*; }}\n{CALLS}\n"),
        ),
        (
            "closed workspace globs",
            format!(
                "mod local {{ pub fn helper() {{}} }}\nuse local::*;\nuse facade::closed::*;\n{CALLS}\n"
            ),
        ),
        (
            "explicit imports outrank the glob",
            format!("use ext::*;\nuse std::{{boxed::Box, string::String, vec::Vec}};\n{CALLS}\n"),
        ),
    ] {
        let result = run_dispatch(&source);
        let rendered = format!("{:?}", result.result.results);
        for target in TYPES {
            assert!(
                rendered.contains(target),
                "{label}: missing {target} in {rendered}"
            );
        }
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

#[hardwon(
    "#16074: call-site expansion re-resolved every callee token even when no Proven arm consumed the answer"
)]
#[test]
fn call_sites_from_resolves_callee_tokens_only_for_sites_with_a_proven_arm() {
    use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::resolver_batches;

    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde_json = \"1\"\n",
        )
        .file(
            "src/lib.rs",
            concat!(
                "pub fn local_target(value: u64) -> u64 { value }\n",
                "pub fn mixed_probe() {\n",
                "    let _ = serde_json::to_value(1);\n",
                "    let _ = local_target(2);\n",
                "    let _ = unresolved_one(3);\n",
                "    let _ = unresolved_two(4);\n",
                "    let _ = unresolved_three(5);\n",
                "}\n",
            ),
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        r#"(call-sites-from (enclosing-decl (language rust (function (name "mixed_probe")))))"#,
    )
    .expect("parse call-sites-from query");

    let before = resolver_batches();
    let result = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    let batches = resolver_batches() - before;

    let mut sites = std::collections::BTreeMap::new();
    for item in &result.result.results {
        if let CodeQueryResultValue::CallSite { value } = &item.value {
            let proven = sites
                .entry((
                    value.range.start_line,
                    value.range.start_column,
                    value.range.end_line,
                    value.range.end_column,
                ))
                .or_insert(false);
            *proven |= value.proof == "proven";
        }
    }
    let proven_sites = sites.values().filter(|proven| **proven).count();
    assert_eq!(
        sites.len(),
        5,
        "five call sites: {:?}",
        result.result.results
    );
    assert!(
        (1..sites.len()).contains(&proven_sites),
        "the fixture mixes proven and unproven sites: {sites:?}"
    );
    // Dispatch resolves through the native selected path, so a generic
    // resolver batch here is a callee-token lookup. #16165 stopped asking for
    // one at unproven sites; the dispatch carrier now answers the proven sites
    // from the lookup the first dispatch already ran, so none remain.
    assert_eq!(batches, 0, "sites: {sites:?}");

    // The old second lookup is still the fallback. Forcing it reproduces the
    // pre-carrier batch count, and the product answer must not change.
    let before_fallback = resolver_batches();
    let fallback = relations::with_callee_binding_reuse_disabled_for_test(true, || {
        execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        )
    });
    let fallback_batches = resolver_batches() - before_fallback;
    assert_eq!(fallback_batches, proven_sites, "sites: {sites:?}");
    assert_eq!(
        result.result.render_text(),
        fallback.result.render_text(),
        "the dispatch carrier changed the rendered answer"
    );
    let diagnostic_signature = |detail: &DetailedCodeQueryResult| {
        detail
            .result
            .diagnostics
            .semantic()
            .iter()
            .map(|diagnostic| {
                (
                    diagnostic.code,
                    diagnostic.message.clone(),
                    diagnostic.impact,
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        diagnostic_signature(&result),
        diagnostic_signature(&fallback),
        "the dispatch carrier changed diagnostics"
    );
}

#[hardwon("#16741: a relative crate root under an unindexed glob was proven external")]
#[test]
fn rust_relative_extern_crate_root_under_unindexed_glob_is_unproven() {
    let manifest = "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncookie = \"1\"\next = \"1\"\n";
    let query = CodeQuery::from_sexp(r#"(dispatch-targets (language rust (call)))"#)
        .expect("parse dispatch-targets");
    let run_dispatch = |lib_rs: &str| {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", manifest)
            .file("src/lib.rs", lib_rs)
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        )
    };

    // Negative: an unindexed in-scope glob can silently rebind a relative crate root.
    let uncertified = run_dispatch("use ext::*;\npub fn probe() { let _ = cookie::make(); }\n");
    assert!(
        !format!("{:?}", uncertified.result.results).contains("cookie.make"),
        "relative crate root under an unindexed glob must not be proven external: {:?}",
        uncertified.result.results
    );
    assert!(
        has_semantic_analysis_partial_diagnostic(&uncertified),
        "held relative crate root under an unindexed glob must report SemanticAnalysisPartial: {:?}",
        uncertified.result.diagnostics
    );

    // Positive control 1: leading `::` always names the crate.
    let leading_abs = run_dispatch("use ext::*;\npub fn probe() { let _ = ::cookie::make(); }\n");
    assert!(
        !leading_abs.result.truncated
            && !has_incomplete_semantic_diagnostic(&leading_abs)
            && leading_abs.result.results.len() == 1
            && format!("{:?}", leading_abs.result.results).contains("cookie.make"),
        "::cookie::make() must stay proven external under an unindexed glob: results={:?}, diagnostics={:?}",
        leading_abs.result.results,
        leading_abs.result.diagnostics
    );

    // Positive control 2: same-scope relative `use` with first segment `cookie` certifies the root (E0659 otherwise).
    let use_certified = run_dispatch(
        "use ext::*;\nuse cookie::make as m;\npub fn probe() { let _ = cookie::make(); }\n",
    );
    assert!(
        !use_certified.result.truncated
            && !has_incomplete_semantic_diagnostic(&use_certified)
            && use_certified.result.results.len() == 1
            && format!("{:?}", use_certified.result.results).contains("cookie.make"),
        "use-certified relative crate root must stay proven external: results={:?}, diagnostics={:?}",
        use_certified.result.results,
        use_certified.result.diagnostics
    );

    // Positive control 3: same-scope `cookie::mac!()` invocation certifies the root (E0659 otherwise).
    let macro_certified =
        run_dispatch("use ext::*;\npub fn probe() { cookie::mac!(); let _ = cookie::make(); }\n");
    assert!(
        !macro_certified.result.truncated
            && !has_incomplete_semantic_diagnostic(&macro_certified)
            && macro_certified.result.results.len() == 1
            && format!("{:?}", macro_certified.result.results).contains("cookie.make"),
        "macro-certified relative crate root must stay proven external: results={:?}, diagnostics={:?}",
        macro_certified.result.results,
        macro_certified.result.diagnostics
    );

    // Negative controls for non-certifying syntax (all compile with a rebinding glob in rustc 1.99.1):
    for (label, source) in [
        (
            "leading-absolute use does not certify relative root",
            "use ext::*;\nuse ::cookie::make as m;\npub fn probe() { let _ = cookie::make(); }\n",
        ),
        (
            "cfg-gated use does not certify relative root",
            "use ext::*;\n#[cfg(feature = \"off\")] use cookie::make as m;\npub fn probe() { let _ = cookie::make(); }\n",
        ),
        (
            "child-module use does not certify outer glob",
            "use ext::*;\nmod inner { use cookie::make as m; }\npub fn probe() { let _ = cookie::make(); }\n",
        ),
        (
            "outer use does not certify inner-block glob",
            "use cookie::make as m;\npub fn probe() { use ext::*; let _ = cookie::make(); }\n",
        ),
        (
            "shadowed inner-block macro does not certify outer glob",
            "use ext::*;\npub fn helper() { use other as cookie; cookie::mac!(); }\npub fn probe() { let _ = cookie::make(); }\n",
        ),
        (
            "nested block with statement macro does not certify outer glob",
            "use ext::*;\nmacro_rules! mk { () => {}; }\npub fn helper() { mk!(); use cookie::make as m; }\npub fn probe() { let _ = cookie::make(); }\n",
        ),
        (
            "nested block with custom derive does not certify outer glob",
            "use ext::*;\npub fn helper() { #[derive(MyDerive)] struct S; use cookie::make as m; }\npub fn probe() { let _ = cookie::make(); }\n",
        ),
    ] {
        let non_cert = run_dispatch(source);
        assert!(
            !format!("{:?}", non_cert.result.results).contains("cookie.make"),
            "{label}: relative crate root must stay unproven: {:?}",
            non_cert.result.results
        );
        assert!(
            has_semantic_analysis_partial_diagnostic(&non_cert),
            "{label}: held root must report SemanticAnalysisPartial: {:?}",
            non_cert.result.diagnostics
        );
    }

    // Positive control 4: a closed indexed glob that lacks `cookie` keeps the root proven.
    let closed_glob = run_dispatch(
        "mod local { pub fn helper() {} }\nuse crate::local::*;\npub fn probe() { let _ = cookie::make(); }\n",
    );
    assert!(
        !closed_glob.result.truncated
            && !has_incomplete_semantic_diagnostic(&closed_glob)
            && closed_glob.result.results.len() == 1
            && format!("{:?}", closed_glob.result.results).contains("cookie.make"),
        "closed indexed glob lacking `cookie` must keep cookie::make() proven external: results={:?}, diagnostics={:?}",
        closed_glob.result.results,
        closed_glob.result.diagnostics
    );
}

#[test]
#[hardwon("#17751: singleton external selector dispatch repeated resolver setup per call")]
fn rust_external_callee_batch_matches_scalar_dispatch() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
    use brokk_bifrost_analysis::analyzer::usages::call_relations::CallBindingCache;
    use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::dispatch_batch_sizes;

    let source = "pub fn run() { std::mem::drop(1); std::mem::drop(2); }\n";
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"batch\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", source)
        .file("src/other.rs", source)
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp("(language rust (call))").expect("call seed");
    let seeded = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(
        seeded.result.results.len(),
        4,
        "the call seed must index sites in both files"
    );
    use brokk_bifrost_analysis::analyzer::usages::call_relations::scalar_dispatch_session_high_water_for_test;
    scalar_dispatch_session_high_water_for_test();
    let untargeted =
        CodeQuery::from_sexp("(exact-external-callee (call-shape (language rust (call))))")
            .unwrap();
    let untargeted_result = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &untargeted,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(untargeted_result.result.results.len(), 4);
    assert_eq!(
        scalar_dispatch_session_high_water_for_test(),
        1,
        "untargeted multi-file selection retains only one scalar session"
    );
    let analyzer = workspace.analyzer();
    let file = project.file("src/lib.rs");
    let spans = source
        .match_indices("std::mem::drop(")
        .map(|(start, _)| {
            let len = "std::mem::drop(1)".len();
            crate::analyzer::Range {
                start_byte: start,
                end_byte: start + len,
                start_line: 1,
                end_line: 1,
            }
        })
        .collect::<Vec<_>>();
    let mut scalar = CallBindingCache::default();
    let scalar = spans
        .iter()
        .map(|span| {
            QueryReadReceipt::capture(analyzer, || {
                scalar.complete_external_call_dispatch(analyzer, &file, *span, None)
            })
        })
        .collect::<Vec<_>>();
    let mut batched = CallBindingCache::default();
    let before = dispatch_batch_sizes().len();
    batched.prefetch_complete_external_dispatches(analyzer, &file, &spans, None);
    let batches = dispatch_batch_sizes()[before..].to_vec();
    let batched = spans
        .iter()
        .map(|span| {
            QueryReadReceipt::capture(analyzer, || {
                batched.targeted_external_call_dispatch(
                    analyzer,
                    &file,
                    *span,
                    None,
                    false,
                    &crate::hash::HashSet::default(),
                )
            })
        })
        .collect::<Vec<_>>();
    assert_eq!(batches, [2], "two sites must share one resolver batch");
    assert!(
        scalar.iter().any(|(answer, _)| answer.is_some()),
        "scalar path must prove a target"
    );
    for ((expected, expected_receipt), (actual, actual_receipt)) in scalar.iter().zip(&batched) {
        assert_eq!(expected, actual);
        assert_eq!(
            expected_receipt.incomplete_reasons(),
            actual_receipt.incomplete_reasons()
        );
    }

    // Separate batches in one file retain preparation but receive independent receipts.
    let mut successive = CallBindingCache::default();
    for (index, span) in spans.iter().enumerate() {
        successive.prefetch_complete_external_dispatches(analyzer, &file, &[*span], None);
        assert!(successive.has_prepared_external_session_for_test(&file));
        let (answer, reads) = QueryReadReceipt::capture(analyzer, || {
            successive.targeted_external_call_dispatch(
                analyzer,
                &file,
                *span,
                None,
                false,
                &crate::hash::HashSet::default(),
            )
        });
        assert_eq!(answer, scalar[index].0);
        assert_eq!(
            reads.incomplete_reasons(),
            scalar[index].1.incomplete_reasons()
        );
    }

    // Decisions stay for the file window, so a second row naming the same
    // call span gets the chunk's answer regardless of row order.
    assert_eq!(successive.targeted_dispatch_count_for_test(), spans.len());
    let repeated = successive.targeted_external_call_dispatch(
        analyzer,
        &file,
        spans[0],
        None,
        false,
        &crate::hash::HashSet::default(),
    );
    assert_eq!(repeated, scalar[0].0);
    successive.release_targeted_external_session();
    assert_eq!(successive.targeted_dispatch_count_for_test(), 0);
    // Closing the next file also drops any unconsumed projected results.
    let other_file = project.file("src/other.rs");
    successive.prefetch_complete_external_dispatches(analyzer, &other_file, &spans, None);
    assert!(!successive.has_prepared_external_session_for_test(&file));
    assert!(successive.has_prepared_external_session_for_test(&other_file));
    assert_eq!(successive.targeted_dispatch_count_for_test(), 2);
    successive.release_targeted_external_session();
    assert_eq!(successive.targeted_dispatch_count_for_test(), 0);
    assert!(!successive.has_prepared_external_session_for_test(&other_file));
    let (retained, _) = QueryReadReceipt::capture(analyzer, || {
        successive.targeted_external_call_dispatch(
            analyzer,
            &file,
            spans[0],
            None,
            false,
            &crate::hash::HashSet::default(),
        )
    });
    assert_eq!(retained, scalar[0].0);

    let mut mixed = CallBindingCache::default();
    brokk_bifrost_analysis::analyzer::usages::call_relations::with_unknown_selector_site_for_test(
        spans[1],
        || {
            mixed.prefetch_complete_external_dispatches(analyzer, &file, &spans, None);
        },
    );
    let (proven, proven_reads) = QueryReadReceipt::capture(analyzer, || {
        mixed.targeted_external_call_dispatch(
            analyzer,
            &file,
            spans[0],
            None,
            false,
            &crate::hash::HashSet::default(),
        )
    });
    let (unknown, unknown_reads) = QueryReadReceipt::capture(analyzer, || {
        mixed.targeted_external_call_dispatch(
            analyzer,
            &file,
            spans[1],
            None,
            false,
            &crate::hash::HashSet::default(),
        )
    });
    assert!(
        proven.is_some(),
        "an unknown neighbor must not withhold this site's proof"
    );
    assert!(proven_reads.incomplete_reasons().is_empty());
    assert!(unknown.is_none());
    let (scalar_after_unknown, scalar_reads) = QueryReadReceipt::capture(analyzer, || {
        mixed.complete_external_call_dispatch(analyzer, &file, spans[1], None)
    });
    assert_eq!(
        scalar_after_unknown, scalar[1].0,
        "targeted uncertainty must not contaminate an independent scalar lookup"
    );
    assert!(scalar_after_unknown.is_some());
    assert!(scalar_reads.incomplete_reasons().is_empty());
    assert!(
        !unknown_reads.incomplete_reasons().is_empty(),
        "unknown targeted site must fail closed"
    );

    // A terminal output cap must not prefetch a later chunk in this file.
    let many_calls = format!(
        "pub fn run() {{\n{}\n}}",
        "std::mem::drop(1);\n".repeat(1025)
    );
    let limited_project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"caps\"\nversion = \"0.1.0\"\n",
        )
        .file("src/lib.rs", &many_calls)
        .build();
    let limited_workspace = limited_project.certified_workspace_analyzer(AnalyzerConfig::default());
    let run_with_limit = |limit| {
        let mut query = CodeQuery::from_sexp(r#"(exact-external-callee :resolves-to "std.mem.drop" (call-shape (language rust (call))))"#).unwrap();
        query.limit = limit;
        let before = dispatch_batch_sizes().len();
        let result = execute_code_query_detailed_eager_index_workspace(
            &limited_workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        );
        (result, dispatch_batch_sizes()[before..].to_vec())
    };
    let (full, full_batches) = run_with_limit(2000);
    let (limited, limited_batches) = run_with_limit(1);
    assert_eq!(
        full.result.results.len(),
        1025,
        "{:#?}, batches: {full_batches:?}",
        full.result.diagnostics
    );
    assert_eq!(limited.result.results.len(), 1);
    assert_eq!(
        limited_batches,
        [1024],
        "the cap may dispatch one bounded chunk"
    );
    assert!(
        limited_batches.len() < full_batches.len(),
        "a cap must stop dispatching later chunks: {limited_batches:?} vs {full_batches:?}"
    );

    use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
    use brokk_bifrost_analysis::analyzer::usages::common::{
        QueryMemoOwner, with_memo_fill_reason_for_test,
    };
    for gap in [
        QueryReadIncomplete::SemanticEvidenceGap("batch gap".into()),
        QueryReadIncomplete::Cancelled,
    ] {
        let mut cache = CallBindingCache::default();
        cache.prefetch_complete_external_dispatches(analyzer, &file, &[spans[0]], None);
        assert!(cache.has_prepared_external_session_for_test(&file));
        let (_, receipt) = QueryReadReceipt::capture(analyzer, || {
            with_memo_fill_reason_for_test(QueryMemoOwner::CallBinding, gap.clone(), || {
                cache.prefetch_complete_external_dispatches(analyzer, &file, &spans, None);
            })
        });
        assert!(
            cache.has_prepared_external_session_for_test(&file),
            "a dispatch gap must retain complete preparation"
        );
        assert!(
            receipt.incomplete_reasons().contains(&gap),
            "batch must forward its incomplete reason"
        );
        for span in &spans {
            let (answer, reads) = QueryReadReceipt::capture(analyzer, || {
                cache.targeted_external_call_dispatch(
                    analyzer,
                    &file,
                    *span,
                    None,
                    false,
                    &crate::hash::HashSet::default(),
                )
            });
            assert!(
                answer.is_none(),
                "an incomplete chunk cannot grant a targeted proof"
            );
            assert!(!reads.incomplete_reasons().is_empty());
        }
        cache.prefetch_complete_external_dispatches(analyzer, &file, &[spans[1]], None);
        assert!(cache.has_prepared_external_session_for_test(&file));
        let (next_chunk, next_reads) = QueryReadReceipt::capture(analyzer, || {
            cache.targeted_external_call_dispatch(
                analyzer,
                &file,
                spans[1],
                None,
                false,
                &crate::hash::HashSet::default(),
            )
        });
        assert_eq!(
            next_chunk, scalar[1].0,
            "a later chunk must use the retained preparation"
        );
        assert!(next_reads.incomplete_reasons().is_empty());
        let (independent, reads) = QueryReadReceipt::capture(analyzer, || {
            cache.complete_external_call_dispatch(analyzer, &file, spans[0], None)
        });
        assert_eq!(
            independent, scalar[0].0,
            "a chunk gap must not suppress a scalar sibling"
        );
        assert!(independent.is_some());
        assert!(reads.incomplete_reasons().is_empty());
        cache.release_targeted_external_session();
        assert_eq!(cache.targeted_dispatch_count_for_test(), 0);
    }
}

#[hardwon("#17862: workspace module re-exports lost the selected external callable")]
#[test]
fn rust_cross_file_external_reexport_proven_dispatch() {
    let cases = [
        (
            "qualified",
            "mod bridge; pub fn probe() { bridge::g(); }",
            "pub use std::io::{stdout as g, stderr};",
        ),
        (
            "crate-qualified",
            "mod bridge; pub fn probe() { crate::bridge::g(); }",
            "pub use std::io::stdout as g;",
        ),
        (
            "inline",
            "mod bridge { pub use std::io::stdout as g; } pub fn probe() { bridge::g(); }",
            "",
        ),
    ];
    for (label, source, bridge) in cases {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", source)
            .file("src/bridge.rs", bridge)
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        for query in [
            r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "probe")))))"#,
            r#"(dispatch-targets (language rust (call)))"#,
        ] {
            let result = execute_code_query_detailed_eager_index_workspace(
                &workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                &CodeQuery::from_sexp(query).unwrap(),
                CodeQueryExecutionLimits::default(),
                None,
            );
            assert!(
                !result.result.results.is_empty(),
                "{label} {query}: {:?}",
                result.result.diagnostics
            );
            assert!(
                format!("{:?}", result.result.results).contains("std.io.stdout"),
                "{label} {query}: {:?}",
                result.result.results
            );
        }
    }
}

#[hardwon("#17862: modeled call bindings must use the selected external re-export")]
#[test]
fn rust_cross_file_external_reexport_call_bindings() {
    use crate::analyzer::semantic_model::{
        CatalogCoordinate, CompilerOptions, SemanticModelActivationEvidence,
        SemanticModelRuntimeOutcome, SemanticPackCatalog, SessionPackSource, SessionPackSourceKind,
        SourceFormat, compile_source,
    };
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n[dependencies]\next='1'\n",
        )
        .file("src/lib.rs", "mod bridge; pub fn probe() { bridge::g(7); }")
        .file("src/bridge.rs", "pub use ext::f as g;")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let model = serde_json::json!({
        "schema_version": 32, "pack_id": "fixture.17862-rql", "version": "1.0.0",
        "producer": {"name": "rust-reexport-test", "version": "1.0.0"},
        "language": "rust", "ecosystem": "cargo", "compatibility": {"toolchains": []},
        "provenance": {"source": "test"}, "license": "NOASSERTION", "completeness": "complete",
        "safety": {"generated_code_only": false, "review_required": false},
        "shards": [{"id": "ext", "activation": [{"package": {"name": "ext"}}], "payload": {
            "kind": "declaration_facts", "types": [{"id":"type.fixture.ext", "name":"ext", "type_kind":"module", "visibility":"public", "locator":{"kind":"artifact", "path":"src/lib.rs", "symbol":"ext"}}],
            "members": [{"id": "ext.f", "owner": "type.fixture.ext", "name": "f",
                "member_kind": "function", "visibility": "public", "is_static": true,
                "callable_family_complete": true, "signature": {"parameters": [{"name":"input", "type":{"kind":"named", "name":"untyped"}}]},
                "locator": {"kind": "artifact", "path": "src/lib.rs", "symbol": "ext.f"}}],
            "relations": []
        }}]
    });
    let compiled = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&model).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
    catalog
        .register_session_pack(
            &compiled,
            &SessionPackSource {
                kind: SessionPackSourceKind::Embedded,
                source_id: "fixture.17862-rql".to_owned(),
            },
        )
        .unwrap();
    let activation = brokk_bifrost_analysis::test_support::activate_semantic_model_fixture(
        workspace.analyzer(),
        &catalog,
        "fixture.17862-rql",
        SemanticModelActivationEvidence {
            authored_block: None,
            language: "rust".into(),
            ecosystem: "cargo".into(),
            package: Some(CatalogCoordinate {
                name: "ext".into(),
                version: Some(semver::Version::new(1, 0, 0)),
            }),
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            verified_raw_artifacts: Vec::new(),
            production_input_digest: None,
        },
    );
    assert!(
        matches!(activation, SemanticModelRuntimeOutcome::Ready { .. }),
        "{activation:#?}"
    );
    let result = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &CodeQuery::from_sexp("(call-bindings (call-shape (language rust (call))))").unwrap(),
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(result.result.results.iter().any(|item| matches!(&item.value,
        CodeQueryResultValue::CallBinding { value } if value.formal_name.as_deref() == Some("input") && value.selector_exact)), "{result:#?}");
}

#[hardwon("#17862: synthetic external boundaries without coordinates must stay inconclusive")]
#[test]
fn rust_unattributed_reexport_boundaries_remain_inconclusive() {
    for (source, bridge) in [
        // #17959: synthetic reasons do not yet identify the consulted import.
        (
            "mod bridge; use crate::bridge::g as z; pub fn probe() { z(); }",
            "pub use std::io::stdout as g;",
        ),
        (
            "mod bridge; pub fn probe() { bridge::io::stdout(); }",
            "pub use std::io;",
        ),
        (
            "mod bridge; pub fn probe() { bridge::io::io::stdout(); }",
            "pub use std::io;",
        ),
        (
            "mod bridge; pub fn probe() { bridge::stdout(); }",
            "pub use std::io::*;",
        ),
    ] {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", source)
            .file("src/bridge.rs", bridge)
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let query = CodeQuery::from_sexp(r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "probe")))))"#).unwrap();
        let result = execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        );
        assert!(
            result.result.results.is_empty(),
            "{:?}",
            result.result.results
        );
        if bridge.contains("::*") {
            // #17939: both RQL steps currently drop this unproven call
            // without an incompleteness diagnostic; native lookup pins its
            // incomplete status separately.
            let dispatch =
                CodeQuery::from_sexp(r#"(dispatch-targets (language rust (call)))"#).unwrap();
            let result = execute_code_query_detailed_eager_index_workspace(
                &workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                &dispatch,
                CodeQueryExecutionLimits::default(),
                None,
            );
            assert!(result.result.results.is_empty(), "{source}: {result:?}");
        } else {
            assert!(
                has_incomplete_semantic_diagnostic(&result),
                "{source}: {:?}",
                result.result.diagnostics
            );
        }
    }
}

#[hardwon("#17939: selected lookup provider failure must not look like clean call absence")]
#[test]
fn rust_selected_dispatch_failure_is_operational_and_not_reused() {
    use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::{
        selected_definition_fault_calls, with_selected_definition_budget,
        with_selected_definition_cancelled_truncated, with_selected_definition_consulted_gap,
        with_selected_definition_cycle, with_selected_definition_execution,
        with_selected_definition_execution_and_consulted_gap, with_selected_definition_fault,
        with_selected_definition_stale,
    };
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "mod bridge; fn good() {} pub fn probe() { good(); bridge::g(); }\n",
        )
        .file("src/bridge.rs", "pub use std::io::{stdout as g, stderr};\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let calls = CodeQuery::from_sexp(r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "probe")))))"#).unwrap();
    let targets = CodeQuery::from_sexp(r#"(dispatch-targets (language rust (call)))"#).unwrap();
    let run = |query: &CodeQuery| {
        execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &flow,
            query,
            CodeQueryExecutionLimits::default(),
            None,
        )
    };
    with_selected_definition_fault(true, || {
        let first = run(&calls);
        let count = selected_definition_fault_calls();
        assert!(count > 0, "selected lookup must run");
        assert!(
            !first.result.results.is_empty(),
            "successful arm must survive: {:?}",
            first.result
        );
        assert!(
            first
                .result
                .diagnostics
                .semantic()
                .iter()
                .any(|d| d.impact == CodeQueryDiagnosticImpact::Incomplete
                    && d.incompleteness.execution_cause()
                        == Some(brokk_bifrost_rql_api::DiagnosticExecutionCause::Provider)),
            "{:?}",
            first.result.diagnostics
        );
        let second = run(&calls);
        assert!(
            selected_definition_fault_calls() > count,
            "failed selected lookup must not be reused"
        );
        assert!(
            second
                .result
                .diagnostics
                .semantic()
                .iter()
                .any(|d| d.impact == CodeQueryDiagnosticImpact::Incomplete
                    && d.incompleteness.execution_cause()
                        == Some(brokk_bifrost_rql_api::DiagnosticExecutionCause::Provider))
        );
        let dispatch = run(&targets);
        assert!(
            dispatch
                .result
                .diagnostics
                .semantic()
                .iter()
                .any(|d| d.impact == CodeQueryDiagnosticImpact::Incomplete
                    && d.incompleteness.execution_cause()
                        == Some(brokk_bifrost_rql_api::DiagnosticExecutionCause::Provider)),
            "{:?}",
            dispatch.result.diagnostics
        );
    });
    with_selected_definition_execution(|| {
        let first = run(&calls);
        let count = selected_definition_fault_calls();
        assert!(count > 0, "selected execution stop must run");
        assert!(
            first
                .result
                .diagnostics
                .semantic()
                .iter()
                .any(|d| d.impact == CodeQueryDiagnosticImpact::Incomplete
                    && d.incompleteness.execution_cause()
                        == Some(brokk_bifrost_rql_api::DiagnosticExecutionCause::Provider)),
            "{:?}",
            first.result.diagnostics
        );
        let second = run(&calls);
        assert!(
            selected_definition_fault_calls() > count,
            "execution stop must not be reused"
        );
        assert!(
            second
                .result
                .diagnostics
                .semantic()
                .iter()
                .any(|d| d.incompleteness.execution_cause()
                    == Some(brokk_bifrost_rql_api::DiagnosticExecutionCause::Provider))
        );
    });
    with_selected_definition_cycle(|| {
        let first = run(&calls);
        let count = selected_definition_fault_calls();
        assert!(count > 0, "selected cyclic stop must run");
        assert!(
            first
                .result
                .diagnostics
                .semantic()
                .iter()
                .any(|d| d.impact == CodeQueryDiagnosticImpact::Incomplete
                    && d.incompleteness.execution_cause()
                        == Some(brokk_bifrost_rql_api::DiagnosticExecutionCause::Provider)),
            "{:?}",
            first.result.diagnostics
        );
        let second = run(&calls);
        assert!(
            selected_definition_fault_calls() > count,
            "cyclic stop must not be reused"
        );
        assert!(
            second
                .result
                .diagnostics
                .semantic()
                .iter()
                .any(|d| d.incompleteness.execution_cause()
                    == Some(brokk_bifrost_rql_api::DiagnosticExecutionCause::Provider))
        );
    });
    with_selected_definition_cancelled_truncated(|| {
        let first = run(&calls);
        let count = selected_definition_fault_calls();
        assert!(count > 0, "cancelled selected lookup must run");
        let diagnostics = first.result.diagnostics.semantic();
        assert!(
            diagnostics
                .iter()
                .any(|d| d.code == CodeQueryDiagnosticCode::Cancelled
                    && d.incompleteness.execution_cause()
                        == Some(brokk_bifrost_rql_api::DiagnosticExecutionCause::Cancelled)),
            "{diagnostics:?}"
        );
        assert!(
            !diagnostics
                .iter()
                .any(|d| d.incompleteness.execution_cause()
                    == Some(brokk_bifrost_rql_api::DiagnosticExecutionCause::Budget)),
            "{diagnostics:?}"
        );
        let second = run(&calls);
        assert!(
            selected_definition_fault_calls() > count,
            "cancelled lookup must not be reused"
        );
        assert!(
            second
                .result
                .diagnostics
                .semantic()
                .iter()
                .any(|d| d.code == CodeQueryDiagnosticCode::Cancelled)
        );
    });
    with_selected_definition_stale(|| {
        let first = run(&calls);
        let count = selected_definition_fault_calls();
        assert!(count > 0, "stale selected lookup must run");
        assert!(
            first.result.diagnostics.semantic().iter().any(|d| d.code
                == CodeQueryDiagnosticCode::SemanticProviderFailed
                && d.incompleteness.execution_cause()
                    == Some(brokk_bifrost_rql_api::DiagnosticExecutionCause::Snapshot)),
            "{:?}",
            first.result.diagnostics
        );
        let second = run(&calls);
        assert!(
            selected_definition_fault_calls() > count,
            "stale dispatch must not be reused"
        );
        assert!(
            second
                .result
                .diagnostics
                .semantic()
                .iter()
                .any(|d| d.incompleteness.execution_cause()
                    == Some(brokk_bifrost_rql_api::DiagnosticExecutionCause::Snapshot))
        );
    });
    with_selected_definition_budget(|| {
        let first = run(&calls);
        let count = selected_definition_fault_calls();
        assert!(count > 0, "selected budget stop must run");
        assert!(first.work.semantic.budget_exhausted, "{:?}", first.work);
        assert!(
            first.result.diagnostics.semantic().iter().any(|d| d.code
                == CodeQueryDiagnosticCode::SemanticBudgetExhausted
                && d.incompleteness.execution_cause()
                    == Some(brokk_bifrost_rql_api::DiagnosticExecutionCause::Budget)),
            "{:?}",
            first.result.diagnostics
        );
        assert!(
            first
                .result
                .diagnostics
                .semantic()
                .iter()
                .any(|d| d.impact == CodeQueryDiagnosticImpact::Incomplete
                    && d.incompleteness.execution_cause()
                        == Some(brokk_bifrost_rql_api::DiagnosticExecutionCause::Budget)),
            "{:?}",
            first.result.diagnostics
        );
        let second = run(&calls);
        assert!(
            selected_definition_fault_calls() > count,
            "budget stop must not be reused"
        );
        assert!(
            second
                .result
                .diagnostics
                .semantic()
                .iter()
                .any(|d| d.incompleteness.execution_cause()
                    == Some(brokk_bifrost_rql_api::DiagnosticExecutionCause::Budget))
        );
    });
    with_selected_definition_execution_and_consulted_gap(|| {
        let result = run(&calls);
        assert!(selected_definition_fault_calls() > 0);
        let diagnostics = result.result.diagnostics.semantic();
        assert!(
            diagnostics
                .iter()
                .any(|d| d.incompleteness.execution_cause()
                    == Some(brokk_bifrost_rql_api::DiagnosticExecutionCause::Provider)),
            "{diagnostics:?}"
        );
        assert!(
            diagnostics.iter().any(
                |d| d.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial
                    && d.message.contains("consulted or competing Rust import gap")
            ),
            "{diagnostics:?}"
        );
    });
    with_selected_definition_consulted_gap(|| {
        let result = run(&calls);
        assert!(
            selected_definition_fault_calls() > 0,
            "selected content gap must run"
        );
        assert!(
            result.result.diagnostics.semantic().iter().any(|d| d.code
                == CodeQueryDiagnosticCode::SemanticAnalysisPartial
                && d.impact == CodeQueryDiagnosticImpact::Incomplete),
            "{:?}",
            result.result.diagnostics
        );
        assert!(
            !result
                .result
                .diagnostics
                .semantic()
                .iter()
                .any(|d| d.incompleteness.execution_cause().is_some()),
            "{:?}",
            result.result.diagnostics
        );
    });
    with_selected_definition_fault(false, || {
        let healthy_proven = run(&calls);
        assert!(
            selected_definition_fault_calls() > 0,
            "healthy selected lookup must run"
        );
        assert!(
            !healthy_proven
                .result
                .diagnostics
                .semantic()
                .iter()
                .any(|d| d.incompleteness.execution_cause()
                    == Some(brokk_bifrost_rql_api::DiagnosticExecutionCause::Provider)),
            "{:?}",
            healthy_proven.result.diagnostics
        );
        let inventory = CodeQuery::from_sexp(
            r#"(call-sites-from (enclosing-decl (language rust (function (name "probe")))))"#,
        )
        .unwrap();
        let healthy = run(&inventory);
        assert!(
            healthy.result.results.len() >= 2,
            "healthy inventory must discover both calls: {:?}",
            healthy.result
        );
    });
}

// A store-table fault on `code_units` makes the native call-relation providers
// fail. Every operator over cached_call_relation must report that as an
// Operational(Provider) incompleteness, never as clean absence or Complete,
// including on a rerun in the same process. `resolution_identities` is
// deliberately not used: faulting it panics (#20100).
#[test]
fn rust_call_relation_store_fault_is_incomplete_provider_failure() {
    use brokk_bifrost_analysis::analyzer::store::concrete_store_for_test;
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "mod util;\npub fn target() {}\npub fn caller() { target(); util::helper(); }\npub fn other() { target(); }\n",
        )
        .file("src/util.rs", "pub fn helper() {}\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let queries = [
        r#"(call-sites-to (enclosing-decl (language rust (function (name "target")))))"#,
        r#"(callers :depth 1 (enclosing-decl (language rust (function (name "target")))))"#,
        r#"(callees :depth 1 (enclosing-decl (language rust (function (name "caller")))))"#,
    ]
    .map(|sexp| CodeQuery::from_sexp(sexp).expect("parse call-relation query"));
    let run = |query: &CodeQuery| {
        execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &flow,
            query,
            CodeQueryExecutionLimits::default(),
            None,
        )
    };
    for query in &queries {
        let control = run(query);
        assert!(!control.result.results.is_empty(), "{query:?}");
        assert!(
            matches!(control.result.completion(), CodeQueryCompletion::Complete),
            "{:?}",
            control.result.diagnostics
        );
    }

    let store = workspace.store().expect("store");
    let rename = |from: &'static str, to: &'static str| {
        concrete_store_for_test(store.as_ref())
            .conn
            .execute_fixture(move |c| {
                c.execute_batch("PRAGMA legacy_alter_table=ON;").unwrap();
                c.execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
                    .unwrap();
            });
    };
    rename("code_units", "code_units__fault");
    for attempt in ["first run", "rerun"] {
        for query in &queries {
            let faulted = run(query);
            // Require the operator's own call-relation diagnostic: query
            // finalization also folds store-read failures into an independent
            // SemanticProviderFailed with the same impact and cause.
            let provider_failure = faulted.result.diagnostics.semantic().iter().any(|d| {
                d.code == CodeQueryDiagnosticCode::CallRelationAnalysisFailed
                    && d.impact == CodeQueryDiagnosticImpact::Incomplete
                    && d.incompleteness.execution_cause()
                        == Some(brokk_bifrost_rql_api::DiagnosticExecutionCause::Provider)
            });
            assert!(
                provider_failure
                    && matches!(
                        faulted.result.completion(),
                        CodeQueryCompletion::Incomplete { .. }
                    ),
                "{attempt} {query:?}: {:?} {:?}",
                faulted.result.completion(),
                faulted.result.diagnostics
            );
        }
    }
    rename("code_units__fault", "code_units");
}
