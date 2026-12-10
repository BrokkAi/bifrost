use super::*;
use brokk_bifrost_test_macros::hardwon;

#[test]
#[hardwon(
    "#17680: dual-mounted class owner was chosen arbitrarily without an incomplete diagnostic"
)]
fn marker_impls_report_tied_containment() {
    for dual in [false, true] {
        let mounts = if dual {
            "#[path = \"shared.rs\"] pub mod left;\n#[path = \"shared.rs\"] pub mod right;\n"
        } else {
            "#[path = \"shared.rs\"] pub mod left;\n"
        };
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"placed_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", mounts)
            .file(
                "src/shared.rs",
                "#[derive(Copy, Clone)] pub struct T; unsafe impl Send for T {}\n",
            )
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let query =
            CodeQuery::from_sexp(r#"(rust-marker-impls-of (language rust (class :name "T")))"#)
                .unwrap();
        let result = execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        )
        .result;
        if dual {
            assert!(result.results.is_empty(), "{}", result.render_text());
            assert!(
                result.diagnostics.semantic().iter().any(|d| d.code
                    == CodeQueryDiagnosticCode::SemanticResultsOmitted
                    && d.incompleteness == Incompleteness::Content),
                "{}",
                result.render_text()
            );
        } else {
            assert_eq!(result.results.len(), 1, "{}", result.render_text());
            assert!(
                result.render_text().contains("send impl"),
                "{}",
                result.render_text()
            );
            assert!(
                result.diagnostics.semantic().is_empty(),
                "{}",
                result.render_text()
            );
        }
    }
}

#[test]
fn dual_mounted_rust_declarations_handle_ownership_and_signature_ties() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname = \"placed_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
        .file("src/lib.rs", "#[path = \"shared.rs\"] pub mod left;\n#[path = \"shared.rs\"] pub mod right;\n")
        .file("src/shared.rs", "pub struct S; impl S { pub fn owner(&self) {} }\npub fn shared() { sink(); }\npub fn sink() {}\n#[inline] pub fn marked() {}\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let run = |source| {
        let query = CodeQuery::from_sexp(source).unwrap();
        execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        )
        .result
    };
    let control = run(r#"(language rust (method :name "owner"))"#);
    assert!(!control.results.is_empty(), "{}", control.render_text());
    let owner = run(r#"(language rust (inside-decl (class :name "S") (method :name "owner")))"#);
    assert!(
        owner.diagnostics.semantic().iter().any(|d| d.code
            == CodeQueryDiagnosticCode::SemanticResultsOmitted
            && d.message.contains("share a member's range")),
        "{}",
        owner.render_text()
    );
    let reach = run(
        r#"(call-reachability :sources (language rust (call :callee (name "sink"))) :sinks (language rust (call :callee (name "sink"))))"#,
    );
    assert!(
        reach
            .diagnostics
            .semantic()
            .iter()
            .any(|d| d.message.contains("could not certify source ownership")),
        "{}",
        reach.render_text()
    );
    assert!(reach.results.is_empty(), "{}", reach.render_text());
    let signature = run(r#"(language rust (function :name "shared" :visibility public))"#);
    assert_eq!(signature.results.len(), 1, "{}", signature.render_text());
    assert!(
        signature.diagnostics.is_empty(),
        "{}",
        signature.render_text()
    );
    let decorators = run(r#"(language rust (decorator))"#);
    assert!(
        !decorators.results.is_empty(),
        "{}",
        decorators.render_text()
    );
    let marker = run(r#"(rust-marker-impls-of (language rust (decorator)))"#);
    assert!(marker.results.is_empty(), "{}", marker.render_text());
    assert!(
        marker.diagnostics.semantic().iter().any(|d| d.code
            == CodeQueryDiagnosticCode::SemanticResultsOmitted
            && d.message
                .contains("enclosing declaration is not proven unique")),
        "{}",
        marker.render_text()
    );
}

#[test]
fn overload_constraints_select_only_the_matching_declaration() {
    let project = InlineTestProject::with_language(Language::Java)
        .file(
            "Sample.java",
            "class Sample { public void m(int x) {} private void m(String x) {} }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    for (constraint, expected) in [
        (":visibility public", "public void m(int x) {}"),
        (":visibility private", "private void m(String x) {}"),
        (r#":parameter-type "int""#, "public void m(int x) {}"),
        (r#":parameter-type "String""#, "private void m(String x) {}"),
    ] {
        let query = CodeQuery::from_sexp(&format!(r#"(method :name "m" {constraint})"#)).unwrap();
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        let rendered = result.render_text();
        eprintln!("{constraint}: {rendered}");
        assert_eq!(result.results.len(), 1, "{rendered}");
        assert!(rendered.contains(expected), "{rendered}");
        assert!(result.diagnostics.is_empty(), "{rendered}");
    }
}
