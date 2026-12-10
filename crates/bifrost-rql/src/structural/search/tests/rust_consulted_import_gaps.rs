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

fn run_query(workspace: &WorkspaceAnalyzer, sexp: &str) -> DetailedCodeQueryResult {
    let query = CodeQuery::from_sexp(sexp).expect("parse RQL query");
    execute_code_query_detailed_eager_index_workspace(
        workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    )
}

#[hardwon(
    "#14999: consulted unresolved named import makes Rust call dispatch partial even when topology is broad-complete"
)]
#[test]
fn rust_consulted_unresolved_named_import_marks_dispatch_partial() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", "pub mod caller;\n")
        .file(
            "src/caller.rs",
            "use crate::missing::open_probe;\npub fn invoke() { open_probe(1); }\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());

    for sexp in [
        r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "invoke")))))"#,
        r#"(dispatch-targets (language rust (call)))"#,
    ] {
        let result = run_query(&workspace, sexp);
        assert!(
            has_semantic_analysis_partial_diagnostic(&result),
            "expected SemanticAnalysisPartial for consulted unresolved named import on {sexp}, got results={:?} diagnostics={:?}",
            result.result.results,
            result.result.diagnostics
        );
    }
}

#[hardwon(
    "#14999: consulted unresolved module-alias import makes qualified Rust call dispatch partial"
)]
#[test]
fn rust_consulted_unresolved_prefix_import_marks_dispatch_partial() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", "pub mod caller;\n")
        .file(
            "src/caller.rs",
            "use crate::missing::sub as dep;\npub fn invoke() { dep::open_probe(1); }\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());

    for sexp in [
        r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "invoke")))))"#,
        r#"(dispatch-targets (language rust (call)))"#,
    ] {
        let result = run_query(&workspace, sexp);
        assert!(
            has_semantic_analysis_partial_diagnostic(&result),
            "expected SemanticAnalysisPartial for unresolved module-alias prefix on {sexp}, got results={:?} diagnostics={:?}",
            result.result.results,
            result.result.diagnostics
        );
    }
}

#[hardwon(
    "#14999: competing alias imports leave Rust call dispatch partial instead of silently proven or dropped"
)]
#[test]
fn rust_competing_alias_import_marks_dispatch_partial() {
    let cases = [
        (
            "resolved_plus_unresolved_competitor",
            "use crate::a::helper;\nuse crate::missing::helper;\npub fn invoke() { helper(); }\n",
        ),
        (
            "conflicting_resolved_aliases",
            "use crate::a::helper;\nuse crate::b::helper;\npub fn invoke() { helper(); }\n",
        ),
    ];
    for (label, caller_source) in cases {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "pub mod a { pub fn helper() {} }\npub mod b { pub fn helper() {} }\npub mod caller;\n",
            )
            .file("src/caller.rs", caller_source)
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());

        for sexp in [
            r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "invoke")))))"#,
            r#"(dispatch-targets (language rust (call)))"#,
        ] {
            let result = run_query(&workspace, sexp);
            assert!(
                has_semantic_analysis_partial_diagnostic(&result),
                "case={label}: expected SemanticAnalysisPartial on {sexp}, got results={:?} diagnostics={:?}",
                result.result.results,
                result.result.diagnostics
            );
        }
    }
}

#[hardwon("#14999: unshadowed unresolved glob leaves Rust call dispatch partial")]
#[test]
fn rust_unshadowed_unresolved_glob_marks_dispatch_partial() {
    let cases = [
        (
            "module_unresolved_glob_bare_miss",
            "use crate::missing::*;\npub fn invoke() { open_probe(1); }\n",
        ),
        (
            "inner_block_unresolved_glob_competing_with_outer_fn",
            "pub fn open_probe(_: i32) {}\npub fn invoke() { use crate::missing::*; open_probe(1); }\n",
        ),
    ];
    for (label, caller_source) in cases {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub mod caller;\n")
            .file("src/caller.rs", caller_source)
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());

        for sexp in [
            r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "invoke")))))"#,
            r#"(dispatch-targets (language rust (call)))"#,
        ] {
            let result = run_query(&workspace, sexp);
            assert!(
                has_semantic_analysis_partial_diagnostic(&result),
                "case={label}: expected SemanticAnalysisPartial on {sexp}, got results={:?} diagnostics={:?}",
                result.result.results,
                result.result.diagnostics
            );
        }
    }
}

#[hardwon(
    "#14999: same-scope explicit local or closed named binding discharges an unresolved glob"
)]
#[test]
fn rust_exact_closed_resolution_discharges_unresolved_glob() {
    let cases = [
        (
            "same_scope_local_fn_shadows_unresolved_glob",
            "use crate::missing::*;\nfn local_helper() {}\npub fn invoke() { local_helper(); }\n",
        ),
        (
            "same_scope_closed_named_import_shadows_unresolved_glob",
            "use crate::a::closed_helper;\nuse crate::missing::*;\npub fn invoke() { closed_helper(); }\n",
        ),
    ];
    for (label, caller_source) in cases {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "pub mod a { pub fn closed_helper() {} }\npub mod caller;\n",
            )
            .file("src/caller.rs", caller_source)
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());

        let result = run_query(
            &workspace,
            r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "invoke")))))"#,
        );
        assert!(
            !has_incomplete_semantic_diagnostic(&result),
            "case={label}: exact closed resolution must discharge unresolved glob, got diagnostics={:?}",
            result.result.diagnostics
        );
        assert_eq!(
            result.result.results.len(),
            1,
            "case={label}: expected 1 proven call site, got {:?}",
            result.result.results
        );
    }
}

#[hardwon(
    "#14999: unrelated unresolved import in another module or unrelated name never poisons proven calls (serde_json from_str shape)"
)]
#[test]
fn rust_unrelated_unresolved_import_does_not_poison_from_str_control() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"serde_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nexternal_dep = \"1\"\n",
        )
        .file("src/lib.rs", "pub mod de;\npub mod ser;\n")
        .file(
            "src/ser.rs",
            "use self::fmt::Write;\nuse external_dep::Write as ExtWrite;\npub fn serialize_marker() {}\n",
        )
        .file(
            "src/de.rs",
            "use crate::missing::UnrelatedOther;\nuse external_dep::helper as ext_helper;\nfn from_slice(_: &[u8]) {}\nfn finish_parse() {}\npub fn from_str(s: &str) { from_slice(s.as_bytes()); finish_parse(); }\npub fn call_ext() { ext_helper(1); }\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());

    let from_str_result = run_query(
        &workspace,
        r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "from_str")))))"#,
    );
    assert!(
        !has_incomplete_semantic_diagnostic(&from_str_result),
        "unrelated unresolved imports must not poison from_str: {:?}",
        from_str_result.result.diagnostics
    );
    assert_eq!(
        from_str_result.result.results.len(),
        2,
        "from_str must retain both local proven calls, got: {:?}",
        from_str_result.result.results
    );

    let ext_result = run_query(
        &workspace,
        r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "call_ext")))))"#,
    );
    assert!(
        !has_incomplete_semantic_diagnostic(&ext_result),
        "Cargo-declared unindexed external dep call must stay on #14989 External path: {:?}",
        ext_result.result.diagnostics
    );
    let ext_names: Vec<_> = ext_result
        .result
        .results
        .iter()
        .filter_map(|row| match &row.value {
            CodeQueryResultValue::CallSite { value } => value.target_fq_name.as_deref(),
            _ => None,
        })
        .collect();
    assert_eq!(ext_names, ["external_dep.helper"]);
}

#[hardwon(
    "#14999: inactive cfg-disabled unresolved import does not poison an active resolved call"
)]
#[test]
fn rust_inactive_cfg_unresolved_import_does_not_poison_active_call() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", "pub mod a { pub fn helper() {} }\npub mod caller;\n")
        .file(
            "src/caller.rs",
            "use crate::a::helper;\n#[cfg(feature = \"disabled\")]\nuse crate::missing::helper;\npub fn invoke() { helper(); }\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());

    let result = run_query(
        &workspace,
        r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "invoke")))))"#,
    );
    assert!(
        !has_incomplete_semantic_diagnostic(&result),
        "inactive cfg-disabled unresolved import must not poison resolved helper call: {:?}",
        result.result.diagnostics
    );
    assert_eq!(result.result.results.len(), 1);
}

#[hardwon("#14999: unindexed external glob import leaves unresolved call partial")]
#[test]
fn rust_unindexed_external_glob_stays_incomplete() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nexternal_dep = \"1\"\n",
        )
        .file(
            "src/lib.rs",
            "use external_dep::*;\npub fn invoke() { open_probe(1); }\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());

    for sexp in [
        r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "invoke")))))"#,
        r#"(dispatch-targets (language rust (call)))"#,
    ] {
        let result = run_query(&workspace, sexp);
        assert!(
            has_semantic_analysis_partial_diagnostic(&result),
            "expected SemanticAnalysisPartial for unindexed external glob on {sexp}, got results={:?} diagnostics={:?}",
            result.result.results,
            result.result.diagnostics
        );
    }
}

#[hardwon(
    "#14999: rustc E0034 trait-method ambiguity with no imports is not misclassified as ConsultedImportGap"
)]
#[test]
fn rust_e0034_trait_method_ambiguity_without_imports_is_not_consulted_import_gap() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            concat!(
                "pub trait First { fn ping(&self); }\n",
                "pub trait Second { fn ping(&self); }\n",
                "pub struct Target;\n",
                "impl First for Target { fn ping(&self) {} }\n",
                "impl Second for Target { fn ping(&self) {} }\n",
                "pub fn invoke(target: &Target) { target.ping(); }\n",
            ),
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());

    for sexp in [
        r#"(call-sites-from (enclosing-decl (language rust (function (name "invoke")))))"#,
        r#"(dispatch-targets (language rust (call)))"#,
    ] {
        let result = run_query(&workspace, sexp);
        let import_gap_diags: Vec<_> = result
            .result
            .diagnostics
            .semantic()
            .iter()
            .filter(|diag| {
                diag.message
                    .contains("consulted or competing Rust import gap")
                    || diag.message.contains("resolution_consulted_import_gap")
            })
            .collect();
        assert!(
            import_gap_diags.is_empty(),
            "trait-method E0034 ambiguity with no imports must not emit ConsultedImportGap on {sexp}, got diagnostics={:?}",
            result.result.diagnostics
        );
    }
}

#[hardwon(
    "#14999: conflicting imports in one function do not poison a sibling function with a clean import of the same name"
)]
#[test]
fn rust_conflicting_imports_in_one_function_do_not_poison_sibling_function() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "pub mod a { pub fn helper() {} pub fn other() {} }\npub mod b { pub fn helper() {} pub fn another() {} }\npub mod caller;\n",
        )
        .file(
            "src/caller.rs",
            concat!(
                "pub fn bad() { use crate::a::helper; use crate::b::helper; helper(); }\n",
                "pub fn good() { use crate::a::helper; helper(); }\n",
                "pub fn unrelated() { use crate::a::other; use crate::b::another; other(); another(); }\n",
            ),
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());

    let bad = run_query(
        &workspace,
        r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "bad")))))"#,
    );
    assert!(
        has_semantic_analysis_partial_diagnostic(&bad),
        "conflicting local imports in bad() must report SemanticAnalysisPartial, got {:?}",
        bad.result.diagnostics
    );

    let good = run_query(
        &workspace,
        r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "good")))))"#,
    );
    assert!(
        !has_incomplete_semantic_diagnostic(&good),
        "clean local import in sibling good() must not inherit bad()'s conflict, got {:?}",
        good.result.diagnostics
    );
    assert_eq!(good.result.results.len(), 1);
}

#[hardwon(
    "#14999: unresolved pub use named and glob re-exports in the same module, sibling modules, and workspace dependencies make consulted dispatch partial while private globs in sibling modules stay isolated"
)]
#[test]
fn rust_unresolved_reexport_gaps_propagate_across_same_sibling_and_dependency_modules() {
    let cases = [
        (
            "same_module_pub_use_named",
            "pub use crate::missing::open_probe;\npub fn invoke() { open_probe(1); }\n",
            "",
        ),
        (
            "same_module_pub_use_glob",
            "pub use crate::missing::*;\npub fn invoke() { open_probe(1); }\n",
            "",
        ),
        (
            "sibling_module_pub_use_named",
            "pub fn invoke() { crate::provider::open_probe(1); }\n",
            "pub use crate::missing::open_probe;\n",
        ),
        (
            "sibling_module_competing_pub_use",
            "pub fn invoke() { crate::provider::helper(); }\n",
            "pub use crate::a::helper;\npub use crate::missing::helper;\n",
        ),
        (
            "sibling_module_pub_use_glob",
            "pub fn invoke() { crate::provider::open_probe(1); }\n",
            "pub use crate::missing::*;\n",
        ),
    ];
    for (label, caller_source, provider_source) in cases {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "pub mod a { pub fn helper() {} }\npub mod provider;\npub mod caller;\n",
            )
            .file("src/provider.rs", provider_source)
            .file("src/caller.rs", caller_source)
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());

        for sexp in [
            r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "invoke")))))"#,
            r#"(dispatch-targets (language rust (call)))"#,
        ] {
            let result = run_query(&workspace, sexp);
            assert!(
                has_semantic_analysis_partial_diagnostic(&result),
                "case={label}: expected SemanticAnalysisPartial on {sexp}, got results={:?} diagnostics={:?}",
                result.result.results,
                result.result.diagnostics
            );
        }
    }

    // Control: a private unresolved glob in a sibling module cannot export names out of
    // that module and must not poison a resolved public call through that sibling module.
    let private_glob_control = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", "pub mod provider;\npub mod caller;\n")
        .file(
            "src/provider.rs",
            "use crate::missing::*;\npub fn closed() {}\n",
        )
        .file(
            "src/caller.rs",
            "pub fn invoke() { crate::provider::closed(); }\n",
        )
        .build();
    let workspace = private_glob_control.certified_workspace_analyzer(AnalyzerConfig::default());
    let control = run_query(
        &workspace,
        r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "invoke")))))"#,
    );
    assert!(
        !has_incomplete_semantic_diagnostic(&control),
        "private unresolved glob in sibling provider must not poison proven call to provider::closed: {:?}",
        control.result.diagnostics
    );
    assert_eq!(control.result.results.len(), 1);

    // Cross-crate workspace dependency with an unresolved `pub use`.
    let dep_project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[workspace]\nmembers = [\"dep\", \"app\"]\nresolver = \"2\"\n",
        )
        .file(
            "dep/Cargo.toml",
            "[package]\nname = \"dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("dep/src/lib.rs", "pub use crate::missing::open_probe;\n")
        .file(
            "app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndep = { path = \"../dep\" }\n",
        )
        .file("app/src/lib.rs", "pub fn invoke() { dep::open_probe(1); }\n")
        .build();
    let dep_workspace = dep_project.certified_workspace_analyzer(AnalyzerConfig::default());
    let dep_result = run_query(
        &dep_workspace,
        r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "invoke")))))"#,
    );
    assert!(
        has_semantic_analysis_partial_diagnostic(&dep_result),
        "cross-crate dependency pub use gap must make dispatch partial, got results={:?} diagnostics={:?}",
        dep_result.result.results,
        dep_result.result.diagnostics
    );
}

#[hardwon(
    "#14999: restricted pub(super) and pub(in ...) unresolved re-exports only affect callers inside their visibility domain"
)]
#[test]
fn rust_restricted_visibility_unresolved_reexport_respects_visibility_domain() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            concat!(
                "pub mod outer {\n",
                "    pub mod provider {\n",
                "        pub(super) use crate::missing::*;\n",
                "        pub(super) use crate::missing::open_probe;\n",
                "        pub(in super::super::outer) use crate::missing::super_chain_probe;\n",
                "        pub fn closed() {}\n",
                "    }\n",
                "    pub mod inner_caller {\n",
                "        pub fn invoke_super() { super::provider::open_probe(1); }\n",
                "        pub fn invoke_super_chain() { super::provider::super_chain_probe(1); }\n",
                "        pub fn invoke_glob() { super::provider::from_glob(1); }\n",
                "    }\n",
                "}\n",
                "pub mod outside_caller {\n",
                "    pub fn invoke_closed() { crate::outer::provider::closed(); }\n",
                "    pub fn invoke_inaccessible() { crate::outer::provider::open_probe(1); }\n",
                "    pub fn invoke_inaccessible_chain() { crate::outer::provider::super_chain_probe(1); }\n",
                "}\n",
            ),
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());

    for inner_fn in ["invoke_super", "invoke_super_chain", "invoke_glob"] {
        let result = run_query(
            &workspace,
            &format!(
                r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "{inner_fn}")))))"#
            ),
        );
        assert!(
            has_semantic_analysis_partial_diagnostic(&result),
            "caller {inner_fn} inside pub(super) domain must report SemanticAnalysisPartial, got {:?}",
            result.result.diagnostics
        );
    }

    let outside_closed = run_query(
        &workspace,
        r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "invoke_closed")))))"#,
    );
    assert!(
        !has_incomplete_semantic_diagnostic(&outside_closed),
        "caller outside pub(super) domain must not inherit inaccessible pub(super) glob gap: {:?}",
        outside_closed.result.diagnostics
    );
    assert_eq!(outside_closed.result.results.len(), 1);

    for outside_fn in ["invoke_inaccessible", "invoke_inaccessible_chain"] {
        let outside_inaccessible = run_query(
            &workspace,
            &format!(
                r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "{outside_fn}")))))"#
            ),
        );
        assert!(
            !has_semantic_analysis_partial_diagnostic(&outside_inaccessible),
            "caller {outside_fn} outside pub(super)/pub(in super::super::outer) domain must not inherit inaccessible named gap: {:?}",
            outside_inaccessible.result.diagnostics
        );
    }

    // Rust 2015 crate-root-relative `pub(in outer)` must also stay scoped to `outer`.
    let rust2015 = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe2015\"\nversion = \"0.1.0\"\nedition = \"2015\"\n",
        )
        .file(
            "src/lib.rs",
            concat!(
                "pub mod outer {\n",
                "    pub mod provider {\n",
                "        pub(in outer) use outer::missing::open_probe;\n",
                "        pub fn closed() {}\n",
                "    }\n",
                "    pub mod inner_caller {\n",
                "        pub fn invoke_in_outer() { super::provider::open_probe(1); }\n",
                "    }\n",
                "}\n",
                "pub mod outside_caller {\n",
                "    pub fn invoke_outside() { ::outer::provider::closed(); }\n",
                "    pub fn invoke_inaccessible() { ::outer::provider::open_probe(1); }\n",
                "}\n",
            ),
        )
        .build();
    let workspace_2015 = rust2015.certified_workspace_analyzer(AnalyzerConfig::default());
    let in_outer = run_query(
        &workspace_2015,
        r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "invoke_in_outer")))))"#,
    );
    assert!(
        has_semantic_analysis_partial_diagnostic(&in_outer),
        "Rust 2015 caller inside pub(in outer) domain must report SemanticAnalysisPartial, got {:?}",
        in_outer.result.diagnostics
    );
    let outside_2015 = run_query(
        &workspace_2015,
        r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "invoke_inaccessible")))))"#,
    );
    assert!(
        !has_semantic_analysis_partial_diagnostic(&outside_2015),
        "Rust 2015 caller outside pub(in outer) domain must not inherit inaccessible gap: {:?}",
        outside_2015.result.diagnostics
    );
}

#[hardwon(
    "#14999: unknown cfg activation on a declaration with no imports is not misclassified as ConsultedImportGap"
)]
#[test]
fn rust_declaration_unknown_activation_without_imports_is_not_consulted_import_gap() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            concat!(
                "#[cfg(custom_unknown_flag)]\n",
                "fn gated_target() {}\n",
                "pub fn invoke() { gated_target(); }\n",
            ),
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    for sexp in [
        r#"(call-sites-from (enclosing-decl (language rust (function (name "invoke")))))"#,
        r#"(dispatch-targets (language rust (call)))"#,
    ] {
        let result = run_query(&workspace, sexp);
        let import_gap_diags: Vec<_> = result
            .result
            .diagnostics
            .semantic()
            .iter()
            .filter(|diag| {
                diag.message
                    .contains("consulted or competing Rust import gap")
                    || diag.message.contains("resolution_consulted_import_gap")
            })
            .collect();
        assert!(
            import_gap_diags.is_empty(),
            "declaration UnknownActivation with no imports must not emit ConsultedImportGap on {sexp}, got diagnostics={:?}",
            result.result.diagnostics
        );
    }
}

#[hardwon(
    "#14999: competing unresolved workspace import alongside an unindexed external import stays partial instead of collapsing into a pure external boundary"
)]
#[test]
fn rust_competing_workspace_gap_alongside_unindexed_external_import_stays_partial() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nexternal_dep = \"1\"\n",
        )
        .file("src/lib.rs", "pub mod caller;\n")
        .file(
            "src/caller.rs",
            "use external_dep::helper;\nuse crate::missing::helper;\npub fn invoke() { helper(1); }\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());

    for sexp in [
        r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "invoke")))))"#,
        r#"(dispatch-targets (language rust (call)))"#,
    ] {
        let result = run_query(&workspace, sexp);
        assert!(
            has_semantic_analysis_partial_diagnostic(&result),
            "competing unresolved workspace import alongside unindexed external import must report SemanticAnalysisPartial on {sexp}, got results={:?} diagnostics={:?}",
            result.result.results,
            result.result.diagnostics
        );
    }
}

#[hardwon(
    "#14999: unresolved import aliases, Rust 2015 crate-root aliases, and enclosing local-block aliases preserve consulted import gaps"
)]
#[test]
fn rust_unresolved_alias_rust2015_root_alias_and_enclosing_block_alias_preserve_gaps() {
    // 1. Unresolved import alias (named and glob) competing with a local or workspace target.
    let unresolved_alias = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nunavailable_dep = \"1\"\n",
        )
        .file(
            "src/lib.rs",
            concat!(
                "pub mod a { pub fn bar() {} }\n",
                "pub mod named_alias {\n",
                "    use crate::a::bar;\n",
                "    use unavailable_dep::module as foo;\n",
                "    use foo::bar;\n",
                "    pub fn invoke_named() { bar(); }\n",
                "}\n",
                "pub mod glob_alias {\n",
                "    use unavailable_dep::module as foo;\n",
                "    use foo::*;\n",
                "    pub fn invoke_glob() { bar(); }\n",
                "}\n",
            ),
        )
        .build();
    let ws_alias = unresolved_alias.certified_workspace_analyzer(AnalyzerConfig::default());
    for fn_name in ["invoke_named", "invoke_glob"] {
        let sexp = format!(
            r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "{fn_name}")))))"#
        );
        let result = run_query(&ws_alias, &sexp);
        assert!(
            has_semantic_analysis_partial_diagnostic(&result),
            "{fn_name} with unresolved alias head must report SemanticAnalysisPartial, got {:?}",
            result.result.diagnostics
        );
    }

    // 2. Rust 2015 crate-root alias used from a nested module.
    let rust2015_root_alias = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe2015alias\"\nversion = \"0.1.0\"\nedition = \"2015\"\n",
        )
        .file(
            "src/lib.rs",
            concat!(
                "pub mod inner {}\n",
                "use inner as alias;\n",
                "pub mod nested {\n",
                "    use alias::missing::open_probe;\n",
                "    pub fn invoke_root_alias() { open_probe(1); }\n",
                "}\n",
            ),
        )
        .build();
    let ws_2015 = rust2015_root_alias.certified_workspace_analyzer(AnalyzerConfig::default());
    let root_alias_result = run_query(
        &ws_2015,
        r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "invoke_root_alias")))))"#,
    );
    assert!(
        has_semantic_analysis_partial_diagnostic(&root_alias_result),
        "Rust 2015 crate-root alias head must preserve consulted import gap, got {:?}",
        root_alias_result.result.diagnostics
    );

    // 3. Enclosing local block alias used by an inner block's unresolved named/glob import.
    let enclosing_block = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe_blocks\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            concat!(
                "pub mod provider {}\n",
                "pub fn invoke_nested_named() {\n",
                "    use crate::provider as p;\n",
                "    {\n",
                "        use p::missing::open_probe;\n",
                "        open_probe(1);\n",
                "    }\n",
                "}\n",
                "pub fn invoke_nested_glob() {\n",
                "    use crate::provider as p;\n",
                "    {\n",
                "        use p::missing::*;\n",
                "        open_probe(1);\n",
                "    }\n",
                "}\n",
            ),
        )
        .build();
    let ws_blocks = enclosing_block.certified_workspace_analyzer(AnalyzerConfig::default());
    for fn_name in ["invoke_nested_named", "invoke_nested_glob"] {
        let sexp = format!(
            r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "{fn_name}")))))"#
        );
        let result = run_query(&ws_blocks, &sexp);
        assert!(
            has_semantic_analysis_partial_diagnostic(&result),
            "{fn_name} with enclosing block alias head must report SemanticAnalysisPartial, got {:?}",
            result.result.diagnostics
        );
    }
}

#[test]
fn rust_local_scope_import_from_existing_module_preserves_consulted_gap() {
    // Module-body `rust_placement_root_routes` can record routes for local-scope imports
    // into existing modules, but `rust_crate_point_targets.sql` only follows root routes
    // for module-scope imports (`imported.native_scope = scope.resolution_scope`).
    // Local-scope unresolved imports must therefore retain their consulted import gap
    // instead of being suppressed by a module-body placement root route.
    let project = InlineTestProject::new()
        .file(
            "Cargo.toml",
            "[package]\nname = \"probe_local_root_route\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            concat!(
                "pub mod other {}\n",
                "pub mod macro_mod { unknown_items!(); }\n",
                "pub fn invoke_missing_in_existing_mod() {\n",
                "    use crate::other::open_probe;\n",
                "    open_probe(1);\n",
                "}\n",
                "pub fn invoke_macro_mod_local_import() {\n",
                "    use crate::macro_mod::open_probe;\n",
                "    open_probe(1);\n",
                "}\n",
            ),
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    for fn_name in [
        "invoke_missing_in_existing_mod",
        "invoke_macro_mod_local_import",
    ] {
        let sexp = format!(
            r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "{fn_name}")))))"#
        );
        let result = run_query(&workspace, &sexp);
        assert!(
            has_semantic_analysis_partial_diagnostic(&result),
            "{fn_name} must report SemanticAnalysisPartial when local import is unresolved, got {:?}",
            result.result.diagnostics
        );
    }
}

#[test]
fn rust_unresolved_reexport_into_macro_blocked_module_stays_partial_within_declaring_crate() {
    // Regression proof for #14999 / #11173: an unresolved `pub use` targeting a module with
    // a module-wide (`name = ''`) `UnsupportedMacroGeneratedModule` blocker OR a name-specific
    // `#[cfg]` (`unknown_activation`) blocker (both same-crate and cross-crate) must remain
    // incomplete/partial when consulted from the declaring module (?8=0), a sibling module (?8=1),
    // and a downstream dependent crate (?8=2), even when a certified `rust_placement_root_routes`
    // row exists for the re-export.
    let project = InlineTestProject::new()
        .file(
            "Cargo.toml",
            "[workspace]\nmembers = [\"kernel\", \"mid\", \"app\"]\nresolver = \"2\"\n",
        )
        .file(
            "kernel/Cargo.toml",
            "[package]\nname = \"kernel\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "kernel/src/lib.rs",
            "pub mod event { unknown_items!(); }\n",
        )
        .file(
            "mid/Cargo.toml",
            "[package]\nname = \"mid\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nkernel = { path = \"../kernel\" }\n",
        )
        .file(
            "mid/src/lib.rs",
            concat!(
                "pub mod local_event { unknown_items!(); }\n",
                "pub mod gated_mod { #[cfg(unknown_gate)] pub fn gated_missing(_: i32) {} }\n",
                "pub mod local_reexporter {\n",
                "    pub use crate::local_event::missing;\n",
                "    pub use crate::gated_mod::gated_missing;\n",
                "    pub fn invoke_local_same_mod() { missing(1); }\n",
                "    pub fn invoke_cfg_same_mod() { gated_missing(1); }\n",
                "}\n",
                "pub mod foreign_reexporter {\n",
                "    pub use kernel::event::missing;\n",
                "    pub fn invoke_foreign_same_mod() { missing(1); }\n",
                "}\n",
                "pub mod mixed_candidates {\n",
                "    pub mod a { pub mod x {} }\n",
                "    pub mod b { pub mod x { unknown_items!(); } }\n",
                "    pub use a::*;\n",
                "    pub use b::*;\n",
                "    pub use x::missing;\n",
                "    pub fn invoke_mixed_same_mod() { missing(1); }\n",
                "}\n",
                "pub mod sibling {\n",
                "    pub fn invoke_local_sibling() { crate::local_reexporter::missing(1); }\n",
                "    pub fn invoke_cfg_sibling() { crate::local_reexporter::gated_missing(1); }\n",
                "    pub fn invoke_foreign_sibling() { crate::foreign_reexporter::missing(1); }\n",
                "    pub fn invoke_mixed_sibling() { crate::mixed_candidates::missing(1); }\n",
                "}\n",
            ),
        )
        .file(
            "app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nmid = { path = \"../mid\" }\n",
        )
        .file(
            "app/src/lib.rs",
            concat!(
                "pub fn invoke_local_cross_crate() { mid::local_reexporter::missing(1); }\n",
                "pub fn invoke_cfg_cross_crate() { mid::local_reexporter::gated_missing(1); }\n",
                "pub fn invoke_foreign_cross_crate() { mid::foreign_reexporter::missing(1); }\n",
                "pub fn invoke_mixed_cross_crate() { mid::mixed_candidates::missing(1); }\n",
            ),
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    // #15807: a generated-surface or inactive-cfg Rust boundary is an
    // unresolved boundary, not an unnamed external or consulted import
    // boundary, so a macro-blocked re-export consulted from a dependent crate
    // no longer reports SemanticAnalysisPartial on call-sites-from. The
    // declaring module and its siblings stay partial; the cross-crate
    // consulted-gap behaviour remains pinned by
    // rust_unresolved_reexport_gaps_propagate_across_same_sibling_and_dependency_modules;
    // the local, cfg and mixed cases below cover both same-crate access modes.
    for fn_name in [
        "invoke_local_same_mod",
        "invoke_cfg_same_mod",
        "invoke_mixed_same_mod",
        "invoke_local_sibling",
        "invoke_cfg_sibling",
        "invoke_mixed_sibling",
    ] {
        let sexp = format!(
            r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "{fn_name}")))))"#
        );
        let result = run_query(&workspace, &sexp);
        assert!(
            has_semantic_analysis_partial_diagnostic(&result),
            "{fn_name} must report SemanticAnalysisPartial for unresolved pub use into open target module, got {:?}",
            result.result.diagnostics
        );
    }
}
