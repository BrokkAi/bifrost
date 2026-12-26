use super::*;
use brokk_bifrost_analysis::analyzer::structural::selected_host_languages::{
    selected_host_languages, selected_host_languages_cancellable,
    selected_host_languages_for_pinned_row, selected_host_languages_with_probe_for_test,
    selected_host_languages_with_source_limit_for_test,
};
use brokk_bifrost_rql_api::structural::results::GAP_SITE_ITEM_CAP;
use brokk_bifrost_test_macros::hardwon;

#[test]
fn selected_hosts_cover_native_languages_claimed_files_and_mixed_roots() {
    let cases = [
        ("Example.java", Language::Java),
        ("main.go", Language::Go),
        ("main.cc", Language::Cpp),
        ("main.js", Language::JavaScript),
        ("main.ts", Language::TypeScript),
        ("main.py", Language::Python),
        ("src/lib.rs", Language::Rust),
        ("main.php", Language::Php),
        ("main.scala", Language::Scala),
        ("main.cs", Language::CSharp),
        ("Gemfile", Language::Ruby),
        ("main.kt", Language::Kotlin),
    ];
    let mut builder = InlineTestProject::new();
    for (path, _) in cases {
        builder = builder.file(
            path,
            if path == "main.cc" {
                "#include \"parts.inc\"\n"
            } else {
                "\n"
            },
        );
    }
    let project = builder.file("parts.inc", "int f();\n").build();
    let workspace = project
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    let analyzer = workspace.analyzer();
    for (path, language) in cases {
        let actual = selected_host_languages(analyzer, &[project.file(path)])
            .unwrap_or_else(|| panic!("no host proof for {path}"));
        assert!(actual.contains(&language), "{path}: {actual:?}");
    }
    assert_eq!(
        selected_host_languages(analyzer, &[project.file("parts.inc")]),
        Some(BTreeSet::from([Language::Cpp]))
    );
    assert_eq!(
        selected_host_languages(
            analyzer,
            &[project.file("src/lib.rs"), project.file("main.py")]
        ),
        Some(BTreeSet::from([Language::Rust, Language::Python]))
    );
}

#[test]
fn selected_hosts_refuse_unindexed_templates_absent_and_changed_roots() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "fn f() {}\n")
        .file("src/ignored.inc", "int g();\n")
        .file("view.erb", "<%= name %>")
        .file("view.vue", "<script/>\n")
        .file("view.svelte", "<script/>\n")
        .file("view.razor", "<p/>\n")
        .file("view.cshtml", "<p/>\n")
        .build();
    let workspace = project
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    let analyzer = workspace.analyzer();
    for path in [
        "src",
        "missing.rs",
        "src/ignored.inc",
        "view.erb",
        "view.vue",
        "view.svelte",
        "view.razor",
        "view.cshtml",
    ] {
        assert_eq!(
            selected_host_languages(analyzer, &[project.file(path)]),
            None,
            "{path}"
        );
    }
    let file = project.file("src/lib.rs");
    assert_eq!(
        selected_host_languages(analyzer, std::slice::from_ref(&file)),
        Some(BTreeSet::from([Language::Rust]))
    );
    std::fs::write(file.abs_path(), "fn changed() {}\n").unwrap();
    assert_eq!(
        selected_host_languages(analyzer, std::slice::from_ref(&file)),
        None
    );
    std::fs::remove_file(file.abs_path()).unwrap();
    assert_eq!(selected_host_languages(analyzer, &[file]), None);
}

#[test]
fn selected_hosts_bound_live_replacement_and_pinned_rows_do_not_read_disk() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "fn f() {}\n")
        .build();
    let workspace = project
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    let analyzer = workspace.analyzer();
    let file = project.file("src/lib.rs");
    let expected = Some(BTreeSet::from([Language::Rust]));
    assert_eq!(
        selected_host_languages_with_source_limit_for_test(
            analyzer,
            std::slice::from_ref(&file),
            32,
        ),
        expected
    );
    let check_pinned = || {
        let (answer, io) = brokk_bifrost_core::analyzer::project_reads::measure_project_io(|| {
            selected_host_languages_for_pinned_row(analyzer, &file)
        });
        assert_eq!(answer, expected);
        assert_eq!(io.source_reads, 0, "pinned H read current source: {io:?}");
        assert_eq!(io.walks, 0, "pinned H walked the project: {io:?}");
    };
    check_pinned();
    std::fs::write(file.abs_path(), "x".repeat(128)).unwrap();
    assert_eq!(
        selected_host_languages_with_source_limit_for_test(
            analyzer,
            std::slice::from_ref(&file),
            32,
        ),
        None,
        "an oversized replacement must be refused before allocation"
    );
    // This is intentionally a generation-only question: the caller supplies
    // a producer row or replay receipt already pinned to the old generation.
    check_pinned();
}

#[test]
fn selected_hosts_stop_after_mid_batch_cancellation() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "mod one; mod two; mod three;\n")
        .file("src/one.rs", "fn one() {}\n")
        .file("src/two.rs", "fn two() {}\n")
        .file("src/three.rs", "fn three() {}\n")
        .build();
    let workspace = project
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    let selected = [
        project.file("src/one.rs"),
        project.file("src/two.rs"),
        project.file("src/three.rs"),
    ];
    let cancellation = CancellationToken::new();
    let snapshots = std::cell::RefCell::new(Vec::new());
    let (answer, io) = brokk_bifrost_core::analyzer::project_reads::measure_project_io(|| {
        selected_host_languages_with_probe_for_test(
            workspace.analyzer(),
            &selected,
            &cancellation,
            |file| {
                snapshots.borrow_mut().push(file.clone());
                cancellation.cancel();
            },
        )
    });
    assert_eq!(answer, None);
    assert_eq!(*snapshots.borrow(), vec![selected[0].clone()]);
    assert_eq!(io.source_reads, 1, "later selected files were read: {io:?}");

    let timeout = CancellationToken::new().with_deadline(std::time::Instant::now());
    let (answer, io) = brokk_bifrost_core::analyzer::project_reads::measure_project_io(|| {
        selected_host_languages_cancellable(workspace.analyzer(), &selected, &timeout)
    });
    assert_eq!(answer, None);
    assert!(timeout.is_timed_out());
    assert_eq!(
        io.source_reads, 0,
        "expired certification read a file: {io:?}"
    );
}

#[test]
fn selected_hosts_preserve_raw_oid_for_lossily_decoded_source() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "// placeholder\n")
        .build();
    let file = project.file("src/lib.rs");
    std::fs::write(file.abs_path(), b"// non-utf8: \xff\nfn f() {}\n").unwrap();
    let workspace = project
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    assert_eq!(
        selected_host_languages(workspace.analyzer(), &[file]),
        Some(BTreeSet::from([Language::Rust]))
    );
}

#[test]
fn selected_hosts_refuse_source_admission_and_unaccounted_inventory() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("good.py", "def good(): pass\n")
        .file("refused.py", format!("{} = 1\n", "x".repeat(20_000)))
        .build();
    let workspace = project
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    let analyzer = workspace.analyzer();
    assert_eq!(
        selected_host_languages(analyzer, &[project.file("refused.py")]),
        None
    );
    let good = project.file("good.py");
    assert_eq!(
        selected_host_languages(analyzer, std::slice::from_ref(&good)),
        Some(BTreeSet::from([Language::Python]))
    );
    let WorkspaceAnalyzer::Multi(multi) = &workspace else {
        panic!("fixture requires the Python delegate");
    };
    let python = multi.delegates().get(&Language::Python).unwrap().analyzer();
    assert!(python.indexed_source_inventory_is_complete());
    assert!(analyzer.indexed_source_inventory_is_complete());
    analyzer
        .test_hooks()
        .mark_workspace_inventory_unaccounted_for_test();
    assert!(
        !python.indexed_source_inventory_is_complete(),
        "delegate ignored injected inventory gap"
    );
    assert!(
        !analyzer.indexed_source_inventory_is_complete(),
        "workspace kept stale inventory evidence"
    );
    assert_eq!(selected_host_languages(analyzer, &[good]), None);
}

#[test]
fn selected_hosts_follow_transitive_claim_removal() {
    let project = InlineTestProject::with_language(Language::Cpp)
        .file("main.cc", "#include \"first.inc\"\n")
        .file("first.inc", "#include \"second.inc\"\n")
        .file("second.inc", "int value();\n")
        .build();
    let workspace = project
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    let WorkspaceAnalyzer::Multi(multi) = &workspace else {
        panic!("fixture requires the C++ delegate");
    };
    let cpp = multi.delegates().get(&Language::Cpp).unwrap().analyzer();
    assert!(cpp.workspace_fact_indexes().iter().any(|index| {
        index.fact_index_language() == Language::Cpp && index.claim_derivation_complete()
    }));
    assert_eq!(cpp.selected_claim_derivations_complete(), Some(true));
    assert_eq!(
        workspace.analyzer().selected_claim_derivations_complete(),
        Some(true)
    );
    let second = project.file("second.inc");
    assert_eq!(
        selected_host_languages(workspace.analyzer(), std::slice::from_ref(&second)),
        Some(BTreeSet::from([Language::Cpp]))
    );
    for receipt in [None, Some(false)] {
        workspace
            .analyzer()
            .test_hooks()
            .override_claim_receipt_for_test(Language::Cpp, receipt);
        let indexes = cpp.workspace_fact_indexes();
        match receipt {
            None => assert!(
                indexes.is_empty(),
                "missing receipt injection left an index"
            ),
            Some(false) => assert!(
                indexes.iter().any(|index| {
                    index.fact_index_language() == Language::Cpp
                        && !index.claim_derivation_complete()
                }),
                "incomplete receipt injection left the raw claim certificate complete"
            ),
            Some(true) => unreachable!(),
        }
        assert_eq!(
            cpp.selected_claim_derivations_complete(),
            receipt,
            "delegate ignored injected claim receipt"
        );
        assert_eq!(
            workspace.analyzer().selected_claim_derivations_complete(),
            receipt,
            "workspace kept stale claim evidence"
        );
        assert_eq!(
            selected_host_languages(workspace.analyzer(), std::slice::from_ref(&second)),
            None,
            "missing or incomplete claim receipt must not prove host absence"
        );
    }
    workspace
        .analyzer()
        .test_hooks()
        .override_claim_receipt_for_test(Language::Cpp, Some(true));
    assert_eq!(cpp.selected_claim_derivations_complete(), Some(true));
    assert!(cpp.workspace_fact_indexes().iter().any(|index| {
        index.fact_index_language() == Language::Cpp && index.claim_derivation_complete()
    }));
    assert_eq!(
        workspace.analyzer().selected_claim_derivations_complete(),
        Some(true)
    );
    assert_eq!(
        selected_host_languages(workspace.analyzer(), std::slice::from_ref(&second)),
        Some(BTreeSet::from([Language::Cpp]))
    );
    let first = project.file("first.inc");
    std::fs::write(first.abs_path(), "int first();\n").unwrap();
    let updated = workspace.update(&BTreeSet::from([first]));
    assert_eq!(selected_host_languages(updated.analyzer(), &[second]), None);
}

#[test]
fn selected_hosts_match_executor_jsx_and_tsx_language_routing() {
    let project = InlineTestProject::new()
        .file("view.jsx", "function target() { return <div />; }\n")
        .file("view.tsx", "function target() { return <div />; }\n")
        .build();
    let workspace = project
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    let analyzer = workspace.analyzer();
    for (path, language) in [
        ("view.jsx", Language::JavaScript),
        ("view.tsx", Language::TypeScript),
    ] {
        assert_eq!(
            selected_host_languages(analyzer, &[project.file(path)]),
            Some(BTreeSet::from([language]))
        );
    }
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    for (language, expected) in [("javascript", 1), ("typescript", 1), ("js-ts", 2)] {
        let query = CodeQuery::from_sexp(&format!(
            "(language {language} (function :name \"target\"))"
        ))
        .unwrap();
        let result = execute_workspace(&workspace, &flow, &query);
        assert_eq!(result.results.len(), expected, "{}", result.render_text());
    }
}

#[test]
#[hardwon("#15246: out-of-scope refusals and template gaps affect only the selected families")]
fn option_iii_snapshot_diagnostics_use_selected_languages_and_workspace_inventory() {
    let project = InlineTestProject::new()
        .file("good.py", "def keep():\n    return 1\n")
        .file(
            "refused.py",
            format!("def target():\n    {} = 2\n", "x".repeat(20_000)),
        )
        .file("views/show.erb", "<%= name %>")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let query = CodeQuery::from_sexp("(union (language python (callable)) (language ruby (call)))")
        .unwrap();
    let paths = ["good.py", "refused.py", "views/show.erb"]
        .into_iter()
        .map(|path| WorkspaceRelativePath::new(path).unwrap())
        .collect();
    let token = CancellationToken::new();
    let run = |families: &[DiagnosticLanguageFamily]| {
        plan_option_iii_snapshot_diagnostics(
            analyzer,
            &query.plan,
            Some(&paths),
            &families.iter().copied().collect(),
            |path| path == "good.py",
            &token,
        )
    };
    let diagnostics = run(&[DiagnosticLanguageFamily::Python]).unwrap();
    let [diagnostic] = diagnostics.as_slice() else {
        panic!("expected the Python refusal: {diagnostics:?}");
    };
    assert_eq!(
        diagnostic.code,
        CodeQueryDiagnosticCode::SourceAdmissionRefused
    );
    assert!(diagnostic.message.contains("refused.py"));
    assert_eq!(diagnostic.withheld_rows_path, None);
    assert_eq!(
        diagnostic.origin_paths(),
        &DiagnosticOriginPaths::LanguageFamily(DiagnosticLanguageFamily::Python)
    );
    assert!(run(&[DiagnosticLanguageFamily::Rust]).unwrap().is_empty());

    let diagnostics = run(&[DiagnosticLanguageFamily::Ruby]).unwrap();
    let [diagnostic] = diagnostics.as_slice() else {
        panic!("expected the Ruby template gap: {diagnostics:?}");
    };
    assert_eq!(
        diagnostic.code,
        CodeQueryDiagnosticCode::MissingStructuralAdapter
    );
    assert!(diagnostic.message.contains("views/show.erb"));
    assert_eq!(diagnostic.withheld_rows_path, None);
    assert_eq!(
        diagnostic.origin_paths(),
        &DiagnosticOriginPaths::LanguageFamily(DiagnosticLanguageFamily::Ruby)
    );

    assert!(
        plan_option_iii_snapshot_diagnostics(
            analyzer,
            &query.plan,
            None,
            &[DiagnosticLanguageFamily::Ruby].into_iter().collect(),
            |_| false,
            &token,
        )
        .is_none()
    );
    token.cancel();
    assert!(run(&[DiagnosticLanguageFamily::Python]).is_none());
}

#[test]
#[hardwon("0c633dbfa1cd: selected structural seeds silently dropped C++ include-claimed fragments")]
fn selected_domain_searches_cpp_include_claimed_fragment() {
    let project = InlineTestProject::with_language(Language::Cpp)
        .file("main.cc", "#include \"tables.inc\"\n")
        .file("tables.inc", "int target() { return 1; }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let fragment = project.file("tables.inc");
    let workspace_files = analyzer.analyzed_files();
    assert!(workspace_files.contains(&fragment), "{workspace_files:?}");

    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let query = CodeQuery::from_sexp("(language cpp (function :name \"target\"))").unwrap();
    let whole = execute_workspace(&workspace, &flow, &query);
    assert_eq!(
        whole.completion(),
        CodeQueryCompletion::Complete,
        "{whole:#?}"
    );
    assert_eq!(whole.results.len(), 1, "{whole:#?}");

    let selected = execute_code_query_unit(
        analyzer,
        &flow,
        Some(&workspace),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(&[fragment], &workspace_files),
    );
    assert_eq!(selected.rows.len(), 1, "{selected:#?}");
    assert_eq!(
        code_query_completion(selected.truncated, &selected.diagnostics),
        CodeQueryCompletion::Complete,
        "{selected:#?}"
    );
}

#[test]
fn empty_union_branches_preserve_unsupported_relation_coverage() {
    let project = InlineTestProject::new()
        .file("Empty.java", "class Empty {}")
        .file("Empty.cs", "class Empty {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    for query in [
        "(branch-relations :relation [empty-arm] (union (language java (if)) (language csharp (if))))",
        "(branch-relations :relation [empty-arm] (union (language csharp (if)) (language java (if))))",
        "(union (branch-relations :relation [empty-arm] (language java (if))) (branch-relations :relation [empty-arm] (language csharp (if))))",
    ] {
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &CodeQuery::from_sexp(query).unwrap(),
        );
        assert!(result.results.is_empty(), "{result:#?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.language() == "java" && d.message().contains("unsupported_relation")),
            "{query}: {result:#?}"
        );
    }
}

#[test]
fn spawn_shapes_use_the_direct_operand_or_the_spawn_call_itself() {
    for (language, path, source, expected) in [
        (
            Language::Rust,
            "src/lib.rs",
            "fn launch() { tokio::spawn(async { inner(); }); }",
            "spawn",
        ),
        (
            Language::Go,
            "main.go",
            "package main\nfunc launch() { go outer(inner()) }\n",
            "outer",
        ),
    ] {
        let project = InlineTestProject::with_language(language)
            .file(path, source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let query = CodeQuery::from_json(
            &json!({"match":{"kind":"concurrent_spawn"},"steps":[{"op":"call_shape"}]}),
        )
        .unwrap();
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        assert_eq!(result.results.len(), 1, "{result:#?}");
        let CodeQueryResultValue::CallShape { value } = &result.results[0].value else {
            panic!("call shape");
        };
        assert_eq!(value.callee_name.as_deref(), Some(expected), "{value:#?}");
    }
}

#[test]
fn direct_receiver_evidence_retains_the_known_module() {
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file(
            "sample.js",
            "import path from 'node:path'; export const name = path.basename('/tmp/a');",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "match": {"kind":"field_access", "name":"basename", "object":{"capture":"receiver"}},
        "steps":[{"op":"receiver_evidence"}],
        "result_detail":"full"
    }))
    .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(result.results.len(), 1, "{result:#?}");
    let rendered = serde_json::to_value(&result).unwrap().to_string();
    assert!(rendered.contains("module_or_export_object"), "{rendered}");
    assert!(rendered.contains("path"), "{rendered}");
}

#[test]
fn path_language_scope_excludes_unselected_adapter_diagnostics() {
    let project = InlineTestProject::new()
        .file("main.go", "package main\nfunc main() {}\n")
        .file("empty.py", "pass\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        "(nilness-operations (procedure-of (segment-target (segments-of (language go (paths))))))",
    )
    .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(result.results.is_empty(), "{result:#?}");
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|d| d.language() == "python" && d.message().contains("unsupported_relation")),
        "{result:#?}"
    );
}

#[test]
fn shared_seed_replay_reports_local_row_budget_truncation() {
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("sample.js", "first(); second();")
        .build();
    let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
    let branch = json!({"match":{"kind":"call"}});
    let query = CodeQuery::from_json(&json!({"union":[branch.clone(),branch]})).unwrap();
    let response = execute_code_query_with_access_mode(
        analyzer.as_ref(),
        &query,
        CodeQueryExecutionLimits {
            max_pipeline_rows: 3,
            ..CodeQueryExecutionLimits::default()
        },
        StructuralAccessMode::ScanOnly,
        true,
    )
    .unwrap();
    assert_eq!(response.result.results.len(), 2, "{response:#?}");
    assert!(response.result.truncated, "{response:#?}");
}

#[test]
#[hardwon("#15246: refused source gaps stay global through unaudited procedure relations")]
fn refused_sources_stay_global_through_loop_and_assignment_relations() {
    let long_line = "x".repeat(20_000);
    let project = InlineTestProject::new()
        .file(
            "refused.go",
            format!("package subject\nfunc {long_line}() {{}}\n"),
        )
        .file(
            "refused.c",
            format!("int {long_line}(void) {{ return 0; }}\n"),
        )
        .file(
            "Refused.java",
            format!("class Refused {{ void {long_line}() {{}} }}\n"),
        )
        .build();
    let workspace =
        project.workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    for (path, source) in [
        (
            "refused.go",
            "(loop-relations (procedure-of (language go (callable))))",
        ),
        (
            "refused.go",
            "(assignment-relations :relation [failed-swap] (procedure-of (language go (callable))))",
        ),
        (
            "refused.c",
            "(assignment-relations
               (filter :where ((dialect eq cpp-c)) (procedure-of (language cpp (callable)))))",
        ),
        (
            "Refused.java",
            "(loop-relations (procedure-of (language java (callable))))",
        ),
        (
            "Refused.java",
            "(assignment-relations :relation [failed-swap]
               (procedure-of (language java (callable))))",
        ),
    ] {
        let query =
            CodeQuery::from_sexp(source).unwrap_or_else(|error| panic!("{source}: {error}"));
        let gaps = plan_refused_source_gaps(
            workspace.analyzer(),
            &query.plan,
            |candidate| candidate == path,
            None,
        );
        assert_eq!(gaps.paths, [path], "{source}: {gaps:?}");
        let [diagnostic] = gaps.diagnostics.as_slice() else {
            panic!("{source}: {gaps:?}");
        };
        assert_eq!(
            diagnostic.code,
            CodeQueryDiagnosticCode::SourceAdmissionRefused
        );
        assert_eq!(
            diagnostic.withheld_rows_path, None,
            "{source}: {diagnostic:?}"
        );
    }
}

#[test]
#[hardwon(
    "#15246: selected-domain exclusion discarded clean-file rows for a different refused file"
)]
fn selected_domain_refused_source_emits_gap_and_keeps_other_files_except_rows() {
    let project = InlineTestProject::new()
        .file("good.py", "def keep():\n    return 1\n")
        .file(
            "refused.py",
            format!("def target():\n    {} = 2\n", "x".repeat(20_000)),
        )
        .file("src/lib.rs", "pub fn rust_fn() -> i32 { 1 }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();

    let python_provider = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == Language::Python)
        .expect("Python structural provider");
    assert!(
        python_provider.structural_inventory_complete(),
        "accounted inventory semantics must remain true for recorded refusals"
    );

    // Warm the posting index on the Python provider so selected-domain runs
    // exercise the ready-index path as well as scan fallback.
    let cache = python_provider
        .snapshot_structural_index_cache()
        .expect("snapshot index cache");
    let content = python_provider
        .structural_content_identity()
        .expect("content identity");
    let _ = cache
        .inner()
        .acquire(python_provider, &CancellationToken::default());
    assert!(
        cache
            .inner()
            .get_ready(content, &CancellationToken::default())
            .is_some(),
        "posting index should be ready for the parsed Python subset"
    );

    // A whole-domain seed reports the same refused source as a selected domain.
    for mode in [StructuralAccessMode::Auto, StructuralAccessMode::ScanOnly] {
        let whole_miss = execute_code_query_with_access_mode(
            analyzer,
            &CodeQuery::from_sexp("(language python (function :name \"target\"))").unwrap(),
            CodeQueryExecutionLimits::default(),
            mode,
            false,
        )
        .unwrap();
        assert!(
            whole_miss.result.results.is_empty(),
            "{mode:?}: {whole_miss:#?}"
        );
        assert_eq!(
            whole_miss.result.completion(),
            CodeQueryCompletion::Incomplete {
                codes: vec![CodeQueryDiagnosticCode::SourceAdmissionRefused]
            },
            "{mode:?}: whole-domain coverage must report the refusal: {whole_miss:#?}"
        );
    }

    let good_file = project.file("good.py");
    let refused_file = project.file("refused.py");
    let rust_file = project.file("src/lib.rs");
    let workspace_files = analyzer.analyzed_files();
    let admitted_refusals = [String::from("refused.py")];
    let keep_query = CodeQuery::from_sexp("(language python (function :name \"keep\"))").unwrap();
    let target_query =
        CodeQuery::from_sexp("(language python (function :name \"target\"))").unwrap();
    let except_query = CodeQuery::from_sexp(
        "(except (language python (function :name \"keep\")) (language python (function :name \"target\")))",
    )
    .unwrap();
    let intersect_query = CodeQuery::from_sexp(
        "(intersect (language python (function :name \"target\")) (language python (function :name \"keep\")))",
    )
    .unwrap();
    let rust_query = CodeQuery::from_sexp("(language rust (function :name \"rust_fn\"))").unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();

    // 1. Selecting only good.py stays Complete (clean empty miss).
    let scoped_good_miss = execute_code_query_unit(
        analyzer,
        &flow,
        Some(&workspace),
        &target_query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(&good_file), &workspace_files),
    );
    assert!(scoped_good_miss.rows.is_empty(), "{scoped_good_miss:#?}");
    assert_eq!(
        code_query_completion(scoped_good_miss.truncated, &scoped_good_miss.diagnostics),
        CodeQueryCompletion::Complete,
        "selecting only good.py must stay complete: {scoped_good_miss:#?}"
    );

    // 2. Selecting [good.py, refused.py] preserves good.py's match and reports Incomplete.
    let scoped_both = execute_code_query_unit(
        analyzer,
        &flow,
        Some(&workspace),
        &keep_query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(
            &[good_file.clone(), refused_file.clone()],
            &workspace_files,
        )
        .with_scoped_refused_sources(&admitted_refusals),
    );
    assert_eq!(scoped_both.rows.len(), 1, "{scoped_both:#?}");
    assert!(
        matches!(
            code_query_completion(scoped_both.truncated, &scoped_both.diagnostics),
            CodeQueryCompletion::Incomplete { .. }
        ),
        "selecting refused.py alongside good.py must report incomplete while preserving findings: {scoped_both:#?}"
    );

    // 3. Selecting only refused.py reports Incomplete with a typed gap.
    let scoped_refused = execute_code_query_unit(
        analyzer,
        &flow,
        Some(&workspace),
        &target_query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(
            std::slice::from_ref(&refused_file),
            &workspace_files,
        )
        .with_scoped_refused_sources(&admitted_refusals),
    );
    assert!(scoped_refused.rows.is_empty(), "{scoped_refused:#?}");
    assert!(
        matches!(
            code_query_completion(scoped_refused.truncated, &scoped_refused.diagnostics),
            CodeQueryCompletion::Incomplete { .. }
        ),
        "selecting refused.py must report incomplete: {scoped_refused:#?}"
    );

    // 4. A raw selection that includes the refused file as an execution seed
    // also emits an unattributed provider gap. It keeps the global clear.
    let raw_scoped_except = execute_code_query_unit(
        analyzer,
        &flow,
        Some(&workspace),
        &except_query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(
            &[good_file.clone(), refused_file.clone()],
            &workspace_files,
        )
        .with_scoped_refused_sources(&admitted_refusals),
    );
    assert!(raw_scoped_except.rows.is_empty(), "{raw_scoped_except:#?}");
    assert!(
        raw_scoped_except.diagnostics.iter().any(|gap| {
            gap.branch == [1]
                && gap.impact == CodeQueryDiagnosticImpact::Incomplete
                && gap.withheld_rows_path.is_none()
        }),
        "{raw_scoped_except:#?}"
    );

    // A scope document passes only analyzed execution seeds and reports its
    // admitted refusals separately. Such a gap is local to refused.py.
    let scoped_except = execute_code_query_unit(
        analyzer,
        &flow,
        Some(&workspace),
        &except_query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(&good_file), &workspace_files)
            .with_scoped_refused_sources(&admitted_refusals),
    );
    assert_eq!(scoped_except.rows.len(), 1, "{scoped_except:#?}");
    assert!(
        scoped_except.diagnostics.iter().any(|gap| {
            gap.code == CodeQueryDiagnosticCode::SourceAdmissionRefused
                && gap.message.contains("refused.py")
        }),
        "{scoped_except:#?}"
    );
    let whole_except = execute_code_query_detailed(
        analyzer,
        &except_query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(whole_except.evidence.len(), 1, "{whole_except:#?}");
    assert_eq!(whole_except.evidence[0].file, good_file);

    // 5. Intersect must not short-circuit on an incomplete empty selected operand.
    let scoped_intersect = execute_code_query_unit(
        analyzer,
        &flow,
        Some(&workspace),
        &intersect_query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(&[good_file, refused_file], &workspace_files)
            .with_scoped_refused_sources(&admitted_refusals),
    );
    assert!(
        matches!(
            code_query_completion(scoped_intersect.truncated, &scoped_intersect.diagnostics),
            CodeQueryCompletion::Incomplete { .. }
        ),
        "selected intersect must not short-circuit on an incomplete empty operand: {scoped_intersect:#?}"
    );

    // 6. Unrelated language selection (Rust) stays Complete with zero Python refusal leakage.
    let scoped_rust = execute_code_query_unit(
        analyzer,
        &flow,
        Some(&workspace),
        &rust_query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(&rust_file), &workspace_files),
    );
    assert_eq!(scoped_rust.rows.len(), 1, "{scoped_rust:#?}");
    assert_eq!(
        code_query_completion(scoped_rust.truncated, &scoped_rust.diagnostics),
        CodeQueryCompletion::Complete,
        "unrelated Rust selection must stay complete: {scoped_rust:#?}"
    );
}

#[test]
fn saved_python_edit_scans_current_source_with_content_keyed_reuse() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let good = ProjectFile::new(root.clone(), "good.py");
    good.write("def keep():\n    return 1\n")
        .expect("write initial source");
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        Arc::new(TestProject::new(root, Language::Python)),
        AnalyzerConfig::default(),
    )
    .expect("workspace");
    let python_provider = workspace
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == Language::Python)
        .expect("Python provider");
    let cache = python_provider
        .snapshot_structural_index_cache()
        .expect("index cache");
    let _ = cache
        .inner()
        .acquire(python_provider, &CancellationToken::default());

    // Replace good.py on disk with valid Python containing `target` and adopt
    // the saved edit. The selected seed must scan the current source rather
    // than answering from stale postings, supply the row cleanly, and preserve
    // content-keyed reuse (zero execution dependences, keyed by the current
    // blob OID).
    let updated_source = "def target():\n    return 2\n";
    let expected_oid =
        git2::Oid::hash_object(git2::ObjectType::Blob, updated_source.as_bytes()).expect("oid");
    good.write(updated_source)
        .expect("write the updated source");
    let workspace = workspace.update(&std::collections::BTreeSet::from([good.clone()]));

    let target_query =
        CodeQuery::from_sexp("(language python (function :name \"target\"))").unwrap();
    let workspace_files = workspace.analyzer().analyzed_files();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let (scoped, ledger) = crate::analyzer::capture_query_reads(workspace.analyzer(), || {
        execute_code_query_unit(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &target_query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(&good), &workspace_files),
        )
    });
    assert_eq!(
        scoped.rows.len(),
        1,
        "selected unindexed live edit must scan the current source and supply the row: {scoped:#?}"
    );
    assert_eq!(
        code_query_completion(scoped.truncated, &scoped.diagnostics),
        CodeQueryCompletion::Complete,
        "valid unindexed live-edit scan must complete with no gap: {scoped:#?}"
    );
    assert_eq!(
        ledger.execution_dependences(),
        0,
        "readable unindexed live-edit scan is content-determined and must preserve reuse"
    );
    assert!(
        ledger.keys().iter().any(|key| matches!(
            key,
            crate::analyzer::ReadKey::File { rel_path, blob, .. }
                if rel_path.as_ref() == "good.py" && *blob == expected_oid
        )),
        "the live-edit scan must record ReadKey::File for the current blob OID: {:?}",
        ledger.keys()
    );

    // Now index that exact same content (same OID) into a new generation and
    // verify the selected query returns Complete with the finding and zero
    // execution dependences.
    good.write(updated_source).expect("write updated source");
    let head = workspace.update(&BTreeSet::from([good.clone()]));
    let head_files = head.analyzer().analyzed_files();
    let (head_scoped, head_ledger) = crate::analyzer::capture_query_reads(head.analyzer(), || {
        execute_code_query_unit(
            head.analyzer(),
            &flow,
            Some(&head),
            &target_query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(&good), &head_files),
        )
    });
    assert_eq!(head_scoped.rows.len(), 1, "{head_scoped:#?}");
    assert_eq!(
        code_query_completion(head_scoped.truncated, &head_scoped.diagnostics),
        CodeQueryCompletion::Complete,
        "after indexing the same OID, selected query must succeed Complete: {head_scoped:#?}"
    );
    assert_eq!(
        head_ledger.execution_dependences(),
        0,
        "indexed generation must be reusable with zero execution dependences"
    );
}

#[test]
fn selected_domain_refused_file_replay_invalidates_when_admitted() {
    use crate::analyzer::{
        ChangedFacts, HeadInputs, LookupMemo, LookupReplayLimits, NoSummaryAnswers, verify_read_set,
    };
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let good = ProjectFile::new(root.clone(), "good.py");
    let refused = ProjectFile::new(root.clone(), "refused.py");
    good.write("def keep():\n    return 1\n")
        .expect("write good.py");
    refused
        .write("def target():\0\n    return 2\n")
        .expect("write refused.py");
    let base = WorkspaceAnalyzer::build_ephemeral_footgun(
        Arc::new(TestProject::new(root, Language::Python)),
        AnalyzerConfig::default(),
    )
    .expect("base workspace");
    let target_query =
        CodeQuery::from_sexp("(language python (function :name \"target\"))").unwrap();
    let base_files = base.analyzer().analyzed_files();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();

    let (scoped, ledger) = crate::analyzer::capture_query_reads(base.analyzer(), || {
        execute_code_query_unit(
            base.analyzer(),
            &flow,
            Some(&base),
            &target_query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::for_seed_files(&[good.clone(), refused.clone()], &base_files),
        )
    });
    assert!(
        matches!(
            code_query_completion(scoped.truncated, &scoped.diagnostics),
            CodeQueryCompletion::Incomplete { .. }
        ),
        "selected refused.py must report incomplete on base: {scoped:#?}"
    );
    assert!(
        !scoped.truncated,
        "deterministic admission refusal must report reusable StructureUnavailable, not scan truncation: {scoped:#?}"
    );
    assert_eq!(
        ledger.execution_dependences(),
        0,
        "deterministic admission refusal must not mark the read ledger execution-dependent"
    );
    assert!(
        ledger.keys().iter().any(|key| matches!(
            key,
            crate::analyzer::ReadKey::PathAbsent { rel_path, .. }
                | crate::analyzer::ReadKey::File { rel_path, .. }
                if rel_path.as_ref() == "refused.py"
        )),
        "selected refused.py must record a per-file read key: {:?}",
        ledger.keys()
    );

    // Admit refused.py by replacing it with valid Python and updating.
    refused
        .write("def target():\n    return 2\n")
        .expect("write admitted refused.py");
    let head = base.update(&BTreeSet::from([refused.clone()]));
    let digest = crate::analyzer::semantic::StableDigest::sha256(b"test inputs");
    let inputs = HeadInputs {
        models: digest,
        policy_semantic_hash: digest,
        policy_source: digest,
        configuration: digest,
        epoch: digest,
    };
    let verdict = verify_read_set(
        &head,
        &ChangedFacts::between(&base, &head),
        &inputs,
        &ledger.keys(),
        LookupReplayLimits::default(),
        &NoSummaryAnswers,
        &mut LookupMemo::new(),
    );
    assert!(
        !verdict.is_unchanged(),
        "selected-domain receipt must invalidate when a refused selected file is admitted: {verdict:?}"
    );

    let head_files = head.analyzer().analyzed_files();
    let head_scoped = execute_code_query_unit(
        head.analyzer(),
        &flow,
        Some(&head),
        &target_query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(&[good, refused], &head_files),
    );
    assert_eq!(head_scoped.rows.len(), 1, "{head_scoped:#?}");
    assert_eq!(
        code_query_completion(head_scoped.truncated, &head_scoped.diagnostics),
        CodeQueryCompletion::Complete,
        "after admitting refused.py, selected query must find target Complete: {head_scoped:#?}"
    );
}

struct PathAbsentInIndexAnalyzer {
    inner: PythonAnalyzer,
    absent_file: ProjectFile,
}

impl crate::analyzer::CodeUnitIndex for PathAbsentInIndexAnalyzer {
    fn project(&self) -> &dyn crate::analyzer::Project {
        crate::analyzer::CodeUnitIndex::project(&self.inner)
    }
    fn languages(&self) -> BTreeSet<Language> {
        crate::analyzer::CodeUnitIndex::languages(&self.inner)
    }
    fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        crate::analyzer::CodeUnitIndex::all_declarations(&self.inner)
    }
    fn search_definitions(&self, pattern: &str, auto_quote: bool) -> BTreeSet<CodeUnit> {
        crate::analyzer::CodeUnitIndex::search_definitions(&self.inner, pattern, auto_quote)
    }
    fn enclosing_code_unit(&self, file: &ProjectFile, range: &Range) -> Option<CodeUnit> {
        crate::analyzer::CodeUnitIndex::enclosing_code_unit(&self.inner, file, range)
    }
    fn enclosing_code_unit_for_lines(
        &self,
        file: &ProjectFile,
        start_line: usize,
        end_line: usize,
    ) -> Option<CodeUnit> {
        crate::analyzer::CodeUnitIndex::enclosing_code_unit_for_lines(
            &self.inner,
            file,
            start_line,
            end_line,
        )
    }
    fn get_skeleton(&self, code_unit: &CodeUnit) -> Option<String> {
        crate::analyzer::CodeUnitIndex::get_skeleton(&self.inner, code_unit)
    }
    fn get_skeleton_header(&self, code_unit: &CodeUnit) -> Option<String> {
        crate::analyzer::CodeUnitIndex::get_skeleton_header(&self.inner, code_unit)
    }
    fn get_source(&self, code_unit: &CodeUnit, include_comments: bool) -> Option<String> {
        crate::analyzer::CodeUnitIndex::get_source(&self.inner, code_unit, include_comments)
    }
    fn get_sources(&self, code_unit: &CodeUnit, include_comments: bool) -> BTreeSet<String> {
        crate::analyzer::CodeUnitIndex::get_sources(&self.inner, code_unit, include_comments)
    }
}

impl IAnalyzer for PathAbsentInIndexAnalyzer {
    fn update_with_listing(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> Self {
        Self {
            inner: IAnalyzer::update_with_listing(&self.inner, changed_files, listing),
            absent_file: self.absent_file.clone(),
        }
    }
    fn update_all(&self) -> Self {
        Self {
            inner: IAnalyzer::update_all(&self.inner),
            absent_file: self.absent_file.clone(),
        }
    }
    fn is_access_expression(&self, file: &ProjectFile, start_byte: usize, end_byte: usize) -> bool {
        IAnalyzer::is_access_expression(&self.inner, file, start_byte, end_byte)
    }
    fn find_nearest_declaration(
        &self,
        file: &ProjectFile,
        start_byte: usize,
        end_byte: usize,
        ident: &str,
    ) -> Option<crate::analyzer::DeclarationInfo> {
        IAnalyzer::find_nearest_declaration(&self.inner, file, start_byte, end_byte, ident)
    }
    fn structural_fact_providers(
        &self,
    ) -> Vec<&dyn crate::analyzer::structural::StructuralFactProvider> {
        vec![self]
    }
    fn workspace_content_identity(
        &self,
    ) -> Option<crate::analyzer::content_identity::WorkspaceContentIdentity> {
        self.inner.workspace_content_identity()
    }
    fn workspace_content_matches(
        &self,
        identity: crate::analyzer::content_identity::WorkspaceContentIdentity,
    ) -> bool {
        self.inner.workspace_content_matches(identity)
    }
}

impl crate::analyzer::structural::StructuralFactProvider for PathAbsentInIndexAnalyzer {
    fn structural_language(&self) -> Language {
        Language::Python
    }
    fn structural_files(&self) -> Vec<ProjectFile> {
        self.inner.structural_fact_providers()[0].structural_files()
    }
    fn structural_source(&self, file: &ProjectFile) -> Option<String> {
        if file == &self.absent_file {
            None
        } else {
            self.inner.structural_fact_providers()[0].structural_source(file)
        }
    }
    fn structural_facts(
        &self,
        file: &ProjectFile,
    ) -> Option<Arc<crate::structural::facts::FileFacts>> {
        if file == &self.absent_file {
            None
        } else {
            self.inner.structural_fact_providers()[0].structural_facts(file)
        }
    }
    fn structural_extraction_count(&self) -> u64 {
        self.inner.structural_fact_providers()[0].structural_extraction_count()
    }
    fn structural_hydration_count(&self) -> u64 {
        self.inner.structural_fact_providers()[0].structural_hydration_count()
    }
    fn structural_supports_kind(&self, kind: crate::analyzer::structural::NormalizedKind) -> bool {
        self.inner.structural_fact_providers()[0].structural_supports_kind(kind)
    }
    fn structural_supports_role(&self, role: crate::analyzer::structural::Role) -> bool {
        self.inner.structural_fact_providers()[0].structural_supports_role(role)
    }
    fn structural_supports_occurrence_role(
        &self,
        role: crate::analyzer::structural::OccurrenceRole,
    ) -> bool {
        self.inner.structural_fact_providers()[0].structural_supports_occurrence_role(role)
    }
    fn structural_supports_environment_axis(
        &self,
        axis: crate::analyzer::structural::EnvironmentAxis,
    ) -> bool {
        self.inner.structural_fact_providers()[0].structural_supports_environment_axis(axis)
    }
    fn structural_supports_materialization_axis(
        &self,
        axis: crate::analyzer::structural::MaterializationAxis,
    ) -> bool {
        self.inner.structural_fact_providers()[0].structural_supports_materialization_axis(axis)
    }
    fn structural_supports_edge_axis(&self, axis: crate::analyzer::structural::EdgeAxis) -> bool {
        self.inner.structural_fact_providers()[0].structural_supports_edge_axis(axis)
    }
    fn structural_supports_identity_axis(
        &self,
        axis: crate::analyzer::structural::IdentityAxis,
    ) -> bool {
        self.inner.structural_fact_providers()[0].structural_supports_identity_axis(axis)
    }
    fn structural_supports_route_relation(
        &self,
        relation: crate::analyzer::structural::RouteHopKind,
    ) -> bool {
        self.inner.structural_fact_providers()[0].structural_supports_route_relation(relation)
    }
    fn structural_content_identity(
        &self,
    ) -> Option<crate::analyzer::content_identity::WorkspaceContentIdentity> {
        self.inner.structural_fact_providers()[0].structural_content_identity()
    }
    fn structural_file_read_key(&self, file: &ProjectFile) -> Option<crate::analyzer::ReadKey> {
        if file == &self.absent_file {
            Some(crate::analyzer::ReadKey::path_absent(
                Language::Python,
                crate::path_utils::rel_path_string(file),
            ))
        } else {
            self.inner.structural_fact_providers()[0].structural_file_read_key(file)
        }
    }
    fn snapshot_structural_index_cache(
        &self,
    ) -> Option<&crate::analyzer::structural::StructuralFactSnapshotCache> {
        self.inner.structural_fact_providers()[0].snapshot_structural_index_cache()
    }
}

#[test]
fn selected_path_absent_in_ready_index_falls_back_to_scan_and_emits_gap() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("good.py", "def keep():\n    return 1\n")
        .file("vanished.py", "def other():\n    return 2\n")
        .build();
    let inner = PythonAnalyzer::from_project(project.project().clone());
    let good = project.file("good.py");
    let vanished = project.file("vanished.py");

    // Warm the posting index so BOTH good.py and vanished.py are hosted in
    // SnapshotStructuralIndex::file.
    let inner_provider = inner.structural_fact_providers()[0];
    let cache = inner_provider
        .snapshot_structural_index_cache()
        .expect("index cache");
    let _ = cache
        .inner()
        .acquire(inner_provider, &CancellationToken::default());

    let analyzer = PathAbsentInIndexAnalyzer {
        inner,
        absent_file: vanished.clone(),
    };
    let workspace_files = crate::analyzer::CodeUnitIndex::analyzed_files(&analyzer);
    let target_query =
        CodeQuery::from_sexp("(language python (function :name \"target\"))").unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let scoped = execute_code_query_unit(
        &analyzer,
        &flow,
        None,
        &target_query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(&[good, vanished], &workspace_files),
    );
    assert!(scoped.rows.is_empty(), "{scoped:#?}");
    assert!(
        matches!(
            code_query_completion(scoped.truncated, &scoped.diagnostics),
            CodeQueryCompletion::Incomplete { .. }
        ),
        "selected file whose read key is PathAbsent despite being in ready index must fall back to scan and emit a typed gap: {scoped:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15312: minuend occurrence diagnostics hid unsupported subtrahend coverage"
)]
fn except_reports_missing_go_declaration_names_in_its_subtrahend() {
    let project = InlineTestProject::with_language(Language::Go)
        .file(
            "p.go",
            "package p; func g(v int) {}; func f(x int) { g(x) }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        "(except (file-of (language go (occurrences))) (file-of (occurrences-in :role declaration_name (language go (call)))))",
    )
    .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let branch_has_gap = result.diagnostics.iter().any(|diagnostic| {
        diagnostic.branch() == [1]
            && diagnostic.code() == CodeQueryDiagnosticCode::OccurrenceRoleUnsupported
    });
    assert_eq!(
        (result.results.len(), branch_has_gap, result.truncated),
        (0, true, false),
        "{result:#?}"
    );
}

#[test]
#[hardwon(
    "#15246: a refused exclusion could affect callers in a different file after the difference"
)]
fn refused_except_under_cross_file_step_still_withholds_every_row() {
    let project = InlineTestProject::new()
        .file("lib.rs", "mod target; fn caller() { target::keep(); }\n")
        .file("target.rs", "pub fn keep() {}\n")
        .file(
            "refused.rs",
            format!("fn skip() {{ let {} = 0; }}\n", "x".repeat(20_000)),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let left = r#"(language rust (function :name "keep"))"#;
    let right = r#"(language rust (function :name "skip"))"#;
    for (subtrahend, expected) in [
        (format!(r#"(where "target.rs" {right})"#), 1),
        (right.to_owned(), 0),
    ] {
        let query = CodeQuery::from_sexp(&format!(
            "(call-sites-to (enclosing-decl (except {left} {subtrahend})))"
        ))
        .unwrap();
        let result = execute_code_query_detailed(
            workspace.analyzer(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        );
        assert_eq!(result.evidence.len(), expected, "{result:#?}");
        if expected == 1 {
            assert_eq!(result.evidence[0].file, project.file("lib.rs"));
        }
        // The reverse step reports the refusal even when the exclusion's
        // own path scope proves it cannot remove the admitted declaration.
        assert!(
            result.result.diagnostics.iter().any(|gap| {
                gap.code() == CodeQueryDiagnosticCode::SourceAdmissionRefused
                    && gap.withheld_rows_path().is_none()
            }),
            "{result:#?}"
        );
    }
}

#[test]
#[hardwon(
    "#15246: a non-file-keyed difference must treat a refused exclusion as globally unresolved"
)]
fn refused_except_over_callable_signatures_still_withholds_every_row() {
    let project = InlineTestProject::new()
        .file(
            "good.py",
            "class Good:\n    def keep(self):\n        return 1\n",
        )
        .file(
            "refused.py",
            format!(
                "class Bad:\n    def skip(self):\n        {} = 2\n",
                "x".repeat(20_000)
            ),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let lhs = r#"(callable-signature (enclosing-decl (language python (method :name "keep"))))"#;
    let rhs = r#"(callable-signature (enclosing-decl (language python (method :name "skip"))))"#;
    let execute = |source: &str| {
        execute_code_query_detailed(
            workspace.analyzer(),
            &CodeQuery::from_source(source).unwrap(),
            CodeQueryExecutionLimits::default(),
            None,
        )
    };
    assert_eq!(execute(lhs).evidence.len(), 1);
    let result = execute(&format!("(except {lhs} {rhs})"));
    assert!(result.evidence.is_empty(), "{result:#?}");
    assert!(
        result.result.diagnostics.iter().any(|gap| {
            gap.code() == CodeQueryDiagnosticCode::SourceAdmissionRefused
                && gap.withheld_rows_path().is_none()
        }),
        "{result:#?}"
    );
}

#[test]
#[hardwon("#15312: a same-key occurrence hit lost the subtrahend coverage diagnostic")]
fn except_replays_occurrence_completeness_on_same_key_hit() {
    let project = InlineTestProject::with_language(Language::Go)
        .file(
            "p.go",
            "package p; func g(v int) {}; func f(x int) { g(x) }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        "(except (file-of (language go (occurrences))) (file-of (occurrences-in :role declaration_name (language go (call)))))",
    )
    .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(result.results.is_empty(), "{result:#?}");
    assert!(!result.truncated, "{result:#?}");
    for branch in [0, 1] {
        assert!(
            result.diagnostics.iter().any(|diagnostic| {
                diagnostic.branch() == [branch]
                    && diagnostic.code() == CodeQueryDiagnosticCode::OccurrenceRoleUnsupported
                    && diagnostic.message().contains("declaration_name")
            }),
            "{result:#?}"
        );
    }
}

#[test]
#[hardwon("#15312: a file-scoped lexical environment gap was suppressed in another operand")]
fn except_reports_file_environment_gap_in_each_operand() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "use external::*; struct P { y: i32 } fn f(p: P) { match p { P { y } => {} } } fn g() { let kept = 1; }")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        r#"(except (file-of (language rust (bindings :name "kept"))) (file-of (language rust (bindings :name "absent"))))"#,
    )
    .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(result.results.is_empty(), "{result:#?}");
    assert!(!result.truncated, "{result:#?}");
    for branch in [0, 1] {
        assert!(
            result.diagnostics.iter().any(|diagnostic| {
                diagnostic.branch() == [branch]
                    && diagnostic.code() == CodeQueryDiagnosticCode::EnvironmentDerivationIncomplete
                    && diagnostic.message().contains("src/lib.rs")
            }),
            "{result:#?}"
        );
    }
}

#[test]
#[hardwon("#15312: nested exclusions shared reporting history with enclosing and sibling operands")]
fn nested_except_keeps_each_subtrahend_gap_at_its_own_branch() {
    let project = InlineTestProject::with_language(Language::Go)
        .file(
            "p.go",
            "package p; func g(v int) {}; func f(x int) { g(x) }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(concat!(
        "(except (file-of (language go (occurrences))) ",
        "(except (file-of (language go (occurrences))) ",
        "(file-of (occurrences-in :role declaration_name (language go (call))))) ",
        "(file-of (occurrences-in :role declaration_name (language go (call)))))",
    ))
    .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(result.results.is_empty(), "{result:#?}");
    assert!(!result.truncated, "{result:#?}");
    for branch in [&[0][..], &[1, 0], &[1, 1], &[2]] {
        assert!(
            result.diagnostics.iter().any(|diagnostic| {
                diagnostic.branch() == branch
                    && diagnostic.code() == CodeQueryDiagnosticCode::OccurrenceRoleUnsupported
                    && diagnostic.message().contains("declaration_name")
            }),
            "{result:#?}"
        );
    }
}

#[test]
#[hardwon(
    "#15246: occurrence target_kind Filter/Project predicates perform cross-file lookup and must clear Except globally on a refused file"
)]
fn refused_except_with_occurrence_target_filter_or_project_withholds_every_row() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("good.rs", "pub fn caller() { callee(); }\n")
        .file(
            "refused.rs",
            format!("pub fn callee() {{ let {} = 0; }}\n", "x".repeat(20_000)),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let execute = |source: &str| {
        execute_code_query_detailed(
            workspace.analyzer(),
            &CodeQuery::from_source(source).unwrap(),
            CodeQueryExecutionLimits::default(),
            None,
        )
    };
    let base = r#"(language rust (occurrences :role callee_position))"#;
    assert_eq!(execute(base).evidence.len(), 1);
    for (lhs, rhs) in [
        (
            base,
            r#"(filter :where ((target_kind eq (enum resolved))) (language rust (occurrences :role callee_position)))"#,
        ),
        (
            r#"(project :columns (target_kind) (language rust (occurrences :role callee_position)))"#,
            r#"(filter :where ((target_kind eq (enum resolved))) (project :columns (target_kind) (language rust (occurrences :role callee_position))))"#,
        ),
    ] {
        let result = execute(&format!("(except {lhs} {rhs})"));
        assert!(result.evidence.is_empty(), "{rhs}: {result:#?}");
        assert!(
            result.result.diagnostics.iter().any(|gap| {
                gap.code() == CodeQueryDiagnosticCode::SourceAdmissionRefused
                    && gap.withheld_rows_path().is_none()
            }),
            "{rhs}: {result:#?}"
        );
    }
}

#[test]
#[hardwon("#15312: replacing a starved set arm lost gaps it had reported on its first attempt")]
fn except_retry_repeats_occurrence_gaps_after_larger_scan_grant() {
    let project = InlineTestProject::with_language(Language::Go)
        .file("a.go", "package p; func a(x int) { println(x) }")
        .file("b.go", "package p; func b(x int) { println(x) }")
        .file("c.go", "package p; func c(x int) { println(x) }")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let mut query = CodeQuery::from_sexp(concat!(
        "(except (file-of (occurrences-in :role declaration_name (language go (call)))) ",
        "(file-of (language python (call))))",
    ))
    .unwrap();
    query.execution_mode = CodeQueryExecutionMode::Profile;
    let CodeQueryResponse::Profile(profile) = execute_workspace_request_with_limits(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
        CodeQueryExecutionLimits {
            max_scanned_files: 3,
            ..CodeQueryExecutionLimits::default()
        },
    ) else {
        panic!("expected a profile");
    };
    let seed_attempts = profile
        .operators
        .iter()
        .filter(|operator| {
            operator.branch == [0]
                && operator.operator
                    == crate::structural::execution::CodeQueryPhysicalOperator::SeedScan
        })
        .map(|operator| operator.result_truncated)
        .collect::<Vec<_>>();
    assert_eq!(seed_attempts, [true, false], "{:#?}", profile.operators);
    assert!(profile.result.results.is_empty(), "{:#?}", profile.result);
    assert!(!profile.result.truncated, "{:#?}", profile.result);
    assert!(
        profile.result.diagnostics.iter().any(|diagnostic| {
            diagnostic.branch() == [0]
                && diagnostic.code() == CodeQueryDiagnosticCode::OccurrenceRoleUnsupported
        }),
        "{:#?}",
        profile.result
    );
}

#[test]
#[hardwon("#15246: Rust impl rows depend on the declaration owner in another file")]
fn except_inside_decl_tracks_cross_file_owner_gaps() {
    let rust_refused = format!(
        "pub struct PriceCalculator {{ subtotal: i32, {}: i32 }}\n",
        "x".repeat(20_000)
    );
    for (language, good_path, model_path, good, model, owner, left, code, expected) in [
        (
            "rust",
            "src/pricing.rs",
            "src/model.rs",
            "impl PriceCalculator { pub fn total(&self) -> i32 { 0 } }\n",
            rust_refused.as_str(),
            "PriceCalculator",
            "total",
            CodeQueryDiagnosticCode::SourceAdmissionRefused,
            0,
        ),
        (
            "rust",
            "src/pricing.rs",
            "src/model.rs",
            "impl PriceCalculator { pub fn total(&self) -> i32 { 0 } }\n",
            "pub struct PriceCalculator { subtotal @@@ }\nfn broken( {\n",
            "PriceCalculator",
            "total",
            CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete,
            0,
        ),
        (
            "python",
            "good.py",
            "model.py",
            "class Good:\n    def total(self): return 0\n",
            "",
            "PriceCalculator",
            "total",
            CodeQueryDiagnosticCode::SourceAdmissionRefused,
            1,
        ),
    ] {
        let model = if language == "python" {
            format!(
                "class PriceCalculator:\n    subtotal = 0\n    {} = 1\n",
                "x".repeat(20_000)
            )
        } else {
            model.to_owned()
        };
        let project = InlineTestProject::new()
            .file(good_path, good)
            .file(model_path, model)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let lhs = format!(r#"(language {language} (method :name "{left}"))"#);
        let query = CodeQuery::from_sexp(&format!(
            r#"(except {lhs} (language {language} (inside-decl (class :name "{owner}" :has (declaration :name "subtotal")) (method))))"#
        )).unwrap();
        let execute = |query: &CodeQuery| {
            execute_code_query_detailed(
                workspace.analyzer(),
                query,
                CodeQueryExecutionLimits::default(),
                None,
            )
        };
        assert_eq!(
            execute(&CodeQuery::from_sexp(&lhs).unwrap()).evidence.len(),
            1
        );
        let result = execute(&query);
        let (sites, _) = result.gap_sites.select(GAP_SITE_ITEM_CAP);
        assert!(
            sites.iter().any(|item| item.group == code
                && matches!(
                    &item.site, GapSite::Site { file, .. } if file.as_str() == model_path
                )),
            "missing origin {model_path}: {sites:#?}"
        );
        assert_eq!(
            result.gap_sites.select(GAP_SITE_ITEM_CAP),
            execute(&query).gap_sites.select(GAP_SITE_ITEM_CAP)
        );
        assert_eq!(
            result.evidence.len(),
            expected,
            "{language} {code:?}: {result:#?}"
        );
        assert!(
            result
                .result
                .diagnostics
                .iter()
                .any(|gap| { gap.code() == code && gap.withheld_rows_path().is_none() }),
            "{language} {code:?}: {result:#?}"
        );
    }
}

#[test]
#[hardwon("#15246: refusal in a nested difference must only affect that difference's rows")]
fn refused_except_withholding_is_scoped_to_the_set_node() {
    let project = InlineTestProject::new()
        .file("good.py", "class Keep: pass\nclass Sibling: pass\n")
        .file(
            "refused.py",
            format!("class Skip1:\n    {} = 0\n", "x".repeat(20_000)),
        )
        .file(
            "good.rs",
            "mod inner { pub fn keep() {} }\nuse inner::keep;\n",
        )
        .file(
            "refused.rs",
            format!("fn skip() {{ let {} = 0; }}\n", "x".repeat(20_000)),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let files = analyzer.analyzed_files();
    let refusals = ["refused.py".to_owned(), "refused.rs".to_owned()];
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let a = r#"(language python (class :name "Keep"))"#;
    let b = r#"(language python (class :name "Skip1"))"#;
    let c = r#"(language python (class :name "Skip2"))"#;
    for (source, expected) in [
        (format!("(except (except {a} {b}) {c})"), 1),
        (
            format!(r#"(except (union (except {a} {b}) (language python (class :name "Sibling"))) {c})"#),
            2,
        ),
        (
            format!(r#"(union (intersect (except {a} {b}) {a}) (language python (class :name "Sibling")))"#),
            2,
        ),
        (
            r#"(union (except (language rust (function :name "keep")) (language rust (function :name "skip"))) (language rust (paths)))"#.to_owned(),
            2,
        ),
    ] {
        let query = CodeQuery::from_sexp(&source).unwrap();
        let limits = CodeQueryExecutionLimits::default();
        let whole = execute_code_query_detailed(analyzer, &query, limits, None);
        assert_eq!(whole.evidence.len(), expected, "{source}: {whole:#?}");
        let selected = execute_code_query_unit(
            analyzer, &flow, Some(&workspace), &query, limits, None,
            CodeQueryExecutionScope::for_seed_files(&files, &files).with_scoped_refused_sources(&refusals),
        );
        assert_eq!(selected.rows.len(), expected, "{source}: {selected:#?}");
    }
}

#[cfg(unix)]
#[test]
#[hardwon("#15246: a native backslash template path cannot attribute a gap to its rendered alias")]
fn native_backslash_embedding_gap_has_no_file_attribution() {
    let project = InlineTestProject::new()
        .file("main.ts", "export function keep() {}\n")
        .file("src\\view.vue", "<template></template>\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp("(language typescript (function))").unwrap();
    let result = execute_code_query_detailed(
        workspace.analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(
        result.result.diagnostics.iter().any(|gap| {
            gap.code() == CodeQueryDiagnosticCode::MissingStructuralAdapter
                && gap.withheld_rows_path().is_none()
        }),
        "{result:#?}"
    );
    let workspace_files = workspace.analyzer().analyzed_files();
    let templates = [project.file("src\\view.vue")];
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let scoped = execute_code_query_detailed_eager_index_in_scope(
        workspace.analyzer(),
        &flow,
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(&workspace_files, &workspace_files)
            .with_scoped_template_files(&templates),
    );
    assert!(
        scoped.result.diagnostics.iter().any(|gap| {
            gap.code() == CodeQueryDiagnosticCode::MissingStructuralAdapter
                && gap.withheld_rows_path().is_none()
        }),
        "{scoped:#?}"
    );

    // A Unix filename like `x\.cshtml` has native extension `.cshtml`, whereas
    // rendering `\` -> `/` produces `x/.cshtml` (a dotfile with no extension).
    let cs_project = InlineTestProject::new()
        .file("Program.cs", "class Program { static void Main() {} }\n")
        .file("x\\.cshtml", "@model string\n")
        .build();
    let cs_ws = cs_project.workspace_analyzer(AnalyzerConfig::default());
    let cs_query = CodeQuery::from_sexp("(language csharp (class))").unwrap();
    let cs_whole = execute_code_query_detailed(
        cs_ws.analyzer(),
        &cs_query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(
        cs_whole.result.diagnostics.iter().any(|gap| {
            gap.code() == CodeQueryDiagnosticCode::MissingStructuralAdapter
                && gap.withheld_rows_path().is_none()
        }),
        "{cs_whole:#?}"
    );
    let cs_files = cs_ws.analyzer().analyzed_files();
    let cs_templates = [cs_project.file("x\\.cshtml")];
    let cs_scoped = execute_code_query_detailed_eager_index_in_scope(
        cs_ws.analyzer(),
        &flow,
        &cs_query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(&cs_files, &cs_files)
            .with_scoped_template_files(&cs_templates),
    );
    assert!(
        cs_scoped.result.diagnostics.iter().any(|gap| {
            gap.code() == CodeQueryDiagnosticCode::MissingStructuralAdapter
                && gap.withheld_rows_path().is_none()
        }),
        "{cs_scoped:#?}"
    );
}

#[test]
#[hardwon("#15246: Rust binding uses can depend on macro definitions in other files")]
fn refused_except_binding_uses_is_global_only_for_rust() {
    let long = "x".repeat(20_000);
    for (language, extension, good, refused, expected) in [
        (
            "rust",
            "rs",
            "fn f() { let keep = 1; }\n",
            format!("fn f() {{ let {long} = 1; }}\n"),
            0,
        ),
        (
            "python",
            "py",
            "def f():\n    keep = 1\n",
            format!("def f():\n    {long} = 1\n"),
            1,
        ),
        (
            "javascript",
            "js",
            "function f() { let keep = 1; }\n",
            format!("function f() {{ let {long} = 1; }}\n"),
            1,
        ),
    ] {
        let project = InlineTestProject::new()
            .file(format!("good.{extension}"), good)
            .file(format!("refused.{extension}"), refused)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let lhs = format!(r#"(language {language} (bindings :kind local :name "keep"))"#);
        let query =
            CodeQuery::from_sexp(&format!("(except {lhs} (binding-of (binding-uses {lhs})))"))
                .unwrap();
        let result = execute_code_query_detailed(
            workspace.analyzer(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        );
        assert_eq!(result.evidence.len(), expected, "{language}: {result:#?}");
        assert!(
            result
                .result
                .diagnostics
                .iter()
                .any(|gap| { gap.code() == CodeQueryDiagnosticCode::SourceAdmissionRefused }),
            "{language}: {result:#?}"
        );
    }
}

#[cfg(unix)]
#[test]
#[hardwon("#15246: native path aliases share wire IDs but must remain distinct set rows")]
fn content_keyed_python_rows_distinguish_native_path_aliases() {
    let project = InlineTestProject::new()
        .file("src/site.py", "pass\n")
        .build();
    let range = CodeQueryRange {
        start_line: 1,
        start_column: 0,
        end_line: 1,
        end_column: 4,
    };
    let anchor = brokk_bifrost_core::analyzer::Range {
        start_byte: 0,
        end_byte: 4,
        start_line: 1,
        end_line: 1,
    };
    let keys = ["src/site.py", "src\\site.py"].map(|path| {
        let file = project.file(path);
        let rendered = rel_path_string(&file);
        let python = super::super::python_rule_facts::make_row(
            brokk_bifrost_rql::Incompleteness::Content,
            "example",
            &file,
            0..4,
            range,
            None,
            "matched",
            "structural",
            true,
            None,
        );
        let branch = super::super::branch_relations::BranchRelationValue {
            row: super::super::results::CodeQueryBranchRelation {
                id: "same-branch".into(),
                path: rendered.clone(),
                language: "python",
                range,
                owner_id: "same-owner".into(),
                owner_range: range,
                earlier_range: range,
                later_range: range,
                earlier_ordinal: 0,
                later_ordinal: 1,
                intervening_arms: Some(0),
                run_start_ordinal: Some(0),
                relation: "identical-bodies",
                verdict: "matched",
                reason: None,
                orientation: None,
            },
            file: file.clone(),
            anchor,
        };
        let handler = super::super::failure_handler_state::FailureHandlerStateValue {
            row: super::super::results::CodeQueryFailureHandlerState {
                selection: "other",
                try_has_else: "not_applicable",
                id: "same-handler".into(),
                path: rendered,
                language: "python",
                range,
                catch_ast_id: "same-handler".into(),
                body_range: Some(range),
                verdict: "matched",
                proof: "structural",
                coverage: "complete",
                reason: None,
                caught_type: None,
                caught_type_relation: None,
                has_filter: None,
                rethrow_kind: None,
                throw_relation: None,
            },
            file,
            anchor,
        };
        [
            PipelineValue::PythonRuleFact(Box::new(python)).key(),
            PipelineValue::BranchRelation(Box::new(branch)).key(),
            PipelineValue::FailureHandlerState(Box::new(handler)).key(),
        ]
    });
    for (portable, alias) in keys[0].iter().zip(&keys[1]) {
        assert_ne!(portable, alias);
    }
}

#[test]
#[hardwon("#15246: separately lowered reachability sinks need their authored refusal path")]
fn call_reachability_sink_except_keeps_its_authored_refusal_path() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("good.rs", "fn entry() { sink(); }\nfn sink() {}\n")
        .file(
            "refused.rs",
            format!("struct Owner {{ {}: i32 }}\n", "x".repeat(20_000)),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let execute = |source: &str| {
        execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &flow,
            &CodeQuery::from_sexp(source).unwrap(),
            CodeQueryExecutionLimits::default(),
            None,
        )
    };
    let source = r#"(language rust (function :name "entry"))"#;
    let sink = r#"(language rust (call :callee (name "sink")))"#;
    let reach = |sink: &str| format!("(call-reachability :sources {source} :sinks {sink})");
    let control = execute(&reach(sink));
    assert_eq!(control.evidence.len(), 1, "{control:#?}");
    let exclusion = r#"(where "refused.rs" (language rust
        (inside-decl (class :name "Owner") (call :callee (name "sink")))))"#;
    let difference = format!("(except {sink} {exclusion})");
    for query in [difference.clone(), reach(&difference)] {
        let result = execute(&query);
        assert!(result.evidence.is_empty(), "{query}: {result:#?}");
        assert!(
            result.result.diagnostics.iter().any(|gap| {
                gap.code() == CodeQueryDiagnosticCode::SourceAdmissionRefused
                    && gap.withheld_rows_path().is_none()
            }),
            "{query}: {result:#?}"
        );
    }
}

#[test]
#[hardwon("#15246: globally withheld union arm must not let a later union capture win")]
fn global_refused_except_in_union_does_not_let_later_capture_win() {
    let query = CodeQuery::from_sexp(
        r#"(anchor :capture "chosen"
             (union
               (except
                 (language rust
                   (call :callee (name "sink")
                         :args [(call :capture "chosen" :callee (name "first"))
                                (call :callee (name "second"))]))
                 (where "refused.rs"
                   (language rust
                     (inside-decl (class :name "Owner") (call :callee (name "sink"))))))
               (language rust
                 (call :callee (name "sink")
                       :args [(call :callee (name "first"))
                              (call :capture "chosen" :callee (name "second"))]))))"#,
    )
    .unwrap();
    let limits = CodeQueryExecutionLimits::default();
    let good = "fn entry() { sink(first(), second()); }\nfn first() {}\nfn second() {}\nfn sink(_: (), _: ()) {}\n";
    let complete_project = InlineTestProject::with_language(Language::Rust)
        .file("good.rs", good)
        .file("refused.rs", "struct Owner { x: i32 }\n")
        .build();
    let complete_ws = complete_project.workspace_analyzer(AnalyzerConfig::default());
    let complete = execute_code_query_detailed(complete_ws.analyzer(), &query, limits, None);
    assert_eq!(complete.evidence.len(), 1, "{complete:#?}");
    let span = complete.evidence[0].byte_span.clone().unwrap();
    assert_eq!(&good[span], "first()");

    let refused_project = InlineTestProject::with_language(Language::Rust)
        .file("good.rs", good)
        .file(
            "refused.rs",
            format!("struct Owner {{ {}: i32 }}\n", "x".repeat(20_000)),
        )
        .build();
    let refused_ws = refused_project.workspace_analyzer(AnalyzerConfig::default());
    let refused = execute_code_query_detailed(refused_ws.analyzer(), &query, limits, None);
    assert!(
        refused.evidence.is_empty(),
        "globally withheld earlier arm must not let later capture win: {refused:#?}"
    );
    assert!(
        refused
            .result
            .diagnostics
            .iter()
            .any(|gap| gap.code() == CodeQueryDiagnosticCode::SourceAdmissionRefused),
        "{refused:#?}"
    );
}

#[test]
#[hardwon(
    "#15312: operand diagnostics must preserve positive exclusion and scoped binding coverage"
)]
fn except_keeps_proven_file_and_binding_differences() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "use external::*; struct P { y: i32 } fn f(p: P) { match p { P { y } => {} } } fn g() { let unused = 1; let used = 2; consume(used); }")
        .file("src/other.rs", "fn other() {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let files = execute_workspace(
        &workspace,
        &flow,
        &CodeQuery::from_sexp(r#"(except (file-of (language rust (function))) (file-of (language rust (function :name "other"))))"#).unwrap(),
    );
    assert_eq!(
        files.completion(),
        CodeQueryCompletion::Complete,
        "{files:#?}"
    );
    assert_eq!(files.results.len(), 1, "{files:#?}");
    assert!(matches!(
        &files.results[0].value,
        CodeQueryResultValue::File { .. }
    ));
    let bindings = execute_workspace(
        &workspace,
        &flow,
        &CodeQuery::from_sexp(concat!(
            r#"(except (language rust (bindings :name ["unused" "used"])) "#,
            r#"(binding-of (binding-uses (language rust (bindings :name ["unused" "used"])))))"#,
        ))
        .unwrap(),
    );
    assert_eq!(bindings.results.len(), 1, "{bindings:#?}");
    assert!(
        matches!(&bindings.results[0].value, CodeQueryResultValue::Binding { value } if value.name == "unused"),
        "{bindings:#?}"
    );
    assert!(
        bindings.diagnostics.iter().any(|diagnostic| {
            diagnostic.branch() == [1]
                && diagnostic.code() == CodeQueryDiagnosticCode::EnvironmentDerivationIncomplete
        }),
        "{bindings:#?}"
    );
}

#[test]
#[hardwon("#14077: nonlocal item-macro gaps were incorrectly restricted to the emitter file")]
fn unread_item_macro_keeps_nonlocal_exclusion_open_across_files() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("emitter.rs", "emit_items! {}\n")
        .file("caller.rs", "fn caller() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let candidates = execute_code_query_detailed(
        workspace.analyzer(),
        &CodeQuery::from_sexp(r#"(language rust (function :name "caller"))"#).unwrap(),
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(candidates.evidence.len(), 1, "{candidates:#?}");
    assert_eq!(candidates.evidence[0].file, project.file("caller.rs"));
    let query = CodeQuery::from_sexp(
        r#"(except
             (language rust (function :name "caller"))
             (language rust (inside-decl (function :name "hidden")
                               (function :name "caller"))))"#,
    )
    .unwrap();
    let result = execute_code_query_detailed(
        workspace.analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(
        result.evidence.is_empty(),
        "the function in caller.rs is not exhaustive under the nonlocal exclusion: {result:#?}"
    );
    assert!(
        result.result.diagnostics.iter().any(|gap| {
            gap.code() == CodeQueryDiagnosticCode::UnsupportedStructuralFeature
                && gap.branch() == [1]
                && gap.message().contains("emitter.rs")
                && gap.withheld_rows_path().is_none()
        }),
        "{result:#?}"
    );
}

#[test]
#[hardwon(
    "#15246: language-rule seeds can read cross-file workspace state and must fail closed globally in Except"
)]
fn except_language_rule_subtrahend_fails_closed_globally_on_refusal() {
    let query = CodeQuery::from_sexp(
        r#"(except
             (file-of (where "a.h" (language cpp (identifier))))
             (file-of (language cpp (identifier :language-rule "cpp/duplicate-include-guard"))))"#,
    )
    .unwrap();
    let limits = CodeQueryExecutionLimits::default();
    let guard = "#ifndef DUPLICATE_GUARD\n#define DUPLICATE_GUARD\nint x;\n#endif\n";
    let complete_project = InlineTestProject::with_language(Language::Cpp)
        .file("a.h", guard)
        .file("b.h", guard)
        .build();
    let complete_ws = complete_project.workspace_analyzer(AnalyzerConfig::default());
    let complete = execute_code_query_detailed(complete_ws.analyzer(), &query, limits, None);
    assert!(
        complete.evidence.is_empty(),
        "complete workspace excludes a.h via cpp/duplicate-include-guard: {complete:#?}"
    );

    let refused_project = InlineTestProject::with_language(Language::Cpp)
        .file("a.h", guard)
        .file("b.h", format!("{guard}// {}\n", "x".repeat(20_000)))
        .build();
    let refused_ws = refused_project.workspace_analyzer(AnalyzerConfig::default());
    let refused = execute_code_query_detailed(refused_ws.analyzer(), &query, limits, None);
    assert!(
        refused.evidence.is_empty(),
        "refused b.h must fail closed globally for language-rule exclusion: {refused:#?}"
    );
    assert!(
        refused.result.diagnostics.iter().any(|gap| {
            gap.code() == CodeQueryDiagnosticCode::SourceAdmissionRefused
                && gap.withheld_rows_path().is_none()
        }),
        "{refused:#?}"
    );
}

#[test]
#[hardwon(
    "#15246: an undecodable Rust string must withhold only its file for a file-local exclusion"
)]
fn except_string_values_withhold_the_undecodable_string_file() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "clean.rs",
            r#"fn clean() { let url = "http://example.com"; }"#,
        )
        .file(
            "undecodable.rs",
            concat!(
                r#"fn dirty() { let url = "http://dirty.example"; let undecodable = "\"#,
                "\u{1f4a9}",
                r#""; }"#,
            ),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let execute = |source: &str| {
        execute_code_query_detailed(
            workspace.analyzer(),
            &CodeQuery::from_sexp(source).unwrap(),
            CodeQueryExecutionLimits::default(),
            None,
        )
    };
    let urls = r#"(language rust (string_literal (value/regex "^http://")))"#;
    let template = r#"(string_literal (value/regex "^http://\\{"))"#;
    let candidates = execute(urls);
    assert_eq!(candidates.evidence.len(), 2, "{candidates:#?}");
    assert!(
        candidates
            .evidence
            .iter()
            .any(|row| row.file == project.file("undecodable.rs")),
        "{candidates:#?}"
    );

    let local = format!("(language rust {template})");
    let nonlocal = format!(r#"(language rust (inside-decl (function :name "dirty") {template}))"#);
    for (exclusion, path) in [(&local, Some("undecodable.rs")), (&nonlocal, None)] {
        let result = execute(exclusion);
        assert!(
            result.result.diagnostics.iter().any(|gap| {
                gap.code() == CodeQueryDiagnosticCode::UnsupportedStructuralFeature
                    && gap.message().contains("decoded string-value comparison")
                    && gap.withheld_rows_path() == path
            }),
            "{result:#?}"
        );
    }

    let local = execute(&format!("(except {urls} {local})"));
    assert_eq!(local.evidence.len(), 1, "{local:#?}");
    assert_eq!(local.evidence[0].file, project.file("clean.rs"));
    let nonlocal = execute(&format!("(except {urls} {nonlocal})"));
    assert!(nonlocal.evidence.is_empty(), "{nonlocal:#?}");
    assert!(nonlocal.gap_receipt.is_unknown(), "{nonlocal:#?}");
    assert!(
        nonlocal
            .result
            .diagnostics
            .iter()
            .filter(|d| d.impact() == CodeQueryDiagnosticImpact::Incomplete)
            .all(|d| d.withheld_rows_path().is_none()),
        "{nonlocal:#?}"
    );
}

#[test]
#[hardwon("#15246: an invalid Python nonlocal must leave other files' lexical differences intact")]
fn except_python_lexical_gap_withholds_only_its_file() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("clean.py", "value = 1\n")
        .file(
            "dirty.py",
            "value = 2\ndef invalid():\n    nonlocal missing\n\nclass Child(UnknownBase):\n    pass\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let execute =
        |source: &str| execute_workspace(&workspace, &flow, &CodeQuery::from_sexp(source).unwrap());
    let definitions =
        r#"(python-variable-definitions (python-variable-of (bindings :name "value")))"#;
    let candidates = execute(&format!("(language python {definitions})"));
    assert_eq!(candidates.results.len(), 2, "{candidates:#?}");
    let exclusion = format!(r#"(filter :where ((name eq "excluded")) {definitions})"#);
    let right = execute(&format!("(language python {exclusion})"));
    assert!(
        right.diagnostics.iter().any(|gap| {
            gap.code() == CodeQueryDiagnosticCode::SemanticAnalysisPartial
                && gap.message()
                    == "lexical_variable_definition: python_lexical_variable_incomplete"
                && gap.withheld_rows_path() == Some("dirty.py")
        }),
        "{right:#?}"
    );
    let result = execute(&format!(
        "(language python (except {definitions} {exclusion}))"
    ));
    assert_eq!(result.results.len(), 1, "{result:#?}");
    let CodeQueryResultValue::PythonRuleFact { value } = &result.results[0].value else {
        panic!("expected lexical variable definition: {result:#?}");
    };
    assert_eq!(value.path, "clean.py");

    let hierarchy =
        execute(r#"(class-hierarchy (enclosing-decl (language python (class :name "Child"))))"#);
    assert!(
        hierarchy.diagnostics.iter().any(|gap| {
            gap.code() == CodeQueryDiagnosticCode::PythonHierarchyDerivationIncomplete
                && gap.message().contains("unresolved_base")
                && gap.withheld_rows_path().is_none()
        }),
        "{hierarchy:#?}"
    );
}

#[test]
#[hardwon("#15246: seed content gaps in an exclusion must withhold only the affected file")]
fn except_seed_content_gaps_preserve_selected_file_parity_for_java() {
    assert_except_seed_content_parity(Language::Java);
}

#[test]
#[hardwon(
    "#15246: recovered Kotlin syntax in an each exclusion must withhold only the affected file"
)]
fn except_seed_content_gaps_preserve_selected_file_parity_for_kotlin() {
    assert_except_seed_content_parity(Language::Kotlin);
}

fn assert_except_seed_content_parity(language: Language) {
    let (keep, clean, broken, recovered, left, right, message) = match language {
        Language::Java => (
            "Keep.java",
            "class Keep { int g; void test() { g = g; } }",
            "Assignments.java",
            "class Assignments { int[] f = { 1 }; }",
            "(assignment)",
            r#"(assignment :left (identifier :name "f") :right (collection_literal :elements [(call)]))"#,
            "elements role coverage is unknown; ordered role matching is incomplete",
        ),
        Language::Kotlin => (
            "keep.kt",
            "fun keep() = 1\n",
            "broken.kt",
            "fun f(c: Boolean): Boolean {\n    if c return true else return false\n}\n",
            r#"(where "keep.kt" (function))"#,
            r#"(where "broken.kt" (function (each (identifier (capture "item")))))"#,
            "each pattern is incomplete because its subtree contains recovered syntax",
        ),
        _ => unreachable!("no parity fixture for {language:?}"),
    };
    let project = InlineTestProject::with_language(language)
        .file(keep, clean)
        .file(broken, recovered)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let limits = CodeQueryExecutionLimits::default();
    let workspace_files = analyzer.analyzed_files();
    let selected_files = [project.file(keep)];
    let query = |plan| {
        CodeQuery::from_sexp(&format!("(language {} {plan})", language.config_label())).unwrap()
    };
    let difference = query(format!("(except {left} {right})"));
    let whole = execute_code_query_detailed(analyzer, &difference, limits, None);
    let selected = execute_code_query_detailed_eager_index_in_scope(
        analyzer,
        &flow,
        &difference,
        limits,
        None,
        CodeQueryExecutionScope::for_seed_files(&selected_files, &workspace_files),
    );
    let whole_slice: Vec<_> = whole
        .evidence
        .iter()
        .filter(|row| row.file == selected_files[0])
        .collect();
    assert_eq!(selected.evidence.len(), 1, "{keep}: {selected:#?}");
    assert_eq!(
        whole_slice.len(),
        selected.evidence.len(),
        "{keep}: {whole:#?}"
    );
    assert_eq!(
        serde_json::to_vec(&whole.result.results[whole_slice[0].result_index]).unwrap(),
        serde_json::to_vec(&selected.result.results[selected.evidence[0].result_index]).unwrap()
    );
    let exclusion = execute_code_query_detailed(analyzer, &query(right.to_owned()), limits, None);
    assert!(
        exclusion.result.diagnostics.iter().any(|gap| {
            gap.message().contains(message) && gap.withheld_rows_path() == Some(broken)
        }),
        "{exclusion:#?}"
    );
}

#[test]
#[hardwon("#15246: a Python comparison chain outside the selection erased a definite Except row")]
fn except_python_comparison_chains_preserve_selected_file_parity() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("keep.py", "def keep(a, b):\n    return a == b\n")
        .file("out.py", "def other(a, b, c):\n    return a < b < c\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let limits = CodeQueryExecutionLimits::default();
    let workspace_files = analyzer.analyzed_files();
    let selected_files = [project.file("keep.py")];
    for step in ["identical-operands", "python-missing-self"] {
        let right = format!(r#"({step} (where "out.py" (language python (comparison))))"#);
        let query = CodeQuery::from_sexp(&format!(
            r#"(except (where "keep.py" (language python (comparison))) {right})"#
        ))
        .unwrap();
        let whole = execute_code_query_detailed(analyzer, &query, limits, None);
        let selected = execute_code_query_detailed_eager_index_in_scope(
            analyzer,
            &flow,
            &query,
            limits,
            None,
            CodeQueryExecutionScope::for_seed_files(&selected_files, &workspace_files),
        );
        let whole_slice: Vec<_> = whole
            .evidence
            .iter()
            .filter(|row| row.file == selected_files[0])
            .map(|row| &whole.result.results[row.result_index])
            .collect();
        assert_eq!(selected.evidence.len(), 1, "{step}: {selected:#?}");
        assert_eq!(selected.evidence[0].file, selected_files[0]);
        assert_eq!(
            serde_json::to_vec(&whole_slice).unwrap(),
            serde_json::to_vec(&selected.result.results).unwrap(),
            "{step}"
        );
        // Except consumes the path when deciding which rows to keep. Inspect
        // the standalone operand before Except clears its published attribution.
        let exclusion = execute_code_query_detailed(
            analyzer,
            &CodeQuery::from_sexp(&right).unwrap(),
            limits,
            None,
        );
        assert!(
            exclusion.result.diagnostics.iter().any(|gap| {
                gap.code() == CodeQueryDiagnosticCode::UnsupportedStructuralFeature
                    && gap.message().contains("Python comparison chains")
                    && gap.withheld_rows_path() == Some("out.py")
            }),
            "{step}: {exclusion:#?}"
        );
    }
}

#[test]
#[hardwon("#15246: bindings-in must leave lexical environment gaps unattributed")]
fn bindings_in_does_not_attribute_its_environment_gap_to_one_file() {
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file(
            "Property.kt",
            "class Outer<T> { val <T> List<T>.last: T get() = this[0] }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &CodeQuery::from_sexp("(bindings-in :kind type_parameter (scopes))").unwrap(),
    );
    assert_eq!(result.results.len(), 1, "{result:#?}");
    let gap = result
        .diagnostics
        .iter()
        .find(|gap| gap.code() == CodeQueryDiagnosticCode::EnvironmentDerivationIncomplete)
        .unwrap_or_else(|| panic!("missing environment diagnostic: {result:#?}"));
    assert_eq!(gap.withheld_rows_path(), None, "{gap:?}");
}

#[test]
#[hardwon("#15246: unrelated bindings cannot change per-file binding-use exclusion coverage")]
fn except_binding_uses_preserves_complete_bindings_in_the_selected_file() {
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "selected.py",
            "def open_scope():\n    x = 1\n    locals()\n\ndef closed_scope():\n    z = 2\n",
        )
        .file("outside.py", "def other():\n    y = 3\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let limits = CodeQueryExecutionLimits::default();
    let workspace_files = analyzer.analyzed_files();
    let selected_files = [project.file("selected.py")];
    let query = CodeQuery::from_sexp(
        "(language python (except (bindings :kind local :name [x y z]) (binding-of (binding-uses (bindings :kind local :name [x z])))))",
    )
    .unwrap();

    let whole = execute_code_query_detailed(analyzer, &query, limits, None);
    let selected = execute_code_query_detailed_eager_index_in_scope(
        analyzer,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        limits,
        None,
        CodeQueryExecutionScope::for_seed_files(&selected_files, &workspace_files),
    );
    for result in [&selected, &whole] {
        let rows: Vec<_> = result
            .evidence
            .iter()
            .filter(|row| row.file == selected_files[0])
            .map(|row| match &result.result.results[row.result_index].value {
                CodeQueryResultValue::Binding { value } => {
                    (value.path.as_str(), value.name.as_str())
                }
                other => panic!("expected a binding, got {other:?}"),
            })
            .collect();
        assert_eq!(rows, [("selected.py", "z")], "{result:#?}");
    }
    assert_eq!(selected.evidence.len(), 1, "{selected:#?}");
    assert!(selected.gap_receipt.is_unknown(), "{selected:#?}");
    assert!(
        selected
            .result
            .diagnostics
            .iter()
            .filter(|d| d.impact() == CodeQueryDiagnosticImpact::Incomplete)
            .all(|d| d.withheld_rows_path().is_none()),
        "{selected:#?}"
    );
}

#[test]
#[hardwon("#15246: a left binding-use receipt cannot certify an independent exclusion gap")]
fn except_left_binding_use_receipts_cannot_cover_an_exclusion_gap() {
    assert_except_withholds_independent_binding_gap(|_, uses, gap| {
        format!("(except {uses} {gap})")
    });
}

#[test]
#[hardwon("#15246: a binding-use receipt cannot certify another union arm's exclusion gap")]
fn except_union_binding_use_receipts_cannot_cover_another_arm() {
    assert_except_withholds_independent_binding_gap(|bindings, uses, gap| {
        format!(
            r#"(except {bindings} (union (filter :where ((name eq "excluded")) {uses}) {gap}))"#
        )
    });
}

fn assert_except_withholds_independent_binding_gap(
    build_difference: impl FnOnce(&str, &str, &str) -> String,
) {
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "selected.py",
            "def closed_scope():\n    z = 2\n    return z\n\ndef unresolved():\n    return missing == missing\n",
        )
        .file("outside.py", "def other():\n    y = 3\n    return y\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let limits = CodeQueryExecutionLimits::default();
    let workspace_files = analyzer.analyzed_files();
    let selected_files = [project.file("selected.py")];
    let bindings = "(bindings :kind local :name [y z])";
    let uses = format!("(binding-of (binding-uses {bindings}))");
    let gap =
        r#"(binding-of (occurrences-in (identical-operands (where "selected.py" (comparison)))))"#;
    let query = |plan: &str| CodeQuery::from_sexp(&format!("(language python {plan})")).unwrap();
    let exclusion = execute_code_query_detailed(analyzer, &query(gap), limits, None);
    assert!(
        exclusion.result.diagnostics.iter().any(|gap| {
            gap.code() == CodeQueryDiagnosticCode::OccurrenceResolutionIncomplete
                && gap.withheld_rows_path() == Some("selected.py")
        }),
        "{exclusion:#?}"
    );

    let difference = query(&build_difference(bindings, &uses, gap));
    let whole = execute_code_query_detailed(analyzer, &difference, limits, None);
    let selected = execute_code_query_detailed_eager_index_in_scope(
        analyzer,
        &flow,
        &difference,
        limits,
        None,
        CodeQueryExecutionScope::for_seed_files(&selected_files, &workspace_files),
    );
    assert!(selected.evidence.is_empty(), "{selected:#?}");
    assert_eq!(whole.evidence.len(), 1, "{whole:#?}");
    assert_eq!(whole.evidence[0].file, project.file("outside.py"));
}

#[test]
#[hardwon(
    "#15246: recovered Python syntax outside the selection erased a definite identical-operands row"
)]
fn except_recovered_python_identical_operands_preserves_selected_file_parity() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("good.py", "def good(x):\n    return x == x\n")
        .file("outside.py", "def outside(x):\n    return x == x\n\n)\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let limits = CodeQueryExecutionLimits::default();
    let workspace_files = analyzer.analyzed_files();
    let selected_files = [project.file("good.py")];
    let right = r#"(where "outside.py" (identical-operands (language python (comparison))))"#;
    let query = CodeQuery::from_sexp(&format!(
        r#"(except (where "good.py" (identical-operands (language python (comparison)))) {right})"#
    ))
    .unwrap();
    let whole = execute_code_query_detailed(analyzer, &query, limits, None);
    let selected = execute_code_query_detailed_eager_index_in_scope(
        analyzer,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        limits,
        None,
        CodeQueryExecutionScope::for_seed_files(&selected_files, &workspace_files),
    );
    let exclusion = execute_code_query_detailed(
        analyzer,
        &CodeQuery::from_sexp(right).unwrap(),
        limits,
        None,
    );
    let correct_attribution = exclusion.result.diagnostics.iter().any(|gap| {
        gap.code() == CodeQueryDiagnosticCode::OccurrenceResolutionIncomplete
            && gap.incompleteness() == brokk_bifrost_rql::Incompleteness::Content
            && gap.withheld_rows_path() == Some("outside.py")
    });
    let whole_slice: Vec<_> = whole
        .evidence
        .iter()
        .filter(|row| row.file == selected_files[0])
        .map(|row| &whole.result.results[row.result_index])
        .collect();
    assert_eq!(selected.evidence.len(), 1, "{selected:#?}");
    assert_eq!(selected.evidence[0].file, selected_files[0]);
    assert!(
        correct_attribution && whole_slice.len() == 1,
        "standalone exclusion: {exclusion:#?}\nwhole workspace: {whole:#?}"
    );
    assert_eq!(
        serde_json::to_vec(&whole_slice).unwrap(),
        serde_json::to_vec(&selected.result.results).unwrap()
    );
}

#[test]
#[hardwon(
    "#15246: a nonlocal consumer of the local-value oracle cannot attribute its rows to the source file"
)]
fn local_value_oracle_does_not_attribute_nonlocal_environment_gap() {
    // The Kotlin fixture supplies a real binding-interval coverage gap.
    // The oracle reports that gap before attempting Python value derivation.
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file(
            "Property.kt",
            "class Outer<T> { val <T> List<T>.last: T get() = this[0] }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let file = project.file("Property.kt");
    let facts = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == Language::Kotlin)
        .unwrap()
        .structural_facts(&file)
        .unwrap();
    let mut diagnostics = Vec::new();
    let _oracle = python_variables::file_local_value_oracle(
        analyzer,
        &mut EnvironmentTraversalCache::default(),
        &file,
        &facts,
        false,
        &mut diagnostics,
    );
    let gap = diagnostics
        .iter()
        .find(|gap| gap.code == CodeQueryDiagnosticCode::EnvironmentDerivationIncomplete)
        .unwrap_or_else(|| panic!("missing environment diagnostic: {diagnostics:#?}"));
    assert_eq!(gap.withheld_rows_path, None, "{gap:?}");
}

#[test]
#[hardwon("#15379: a partial binding inventory cannot match a known binding rejected by name")]
#[hardwon("#6522: R10 pair #126 lost all rust/unused-variable findings")]
fn except_keeps_bindings_rejected_by_an_invariant_rhs_predicate() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "use external::*; struct P { y: i32 } fn unknown(p: P) { match p { P { y } => {} } }
             fn good(param: i32, Upper: i32) {
                 let local: i32;
                 for iter in 0..1 {}
             }
             fn opaque() { let withheld: i32; unknown_macro!(); }
             fn pattern_demo(subject: Option<i32>) {
                 if let Some(ref pattern) = subject {}
             }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        r#"(except
              (except
                (filter :where ((name in ["param" "Upper" "local" "iter" "withheld" "pattern"]))
                  (language rust (bindings)))
                (filter :where ((name regex "^[A-Z]") (whole_match_arm_identifier eq true))
                  (language rust (bindings))))
              (binding-of (binding-uses (language rust (bindings)))))"#,
    )
    .unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let analyzer = workspace.analyzer();
    let workspace_files = analyzer.analyzed_files();
    let selected_files = [project.file("src/lib.rs")];
    let whole = execute_workspace(&workspace, &flow, &query);
    let narrowed = execute_code_query_detailed_eager_index_in_scope(
        analyzer,
        &flow,
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(&selected_files, &workspace_files),
    );
    for result in [&whole, &narrowed.result] {
        let mut names: Vec<_> = result
            .results
            .iter()
            .map(|row| match &row.value {
                CodeQueryResultValue::Binding { value } => value.name.as_str(),
                other => panic!("expected a binding, got {other:?}"),
            })
            .collect();
        names.sort_unstable();
        assert_eq!(names, ["iter", "local", "param", "pattern"], "{result:#?}");
        assert!(!result.truncated);
        assert!(matches!(
            result.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ));
        assert!(
            result.diagnostics.iter().any(|gap| {
                gap.branch() == [0, 1]
                    && gap.code() == CodeQueryDiagnosticCode::EnvironmentDerivationIncomplete
                    && gap.impact() == CodeQueryDiagnosticImpact::Incomplete
            }),
            "{result:#?}"
        );
    }
}

#[test]
#[hardwon("#15379: negative seed membership requires an anchored Binding and a pure RHS chain")]
fn except_binding_seed_membership_keeps_uncertain_shapes_withheld() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", concat!(
            "use external::*; struct P { y: i32 } fn unknown(p: P) { match p { P { y } => {} } } ",
            "fn clean(Upper: i32) { let kept: i32; let mut written: i32; written = 1; } ",
            "fn opaque() { let at_risk: i32; unknown_macro!(); }",
        ))
        .file("src/ambiguous.rs", "enum E { A(i32), B(i32) } fn ambiguous(v: E) { match v { E::A(x) | E::B(y) => {} } }")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let unanchored = super::super::super::lexical_environment::environment_for_file(
        workspace.analyzer(),
        &project.file("src/ambiguous.rs"),
    );
    assert!(
        unanchored
            .bindings
            .iter()
            .any(|row| row.name == "x" && row.logical_anchor.is_none())
    );
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    for (query, expected) in [
        (
            r#"(except (bindings :name "x") (bindings :name "absent"))"#,
            &[][..],
        ),
        (
            r#"(except (bindings :name "Upper") (filter :where ((name regex "^[A-Z]") (whole_match_arm_identifier eq true)) (bindings)))"#,
            &[],
        ),
        (
            r#"(except (project :columns ((name visible)) (bindings :name "kept")) (project :columns ((name visible)) (bindings :name "absent")))"#,
            &[],
        ),
        (
            r#"(except (file-of (bindings :name "kept")) (file-of (bindings :name "absent")))"#,
            &[],
        ),
        (
            r#"(except (bindings :name "kept") (bindings :name "kept"))"#,
            &[],
        ),
        (
            r#"(except (bindings :name [kept written at_risk]) (bindings :name "absent") (binding-of (binding-uses (bindings))))"#,
            &["kept"],
        ),
    ] {
        let query = CodeQuery::from_sexp(query).unwrap();
        let result = execute_workspace(&workspace, &flow, &query);
        let names: Vec<_> = result
            .results
            .iter()
            .map(|row| match &row.value {
                CodeQueryResultValue::Binding { value } => value.name.as_str(),
                other => panic!("unexpected result {other:?}"),
            })
            .collect();
        assert_eq!(names, expected, "{query:?}: {result:#?}");
        assert!(
            result.diagnostics.iter().any(|gap| {
                gap.branch() == [1]
                    && gap.code() == CodeQueryDiagnosticCode::EnvironmentDerivationIncomplete
            }),
            "{query:?}: {result:#?}"
        );
    }
}

#[test]
#[hardwon("#15379: a deterministic anchor work refusal cannot certify a binding seed")]
fn except_still_withholds_bindings_for_bounded_environment_work() {
    let alternatives = ["A(x)"; 129].join(" | ");
    let source = format!(
        "enum E {{ A(i32) }} fn f(v: E) {{ let kept: i32; match v {{ {alternatives} => () }} }}"
    );
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", &source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let seed = CodeQuery::from_sexp(r#"(bindings :name "kept")"#).unwrap();
    assert_eq!(execute_workspace(&workspace, &flow, &seed).results.len(), 1);
    let query =
        CodeQuery::from_sexp(r#"(except (bindings :name "kept") (bindings :name "absent"))"#)
            .unwrap();
    let result = execute_workspace(&workspace, &flow, &query);
    assert!(result.results.is_empty(), "{result:#?}");
    assert!(
        result.diagnostics.iter().any(|gap| {
            gap.branch() == [1]
                && gap.code() == CodeQueryDiagnosticCode::EnvironmentBoundedWorkLimit
        }),
        "{result:#?}"
    );
}

#[test]
#[hardwon("#15379: an unknown physical field cannot prove binding-key absence")]
fn binding_seed_invariant_predicate_decisions() {
    use super::super::pipeline::{
        BindingPredicateDecision::*, binding_filter_invariant_decision,
        binding_seed_invariant_decision,
    };
    use crate::query::{
        BindingFilter, QueryRowLiteral, QueryRowPredicate, QueryRowPredicateOp,
        QueryRowPredicateOperand,
    };
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "fn f() { let kept: i32; }")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let file = project.file("src/lib.rs");
    let env = super::super::super::lexical_environment::environment_for_file(analyzer, &file);
    let index = env
        .bindings
        .iter()
        .position(|row| row.name == "kept")
        .unwrap();
    let binding = super::super::BindingValue {
        result: std::sync::Arc::new(env),
        index,
        file,
        shadowed: false,
        reached_from: None,
    };
    let predicate = |field: &str, op, operand| QueryRowPredicate {
        field: field.to_owned(),
        op,
        operand,
    };
    let literal =
        |s: &str| QueryRowPredicateOperand::Literal(QueryRowLiteral::String(s.to_owned()));
    let yes = predicate("name", QueryRowPredicateOp::Eq, literal("kept"));
    let no = predicate("name", QueryRowPredicateOp::Regex, literal("^[A-Z]"));
    let negated = predicate("name", QueryRowPredicateOp::Ne, literal("kept"));
    let kind = predicate(
        "kind",
        QueryRowPredicateOp::Eq,
        QueryRowPredicateOperand::Literal(QueryRowLiteral::ConstrainedEnum("local".to_owned())),
    );
    let physical = predicate(
        "whole_match_arm_identifier",
        QueryRowPredicateOp::IsNotNull,
        QueryRowPredicateOperand::None,
    );
    let comparison = predicate(
        "name",
        QueryRowPredicateOp::Eq,
        QueryRowPredicateOperand::Field("name".to_owned()),
    );
    let disjunction = predicate(
        "name",
        QueryRowPredicateOp::In,
        QueryRowPredicateOperand::Set(vec![
            QueryRowLiteral::String("absent".to_owned()),
            QueryRowLiteral::String("kept".to_owned()),
        ]),
    );
    for (predicates, expected) in [
        (vec![yes.clone(), kind], DefinitelyTrue),
        (vec![yes, physical.clone()], Unknown),
        (vec![physical.clone(), no], DefinitelyFalse),
        (vec![negated, physical], DefinitelyFalse),
        (vec![comparison], Unknown),
        (vec![disjunction], DefinitelyTrue),
    ] {
        assert_eq!(
            binding_filter_invariant_decision(analyzer, &binding, &predicates),
            expected
        );
    }
    let mut filter = BindingFilter::default();
    assert_eq!(
        binding_seed_invariant_decision(&binding, &filter),
        DefinitelyTrue
    );
    filter.hoisting.push(binding.row().hoisting);
    assert_eq!(binding_seed_invariant_decision(&binding, &filter), Unknown);
    filter.names.push("absent".to_owned());
    assert_eq!(
        binding_seed_invariant_decision(&binding, &filter),
        DefinitelyFalse
    );
    filter.names.clear();
    filter
        .kinds
        .push(brokk_bifrost_core::analyzer::structural::resolution::BindingKind::Parameter);
    assert_eq!(
        binding_seed_invariant_decision(&binding, &filter),
        DefinitelyFalse
    );
}

#[test]
#[hardwon("#15379: a refused sibling file cannot disable a binding proof in an admitted file")]
fn binding_seed_proof_has_whole_and_sliced_parity_with_file_refusal() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "use external::*; struct P { y: i32 } fn unknown(p: P) { match p { P { y } => {} } }
             fn keep(param: i32) {}",
        )
        .file(
            "src/refused.rs",
            format!("fn skip() {{ let {} = 0; }}\n", "x".repeat(20_000)),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let files = analyzer.analyzed_files();
    let selected = [project.file("src/lib.rs")];
    let limits = CodeQueryExecutionLimits::default();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let query =
        CodeQuery::from_sexp(r#"(except (bindings :name "param") (bindings :name "absent"))"#)
            .unwrap();

    let local_query = CodeQuery::from_sexp("(language rust (function))").unwrap();
    let local = plan_refused_source_gaps(analyzer, &local_query.plan, |_| true, None);
    assert!(local.gap_receipt.file_paths().is_some_and(|paths| {
        paths
            .paths()
            .iter()
            .any(|path| path.as_str() == "src/refused.rs")
    }));
    let refusals = plan_refused_source_gaps(analyzer, &query.plan, |_| true, None);
    assert!(!refusals.withholds_all_difference_rows);
    assert_eq!(refusals.paths, ["src/refused.rs"]);
    assert_eq!(
        refusals.gap_receipt,
        GapReceipt::Gap(brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown)
    );
    assert!(
        refusals
            .withheld_difference_paths
            .contains("src/refused.rs")
    );
    let sliced = execute_code_query_unit(
        analyzer,
        &flow,
        Some(&workspace),
        &query,
        limits,
        None,
        CodeQueryExecutionScope::for_seed_files(&selected, &files).with_scoped_refused_sources(&[]),
    );
    let whole = execute_code_query_detailed(analyzer, &query, limits, None);
    assert!(!whole.result.truncated && !sliced.truncated);
    assert!(
        sliced.diagnostics.iter().any(|gap| {
            gap.branch == [1]
                && gap.code == CodeQueryDiagnosticCode::EnvironmentDerivationIncomplete
        }),
        "{sliced:#?}"
    );
    assert!(
        whole.result.diagnostics.iter().any(|gap| {
            gap.branch() == [1]
                && gap.code() == CodeQueryDiagnosticCode::EnvironmentDerivationIncomplete
        }),
        "{whole:#?}"
    );
    assert!(
        whole
            .result
            .diagnostics
            .iter()
            .any(|gap| { gap.code() == CodeQueryDiagnosticCode::SourceAdmissionRefused }),
        "{whole:#?}"
    );
    let sliced_names: Vec<_> = sliced
        .rows
        .iter()
        .map(|row| match &row.item.terminal {
            Some(UnitRowItemTerminal::Binding { name, .. }) => name.as_ref(),
            other => panic!("expected a binding, got {other:?}"),
        })
        .collect();
    let whole_names: Vec<_> = whole
        .result
        .results
        .iter()
        .map(|row| match &row.value {
            CodeQueryResultValue::Binding { value } => value.name.as_str(),
            other => panic!("expected a binding, got {other:?}"),
        })
        .collect();
    assert_eq!(sliced_names, ["param"], "{sliced:#?}");
    assert_eq!(whole_names, sliced_names, "{whole:#?}");

    let mut global = CodeQuery::from_sexp(
        r#"(except (bindings :name "param")
              (binding-of (binding-uses
                (where "src/refused.rs" (language rust (bindings))))))"#,
    )
    .unwrap();
    let refusals = plan_refused_source_gaps(analyzer, &global.plan, |_| true, None);
    assert_eq!(refusals.paths, ["src/refused.rs"]);
    assert!(refusals.withholds_all_difference_rows);
    assert_eq!(
        refusals.gap_receipt,
        GapReceipt::Gap(brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown)
    );
    let without_refusal = execute_code_query_unit(
        analyzer,
        &flow,
        Some(&workspace),
        &global,
        limits,
        None,
        CodeQueryExecutionScope::for_seed_files(&selected, &files).with_scoped_refused_sources(&[]),
    );
    assert_eq!(without_refusal.rows.len(), 1, "{without_refusal:#?}");
    global.execution_mode = CodeQueryExecutionMode::Profile;
    let CodeQueryResponse::Profile(profile) =
        execute_workspace_request_with_limits(&workspace, &flow, &global, limits)
    else {
        panic!("expected a profile");
    };
    assert!(profile.result.results.is_empty(), "{profile:#?}");
    assert!(
        profile.operators.iter().any(|operator| {
            operator.operator
                == crate::structural::execution::CodeQueryPhysicalOperator::SequentialExcept
                && operator.output_rows == 0
                && operator.rows_discarded == Some(1)
        }),
        "{:#?}",
        profile.operators
    );
    assert!(
        profile.result.diagnostics.iter().any(|gap| {
            gap.code() == CodeQueryDiagnosticCode::SourceAdmissionRefused
                && gap.withheld_rows_path().is_none()
        }),
        "{:#?}",
        profile.result
    );
}

#[test]
#[hardwon("#15324: an incomplete difference must not promote a later projection of the same call")]
fn incomplete_except_cannot_change_the_union_projection_seen_by_filter() {
    for (comparison, exclusion, expected_rows, incomplete) in [
        (
            "a < b < c",
            "(identical-operands (language python (comparison)))",
            0,
            true,
        ),
        (
            "a == b",
            "(identical-operands (language python (comparison)))",
            0,
            false,
        ),
        ("a == b", "(language python (call))", 1, false),
    ] {
        let project = InlineTestProject::with_language(Language::Python)
            .file(
                "case.py",
                format!("print(\"a\")\n\ndef other(a, b, c):\n    return {comparison}\n"),
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let query = CodeQuery::from_sexp(&format!(
            "(filter :where ((x is-null))
               (union
                 (project :columns ((name x))
                   (except (language python (call)) {exclusion}))
                 (project :columns ((string_value x))
                   (language python (call)))))"
        ))
        .expect("call projections share the same optional string schema");
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        assert!(!result.truncated, "{result:#?}");
        if incomplete {
            assert_eq!(
                result.completion(),
                CodeQueryCompletion::Incomplete {
                    codes: vec![CodeQueryDiagnosticCode::UnsupportedStructuralFeature],
                },
                "{result:#?}"
            );
            assert!(
                result.diagnostics.iter().any(|diagnostic| {
                    diagnostic.code() == CodeQueryDiagnosticCode::UnsupportedStructuralFeature
                        && diagnostic.branch() == [0, 1]
                        && diagnostic.withheld_rows_path() == Some("case.py")
                }),
                "{result:#?}"
            );
        } else {
            assert_eq!(
                result.completion(),
                CodeQueryCompletion::Complete,
                "{result:#?}"
            );
        }
        assert_eq!(result.results.len(), expected_rows, "{result:#?}");
    }
}

#[test]
#[hardwon("#15324: globally withheld Python keys cannot suppress a disjoint Rust union arm")]
fn incomplete_python_except_keeps_disjoint_rust_calls() {
    let project = InlineTestProject::new()
        .file(
            "case.py",
            "print(\"a\")\n\ndef other(a, b, c):\n    return a < b < c\n",
        )
        .file("clean.rs", "fn run() { clean(); }\nfn clean() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        "(union
           (project :columns ((name x))
             (except (language python (call))
                     (identical-operands (language python (comparison)))))
           (project :columns ((name x)) (language rust (call))))",
    )
    .unwrap();
    let result = execute_code_query_detailed(
        workspace.analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert!(matches!(
        result.result.completion(),
        CodeQueryCompletion::Incomplete { .. }
    ));
    assert_eq!(result.result.results.len(), 1, "{result:#?}");
    assert_eq!(
        result.evidence[0].file.rel_path(),
        std::path::Path::new("clean.rs")
    );
}

#[test]
#[hardwon("#15324: nested union blocking follows authored precedence through project and filter")]
fn nested_incomplete_except_cannot_promote_later_rows_or_hide_earlier_rows() {
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "case.py",
            "print(\"a\")\n\ndef other(a, b, c):\n    return a < b < c\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let uncertain = "(project :columns ((name x))
                         (except (language python (call))
                                 (identical-operands (language python (comparison)))))";
    let literal = "(project :columns ((string_value x)) (language python (call)))";
    let empty =
        r#"(project :columns ((name x)) (language python (call :callee (name "missing"))))"#;
    for (first, second, expected_rows) in [(uncertain, literal, 0), (literal, uncertain, 1)] {
        let query = CodeQuery::from_sexp(&format!(
            "(filter :where ((final is-null))
               (project :columns ((x final))
                 (union (union {first} {empty}) {second})))"
        ))
        .expect("nested projecting union");
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        assert!(matches!(
            result.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ));
        assert_eq!(result.results.len(), expected_rows, "{result:#?}");
    }
}

#[test]
#[hardwon(
    "#15324: set composition must account for withheld candidates before union chooses a row"
)]
fn intersect_and_outer_except_respect_withheld_representatives() {
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "case.py",
            "print(\"a\")\n\ndef other(a, b, c):\n    return a < b < c\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let calls = "(language python (call))";
    let withheld = format!("(except {calls} (identical-operands (language python (comparison))))");
    for (first, expected_rows) in [
        (format!("(intersect {withheld} {calls})"), 0),
        (format!("(intersect {calls} {withheld})"), 0),
        (format!("(except {withheld} {calls})"), 1),
    ] {
        let query = CodeQuery::from_sexp(&format!(
            "(filter :where ((x is-null))
               (union (project :columns ((name x)) {first})
                      (project :columns ((string_value x)) {calls})))"
        ))
        .unwrap();
        let result = execute_workspace(&workspace, &flow, &query);
        assert!(matches!(
            result.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ));
        assert_eq!(result.results.len(), expected_rows, "{first}: {result:#?}");
    }
}

#[test]
#[hardwon("#15324: only a union that can choose a different representative blocks later arms")]
fn incomplete_except_keeps_later_rows_in_monotonic_unions() {
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "case.py",
            "print(\"a\")\n\ndef other(a, b, c):\n    return a < b < c\n",
        )
        .file("early.py", "print(\"early\")\n")
        .file("late.py", "print(\"late\")\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let calls = r#"(where "case.py" (language python (call)))"#;
    let uncertain = "(identical-operands (language python (comparison)))";
    let early = r#"(file-of (where "early.py" (language python (call))))"#;
    let later = format!(
        r#"(union (file-of (where "late.py" (language python (call)))) (file-of {calls}))"#
    );
    for middle in [
        format!("(file-of (except {calls} {uncertain}))"),
        format!("(except (file-of (union {calls} {uncertain})) (file-of {uncertain}))"),
    ] {
        for (query, varies) in [
            (format!("(union {early} {middle} {later})"), false),
            (
                format!(
                    "(union (project :columns (path) {early})
                            (project :columns (path) {middle})
                            (project :columns (path) {later}))"
                ),
                true,
            ),
            (
                format!(
                    "(union (project :columns (path) (union {early} {middle}))
                            (project :columns (path) {later}))"
                ),
                true,
            ),
        ] {
            let query = CodeQuery::from_sexp(&query).unwrap();
            let result = execute_code_query_detailed(
                workspace.analyzer(),
                &query,
                CodeQueryExecutionLimits::default(),
                None,
            );
            let completion = result.result.completion();
            assert!(matches!(completion, CodeQueryCompletion::Incomplete { .. }));
            assert_eq!(
                difference_scope_requires_whole(&query.plan, &completion),
                varies
            );
            let expected = if varies {
                vec![project.file("early.py")]
            } else {
                vec![
                    project.file("case.py"),
                    project.file("early.py"),
                    project.file("late.py"),
                ]
            };
            let mut actual = result
                .evidence
                .iter()
                .map(|row| row.file.clone())
                .collect::<Vec<_>>();
            actual.sort();
            assert_eq!(actual, expected, "{query:#?}: {result:#?}");
        }
    }
}

#[test]
#[hardwon("#15324+#17217: file-scoped withholding retains clean rows and gap attribution")]
fn incomplete_except_blocks_only_the_file_with_recovered_syntax() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("case.py", "def broken(x):\n    return x == @\n")
        .file("clean.py", "print(\"clean\")\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let recovered = "(language python (syntax_error))";
    let clean = r#"(where "clean.py" (language python (call)))"#;
    let uncertain = r#"(where "case.py" (language python (comparison)))"#;
    let both = format!("(union {recovered} {clean})");
    let execute = |source: &str| {
        let query = CodeQuery::from_sexp(source).unwrap();
        execute_code_query_detailed(
            workspace.analyzer(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        )
    };

    // SyntaxError rows explicitly select recovery facts and have complete
    // coverage. A comparison selection still has a file-local gap.
    let candidates = execute(&both);
    assert_eq!(
        candidates.result.completion(),
        CodeQueryCompletion::Complete
    );
    assert!(candidates.result.results.len() > 1, "{candidates:#?}");
    let right = execute(uncertain);
    assert!(
        right.result.diagnostics.iter().any(|d| {
            d.code() == CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete
                && d.withheld_rows_path() == Some("case.py")
        }),
        "{right:#?}"
    );
    let scoped = execute(&format!("(except {both} {uncertain})"));
    assert_eq!(scoped.result.results.len(), 1, "{scoped:#?}");
    assert_eq!(scoped.evidence[0].file, project.file("clean.py"));
    assert!(
        scoped
            .gap_receipt
            .file_paths()
            .is_some_and(|paths| { paths.paths().iter().any(|path| path.as_str() == "case.py") }),
        "{scoped:#?}"
    );
    assert!(
        scoped.result.diagnostics.iter().any(|d| {
            d.code() == CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete
                && d.withheld_rows_path() == Some("case.py")
        }),
        "{scoped:#?}"
    );

    // An incomplete left operand leaves unmapped withholding, which an
    // enclosing union may apply to rows in any file.
    let unmapped = execute(&format!("(except (union {both} {uncertain}) {uncertain})"));
    assert!(unmapped.gap_receipt.is_unknown(), "{unmapped:#?}");

    let result = execute(&format!(
        "(union
           (project :columns ((name x)) (except {recovered} {uncertain}))
           (project :columns ((string_value x)) {both}))"
    ));
    assert!(matches!(
        result.result.completion(),
        CodeQueryCompletion::Incomplete { .. }
    ));
    assert!(
        result.result.diagnostics.iter().any(|d| {
            d.code() == CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete
                && d.branch() == [0, 1]
                && d.withheld_rows_path() == Some("case.py")
        }),
        "{result:#?}"
    );
    assert_eq!(result.result.results.len(), 1, "{result:#?}");
    assert_eq!(result.evidence[0].file, project.file("clean.py"));
}

#[test]
#[hardwon("#15324: a binding with open use coverage cannot be promoted by a later union arm")]
fn incomplete_except_cannot_promote_a_binding_with_unproved_uses() {
    let project = InlineTestProject::with_language(Language::Go)
        .file("case.go", "package p; func f(x int) {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        r#"(union
             (project :columns ((name k) (whole_let_initializer selected))
               (except (language go (bindings :name "x"))
                       (binding-of (binding-uses (language go (bindings :name "x"))))))
             (project :columns ((name k) (shadowed selected))
               (language go (bindings :name "x"))))"#,
    )
    .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(!result.truncated, "{result:#?}");
    assert!(
        result.diagnostics.iter().any(|diagnostic| {
            diagnostic.code() == CodeQueryDiagnosticCode::OccurrenceRoleUnsupported
                && diagnostic.branch() == [0, 1]
        }),
        "{result:#?}"
    );
    assert!(result.results.is_empty(), "{result:#?}");
}

#[test]
#[hardwon("#15324: parallel and sequential union preserve authored representative order")]
fn parallel_seed_union_profiles_the_selected_operator_and_keeps_arm_order() {
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "case.py",
            "print(\"a\")\n\ndef other(a, b, c):\n    return a < b < c\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    for (source, expected_operator) in [
        (
            r#"(union (language python (call :capture "first"))
                      (language python (call :capture "second")))"#,
            PhysicalQueryOperator::ParallelUnion,
        ),
        (
            "(union
               (except (language python (call))
                       (identical-operands (language python (comparison))))
               (language python (call)))",
            PhysicalQueryOperator::SequentialUnion,
        ),
    ] {
        let mut query = CodeQuery::from_sexp(source).unwrap();
        query.execution_mode = CodeQueryExecutionMode::Profile;
        let parallel_requested = execute_code_query_with_union_strategy(
            workspace.analyzer(),
            &query,
            CodeQueryExecutionLimits::default(),
            UnionExecutionStrategy::Parallel,
            true,
        );
        let serial = execute_code_query_with_union_strategy(
            workspace.analyzer(),
            &query,
            CodeQueryExecutionLimits::default(),
            UnionExecutionStrategy::Sequential,
            true,
        );
        assert!(
            parallel_requested
                .profile
                .as_ref()
                .expect("execution profile")
                .downcast_ref::<crate::structural::execution::profile::QueryExecutionProfile>()
                .expect("engine execution profile")
                .operators
                .iter()
                .any(|operator| operator.operator == expected_operator),
            "{source}"
        );
        assert_eq!(
            serde_json::to_value(&parallel_requested.result).unwrap(),
            serde_json::to_value(&serial.result).unwrap(),
            "{source}"
        );
    }
}

#[test]
#[hardwon(
    "#15324: declaration union must not promote coarse function kind when exact method arm is withheld"
)]
fn union_over_incomplete_except_blocks_declaration_structural_kind_promotion() {
    let selector = concat!(
        r#"(filter :where ((kind eq (enum function))) "#,
        "(union ",
        r#"(except (enclosing-decl (language python (method :name "m"))) "#,
        "(enclosing-decl (identical-operands (language python (comparison))))) ",
        "(enclosing-decl (language python (call)))))",
    );
    let query = CodeQuery::from_sexp(selector).unwrap();
    let complete_project = InlineTestProject::with_language(Language::Python)
        .file(
            "case.py",
            "class C:\n    def m(self):\n        print(\"a\")\n\ndef other(a, b):\n    return a == b\n",
        )
        .build();
    let complete_ws = complete_project.workspace_analyzer(AnalyzerConfig::default());
    let complete = execute_workspace(
        &complete_ws,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(
        complete.completion(),
        CodeQueryCompletion::Complete,
        "{complete:#?}"
    );
    assert!(
        complete.results.is_empty(),
        "complete method representative must reject kind == function: {complete:#?}"
    );

    let incomplete_project = InlineTestProject::with_language(Language::Python)
        .file(
            "case.py",
            "class C:\n    def m(self):\n        print(\"a\")\n\ndef other(a, b, c):\n    return a < b < c\n",
        )
        .build();
    let incomplete_ws = incomplete_project.workspace_analyzer(AnalyzerConfig::default());
    let incomplete = execute_workspace(
        &incomplete_ws,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(
        incomplete.results.is_empty(),
        "withheld method representative must not promote coarse function kind: {incomplete:#?}"
    );
    assert!(
        incomplete
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.branch() == [0, 1]),
        "{incomplete:#?}"
    );
}

#[test]
#[hardwon(
    "#15324: python-import-site enrichment union must not promote a bare import when the enriched arm is withheld"
)]
fn union_over_incomplete_except_blocks_python_import_enrichment_promotion() {
    let selector = concat!(
        "(filter :where ((python_import_complete is-null)) ",
        "(union ",
        "(except (python-import-site (language python (import))) ",
        "(identical-operands (language python (comparison)))) ",
        "(language python (import))))",
    );
    let query = CodeQuery::from_sexp(selector).unwrap();
    let complete_project = InlineTestProject::with_language(Language::Python)
        .file("dep.py", "X = 1\n")
        .file(
            "case.py",
            "import dep\n\ndef other(a, b):\n    return a == b\n",
        )
        .build();
    let complete_ws = complete_project.workspace_analyzer(AnalyzerConfig::default());
    let complete = execute_workspace(
        &complete_ws,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(
        complete.completion(),
        CodeQueryCompletion::Complete,
        "{complete:#?}"
    );
    assert!(
        complete.results.is_empty(),
        "complete enriched import representative must reject python_import_complete is-null: {complete:#?}"
    );

    let incomplete_project = InlineTestProject::with_language(Language::Python)
        .file("dep.py", "X = 1\n")
        .file(
            "case.py",
            "import dep\n\ndef other(a, b, c):\n    return a < b < c\n",
        )
        .build();
    let incomplete_ws = incomplete_project.workspace_analyzer(AnalyzerConfig::default());
    let incomplete = execute_workspace(
        &incomplete_ws,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(
        incomplete.results.is_empty(),
        "withheld enriched import representative must not promote bare import row: {incomplete:#?}"
    );
    assert!(
        incomplete
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.branch() == [0, 1]),
        "{incomplete:#?}"
    );
}

fn relation_capability_branches(result: &CodeQueryResult) -> Vec<(&str, Vec<usize>)> {
    let mut gaps = result
        .diagnostics
        .iter()
        .filter(|item| {
            item.code() == CodeQueryDiagnosticCode::UnsupportedStructuralFeature
                && item.message().contains("unsupported_relation")
        })
        .map(|gap| {
            assert!(gap.withheld_rows_path().is_none(), "{gap:#?}");
            (gap.language(), gap.branch().to_vec())
        })
        .collect::<Vec<_>>();
    gaps.sort_unstable();
    gaps
}

#[test]
#[hardwon("#15315: an empty relation input must still report its subtrahend capability")]
fn except_observes_relation_capability_before_a_zero_input_step() {
    let project = InlineTestProject::new()
        .file("C.java", "class C {}")
        .file("Empty.cs", "class Empty {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    for (language, expected_rows, branches) in [
        ("java", 0, vec![("java", vec![1])]),
        ("csharp", 1, Vec::new()),
    ] {
        let query = CodeQuery::from_sexp(&format!(
            r#"(except (file-of (language java (class :name "C")))
                       (file-of (branch-relations :relation [empty-arm]
                                  (language {language} (if)))))"#
        ))
        .unwrap();
        let result = execute_workspace(&workspace, &flow, &query);
        assert!(!result.truncated, "{result:#?}");
        assert_eq!(result.results.len(), expected_rows, "{result:#?}");
        assert_eq!(
            relation_capability_branches(&result),
            branches,
            "{result:#?}"
        );
        if language == "csharp" {
            assert_eq!(
                result.completion(),
                CodeQueryCompletion::Complete,
                "{result:#?}"
            );
        }
    }
}

#[test]
#[hardwon("#15315: a skipped subtrahend's capability gap belongs only to its authored branch")]
fn skipped_except_capability_is_reported_without_poisoning_its_union_sibling() {
    let project = InlineTestProject::with_language(Language::Java)
        .file("C.java", "class C {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let mut query = CodeQuery::from_sexp(
        r#"(union
             (except (file-of (language java (class :name "Missing")))
                     (file-of (branch-relations :relation [empty-arm] (language java (if)))))
             (file-of (language java (class :name "C"))))"#,
    )
    .unwrap();
    query.execution_mode = CodeQueryExecutionMode::Profile;
    let CodeQueryResponse::Profile(profile) = execute_workspace_request_with_limits(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
        CodeQueryExecutionLimits::default(),
    ) else {
        panic!("expected an execution profile");
    };
    assert_eq!(profile.result.results.len(), 1, "{profile:#?}");
    assert!(!profile.result.truncated, "{profile:#?}");
    assert!(
        profile.operators.iter().all(|operator| {
            operator.branch != [0, 1]
                || operator.rows_visited == 0
                    && operator.disposition
                        == crate::structural::execution::CodeQueryOperatorDisposition::Skipped
        }),
        "the empty minuend should skip the authored subtrahend: {:#?}",
        profile.operators
    );
    assert_eq!(
        relation_capability_branches(&profile.result),
        [("java", vec![0, 1])],
        "{profile:#?}"
    );
}

#[test]
#[hardwon("#15315: repeat capability gaps within an operand, but never dedup across siblings")]
fn nested_capability_gaps_keep_distinct_branch_paths_and_language_scopes() {
    let project = InlineTestProject::new()
        .file("C.java", "class C {}")
        .file("Empty.cs", "class Empty {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        r#"(except (file-of (language java (class :name "C")))
             (union
               (file-of (branch-relations :relation [empty-arm] (language java (if))))
               (file-of (branch-relations :relation [empty-arm] (language csharp (if))))
               (file-of (branch-relations :relation [empty-arm] (language java (if))))))"#,
    )
    .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(!result.truncated, "{result:#?}");
    assert_eq!(
        relation_capability_branches(&result),
        [("java", vec![1, 0]), ("java", vec![1, 2])],
        "{result:#?}"
    );
    assert!(result.results.is_empty(), "{result:#?}");
}

#[test]
#[hardwon("#15315: retrying a scan-starved set arm must retain its capability obligation")]
fn successful_set_retry_keeps_the_capability_of_its_final_attempt() {
    let project = InlineTestProject::with_language(Language::Java)
        .file("A.java", "class A {}")
        .file("B.java", "class B {}")
        .file("C.java", "class C {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let mut query = CodeQuery::from_sexp(
        "(except
           (file-of (branch-relations :relation [empty-arm] (language java (if))))
           (file-of (language python (call))))",
    )
    .unwrap();
    query.execution_mode = CodeQueryExecutionMode::Profile;
    let CodeQueryResponse::Profile(profile) = execute_workspace_request_with_limits(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
        CodeQueryExecutionLimits {
            max_scanned_files: 3,
            ..CodeQueryExecutionLimits::default()
        },
    ) else {
        panic!("expected a profile");
    };
    let attempts = profile
        .operators
        .iter()
        .filter(|operator| {
            operator.branch == [0]
                && operator.operator
                    == crate::structural::execution::CodeQueryPhysicalOperator::SeedScan
        })
        .map(|operator| operator.result_truncated)
        .collect::<Vec<_>>();
    assert_eq!(attempts, [true, false], "{:#?}", profile.operators);
    assert!(!profile.result.truncated, "{profile:#?}");
    assert_eq!(
        relation_capability_branches(&profile.result),
        [("java", vec![0])],
        "{profile:#?}"
    );
}

#[test]
#[hardwon("#15315: narrowed policy leaves retain whole-inventory capability at their own path")]
fn narrowed_leaf_rebases_capability_onto_the_consuming_subtrahend() {
    let project = InlineTestProject::new()
        .file("C.java", "class C {}")
        .file("Empty.cs", "class Empty {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = workspace.analyzer().analyzed_files();
    let query = CodeQuery::from_sexp(
        r#"(except (file-of (language java (class :name "C")))
                   (file-of (branch-relations :relation [empty-arm] (language java (if)))))"#,
    )
    .unwrap();
    for seed in files.iter() {
        let unit = execute_code_query_unit(
            workspace.analyzer(),
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            Some(&workspace),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::for_seed_files_with_branch_path(
                std::slice::from_ref(seed),
                &files,
                &[3, 1],
            ),
        );
        assert!(!unit.truncated, "{unit:#?}");
        assert!(unit.rows.is_empty(), "{unit:#?}");
        let gaps = unit
            .diagnostics
            .iter()
            .filter(|gap| gap.message.contains("unsupported_relation"))
            .collect::<Vec<_>>();
        assert_eq!(gaps.len(), 1, "{unit:#?}");
        assert_eq!(gaps[0].branch, [3, 1, 1], "{unit:#?}");
        assert!(gaps[0].withheld_rows_path.is_none(), "{unit:#?}");
    }
}

#[test]
#[hardwon("#6522: an Except operand's receipt-only gap cannot prove a row absent")]
fn except_rejects_receipt_only_reachability_gap() {
    use brokk_bifrost_rql_api::structural::results::{GapAttribution, GapReceipt};
    let project = InlineTestProject::with_language(Language::Rust)
        .file("lib.rs", "fn entry() { sink(); } fn sink() {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let query = CodeQuery::from_sexp(r#"(except (enclosing-decl (language rust (function :name "entry"))) (call-reachability :sources (language rust (function :name "missing")) :sinks (language rust (call :callee (name "sink")))))"#).unwrap();
    let CodeQueryPlanSource::Set { branches, .. } = &query.plan.source else {
        panic!("expected except");
    };
    let CodeQueryPlanSource::CallReachability(relation) = &branches[1].source else {
        panic!("expected reachability");
    };
    let files = workspace.analyzer().analyzed_files();
    let source_query = CodeQuery {
        plan: relation.sources.clone(),
        limit: usize::MAX,
        ..query.clone()
    };
    let mixed: GapReceipt = serde_json::from_str(
        r#"{"version":3,"receipt":{"gap":{"unknown_with_causes":{"codes":["environment","unclassified"]}}}}"#,
    )
    .unwrap();
    for gap in [GapReceipt::Gap(GapAttribution::Unknown), mixed] {
        let mut source = execute_call_reachability_source(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &source_query,
            Default::default(),
            None,
            CodeQueryExecutionScope::for_seed_files(&files, &files),
        );
        assert!(source.result.rows.is_empty() && source.result.diagnostics.is_empty());
        assert_eq!(source.result.completion, CodeQueryCompletion::Complete);
        source.result.gap_receipt = gap;
        let mut operands = CallReachabilityOperands::default();
        operands.insert_source(&relation.sources, source);
        let scope = CodeQueryExecutionScope::for_seed_files(&files, &files)
            .with_call_reachability_operands(std::sync::Arc::new(operands));
        let result = execute_code_query_unit(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &query,
            Default::default(),
            None,
            scope,
        );
        assert!(
            result.rows.is_empty(),
            "receipt-only right gap must withhold the false absence: {result:#?}"
        );
        match &result.gap_receipt {
            GapReceipt::Gap(GapAttribution::Unknown) => {}
            GapReceipt::Gap(GapAttribution::UnknownWithCauses(causes)) => {
                assert!(!causes.binding_proof_covers())
            }
            other => panic!("unaccounted reachability gap must stay unknown: {other:?}"),
        }
        assert!(matches!(
            result.completion,
            CodeQueryCompletion::Incomplete { .. }
        ));
    }
}

#[test]
#[hardwon("#6522: receipt-only prepared source gaps cannot certify reachability absence")]
fn prepared_reachability_source_keeps_receipt_only_gap() {
    use brokk_bifrost_rql_api::structural::results::{GapAttribution, GapReceipt};
    let project = InlineTestProject::with_language(Language::Rust)
        .file("lib.rs", "fn entry() { sink(); } fn sink() {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let query = CodeQuery::from_sexp(r#"(call-reachability :sources (language rust (function :name "missing")) :sinks (language rust (call :callee (name "sink"))))"#).unwrap();
    let CodeQueryPlanSource::CallReachability(relation) = &query.plan.source else {
        panic!("expected reachability");
    };
    let files = workspace.analyzer().analyzed_files();
    let source_query = CodeQuery {
        plan: relation.sources.clone(),
        limit: usize::MAX,
        ..query.clone()
    };
    let mut prepared = execute_call_reachability_source(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &source_query,
        Default::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(&files, &files),
    );
    assert!(prepared.result.rows.is_empty());
    assert!(prepared.result.diagnostics.is_empty());
    assert_eq!(prepared.result.completion, CodeQueryCompletion::Complete);
    prepared.result.gap_receipt = GapReceipt::Gap(GapAttribution::Unknown);
    let mut operands = CallReachabilityOperands::default();
    operands.insert_source(&relation.sources, prepared);
    let scope = CodeQueryExecutionScope::for_seed_files(&files, &files)
        .with_call_reachability_operands(std::sync::Arc::new(operands));
    let result = execute_code_query_unit(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &query,
        Default::default(),
        None,
        scope,
    );
    assert!(result.rows.is_empty());
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    assert!(result.gap_receipt.is_unknown());
}

#[test]
#[hardwon("#6522: a prepared reachability sink with a receipt-only gap cannot certify coverage")]
fn prepared_reachability_sink_keeps_receipt_only_gap() {
    use brokk_bifrost_rql_api::structural::results::{GapAttribution, GapReceipt};
    let project = InlineTestProject::with_language(Language::Rust)
        .file("lib.rs", "fn entry() { sink(); } fn sink() {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let query = CodeQuery::from_sexp(r#"(call-reachability :sources (language rust (function :name "entry")) :sinks (language rust (call :callee (name "sink"))))"#).unwrap();
    let CodeQueryPlanSource::CallReachability(relation) = &query.plan.source else {
        panic!("expected reachability");
    };
    let scope = CodeQueryExecutionScope::whole_workspace();
    let sink_query = CodeQuery {
        plan: relation.sinks.clone(),
        ..query.clone()
    };
    let mut prepared = execute_call_reachability_sink(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &sink_query,
        Default::default(),
        None,
        scope.clone(),
    );
    assert!(prepared.result.diagnostics.is_empty());
    assert_eq!(prepared.result.completion, CodeQueryCompletion::Complete);
    prepared.result.gap_receipt = GapReceipt::Gap(GapAttribution::Unknown);
    let mut operands = CallReachabilityOperands::default();
    operands.insert_sink(&relation.sinks, std::sync::Arc::new(prepared));
    let result = execute_code_query_unit(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &query,
        Default::default(),
        None,
        scope.with_call_reachability_operands(std::sync::Arc::new(operands)),
    );
    assert!(result.gap_receipt.is_unknown());
    assert!(matches!(
        result.completion,
        CodeQueryCompletion::Incomplete { .. }
    ));
}

#[test]
#[hardwon("#15315: a separately lowered sink must see its subtrahend's capability gap")]
fn separately_lowered_sink_capability_uses_its_authored_path() {
    check_reachability_sink_capability(false);
}

#[test]
#[hardwon("#15315: a prepared sink gap must rebase under the consuming sink path")]
fn prepared_sink_capability_uses_its_authored_path() {
    check_reachability_sink_capability(true);
}

fn check_reachability_sink_capability(use_prepared: bool) {
    let project = InlineTestProject::new()
        .file("lib.rs", "fn entry() { sink(); }\nfn sink() {}\n")
        .file("empty.py", "pass\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let sources = r#"(language rust (function :name "entry"))"#;
    let sink = r#"(language rust (call :callee (name "sink")))"#;
    let reach = |sink: &str| {
        CodeQuery::from_sexp(&format!(
            "(call-reachability :sources {sources} :sinks {sink})"
        ))
        .unwrap()
    };
    let limits = CodeQueryExecutionLimits::default();
    let run = |query: &CodeQuery, scope| {
        execute_code_query_unit(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            query,
            limits,
            None,
            scope,
        )
    };
    let whole = CodeQueryExecutionScope::whole_workspace();
    assert_eq!(run(&reach(sink), whole.clone()).rows.len(), 1);
    let query = reach(&format!(
        "(except {sink}
          (statement-facts :kind nested-loops-with-same-variable (language python (while_loop))))"
    ));
    let CodeQueryPlanSource::CallReachability(relation) = &query.plan.source else {
        panic!("expected a reachability relation");
    };
    let scope = if use_prepared {
        let sink_query = CodeQuery {
            plan: relation.sinks.clone(),
            ..query.clone()
        };
        let prepared = execute_call_reachability_sink(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &sink_query,
            limits,
            None,
            whole.clone(),
        );
        let mut operands = CallReachabilityOperands::default();
        operands.insert_sink(&relation.sinks, std::sync::Arc::new(prepared));
        whole.with_call_reachability_operands(std::sync::Arc::new(operands))
    } else {
        whole
    };
    let result = run(&query, scope);
    let branches = result
        .diagnostics
        .iter()
        .filter(|gap| gap.message.contains("unsupported_relation"))
        .map(|gap| gap.branch.clone())
        .collect::<Vec<_>>();
    assert_eq!(branches, [vec![1, 1]], "{result:#?}");
    assert!(result.rows.is_empty(), "{result:#?}");
}

#[test]
fn recovered_seed_records_file_gap_before_diagnostic_presentation() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("broken.py", "def broken(x):\n    return x == @\n")
        .file("other.py", "def other(x):\n    return x != @\n")
        .file("clean.py", "def clean(x):\n    return x == 1\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp("(language python (comparison))").unwrap();
    let product = execute_code_query_unit(
        workspace.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        Some(&workspace),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::whole_workspace(),
    );
    let paths = product
        .gap_receipt
        .file_paths()
        .unwrap_or_else(|| panic!("expected a local receipt: {product:#?}"));
    assert_eq!(
        paths
            .paths()
            .iter()
            .map(|path| path.as_str())
            .collect::<Vec<_>>(),
        ["broken.py", "other.py"]
    );
    assert!(
        !product.rows.is_empty(),
        "the clean file still yields a row"
    );
    let nonlocal = CodeQuery::from_sexp("(enclosing-decl (language python (comparison)))").unwrap();
    let widened = execute_code_query_unit(
        workspace.analyzer(),
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        Some(&workspace),
        &nonlocal,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::whole_workspace(),
    );
    assert!(widened.gap_receipt.is_unknown());
}

#[test]
fn new_role_capabilities_preserve_legacy_unions_in_mixed_languages() {
    let project = InlineTestProject::new()
        .file(
            "main.py",
            "if ready:\n    pass\nwhile ready:\n    pass\nfor item in items:\n    pass\n",
        )
        .file(
            "main.php",
            "<?php if ($ready) { echo 'ok'; } foreach ($items as $item) {} while ($ready) {}",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let query = CodeQuery::from_json(&serde_json::json!({
        "languages": ["python", "php"],
        "match": {"kind": ["if", "loop"], "test": {"name": "ready"}}
    }))
    .unwrap();
    let result = execute_workspace(&workspace, &flow, &query);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.language() == "python" && d.message().contains("loop:test")),
        "{result:#?}"
    );
    assert!(
        result.results.iter().any(|r| matches!(&r.value, CodeQueryResultValue::StructuralMatch { value } if value.path == "main.py" && value.kind == "if")),
        "{result:#?}"
    );

    let without_test = CodeQuery::from_json(&serde_json::json!({
        "languages": ["php"],
        "match": {"kind": "loop", "not": {"kind": "loop", "test": {}}}
    }))
    .unwrap();
    let result = execute_workspace(&workspace, &flow, &without_test);
    assert!(result.diagnostics.is_empty(), "{result:#?}");
    assert_eq!(result.results.len(), 1, "{result:#?}");
    assert!(matches!(
        &result.results[0].value,
        CodeQueryResultValue::StructuralMatch { value } if value.kind == "for_loop"
    ));

    let narrowed = CodeQuery::from_json(&serde_json::json!({
        "languages": ["python"],
        "match": {"kind": ["if", "loop"], "not_kind": "loop", "test": {"name": "ready"}}
    }))
    .unwrap();
    let result = execute_workspace(&workspace, &flow, &narrowed);
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|d| d.message().contains("loop:test")),
        "{result:#?}"
    );
    assert!(result.results.iter().any(|r| matches!(&r.value, CodeQueryResultValue::StructuralMatch { value } if value.path == "main.py" && value.kind == "if")), "{result:#?}");

    let negated = CodeQuery::from_json(&serde_json::json!({
        "languages": ["python"],
        "match": {"kind": ["if", "loop"], "not": {
            "kind": ["if", "loop"], "test": {"name": "missing"}
        }}
    }))
    .unwrap();
    let result = execute_workspace(&workspace, &flow, &negated);
    assert!(result.results.iter().any(|r| matches!(&r.value, CodeQueryResultValue::StructuralMatch { value } if value.kind == "if")), "{result:#?}");
    assert!(!result.results.iter().any(|r| matches!(&r.value, CodeQueryResultValue::StructuralMatch { value } if value.kind == "while_loop")), "{result:#?}");

    // Kindless role predicates can occur in compiled IR even though the JSON
    // decoder requires an owner kind for direct role fields.
    for role in ["test", "binding"] {
        let mut kindless = CodeQuery::from_json(
            &serde_json::json!({"languages": ["python"], "match": {"text": {"regex": ".+"}}}),
        )
        .unwrap();
        let CodeQueryPlanSource::Seed(seed) = &mut kindless.plan.source else {
            unreachable!()
        };
        let mut child = crate::query::Pattern::default();
        let constraint = Some(Box::new(crate::query::Pattern::default()));
        if role == "test" {
            child.test = constraint;
        } else {
            child.binding = constraint;
        }
        seed.root.not = Some(Box::new(child));
        let result = execute_workspace(&workspace, &flow, &kindless);
        let withheld_kind = if role == "test" {
            "while_loop"
        } else {
            "for_loop"
        };
        assert!(!result.results.iter().any(|r| matches!(&r.value, CodeQueryResultValue::StructuralMatch { value } if value.kind == withheld_kind)), "{role}: {result:#?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.language() == "python" && d.message().contains(role)),
            "{role}: {result:#?}"
        );
    }

    let guarded = CodeQuery::from_json(&serde_json::json!({
        "languages": ["python", "php"],
        "match": {"kind": "if", "body": {"kind": "block"}}
    }))
    .unwrap();
    let result = execute_workspace(&workspace, &flow, &guarded);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.language() == "python" && d.message().contains("if:body")),
        "{result:#?}"
    );
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|d| d.language() == "php" && d.message().contains("if:body")),
        "{result:#?}"
    );
}
#[test]
#[hardwon("#16935: static admission checks non-output operands before disjoint dispatch")]
fn static_capability_admission_checks_nested_set_operands_without_scanning() {
    let project = InlineTestProject::new()
        .file("main.js", "function f() { run(); }")
        .file(
            "Example.java",
            "class Example { void f() { run(); } void run() {} }",
        )
        .file(
            "Example.cs",
            "class Example { void F() { Run(); } void Run() {} }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let providers = analyzer.structural_fact_providers();
    let before: Vec<_> = providers
        .iter()
        .map(|p| p.structural_extraction_count())
        .collect();
    let healthy = CodeQuery::from_sexp(
        "(union (except (language javascript (call)) (language java (call))) (language csharp (call)))",
    )
    .unwrap();
    assert!(static_capability_diagnostics_absent(
        analyzer,
        &healthy.plan
    ));
    let unsupported = CodeQuery::from_sexp(
        "(except (language java (call)) (except (language javascript (call)) (language javascript (call :unsafe-context true))))",
    )
    .unwrap();
    assert!(!static_capability_diagnostics_absent(
        analyzer,
        &unsupported.plan
    ));
    let after: Vec<_> = providers
        .iter()
        .map(|p| p.structural_extraction_count())
        .collect();
    assert_eq!(before, after, "admission must not extract seed facts");

    for language in ["javascript", "java", "csharp"] {
        let query = CodeQuery::from_sexp(&format!("(language {language} (call))")).unwrap();
        assert!(static_capability_diagnostics_absent(analyzer, &query.plan));
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        assert_eq!(
            result.completion(),
            CodeQueryCompletion::Complete,
            "{language}: {result:#?}"
        );
    }

    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &unsupported,
    );
    assert!(
        result.diagnostics.iter().any(|diagnostic| {
            diagnostic.code() == CodeQueryDiagnosticCode::UnsupportedStructuralFeature
                && diagnostic.message().contains("unsafe-context")
        }),
        "{result:#?}"
    );
}

#[test]
#[hardwon("#16935: the grouped file-system-race bindings remain eligible for cheap admission")]
fn static_capability_admission_accepts_grouped_file_system_race_binding_shapes() {
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("main.js", "function f() { return 0; }")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    for source in [
        r#"(filter :where ((path_identity is-not-null))
             (union
               (resolved-call :resolves-to member.node.fs.javascript.exists-sync :proof declared
                 (call-argument :formal-index 0
                   (call-bindings (call-shape (language javascript (call :callee (name "existsSync")))))))
               (resolved-call :resolves-to member.node.fs.javascript.stat-sync :proof declared
                 (call-argument :formal-index 0
                   (call-bindings (call-shape (language javascript (call :callee (name "statSync")))))))))"#,
        r#"(filter :where ((path_identity is-not-null))
             (resolved-call :resolves-to member.node.fs.javascript.open-sync :proof declared
               (call-argument :formal-index 0
                 (call-bindings (call-shape (language javascript (call :callee (name "openSync"))))))))"#,
        "(language javascript (control-relations :relation [reaches] (procedure-of (call))))",
        "(project :columns (source_id target_id) (language javascript (control-relations :relation [reaches] (procedure-of (call)))))",
    ] {
        let query = CodeQuery::from_sexp(source).unwrap();
        assert!(
            static_capability_diagnostics_absent(workspace.analyzer(), &query.plan),
            "{source}"
        );
    }
}

#[test]
fn static_capability_admission_declines_unknown_sources_steps_and_providers() {
    let project = InlineTestProject::with_language(Language::Java)
        .file("Example.java", "class Example {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    for source in [
        "(call)",
        "(language javascript (call))",
        "(except (language java (function)) (language javascript (function)))",
        "(language java (branch-relations :relation [empty-arm] (if)))",
    ] {
        let query = CodeQuery::from_sexp(source).unwrap();
        assert!(
            !static_capability_diagnostics_absent(workspace.analyzer(), &query.plan),
            "{source}"
        );
    }

    // `uses` consumes a declaration, so obtain one through `enclosing-decl`.
    let query = CodeQuery::from_sexp("(uses (enclosing-decl (language java (class))))").unwrap();
    assert!(!static_capability_diagnostics_absent(
        workspace.analyzer(),
        &query.plan
    ));

    // Isolate the classifier decision from the other declined step: the
    // helper classifies a plan without executing or validating it.
    let uses = query
        .plan
        .steps
        .iter()
        .find(|step| matches!(step, QueryStep::Uses(_)))
        .unwrap()
        .clone();
    let mut isolated = query.plan.clone();
    isolated.steps.clear();
    assert!(static_capability_diagnostics_absent(
        workspace.analyzer(),
        &isolated
    ));
    isolated.steps.push(uses);
    assert!(!static_capability_diagnostics_absent(
        workspace.analyzer(),
        &isolated
    ));
}

#[test]
fn static_capability_admission_checks_occurrences_in_roles_and_resets_after_target() {
    let py_project = InlineTestProject::with_language(Language::Python)
        .file(
            "app.py",
            "class C:\n    items = []\n    def f(self):\n        self.items.append(1)\n",
        )
        .build();
    let py_workspace = py_project.workspace_analyzer(AnalyzerConfig::default());
    let occ_query = CodeQuery::from_sexp(
        "(occurrences-in :class reference :role member_position (language python (call)))",
    )
    .unwrap();
    assert!(static_capability_diagnostics_absent(
        py_workspace.analyzer(),
        &occ_query.plan
    ));
    let target_query = CodeQuery::from_sexp(
        "(occurrence-target (occurrences-in :class reference :role member_position (language python (call))))",
    )
    .unwrap();
    assert!(static_capability_diagnostics_absent(
        py_workspace.analyzer(),
        &target_query.plan
    ));

    // Once OccurrenceTarget can cross files or languages, a subsequent
    // OccurrencesIn step has no direct verified seed language and must decline.
    let occ_step = occ_query.plan.steps[0].clone();
    let mut chained = target_query.plan.clone();
    chained.steps.push(occ_step.clone());
    assert!(!static_capability_diagnostics_absent(
        py_workspace.analyzer(),
        &chained
    ));

    // A Set input does not carry direct seed languages for OccurrencesIn.
    let mut from_set =
        CodeQuery::from_sexp("(union (language python (call)) (language python (assignment)))")
            .unwrap()
            .plan;
    from_set.steps.push(occ_step);
    assert!(!static_capability_diagnostics_absent(
        py_workspace.analyzer(),
        &from_set
    ));

    // Unsupported occurrence role on a direct seed provider must decline.
    let cs_project = InlineTestProject::with_language(Language::CSharp)
        .file(
            "Example.cs",
            "class Example { int x; int Read() { return x; } }\n",
        )
        .build();
    let cs_workspace = cs_project.workspace_analyzer(AnalyzerConfig::default());
    let unsupported_role =
        CodeQuery::from_sexp("(occurrences-in :role type_operand (language csharp (identifier)))")
            .unwrap();
    assert!(!static_capability_diagnostics_absent(
        cs_workspace.analyzer(),
        &unsupported_role.plan
    ));
}

#[test]
fn gap_site_tracks_cross_file_matched_owner_fact() {
    let project = InlineTestProject::new()
        .file("Cargo.toml", "[package]\nname = \"owner_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
        .file("src/lib.rs", "pub mod model; pub mod pricing;\n")
        .file(
            "src/model.rs",
            "pub struct PriceCalculator { pub subtotal: Vec<i32> }\n",
        )
        .file(
            "src/pricing.rs",
            "use crate::model::PriceCalculator; impl PriceCalculator { pub fn total(&self) -> i32 { 0 } }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        r#"(language rust (inside-decl (class :name "PriceCalculator" :has (declaration :name "subtotal" :string-value "x")) (method :name "total")))"#,
    ).expect("query");
    let result = execute_code_query_detailed(
        workspace.analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    let (sites, _) = result.gap_sites.select(GAP_SITE_ITEM_CAP);
    assert!(sites.iter().any(|item| item.group == CodeQueryDiagnosticCode::UnsupportedStructuralFeature && matches!(&item.site, GapSite::Site { file, location: Some(_), .. } if file.as_str() == "src/model.rs")), "owner fact must be attributed to its own file: {sites:#?}; diagnostics: {:#?}", result.result.diagnostics);
}

#[test]
#[hardwon(
    "#13956: reverse call_sites_to omitted a refused caller file outside the seed where-scope"
)]
fn reverse_workspace_queries_report_refusals_outside_seed_scope() {
    let lib = "pub fn helper() {}\npub fn admitted_caller() { helper(); }\n";
    for refused in [true, false] {
        let source = if refused {
            format!("mod refused;\n{lib}")
        } else {
            lib.to_owned()
        };
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname=\"refusal_proof\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            )
            .file("src/lib.rs", source);
        let project = if refused {
            project.file(
                "src/refused.rs",
                format!("pub fn {}() {{ crate::helper(); }}\n", "x".repeat(16_100)),
            )
        } else {
            project
        };
        let project = project.build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
        for op in ["call_sites_to", "references_of"] {
            let query = CodeQuery::from_json(&json!({
                "match":{"kind":"function","name":"helper"},
                "where":["src/lib.rs"],
                "steps":[{"op":"enclosing_decl"},{"op":op}],
                "result_detail":"full"
            }))
            .unwrap();
            let result = execute_workspace(&workspace, &flow, &query);
            let rendered = serde_json::to_value(&result).unwrap().to_string();
            assert!(!result.results.is_empty(), "{op}: {result:#?}");
            if op == "call_sites_to" {
                assert!(rendered.contains("admitted_caller"), "{result:#?}");
            }
            let gap = result.diagnostics.iter().find(|gap| {
                gap.code() == CodeQueryDiagnosticCode::SourceAdmissionRefused
                    && gap.message().contains("src/refused.rs")
            });
            assert_eq!(gap.is_some(), refused, "{op}: {result:#?}");
            if refused {
                assert!(
                    matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
                    "{result:#?}"
                );
                let gaps =
                    plan_refused_source_gaps(workspace.analyzer(), &query.plan, |_| true, None);
                assert_eq!(gaps.diagnostics[0].withheld_rows_path, None);
                assert!(
                    plan_refused_source_gaps(workspace.analyzer(), &query.plan, |_| false, None)
                        .paths
                        .is_empty()
                );
            } else {
                assert_eq!(
                    result.completion(),
                    CodeQueryCompletion::Complete,
                    "{result:#?}"
                );
            }
        }
        let local = CodeQuery::from_json(&json!({
            "match":{"kind":"function","name":"helper"},
            "where":["src/lib.rs"],
            "steps":[{"op":"enclosing_decl"}],
            "result_detail":"full"
        }))
        .unwrap();
        let result = execute_workspace(&workspace, &flow, &local);
        assert!(!result.results.is_empty(), "{result:#?}");
        assert_eq!(
            result.completion(),
            CodeQueryCompletion::Complete,
            "{result:#?}"
        );
        assert!(
            result
                .diagnostics
                .iter()
                .all(|gap| gap.code() != CodeQueryDiagnosticCode::SourceAdmissionRefused),
            "{result:#?}"
        );
    }
}

#[test]
#[hardwon("#13971: Rust members omitted an impl block in a refused file and answered complete")]
fn members_refusal_tracks_cross_file_children_capability() {
    let rust = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname=\"refusal_proof\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "mod refused;\npub struct Subject;\nimpl Subject { pub fn good(&self) {} }\n",
        )
        .file(
            "src/refused.rs",
            format!(
                "impl crate::Subject {{ pub fn {}(&self) {{}} }}\n",
                "x".repeat(20_000)
            ),
        )
        .build();
    let workspace = rust.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    assert!(
        workspace
            .analyzer()
            .supports_cross_file_children(Language::Rust)
    );
    let query = CodeQuery::from_json(&json!({
        "match":{"kind":"class","name":"Subject"}, "where":["src/lib.rs"],
        "steps":[{"op":"enclosing_decl"},{"op":"members"}], "result_detail":"full"
    }))
    .unwrap();
    let result = execute_workspace(&workspace, &flow, &query);
    let rendered = serde_json::to_value(&result).unwrap().to_string();
    assert!(rendered.contains("good"), "{result:#?}");
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{result:#?}"
    );
    assert!(
        result.diagnostics.iter().any(|gap| gap.code()
            == CodeQueryDiagnosticCode::SourceAdmissionRefused
            && gap.message().contains("src/refused.rs")),
        "{result:#?}"
    );
    let gaps = plan_refused_source_gaps(workspace.analyzer(), &query.plan, |_| true, None);
    assert_eq!(gaps.diagnostics[0].withheld_rows_path, None);

    let java = InlineTestProject::with_language(Language::Java)
        .file("Subject.java", "class Subject { void good() {} }")
        .file(
            "Refused.java",
            format!("class Refused {{ void {}() {{}} }}", "x".repeat(20_000)),
        )
        .build();
    let workspace = java.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "match":{"kind":"class","name":"Subject"}, "where":["Subject.java"],
        "steps":[{"op":"enclosing_decl"},{"op":"members"}], "result_detail":"full"
    }))
    .unwrap();
    let result = execute_workspace(&workspace, &flow, &query);
    assert!(!result.results.is_empty(), "{result:#?}");
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
}

#[test]
fn python_call_relations_preserves_cross_file_members_refusal() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname=\"refusal_proof\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "mod refused;\npub struct Subject;\nimpl Subject { pub fn good(&self) {} }\n",
        )
        .file(
            "src/refused.rs",
            format!(
                "impl crate::Subject {{ pub fn {}(&self) {{}} }}\n",
                "x".repeat(20_000)
            ),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let query = CodeQuery::from_json(&json!({
        "match":{"kind":"class","name":"Subject"}, "where":["src/lib.rs"],
        "steps":[{"op":"enclosing_decl"},{"op":"members"},{"op":"python_call_relations"}],
        "result_detail":"full"
    }))
    .unwrap();
    let result = execute_workspace(&workspace, &flow, &query);
    assert!(!result.results.is_empty(), "{result:#?}");
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{result:#?}"
    );
    assert!(
        result.diagnostics.iter().any(|gap| gap.code()
            == CodeQueryDiagnosticCode::SourceAdmissionRefused
            && gap.message().contains("src/refused.rs")),
        "{result:#?}"
    );
}

#[test]
fn members_preserves_subtypes_refusal_coverage() {
    let project = InlineTestProject::with_language(Language::Java)
        .file(
            "Base.java",
            "class Base {}\nclass Good extends Base { void good() {} }\n",
        )
        .file(
            "Refused.java",
            format!(
                "class Refused extends Base {{ void {}() {{}} }}\n",
                "x".repeat(20_000)
            ),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let query = CodeQuery::from_json(&json!({
        "match":{"kind":"class","name":"Base"}, "where":["Base.java"],
        "steps":[{"op":"enclosing_decl"},{"op":"subtypes"},{"op":"members"}],
        "result_detail":"full"
    }))
    .unwrap();
    let result = execute_workspace(&workspace, &flow, &query);
    assert!(!result.results.is_empty(), "{result:#?}");
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{result:#?}"
    );
    assert!(
        result.diagnostics.iter().any(|gap| gap.code()
            == CodeQueryDiagnosticCode::SourceAdmissionRefused
            && gap.message().contains("Refused.java")),
        "{result:#?}"
    );
}

#[test]
fn reverse_workspace_refusal_widens_ancestor_and_except_operand() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "pub fn helper() {}\npub fn caller() { helper(); }\n",
        )
        .file(
            "src/refused.rs",
            format!("pub fn {}() {{ crate::helper(); }}\n", "x".repeat(16_100)),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let seed = json!({"match":{"kind":"function","name":"helper"},"where":["src/lib.rs"]});
    let ancestor = CodeQuery::from_json(&json!({
        "union":[seed.clone(),seed.clone()],
        "steps":[{"op":"enclosing_decl"},{"op":"call_sites_to"}]
    }))
    .unwrap();
    let gaps = plan_refused_source_gaps(workspace.analyzer(), &ancestor.plan, |_| true, None);
    assert_eq!(gaps.paths, ["src/refused.rs"]);
    assert_eq!(gaps.diagnostics[0].withheld_rows_path, None);
    let other_language = CodeQuery::from_json(&json!({
        "languages":["python"],
        "match":{"kind":"function","name":"helper"},
        "where":["src/lib.rs"],
        "steps":[{"op":"enclosing_decl"},{"op":"call_sites_to"}]
    }))
    .unwrap();
    assert!(
        plan_refused_source_gaps(workspace.analyzer(), &other_language.plan, |_| true, None)
            .paths
            .is_empty()
    );
    for (direction, depth, expected) in [
        ("incoming", 1, true),
        ("incoming", 0, false),
        ("outgoing", 1, false),
    ] {
        let query = CodeQuery::from_json(&json!({
            "match":{"kind":"function","name":"helper"},
            "where":["src/lib.rs"],
            "steps":[{"op":"procedure_of"},{"op":"guarded_paths","direction":direction,"depth":depth}]
        })).unwrap();
        let gaps = plan_refused_source_gaps(workspace.analyzer(), &query.plan, |_| true, None);
        assert_eq!(
            !gaps.paths.is_empty(),
            expected,
            "{direction} {depth}: {gaps:#?}"
        );
    }
    let reverse = json!({"match":{"kind":"function","name":"helper"},"where":["src/lib.rs"],"steps":[{"op":"enclosing_decl"},{"op":"call_sites_to"}]});
    let difference = CodeQuery::from_json(&json!({"except":[reverse.clone(),reverse]})).unwrap();
    let gaps = plan_refused_source_gaps(workspace.analyzer(), &difference.plan, |_| true, None);
    assert_eq!(gaps.paths, ["src/refused.rs"]);
    assert!(gaps.withholds_all_difference_rows, "{gaps:#?}");
}

#[test]
#[hardwon("#13956: a TypeScript reference seed can be reached from a refused JavaScript file")]
fn reverse_workspace_refusals_include_seed_language_family() {
    let project = InlineTestProject::new()
        .file("src/main.ts", "export function helper() {}\n")
        .file(
            "src/refused.js",
            format!("export function {}() {{ helper(); }}\n", "x".repeat(20_000)),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let seed = json!({
        "languages":["typescript"],
        "match":{"kind":"function","name":"helper"},
        "where":["src/main.ts"]
    });
    let query = CodeQuery::from_json(&json!({
        "languages":["typescript"],
        "match":{"kind":"function","name":"helper"},
        "where":["src/main.ts"],
        "steps":[{"op":"enclosing_decl"},{"op":"references_of"}]
    }))
    .unwrap();
    let gaps = plan_refused_source_gaps(workspace.analyzer(), &query.plan, |_| true, None);
    assert_eq!(gaps.paths, ["src/refused.js"], "{gaps:#?}");
    assert_eq!(gaps.diagnostics[0].withheld_rows_path, None);
    assert!(
        plan_refused_source_gaps(workspace.analyzer(), &query.plan, |_| false, None)
            .paths
            .is_empty()
    );
    let local = CodeQuery::from_json(&seed).unwrap();
    assert!(
        plan_refused_source_gaps(workspace.analyzer(), &local.plan, |_| true, None)
            .paths
            .is_empty()
    );
    // Without an incoming step, the seed's exact language list still wins,
    // even if its path filter names a refused file in the same family.
    let local_js_path = CodeQuery::from_json(&json!({
        "languages":["typescript"],"match":{"kind":"function"},"where":["src/refused.js"]
    }))
    .unwrap();
    assert!(
        plan_refused_source_gaps(workspace.analyzer(), &local_js_path.plan, |_| true, None)
            .paths
            .is_empty()
    );
}

#[cfg(unix)]
#[test]
#[hardwon("#13956: a path-bearing hiding omission must widen a reverse step and fail closed")]
fn reverse_workspace_hiding_omission_widens_and_fails_closed() {
    use std::os::unix::fs::symlink;

    let source = "pub fn helper() {}\npub fn caller() { helper(); }\n";
    let outside = tempfile::tempdir().unwrap();
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", source)
        .build();
    symlink(outside.path(), project.root().join("docs-link")).unwrap();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "match":{"kind":"function","name":"helper"},
        "where":["src/lib.rs"],
        "steps":[{"op":"enclosing_decl"},{"op":"references_of"}]
    }))
    .unwrap();
    let gaps = plan_refused_source_gaps(workspace.analyzer(), &query.plan, |_| true, None);
    assert!(
        gaps.diagnostics.iter().any(|gap| {
            gap.code == CodeQueryDiagnosticCode::SourceAdmissionRefused
                && gap.message.contains("docs-link")
        }),
        "{gaps:#?}"
    );
    // A hiding omission covers every language and is not narrowed by the
    // seed's path scope: it may hide a caller under the unentered directory.
    let unadmitted = plan_refused_source_gaps(workspace.analyzer(), &query.plan, |_| false, None);
    assert!(
        unadmitted.paths.iter().any(|path| path == "docs-link"),
        "{unadmitted:#?}"
    );
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{result:#?}"
    );
    assert!(
        result.diagnostics.iter().any(|gap| {
            gap.code() == CodeQueryDiagnosticCode::SourceAdmissionRefused
                && gap.message().contains("docs-link")
        }),
        "{result:#?}"
    );

    // The same reverse query over a complete listing stays complete.
    let clean = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", source)
        .build();
    let clean_workspace = clean.workspace_analyzer(AnalyzerConfig::default());
    let clean_result = execute_workspace(
        &clean_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(
        clean_result.completion(),
        CodeQueryCompletion::Complete,
        "{clean_result:#?}"
    );
}

#[cfg(unix)]
#[test]
#[hardwon(
    "#17169: a path-bearing listing omission withheld only its own path for a cross-file except operand"
)]
fn hiding_omission_with_cross_file_except_operand_withholds_the_reached_row() {
    use std::os::unix::fs::symlink;

    let outside = tempfile::tempdir().unwrap();
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "pub fn helper() {}\npub fn unrelated() {}\n")
        .build();
    symlink(outside.path(), project.root().join("docs-link")).unwrap();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());

    // A hidden caller under `docs-link` could call `helper`; the callees step
    // puts that row in the exclusion operand keyed in src/lib.rs, so the
    // omission can change the outer difference outside its own path.
    let cross_file = CodeQuery::from_sexp(
        r#"(except
            (enclosing-decl (language rust (function :name "helper")))
            (callees (enclosing-decl (language rust (function :name "hidden_caller")))))"#,
    )
    .unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &cross_file,
    );
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{result:#?}"
    );
    assert!(
        result.results.is_empty(),
        "the helper difference row must be withheld: {result:#?}"
    );

    // A nested, per-file exclusion operand still withholds only the hiding
    // path, so the unrelated row survives even though the run is incomplete.
    let per_file = CodeQuery::from_sexp(
        r#"(except
            (language rust (function :name "unrelated"))
            (except
                (language rust (function :name "excluded"))
                (where "src/lib.rs" (language rust (function :name "helper")))))"#,
    )
    .unwrap();
    let per_file_result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &per_file,
    );
    assert!(
        matches!(
            per_file_result.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ),
        "{per_file_result:#?}"
    );
    assert_eq!(
        per_file_result.results.len(),
        1,
        "the unrelated row must survive a per-file nested exclusion: {per_file_result:#?}"
    );

    // The same plans over a complete listing stay complete and keep their
    // rows.
    let clean = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "pub fn helper() {}\npub fn unrelated() {}\n")
        .build();
    let clean_workspace = clean.workspace_analyzer(AnalyzerConfig::default());
    let clean_cross = execute_workspace(
        &clean_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &cross_file,
    );
    assert_eq!(
        clean_cross.completion(),
        CodeQueryCompletion::Complete,
        "{clean_cross:#?}"
    );
    assert_eq!(clean_cross.results.len(), 1, "{clean_cross:#?}");
    let clean_per_file = execute_workspace(
        &clean_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &per_file,
    );
    assert_eq!(
        clean_per_file.completion(),
        CodeQueryCompletion::Complete,
        "{clean_per_file:#?}"
    );
    assert_eq!(clean_per_file.results.len(), 1, "{clean_per_file:#?}");
}

#[test]
#[hardwon(
    "#17169: a directory listing gap was attributed to its path although the listing supplied files under it"
)]
fn hiding_omission_with_supplied_descendant_is_unattributable_and_global() {
    use brokk_bifrost_analysis::analyzer::FileSetProject;
    use brokk_bifrost_core::analyzer::project::{
        WorkspaceFileOmission, WorkspaceFileOmissionReason,
    };
    use std::sync::Arc;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    std::fs::create_dir_all(root.join("pkg")).unwrap();
    std::fs::write(root.join("pkg/kept.py"), "def helper():\n    pass\n").unwrap();
    let project = FileSetProject::from_listing(
        root.clone(),
        [PathBuf::from("pkg/kept.py")],
        vec![WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: PathBuf::from("pkg"),
            reason: WorkspaceFileOmissionReason::WalkError,
            bounded: None,
        }],
    )
    .with_live_sources_subset();
    let workspace =
        WorkspaceAnalyzer::build_ephemeral_footgun(Arc::new(project), AnalyzerConfig::default())
            .unwrap();

    // The listing supplied a file under `pkg`, so hidden descendants could
    // have supplied rows keyed there: the gap names no withheld rows path.
    let intrinsic = CodeQuery::from_source("(python-commented-out-code (comment))").unwrap();
    let intrinsic_gaps =
        plan_refused_source_gaps(workspace.analyzer(), &intrinsic.plan, |_| true, None);
    assert_eq!(
        intrinsic_gaps.paths,
        ["pkg"],
        "language-agnostic omission must remain: {intrinsic_gaps:#?}"
    );

    let value_local =
        CodeQuery::from_sexp(r#"(language python (function :name "helper"))"#).unwrap();
    let gaps = plan_refused_source_gaps(workspace.analyzer(), &value_local.plan, |_| true, None);
    assert_eq!(gaps.paths, ["pkg"], "{gaps:#?}");
    assert!(
        gaps.diagnostics.iter().any(|gap| {
            gap.code == CodeQueryDiagnosticCode::SourceAdmissionRefused
                && gap.message.contains("pkg")
                && gap.withheld_rows_path.is_none()
        }),
        "{gaps:#?}"
    );

    // A per-file exclusion would otherwise withhold only `pkg`; because the
    // omission is unattributable it must fail closed for every file.
    let except = CodeQuery::from_sexp(
        r#"(except
            (language python (function :name "helper"))
            (where "pkg/kept.py" (language python (function :name "other"))))"#,
    )
    .unwrap();
    let gaps = plan_refused_source_gaps(workspace.analyzer(), &except.plan, |_| true, None);
    assert!(gaps.withholds_all_difference_rows, "{gaps:#?}");
    assert!(
        gaps.diagnostics.iter().any(|gap| {
            gap.code == CodeQueryDiagnosticCode::SourceAdmissionRefused
                && gap.message.contains("pkg")
                && gap.withheld_rows_path.is_none()
        }),
        "{gaps:#?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
#[hardwon(
    "#17352: an undecodable directory must refuse every seed language while file leaves remain language-specific"
)]
fn non_utf8_listing_omissions_refuse_only_covering_languages() {
    use brokk_bifrost_core::analyzer::project::MultiRootProject;
    use std::os::unix::ffi::OsStrExt;
    use std::sync::Arc;

    for (name, directory, python_refused, java_refused) in [
        (b"pkg\xff".as_slice(), true, true, true),
        (b"x\xff.py", false, true, false),
        (b"n\xff", false, false, false),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let first = root.join("src");
        let second = root.join("other");
        std::fs::create_dir(&first).unwrap();
        std::fs::create_dir(&second).unwrap();
        std::fs::write(first.join("keep.py"), "def target():\n    pass\n").unwrap();
        std::fs::write(first.join("Keep.java"), "class Keep {}\n").unwrap();
        let path = first.join(std::ffi::OsStr::from_bytes(name));
        if directory {
            std::fs::create_dir(&path).unwrap();
            std::fs::write(path.join("Hidden.java"), "class Hidden {}\n").unwrap();
        } else {
            std::fs::write(path, "").unwrap();
        }
        let project = MultiRootProject::new(vec![first, second]).unwrap();
        let omissions =
            brokk_bifrost_core::analyzer::project::Project::all_files_with_omissions(&project)
                .unwrap()
                .omissions()
                .clone();
        let omitted = omissions
            .iter()
            .find(|omission| omission.path.to_str().is_none())
            .unwrap();
        for (language, expected) in [
            (Language::Python, python_refused),
            (Language::Java, java_refused),
        ] {
            assert_eq!(
                brokk_bifrost_analysis::analyzer::languages::omission_hides_source(
                    language, omitted
                ),
                expected
            );
        }
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(project),
            AnalyzerConfig::default(),
        )
        .unwrap();
        for (query, expected) in [
            (
                r#"(language python (function :name "target"))"#,
                python_refused,
            ),
            (
                r#"(where "src/**" (language python (function :name "target")))"#,
                python_refused,
            ),
            (r#"(language java (class :name "Keep"))"#, java_refused),
        ] {
            let query = CodeQuery::from_sexp(query).unwrap();
            let gaps = plan_refused_source_gaps(workspace.analyzer(), &query.plan, |_| true, None);
            assert_eq!(
                gaps.diagnostics
                    .iter()
                    .any(|gap| gap.code == CodeQueryDiagnosticCode::SourceAdmissionRefused),
                expected,
                "{name:?} {gaps:#?}"
            );
        }
    }
}

#[test]
#[hardwon(
    "#17169: an omitted build input was confined to its own path and dropped by a where scope"
)]
fn omitted_build_input_is_language_wide_and_unattributed() {
    use brokk_bifrost_analysis::analyzer::FileSetProject;
    use brokk_bifrost_core::analyzer::project::{
        WorkspaceFileOmission, WorkspaceFileOmissionReason,
    };
    use std::sync::Arc;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("src/lib.rs"), "pub fn helper() {}\n").unwrap();
    // The Cargo manifest decides which Rust sources the crate holds, so its
    // omission can change rows of `src/lib.rs` although it lies outside the
    // query's `where` scope.
    let project = FileSetProject::from_listing(
        root.clone(),
        [PathBuf::from("src/lib.rs")],
        vec![WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: PathBuf::from("Cargo.toml"),
            reason: WorkspaceFileOmissionReason::NotSupplied,
            bounded: None,
        }],
    )
    .with_live_sources_subset();
    let workspace =
        WorkspaceAnalyzer::build_ephemeral_footgun(Arc::new(project), AnalyzerConfig::default())
            .unwrap();

    let scoped =
        CodeQuery::from_sexp(r#"(where "src/**" (language rust (function :name "helper")))"#)
            .unwrap();
    let gaps = plan_refused_source_gaps(workspace.analyzer(), &scoped.plan, |_| true, None);
    assert!(
        gaps.diagnostics.iter().any(|gap| {
            gap.code == CodeQueryDiagnosticCode::SourceAdmissionRefused
                && gap.message.contains("Cargo.toml")
                && gap.withheld_rows_path.is_none()
        }),
        "{gaps:#?}"
    );

    // A per-file difference cannot confine the manifest to its own path.
    let except = CodeQuery::from_sexp(
        r#"(except
            (language rust (function :name "helper"))
            (where "src/lib.rs" (language rust (function :name "other"))))"#,
    )
    .unwrap();
    let gaps = plan_refused_source_gaps(workspace.analyzer(), &except.plan, |_| true, None);
    assert!(gaps.withholds_all_difference_rows, "{gaps:#?}");

    // A Python query is not affected by a Rust build input.
    let python = CodeQuery::from_sexp(r#"(language python (function :name "helper"))"#).unwrap();
    let gaps = plan_refused_source_gaps(workspace.analyzer(), &python.plan, |_| true, None);
    assert!(gaps.diagnostics.is_empty(), "{gaps:#?}");
}

#[test]
#[hardwon("#13956: Python-only reverse traversal cannot widen a seed to a refused Rust file")]
fn python_incoming_refusals_stay_in_python_domain() {
    let rust_refusal = InlineTestProject::new()
        .file("main.py", "import helper\n")
        .file("helper.py", "value = 1\n")
        .file(
            "src/refused.rs",
            format!("pub fn {}() {{}}\n", "x".repeat(20_000)),
        )
        .build();
    let rust_workspace = rust_refusal.workspace_analyzer(AnalyzerConfig::default());
    let rust_query = CodeQuery::from_json(&json!({
        "match":{"kind":"import"}, "where":["main.py"],
        "steps":[{"op":"python_import_cycles"}]
    }))
    .unwrap();
    let gaps =
        plan_refused_source_gaps(rust_workspace.analyzer(), &rust_query.plan, |_| true, None);
    assert!(gaps.paths.is_empty(), "{gaps:#?}");
    let result = execute_workspace(
        &rust_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &rust_query,
    );
    assert!(!result.results.is_empty(), "{result:#?}");
    assert!(
        result
            .diagnostics
            .iter()
            .all(|gap| gap.code() != CodeQueryDiagnosticCode::SourceAdmissionRefused),
        "{result:#?}"
    );

    let project = InlineTestProject::new()
        .file("main.py", "import helper\n")
        .file("helper.py", "value = 1\n")
        .file(
            "refused.py",
            format!("def {}():\n    pass\n", "x".repeat(20_000)),
        )
        .file(
            "src/refused.rs",
            format!("pub fn {}() {{}}\n", "x".repeat(20_000)),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let operand = json!({
        "match":{"kind":"import"},
        "where":["main.py"],
        "steps":[{"op":"python_import_cycles"}]
    });
    let query = CodeQuery::from_json(&operand).unwrap();
    let gaps = plan_refused_source_gaps(workspace.analyzer(), &query.plan, |_| true, None);
    assert_eq!(gaps.paths, ["refused.py"], "{gaps:#?}");
    assert_eq!(gaps.diagnostics[0].withheld_rows_path, None);
    let rust_only = plan_refused_source_gaps(
        workspace.analyzer(),
        &query.plan,
        |path| path.ends_with(".rs"),
        None,
    );
    assert!(rust_only.paths.is_empty(), "{rust_only:#?}");
    let except =
        CodeQuery::from_json(&json!({"except":[operand.clone(),operand.clone()]})).unwrap();
    let rust_only = plan_refused_source_gaps(
        workspace.analyzer(),
        &except.plan,
        |path| path.ends_with(".rs"),
        None,
    );
    assert!(
        rust_only.paths.is_empty() && !rust_only.withholds_all_difference_rows,
        "{rust_only:#?}"
    );
    let both = CodeQuery::from_json(&json!({
        "match":{"kind":"import"},"where":["main.py"],
        "steps":[{"op":"python_import_cycles"},{"op":"enclosing_decl"},{"op":"references_of"}]
    }))
    .unwrap();
    let gaps = plan_refused_source_gaps(workspace.analyzer(), &both.plan, |_| true, None);
    assert_eq!(gaps.paths, ["refused.py"], "{gaps:#?}");
    let ancestor = CodeQuery::from_json(&json!({
        "union":[operand.clone(),operand],
        "steps":[{"op":"enclosing_decl"},{"op":"references_of"}]
    }))
    .unwrap();
    let gaps = plan_refused_source_gaps(workspace.analyzer(), &ancestor.plan, |_| true, None);
    assert_eq!(gaps.paths, ["refused.py"], "{gaps:#?}");
    let rust_seed = CodeQuery::from_json(&json!({
        "languages":["rust"],"match":{"kind":"import"},"where":["main.py"],
        "steps":[{"op":"python_import_cycles"}]
    }))
    .unwrap();
    let gaps = plan_refused_source_gaps(workspace.analyzer(), &rust_seed.plan, |_| true, None);
    assert!(gaps.paths.is_empty(), "{gaps:#?}");
}

#[test]
#[hardwon(
    "#13970: a refusal beside an inactive cfg target caused a duplicate global caller inventory gap"
)]
fn inactive_cfg_target_with_refused_source_has_no_extra_inventory_gap() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname='inactive_refusal'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "#[cfg(not(test))] pub fn helper() {}\nmod refused;\n",
        )
        .file(
            "src/refused.rs",
            format!("pub fn {}() {{ crate::helper(); }}\n", "x".repeat(20_000)),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let query = CodeQuery::from_json(&json!({
        "match": {"kind": "function", "name": "helper"},
        "where": ["src/lib.rs"],
        "steps": [{"op": "enclosing_decl"}, {"op": "call_sites_to"}],
        "result_detail": "full"
    }))
    .unwrap();
    let result = execute_workspace(&workspace, &flow, &query);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code() == CodeQueryDiagnosticCode::SourceAdmissionRefused),
        "{result:#?}"
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.message().contains("inactive") || d.message().contains("cfg")),
        "the inactive target must be observed: {result:#?}"
    );
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|d| d.message().contains("native incoming caller inventory")),
        "planner-owned source refusal must not add a global inventory gap: {result:#?}"
    );
}

#[test]
#[hardwon("#17663: non-Python source refusal poisoned an intrinsic Python selector")]
fn intrinsic_python_scope_excludes_unrelated_refusal() {
    let fixture = InlineTestProject::new()
        .file("main.py", "#if enabled:\n#    run_task()\nactive = True\n")
        .file(
            "src/refused.rs",
            format!("pub fn {}() {{}}\n", "x".repeat(20_000)),
        )
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    let broad = CodeQuery::from_source("(comment)").unwrap();
    let gaps = plan_refused_source_gaps(workspace.analyzer(), &broad.plan, |_| true, None);
    assert!(
        gaps.paths.iter().any(|path| path.ends_with("refused.rs")),
        "fixture must refuse Rust: {gaps:#?}"
    );
    let query = CodeQuery::from_source("(python-commented-out-code (comment))").unwrap();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert!(
        !result.results.is_empty(),
        "Python production path must run: {result:#?}"
    );
    assert!(
        result
            .diagnostics
            .iter()
            .all(|gap| gap.code() != CodeQueryDiagnosticCode::SourceAdmissionRefused),
        "{result:#?}"
    );
}

#[test]
#[hardwon(
    "#18221: Java forward and hierarchy resolvers checked on-demand imports before the same package"
)]
fn java_same_package_type_shadows_on_demand_import() {
    for (import, expected) in [("import q.*;", "p"), ("import q.Foo;", "q")] {
        let project = InlineTestProject::with_language(Language::Java)
            .file("p/User.java", format!("package p; {import} class User extends Foo {{ void run(Foo arg) {{ new Foo().m(); arg.m(); }} }}"))
            .file("p/Foo.java", "package p; public class Foo { public void m() {} }")
            .file("q/Foo.java", "package q; public class Foo { public void m() {} }")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
        for (query, count) in [
            (
                json!({"languages":["java"],"match":{"kind":"class","name":"User"},"where":["p/User.java"],"steps":[{"op":"enclosing_decl"},{"op":"supertypes"}],"result_detail":"full"}),
                1,
            ),
            (
                json!({"languages":["java"],"where":["p/User.java"],"occurrences":{"role":["member_position"]},"steps":[{"op":"candidates_of"}],"result_detail":"full"}),
                2,
            ),
        ] {
            let result =
                execute_workspace(&workspace, &flow, &CodeQuery::from_json(&query).unwrap());
            assert_eq!(result.results.len(), count, "{}", result.render_text());
            for item in &result.results {
                let rendered = serde_json::to_value(item).unwrap().to_string();
                assert!(
                    rendered.contains(&format!("{expected}/Foo.java")),
                    "{rendered}"
                );
            }
        }
        let selection = CodeQuery::from_json(&json!({"languages":["java"],"where":["p/User.java"],"occurrences":{"role":["member_position"]},"steps":[{"op":"member_selection"}],"result_detail":"full"})).unwrap();
        let result = execute_workspace(&workspace, &flow, &selection);
        assert_eq!(result.results.len(), 2, "{}", result.render_text());
        for item in &result.results {
            let CodeQueryResultValue::MemberSelection { value } = &item.value else {
                panic!("unexpected row: {item:?}")
            };
            assert_eq!(value.outcome, "selected", "{value:?}");
            assert_eq!(value.selected_count, 1, "{value:?}");
        }
    }
}

#[test]
#[hardwon("#18221: Java on-demand ambiguity must count indexed bindings, not written imports")]
fn java_wildcard_type_tier_counts_indexed_bindings() {
    for (competing, hidden) in [(false, false), (true, false), (false, true)] {
        let project = InlineTestProject::with_language(Language::Java)
            .file("p/User.java", "package p; import q.*; import r.*; class User extends Foo { void run(Foo arg) { new Foo().m(); arg.m(); } }")
            .file("q/Foo.java", "package q; public class Foo { public void m() {} }")
            .file("r/Other.java", "package r; public class Other {}")
            .file("r/Foo.java", if competing { "package r; public class Foo { public void m() {} }" } else if hidden { "package r; class Foo { public void m() {} }" } else { "package r; class OtherFoo {}" })
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
        let query = CodeQuery::from_json(&json!({"languages":["java"],"match":{"kind":"class","name":"User"},"where":["p/User.java"],"steps":[{"op":"enclosing_decl"},{"op":"supertypes"}],"result_detail":"full"})).unwrap();
        let result = execute_workspace(&workspace, &flow, &query);
        if competing {
            assert_ne!(result.results.len(), 1, "{}", result.render_text());
        } else {
            assert_eq!(result.results.len(), 1, "{}", result.render_text());
            assert!(
                serde_json::to_value(&result.results[0])
                    .unwrap()
                    .to_string()
                    .contains("q/Foo.java")
            );
        }
        let query = CodeQuery::from_json(&json!({"languages":["java"],"where":["p/User.java"],"occurrences":{"role":["member_position"]},"steps":[{"op":"member_selection"}],"result_detail":"full"})).unwrap();
        let selections = execute_workspace(&workspace, &flow, &query);
        assert_eq!(selections.results.len(), 2, "{}", selections.render_text());
        for item in &selections.results {
            let CodeQueryResultValue::MemberSelection { value } = &item.value else {
                panic!("unexpected selection: {item:?}")
            };
            assert_eq!(value.outcome == "selected", !competing, "{value:?}");
        }
    }
}

#[cfg(unix)]
#[test]
#[hardwon("#20874: omitted directory-link sources cover their resolution family")]
fn certified_directory_link_omissions_cover_language_families() {
    use brokk_bifrost_analysis::analyzer::selected_source_gaps::{
        RefusalCoverage, refused_source_coverage, refused_sources,
    };
    use std::os::unix::fs::symlink;
    let cases = [
        (
            "data/helper.js",
            "export function helper() {}\n",
            "src/main.ts",
            "export function main() {}\n",
            "typescript",
            Language::JavaScript,
        ),
        (
            "data/Helper.java",
            "class Helper {}\n",
            "src/Main.kt",
            "class Main\n",
            "kotlin",
            Language::Java,
        ),
        (
            "data/Helper.java",
            "class Helper {}\n",
            "src/Main.scala",
            "class Main\n",
            "scala",
            Language::Java,
        ),
        (
            "data/helper.h",
            "void helper();\n",
            "src/main.cpp",
            "void main_fn() {}\n",
            "cpp",
            Language::Cpp,
        ),
        (
            "data/helper.rs",
            "pub fn helper() {}\n",
            "src/main.rs",
            "fn main() {}\n",
            "rust",
            Language::Rust,
        ),
        (
            "data/helper.py",
            "def helper(): pass\n",
            "src/main.py",
            "def main(): pass\n",
            "python",
            Language::Python,
        ),
        (
            "data/helper.go",
            "package data\nfunc helper() {}\n",
            "src/main.go",
            "package main\nfunc main() {}\n",
            "go",
            Language::Go,
        ),
        (
            "data/Helper.cs",
            "class Helper {}\n",
            "src/Main.cs",
            "class Main {}\n",
            "csharp",
            Language::CSharp,
        ),
        (
            "data/helper.php",
            "<?php function helper() {}\n",
            "src/main.php",
            "<?php function main_fn() {}\n",
            "php",
            Language::Php,
        ),
        (
            "data/helper.rb",
            "def helper; end\n",
            "src/main.rb",
            "def main_fn; end\n",
            "ruby",
            Language::Ruby,
        ),
    ];
    for (target, contents, main, main_contents, language, owner) in cases {
        let project = InlineTestProject::new()
            .file(target, contents)
            .file(main, main_contents)
            .with_git()
            .build();
        symlink("data", project.root().join("link")).unwrap();
        project.commit("add link");
        let live = project.certified_project_dyn();
        let listing = live.all_files_with_omissions().unwrap();
        let row = listing
            .omissions()
            .iter()
            .find(|o| o.path == std::path::Path::new("link"))
            .unwrap();
        assert!(row.directory_entries.is_some(), "{target}: {row:?}");
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            live,
            brokk_bifrost_analysis::test_support::no_host_jdk_config(),
        )
        .unwrap();
        let analyzer = workspace.analyzer();
        let refused = refused_sources(analyzer);
        let expected_path = format!(
            "link/{}",
            std::path::Path::new(target)
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
        );
        let source = refused
            .iter()
            .find(|source| source.path == expected_path)
            .unwrap_or_else(|| panic!("{target}: {refused:?}"));
        assert_eq!(source.owner, Some(owner));
        if target == "data/helper.js" {
            let present = BTreeSet::from([Language::TypeScript]);
            let RefusalCoverage::Languages(languages) =
                refused_source_coverage(source, owner, &present)
            else {
                panic!("expected language coverage")
            };
            assert_eq!(languages, vec![Language::JavaScript, Language::TypeScript]);
        }
        let RefusalCoverage::Languages(covered) =
            refused_source_coverage(source, owner, &analyzer.languages())
        else {
            panic!("{target}: unexpected global gap")
        };
        let family = brokk_bifrost_analysis::analyzer::language_family::DiagnosticLanguageFamily::of_language(owner).unwrap();
        for member in family.languages() {
            assert!(covered.contains(member), "{target}: {covered:?}");
        }
        let query =
            CodeQuery::from_json(&json!({"languages":[language], "match":{"kind":"function"}}))
                .unwrap();
        let gaps = plan_refused_source_gaps(analyzer, &query.plan, |_| true, None);
        assert!(
            gaps.paths.contains(&expected_path),
            "{target}, {language}: {gaps:#?}"
        );
        let unrelated = if language == "rust" { "python" } else { "rust" };
        let query =
            CodeQuery::from_json(&json!({"languages":[unrelated], "match":{"kind":"function"}}))
                .unwrap();
        let gaps = plan_refused_source_gaps(analyzer, &query.plan, |_| true, None);
        assert!(
            !gaps.paths.contains(&expected_path),
            "{target}, {unrelated}: {gaps:#?}"
        );
    }
    let project = InlineTestProject::new()
        .file("src/main.ts", "export function main() {}\n")
        .file("data/a.js", "export function a() {}\n")
        .file("data/b.ts", "export function b() {}\n")
        .with_git()
        .build();
    symlink("data", project.root().join("link")).unwrap();
    project.commit("add link");
    let live = project.certified_project_dyn();
    let listing = live.all_files_with_omissions().unwrap();
    assert!(
        listing
            .omissions()
            .iter()
            .any(|o| o.path == std::path::Path::new("link") && o.directory_entries.is_some())
    );
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        live,
        brokk_bifrost_analysis::test_support::no_host_jdk_config(),
    )
    .unwrap();
    let refused = refused_sources(workspace.analyzer());
    assert_eq!(
        refused
            .iter()
            .filter(|source| source.path.starts_with("link/"))
            .count(),
        1,
        "{refused:?}"
    );
}

#[test]
#[hardwon("#20874: ordinary omitted sources cover their resolution family")]
fn ordinary_omitted_javascript_covers_typescript_seed() {
    use brokk_bifrost_analysis::analyzer::FileSetProject;
    use brokk_bifrost_core::analyzer::project::{
        WorkspaceFileOmission, WorkspaceFileOmissionReason,
    };
    use std::sync::Arc;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    std::fs::write(root.join("main.ts"), "export function main() {}\n").unwrap();
    let project = FileSetProject::from_listing(
        root,
        [PathBuf::from("main.ts")],
        vec![WorkspaceFileOmission {
            path: PathBuf::from("helper.js"),
            reason: WorkspaceFileOmissionReason::NotSupplied,
            link_target: None,
            bounded: None,
            directory_entries: None,
        }],
    )
    .with_live_sources_subset();
    let workspace =
        WorkspaceAnalyzer::build_ephemeral_footgun(Arc::new(project), AnalyzerConfig::default())
            .unwrap();
    let query =
        CodeQuery::from_json(&json!({"languages":["typescript"], "match":{"kind":"function"}}))
            .unwrap();
    let gaps = plan_refused_source_gaps(workspace.analyzer(), &query.plan, |_| true, None);
    assert!(gaps.paths.contains(&"helper.js".to_owned()), "{gaps:#?}");
}

#[cfg(unix)]
#[test]
#[hardwon("#20900: certified directory links hid language configuration inputs")]
fn certified_directory_link_configuration_coverage() {
    use std::os::unix::fs::symlink;
    let cases: &[(&str, &str, &str, &[&str])] = &[
        (
            "typescript",
            "src/main.ts",
            "export function main() {}\n",
            &[
                "package.json",
                "yarn.lock",
                "tsconfig.base.json",
                "jsconfig.json",
            ],
        ),
        (
            "rust",
            "src/main.rs",
            "fn main() {}\n",
            &["Cargo.lock", ".cargo/config.toml", "rust-toolchain.toml"],
        ),
        (
            "python",
            "src/main.py",
            "def main(): pass\n",
            &[
                "pyproject.toml",
                "setup.cfg",
                ".python-version",
                "uv.lock",
                "requirements.txt",
            ],
        ),
        (
            "kotlin",
            "src/Main.kt",
            "class Main\n",
            &[
                "pom.xml",
                "build.gradle.kts",
                "libs.versions.toml",
                "build.sbt",
                ".java-version",
            ],
        ),
        (
            "csharp",
            "src/Main.cs",
            "class Main {}\n",
            &["Directory.Build.props", "packages.lock.json"],
        ),
        (
            "ruby",
            "src/main.rb",
            "def main; end\n",
            &["Gemfile", "sig/types.rbs"],
        ),
        (
            "cpp",
            "src/main.cpp",
            "void main_fn() {}\n",
            &["compile_commands.json", "notes.txt"],
        ),
        (
            "php",
            "src/main.php",
            "<?php function main_fn() {}\n",
            &["x.inc"],
        ),
        (
            "go",
            "src/main.go",
            "package main\nfunc main() {}\n",
            &["go.mod"],
        ),
    ];
    for &(language, main, contents, paths) in cases {
        for path in paths.iter().copied().chain(std::iter::once("README.md")) {
            let target = format!("data/{path}");
            let project = InlineTestProject::new()
                .file(main, contents)
                .file(&target, "fixture\n")
                .with_git()
                .build();
            symlink("data", project.root().join("link")).unwrap();
            project.commit("add link");
            let live = project.certified_project_dyn();
            assert!(
                live.all_files_with_omissions()
                    .unwrap()
                    .omissions()
                    .iter()
                    .any(
                        |o| o.path == std::path::Path::new("link") && o.directory_entries.is_some()
                    )
            );
            let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
                live,
                brokk_bifrost_analysis::test_support::no_host_jdk_config(),
            )
            .unwrap();
            let query =
                CodeQuery::from_json(&json!({"languages":[language], "match":{"kind":"function"}}))
                    .unwrap();
            let gaps = plan_refused_source_gaps(workspace.analyzer(), &query.plan, |_| true, None);
            let expected = path != "README.md" || matches!(language, "cpp" | "php");
            assert_eq!(
                gaps.paths.iter().any(|p| p.starts_with("link/")),
                expected,
                "{language} {path}: {gaps:#?}"
            );
            if language == "typescript" && path == "package.json" {
                let query = CodeQuery::from_json(&json!({"match":{"kind":"function"}})).unwrap();
                let gaps =
                    plan_refused_source_gaps(workspace.analyzer(), &query.plan, |_| true, None);
                assert!(
                    gaps.paths.iter().any(|p| p.starts_with("link/")),
                    "{gaps:#?}"
                );
            }
        }
    }
}

#[test]
#[hardwon("#20900: configuration coverage must not spill into unrelated narrowed families")]
fn directory_link_configuration_families_do_not_overlap() {
    use brokk_bifrost_analysis::analyzer::language_family::DiagnosticLanguageFamily;
    use brokk_bifrost_analysis::analyzer::languages::language_support;
    let project = InlineTestProject::new()
        .file("src/main.ts", "export function main() {}\n")
        .build();
    let _workspace = project
        .certified_workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
    let root = project.root();
    let languages = [
        Language::Java,
        Language::Kotlin,
        Language::Scala,
        Language::JavaScript,
        Language::TypeScript,
        Language::Rust,
        Language::Python,
        Language::CSharp,
        Language::Ruby,
    ];
    for path in [
        "package.json",
        "yarn.lock",
        "tsconfig.base.json",
        "jsconfig.json",
        "Cargo.lock",
        ".cargo/config.toml",
        "rust-toolchain.toml",
        "pyproject.toml",
        "setup.cfg",
        ".python-version",
        "uv.lock",
        "requirements.txt",
        "pom.xml",
        "build.gradle.kts",
        "libs.versions.toml",
        ".bifrost/jvm-toolchains.json",
        "Directory.Build.props",
        "packages.lock.json",
        "Gemfile",
        "sig/types.rbs",
    ] {
        let file = ProjectFile::new(root, path);
        let families: std::collections::HashSet<_> = languages
            .iter()
            .filter(|language| {
                language_support(**language)
                    .expect("language support registered")
                    .directory_link_entry_requires_coverage(&file)
            })
            .filter_map(|language| DiagnosticLanguageFamily::of_language(*language))
            .collect();
        assert_eq!(families.len(), 1, "{path}: {families:?}");
    }
    let file = ProjectFile::new(root, ".tool-versions");
    let families: std::collections::HashSet<_> = languages
        .iter()
        .filter(|language| {
            language_support(**language)
                .unwrap()
                .directory_link_entry_requires_coverage(&file)
        })
        .filter_map(|language| DiagnosticLanguageFamily::of_language(*language))
        .collect();
    assert_eq!(
        families,
        std::collections::HashSet::from([
            DiagnosticLanguageFamily::Jvm,
            DiagnosticLanguageFamily::Ruby
        ])
    );
}

#[cfg(unix)]
#[test]
#[hardwon("#20900: a shared directory link must cover both PHP includes and JS configuration")]
fn certified_directory_link_covers_php_and_typescript() {
    use std::os::unix::fs::symlink;
    let project = InlineTestProject::new()
        .file("src/main.ts", "export function main() {}\n")
        .file("src/main.php", "<?php function main_fn() {}\n")
        .file("data/package.json", "{}\n")
        .file("data/x.inc", "<?php function x() {}\n")
        .with_git()
        .build();
    symlink("data", project.root().join("link")).unwrap();
    project.commit("add link");
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        project.certified_project_dyn(),
        brokk_bifrost_analysis::test_support::no_host_jdk_config(),
    )
    .unwrap();
    for language in ["php", "typescript"] {
        let query =
            CodeQuery::from_json(&json!({"languages":[language], "match":{"kind":"function"}}))
                .unwrap();
        let gaps = plan_refused_source_gaps(workspace.analyzer(), &query.plan, |_| true, None);
        assert!(
            gaps.paths.iter().any(|p| p.starts_with("link/")),
            "{language}: {gaps:#?}"
        );
    }
}

#[cfg(unix)]
#[test]
#[hardwon("#20900: shared tool version files affect both JVM and Ruby")]
fn certified_directory_link_shared_tool_versions() {
    use std::os::unix::fs::symlink;
    let project = InlineTestProject::new()
        .file("src/Main.kt", "class Main\n")
        .file("src/main.rb", "def main; end\n")
        .file("src/main.ts", "export function main() {}\n")
        .file("data/.tool-versions", "java 21\nruby 3.3\n")
        .with_git()
        .build();
    symlink("data", project.root().join("link")).unwrap();
    project.commit("add link");
    let live = project.certified_project_dyn();
    assert!(
        live.all_files_with_omissions()
            .unwrap()
            .omissions()
            .iter()
            .any(|o| o.path == std::path::Path::new("link") && o.directory_entries.is_some())
    );
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        live,
        brokk_bifrost_analysis::test_support::no_host_jdk_config(),
    )
    .unwrap();
    for (language, expected) in [("kotlin", true), ("ruby", true), ("typescript", false)] {
        let query =
            CodeQuery::from_json(&json!({"languages":[language], "match":{"kind":"function"}}))
                .unwrap();
        let gaps = plan_refused_source_gaps(workspace.analyzer(), &query.plan, |_| true, None);
        assert_eq!(
            gaps.paths.iter().any(|p| p.starts_with("link/")),
            expected,
            "{language}: {gaps:#?}"
        );
    }
}

#[cfg(unix)]
#[test]
#[hardwon("#20900: unfiltered shared scope uses certified-link language coverage")]
fn certified_directory_link_scope_with_no_language_filter() {
    use brokk_bifrost_analysis::analyzer::selected_source_gaps::{
        refused_source_covers_scope, refused_sources,
    };
    use std::os::unix::fs::symlink;
    let project = InlineTestProject::new()
        .file("main.ts", "export function main() {}\n")
        .file("main.php", "<?php function main_fn() {}\n")
        .file("data/package.json", "{}\n")
        .file("data/README.md", "hello\n")
        .with_git()
        .build();
    symlink("data", project.root().join("link")).unwrap();
    project.commit("add link");
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        project.certified_project_dyn(),
        brokk_bifrost_analysis::test_support::no_host_jdk_config(),
    )
    .unwrap();
    let sources = refused_sources(workspace.analyzer());
    let present = BTreeSet::from([Language::TypeScript]);
    for (path, expected) in [("link/package.json", true), ("link/README.md", false)] {
        let source = sources
            .iter()
            .find(|s| s.path == path)
            .unwrap_or_else(|| panic!("{sources:?}"));
        assert!(source.via_symlink_dir().is_some());
        assert_eq!(
            refused_source_covers_scope(source, Language::TypeScript, &[], &present, |_| true),
            expected,
            "{path}"
        );
    }
}

#[cfg(unix)]
#[test]
#[hardwon("#20900: root JVM toolchains document behind a directory link needs coverage")]
fn certified_directory_link_root_jvm_toolchains() {
    use std::os::unix::fs::symlink;
    let project = InlineTestProject::new()
        .file("src/Main.kt", "class Main\n")
        .file(
            "data/jvm-toolchains.json",
            r#"{"schema_version":1,"source_toolchains":[]}"#,
        )
        .with_git()
        .build();
    symlink("data", project.root().join(".bifrost")).unwrap();
    project.commit("add link");
    let live = project.certified_project_dyn();
    assert!(
        live.all_files_with_omissions()
            .unwrap()
            .omissions()
            .iter()
            .any(|o| o.path == std::path::Path::new(".bifrost") && o.directory_entries.is_some())
    );
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        live,
        brokk_bifrost_analysis::test_support::no_host_jdk_config(),
    )
    .unwrap();
    let query = CodeQuery::from_json(&json!({"languages":["kotlin"], "match":{"kind":"function"}}))
        .unwrap();
    let gaps = plan_refused_source_gaps(workspace.analyzer(), &query.plan, |_| true, None);
    assert!(
        gaps.paths.iter().any(|p| p.starts_with(".bifrost/")),
        "{gaps:#?}"
    );
}

#[cfg(unix)]
#[test]
#[hardwon("#20900: hidden config extends targets must retain certified directory-link gaps")]
fn certified_directory_link_workspace_config_extends_targets() {
    use std::os::unix::fs::symlink;
    let cases = [
        (r#"{"extends":"./link/base.json"}"#, "base.json", None, true),
        (r#"{"extends":"./link/base"}"#, "base", None, true),
        (
            r#"{"extends":"./shared.json"}"#,
            "transitive.json",
            Some(r#"{"extends":"./link/transitive.json"}"#),
            true,
        ),
        ("{}", "unrelated.json", None, false),
        ("{", "unrelated.txt", None, true),
    ];
    for (config, hidden, shared, expected) in cases {
        let mut builder = InlineTestProject::new()
            .file("src/main.ts", "export function main() {}\n")
            .file("tsconfig.json", config)
            .file(format!("data/{hidden}"), "{}")
            .with_git();
        if let Some(shared) = shared {
            builder = builder.file("shared.json", shared);
        }
        let project = builder.build();
        symlink("data", project.root().join("link")).unwrap();
        project.commit("add link");
        let live = project.certified_project_dyn();
        assert!(
            live.all_files_with_omissions()
                .unwrap()
                .omissions()
                .iter()
                .any(|o| o.path == std::path::Path::new("link") && o.directory_entries.is_some())
        );
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            live,
            brokk_bifrost_analysis::test_support::no_host_jdk_config(),
        )
        .unwrap();
        for language in ["typescript", "javascript"] {
            let query =
                CodeQuery::from_json(&json!({"languages":[language], "match":{"kind":"function"}}))
                    .unwrap();
            let gaps = plan_refused_source_gaps(workspace.analyzer(), &query.plan, |_| true, None);
            assert_eq!(
                gaps.paths
                    .iter()
                    .any(|path| path == &format!("link/{hidden}")),
                expected,
                "{language} {config}: {gaps:#?}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
#[hardwon("#20900: request-scoped config targets coalesce and cancelled scans can retry")]
fn directory_link_targets_share_request_and_retry_after_cancel() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_core::analyzer::outer_request::OuterRequest;
    use brokk_bifrost_js_ts::tsconfig::WorkspaceConfigScanObserver;
    use std::sync::Arc;
    let project = InlineTestProject::new()
        .file("src/main.ts", "export function main() {}\n")
        .file("src/main.js", "export function other() {}\n")
        .file("tsconfig.json", r#"{"extends":"./link/base.json"}"#)
        .file("data/base.json", "{}")
        .with_git()
        .build();
    std::os::unix::fs::symlink("data", project.root().join("link")).unwrap();
    project.commit("add link");
    let live = project.certified_project_dyn();
    assert!(
        live.all_files_with_omissions()
            .unwrap()
            .omissions()
            .iter()
            .any(|o| o.path == std::path::Path::new("link") && o.directory_entries.is_some())
    );
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        live,
        brokk_bifrost_analysis::test_support::no_host_jdk_config(),
    )
    .unwrap();
    let analyzer = workspace.analyzer();
    let js =
        CodeQuery::from_json(&json!({"languages":["javascript"], "match":{"kind":"function"}}))
            .unwrap();
    let ts =
        CodeQuery::from_json(&json!({"languages":["typescript"], "match":{"kind":"function"}}))
            .unwrap();
    let observer = WorkspaceConfigScanObserver::new();
    let _ = brokk_bifrost_analysis::analyzer::selected_source_gaps::refused_sources(analyzer);
    assert_eq!(observer.count(), 1);
    let _ = brokk_bifrost_analysis::analyzer::selected_source_gaps::refused_sources(analyzer);
    assert_eq!(observer.count(), 2);
    let request = OuterRequest::new();
    let _scope = AnalyzerQueryScope::with_outer_request(analyzer, Arc::clone(&request));
    let token = CancellationToken::new();
    token.cancel();
    assert!(plan_refused_source_gaps(analyzer, &ts.plan, |_| true, Some(&token)).cancelled);
    assert_eq!(observer.count(), 2);
    let mid_token = CancellationToken::new();
    let mid = mid_token.clone();
    observer.on_next_scan(move || mid.cancel());
    assert!(plan_refused_source_gaps(analyzer, &ts.plan, |_| true, Some(&mid_token)).cancelled);
    assert_eq!(observer.count(), 3);
    for query in [&js, &ts] {
        let gaps = plan_refused_source_gaps(analyzer, &query.plan, |_| true, None);
        assert!(
            !gaps.cancelled && gaps.paths.contains(&"link/base.json".to_owned()),
            "{gaps:?}"
        );
    }
    assert_eq!(observer.count(), 4);
    request.close();
}

#[cfg(unix)]
#[test]
#[hardwon("#20900: request memo cannot retain a changed host extends chain across requests")]
fn directory_link_targets_reobserve_host_preset_across_requests() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_core::analyzer::outer_request::OuterRequest;
    use brokk_bifrost_js_ts::tsconfig::WorkspaceConfigScanObserver;
    use std::sync::Arc;
    let project = InlineTestProject::new()
        .file("src/main.ts", "export function main() {}\n")
        .file("tsconfig.json", r#"{"extends":"preset/tsconfig.json"}"#)
        .file("data/secret-base.json", "{}")
        .file("data/README.md", "hi\n")
        .file(".gitignore", "node_modules/\n")
        .with_git()
        .build();
    std::os::unix::fs::symlink("data", project.root().join("link")).unwrap();
    project.commit("add link");
    let host_preset = project.root().join("node_modules/preset/tsconfig.json");
    std::fs::create_dir_all(host_preset.parent().unwrap()).unwrap();
    std::fs::write(&host_preset, "{}").unwrap();
    // RevisionImageProject::from_tree deliberately leaves directory links uncertified (#20757, #20826).
    let live = project.certified_project_dyn();
    let listing = live.all_files_with_omissions().unwrap();
    assert!(
        listing
            .omissions()
            .iter()
            .any(|o| o.path == std::path::Path::new("link") && o.directory_entries.is_some())
    );
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        live,
        brokk_bifrost_analysis::test_support::no_host_jdk_config(),
    )
    .unwrap();
    let analyzer = workspace.analyzer();
    let generation = analyzer.project().analysis_generation();
    let epoch = brokk_bifrost_core::analyzer::project::analyzer_input_epoch();
    let observer = WorkspaceConfigScanObserver::new();
    let query =
        CodeQuery::from_json(&json!({"languages":["typescript"], "match":{"kind":"function"}}))
            .unwrap();
    for (i, expected) in [false, true].into_iter().enumerate() {
        if expected {
            std::fs::write(&host_preset, r#"{"extends":"../../link/secret-base.json"}"#).unwrap();
        }
        let request = OuterRequest::new();
        {
            let _scope = AnalyzerQueryScope::with_outer_request(analyzer, Arc::clone(&request));
            let gaps = plan_refused_source_gaps(analyzer, &query.plan, |_| true, None);
            assert_eq!(
                gaps.paths.contains(&"link/secret-base.json".to_owned()),
                expected,
                "{gaps:?}"
            );
        }
        request.close();
        assert_eq!(analyzer.project().analysis_generation(), generation);
        assert_eq!(
            brokk_bifrost_core::analyzer::project::analyzer_input_epoch(),
            epoch
        );
        assert_eq!(observer.count(), i + 1);
    }
}

/// A workspace whose committed `link` directory symlink points at `data`.
#[cfg(unix)]
fn directory_link_workspace(files: &[(&str, &str)]) -> (impl Sized + use<>, WorkspaceAnalyzer) {
    let project = files
        .iter()
        .fold(InlineTestProject::new(), |project, &(path, source)| {
            project.file(path, source)
        })
        .with_git()
        .build();
    std::os::unix::fs::symlink("data", project.root().join("link")).unwrap();
    project.commit("add link");
    // The generation keeps its path evidence only when the ignore rules are
    // older than the two seconds in which their timestamps are ambiguous.
    std::thread::sleep(std::time::Duration::from_millis(2100));
    let live = project.certified_project_dyn();
    assert!(
        live.all_files_with_omissions()
            .unwrap()
            .omissions()
            .iter()
            .any(|o| o.path == std::path::Path::new("link") && o.directory_entries.is_some())
    );
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        live,
        brokk_bifrost_analysis::test_support::no_host_jdk_config(),
    )
    .unwrap();
    (project, workspace)
}

/// Whether a query over all functions of `language` reports `link/<hidden>`.
#[cfg(unix)]
fn reports_linked_path(workspace: &WorkspaceAnalyzer, language: &str, hidden: &str) -> bool {
    let query = CodeQuery::from_json(&json!({"languages":[language], "match":{"kind":"function"}}))
        .unwrap();
    let gaps = plan_refused_source_gaps(workspace.analyzer(), &query.plan, |_| true, None);
    assert!(!gaps.cancelled);
    gaps.paths.contains(&format!("link/{hidden}"))
}

#[cfg(unix)]
#[test]
#[hardwon("#22680: any data file behind a directory link made every Go query incomplete")]
fn go_directory_link_covers_only_go_inputs() {
    let embed =
        "package app\n\nimport \"embed\"\n\n//go:embed link/a.txt link\nvar data embed.FS\n";
    for source in ["package app\n", embed] {
        let (_project, workspace) = directory_link_workspace(&[
            ("go.mod", "module example.com/app\n\ngo 1.22\n"),
            ("app.go", source),
            ("data/a.txt", "\n"),
        ]);
        assert!(!reports_linked_path(&workspace, "go", "a.txt"), "{source}");
    }
    let (_project, workspace) = directory_link_workspace(&[
        ("go.mod", "module example.com/app\n\ngo 1.22\n"),
        ("app.go", "package app\n"),
        ("data/a.txt", "\n"),
        ("data/x.go", "package hidden\n"),
    ]);
    assert!(reports_linked_path(&workspace, "go", "x.go"));
}

#[test]
fn go_directory_link_requires_every_file_the_go_command_reads() {
    let support = brokk_bifrost_analysis::analyzer::languages::language_support(Language::Go)
        .expect("language support registered");
    let root = brokk_bifrost_core::test_support::absolute_test_root("project");
    for (path, expected) in [
        ("link/x.go", true),
        ("link/go.mod", true),
        ("link/go.work.sum", true),
        ("link/vendor/modules.txt", true),
        ("link/vendor/dep/data.txt", true),
        ("link/asm.s", true),
        ("link/bridge.syso", true),
        ("link/bridge.hxx", true),
        ("link/bridge.swigcxx", true),
        ("link/1.log.gz", false),
        ("link/README.md", false),
    ] {
        assert_eq!(
            support.directory_link_entry_requires_coverage(&ProjectFile::new(&root, path)),
            expected,
            "{path}"
        );
    }
}

/// A plan for the callers of every function that `paths` selects, naming no
/// language.
fn callers_in(paths: serde_json::Value) -> serde_json::Value {
    json!({
        "match":{"kind":"function"},
        "where":paths,
        "steps":[{"op":"enclosing_decl"},{"op":"callers"}]
    })
}

#[test]
#[hardwon("#22680: a path-scoped callers query reported refused files of unrelated languages")]
fn path_scope_bounds_reverse_discovery_to_the_families_it_selects() {
    let long = "x".repeat(20_000);
    let project = InlineTestProject::new()
        .file("go.mod", "module example.com/app\n\ngo 1.22\n")
        .file(
            "foo.go",
            "package app\n\nfunc helper() {}\n\nfunc use() { helper() }\n",
        )
        .file("other.go", format!("package app\n\nfunc {long}() {{}}\n"))
        .file("web/foo.ts", "export function helper() {}\n")
        .file("web/other.js", format!("export function {long}() {{}}\n"))
        .file("native/main.cc", "#include \"parts.inc\"\n")
        .file("native/parts.inc", "int part() { return 1; }\n")
        .file("native/other.cc", format!("int {long}() {{ return 1; }}\n"))
        .file("README.md", "# App\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let gaps = |query: &serde_json::Value| {
        let query = CodeQuery::from_json(query).unwrap();
        let gaps = plan_refused_source_gaps(analyzer, &query.plan, |_| true, None);
        assert!(!gaps.cancelled);
        gaps
    };
    const CPP: &str = "native/other.cc";
    const GO: &str = "other.go";
    const JS: &str = "web/other.js";
    for (paths, expected) in [
        (json!(["foo.go"]), vec![GO]),
        // JavaScript and TypeScript are one family.
        (json!(["web/foo.ts"]), vec![JS]),
        (json!(["native/main.cc"]), vec![CPP]),
        // No extension names the language of an adopted include fragment.
        (json!(["native/parts.inc"]), vec![CPP, GO, JS]),
        // A directory or a glob can select a file of any language.
        (json!(["web"]), vec![CPP, GO, JS]),
        (json!(["*.go"]), vec![CPP, GO, JS]),
        (json!(["foo.go", "web/*"]), vec![CPP, GO, JS]),
        (json!(["foo.go", "web/foo.ts"]), vec![GO, JS]),
        // The scope selects a refused file, so its language counts too.
        (json!(["foo.go", "web/other.js"]), vec![GO, JS]),
        (json!(["web/other.js"]), vec![JS]),
        (json!(["*"]), vec![CPP, GO, JS]),
        // Nothing owns the selected file, so no language can be ruled out.
        (json!(["README.md"]), vec![CPP, GO, JS]),
        (json!(["absent.go"]), vec![CPP, GO, JS]),
    ] {
        assert_eq!(gaps(&callers_in(paths.clone())).paths, expected, "{paths}");
    }
    let unscoped = json!({
        "match":{"kind":"function"},
        "steps":[{"op":"enclosing_decl"},{"op":"callers"}]
    });
    assert_eq!(gaps(&unscoped).paths, [CPP, GO, JS]);

    // Each seed has its own bound, with the step inside or above the branches.
    let (go, ts) = (json!(["foo.go"]), json!(["web/foo.ts"]));
    let seed = |paths: &serde_json::Value| json!({"match":{"kind":"function"},"where":paths});
    for union in [
        json!({"union":[callers_in(go.clone()), callers_in(ts.clone())]}),
        json!({
            "union":[seed(&go), seed(&ts)],
            "steps":[{"op":"enclosing_decl"},{"op":"callers"}]
        }),
    ] {
        assert_eq!(gaps(&union).paths, [GO, JS], "{union}");
    }

    // The bound also decides which refusals can hide rows of an exclusion.
    let except = json!({"except":[callers_in(go.clone()), callers_in(go)]});
    let query = CodeQuery::from_json(&except).unwrap();
    for admit_go in [false, true] {
        let gaps = plan_refused_source_gaps(
            analyzer,
            &query.plan,
            |path| admit_go || !path.ends_with(".go"),
            None,
        );
        assert_eq!(gaps.withholds_all_difference_rows, admit_go, "{gaps:#?}");
        assert_eq!(!gaps.paths.is_empty(), admit_go, "{gaps:#?}");
    }
}

#[test]
#[hardwon("#22680: a refused JavaScript bundle made a Go callers query incomplete")]
fn path_scoped_go_callers_complete_beside_refused_javascript() {
    let run = |refused: &str, source: String| {
        let project = InlineTestProject::new()
            .file("go.mod", "module example.com/app\n\ngo 1.22\n")
            .file(
                "foo.go",
                "package app\n\nfunc helper() {}\n\nfunc use() { helper() }\n",
            )
            .file("docs/app.js", "export function main() {}\n")
            .file(refused, source)
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let query = CodeQuery::from_json(&json!({
            "match":{"kind":"function","name":"helper"},
            "where":["foo.go"],
            "steps":[{"op":"enclosing_decl"},{"op":"callers"}]
        }))
        .unwrap();
        execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        )
    };
    let long = "x".repeat(20_000);
    let result = run("docs/d3.min.js", format!("function {long}() {{}}\n"));
    assert_eq!(result.results.len(), 1, "{result:#?}");
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Complete),
        "{result:#?}"
    );
    let result = run("other.go", format!("package app\n\nfunc {long}() {{}}\n"));
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{result:#?}"
    );
}

/// Ruling a language out must not make the answer depend on that language's
/// files (#14646), even beside a directory link.
#[cfg(unix)]
#[test]
fn path_scope_bounds_discovery_without_reading_the_workspace() {
    let refused = format!("function {}() {{}}\n", "x".repeat(20_000));
    let (_project, workspace) = directory_link_workspace(&[
        ("go.mod", "module example.com/app\n\ngo 1.22\n"),
        ("foo.go", "package app\n\nfunc helper() {}\n"),
        ("docs/app.js", "export function main() {}\n"),
        ("docs/d3.min.js", &refused),
        ("data/1.log.gz", "\n"),
    ]);
    let analyzer = workspace.analyzer();
    let plan_gaps = |paths| {
        let query = CodeQuery::from_json(&callers_in(paths)).unwrap();
        plan_refused_source_gaps(analyzer, &query.plan, |_| true, None).paths
    };
    assert_eq!(plan_gaps(json!(["*"])), ["docs/d3.min.js"]);
    let (paths, reads) =
        brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(analyzer, || {
            plan_gaps(json!(["foo.go"]))
        });
    assert!(paths.is_empty(), "{paths:?}");
    assert!(reads.is_empty(), "{:?}", reads.keys());
    assert_eq!(reads.unattributed_reads(), 0);
}

/// An entry that looks like a Go file can still select files of other
/// languages: below a directory of that name or, on Unix, through a file name
/// whose backslash is displayed as `/`.
#[test]
fn path_scope_with_paths_below_its_file_name_does_not_bound_discovery() {
    let refused = format!("function {}() {{}}\n", "x".repeat(20_000));
    let gaps = |files: &[(&str, &str)]| {
        let workspace = files
            .iter()
            .fold(InlineTestProject::new(), |project, &(path, source)| {
                project.file(path, source)
            })
            .file("go.mod", "module example.com/app\n\ngo 1.22\n")
            .file("main.go", "package app\n")
            .file("docs/d3.min.js", refused.as_str())
            .build()
            .certified_workspace_analyzer(AnalyzerConfig::default());
        let query = CodeQuery::from_json(&callers_in(json!(["foo.go"]))).unwrap();
        plan_refused_source_gaps(workspace.analyzer(), &query.plan, |_| true, None).paths
    };
    let go = ("foo.go", "package app\n\nfunc helper() {}\n");
    let js = "export function helper() {}\n";
    assert!(gaps(&[go]).is_empty());
    assert_eq!(gaps(&[("foo.go/entry.js", js)]), ["docs/d3.min.js"]);
    // The extra file is a gap itself. Admitted or refused, it also keeps every
    // language, so the refused bundle is reported too.
    #[cfg(unix)]
    for extra in [js, &refused] {
        assert_eq!(
            gaps(&[go, (r"foo.go\extra.js", extra)]),
            ["docs/d3.min.js", r"foo.go\extra.js"]
        );
    }
}
