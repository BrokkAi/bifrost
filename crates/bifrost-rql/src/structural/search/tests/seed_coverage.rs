use super::*;
use brokk_bifrost_test_macros::hardwon;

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
fn selected_unindexed_overlay_scans_buffer_with_content_keyed_reuse() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let good = ProjectFile::new(root.clone(), "good.py");
    good.write("def keep():\n    return 1\n")
        .expect("write initial source");
    let overlay = Arc::new(OverlayProject::new(Arc::new(TestProject::new(
        root,
        Language::Python,
    ))));
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        Arc::clone(&overlay) as Arc<dyn crate::analyzer::Project>,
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

    // Replace good.py in the overlay with valid Python containing `target`
    // without rebuilding the workspace (unindexed overlay). The selected seed
    // must scan the live buffer rather than answering from stale postings,
    // supply the row cleanly, and preserve content-keyed reuse (zero execution
    // dependences, keyed by the overlay's blob OID).
    let updated_source = "def target():\n    return 2\n";
    let expected_oid =
        git2::Oid::hash_object(git2::ObjectType::Blob, updated_source.as_bytes()).expect("oid");
    assert!(overlay.set(good.abs_path(), updated_source.to_owned()));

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
        "selected unindexed overlay must scan the live buffer and supply the row: {scoped:#?}"
    );
    assert_eq!(
        code_query_completion(scoped.truncated, &scoped.diagnostics),
        CodeQueryCompletion::Complete,
        "valid unindexed overlay scan must complete with no gap: {scoped:#?}"
    );
    assert_eq!(
        ledger.execution_dependences(),
        0,
        "readable unindexed overlay scan is content-determined and must preserve reuse"
    );
    assert!(
        ledger.keys().iter().any(|key| matches!(
            key,
            crate::analyzer::ReadKey::File { rel_path, blob, .. }
                if rel_path.as_ref() == "good.py" && *blob == expected_oid
        )),
        "overlay scan must record ReadKey::File for the overlay's live blob OID: {:?}",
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
fn except_reports_missing_go_value_references_in_its_subtrahend() {
    let project = InlineTestProject::with_language(Language::Go)
        .file(
            "p.go",
            "package p; func g(v int) {}; func f(x int) { g(x) }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp(
        "(except (file-of (language go (occurrences))) (file-of (occurrences-in :role value_reference (language go (call)))))",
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
        } else {
            assert!(
                result.result.diagnostics.iter().any(|gap| {
                    gap.code() == CodeQueryDiagnosticCode::SourceAdmissionRefused
                        && gap.withheld_rows_path().is_none()
                }),
                "{result:#?}"
            );
        }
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
        "(except (file-of (language go (occurrences))) (file-of (occurrences-in (language go (call)))))",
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
                    && diagnostic.message().contains("value_reference")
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
        "(file-of (occurrences-in (language go (call))))) ",
        "(file-of (occurrences-in (language go (call)))))",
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
                    && diagnostic.message().contains("value_reference")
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
        "(except (file-of (occurrences-in :role value_reference (language go (call)))) ",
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
    "#15246: an undecoded Rust byte string must withhold only its file for a file-local exclusion"
)]
fn except_string_values_withhold_the_byte_string_file() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("clean.rs", r#"fn clean() { let url = "http://example.com"; }"#)
        .file(
            "bytes.rs",
            r#"fn dirty() { let url = "http://dirty.example"; let bytes = b"http://example.com"; }"#,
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
            .any(|row| row.file == project.file("bytes.rs")),
        "{candidates:#?}"
    );

    let local = format!("(language rust {template})");
    let nonlocal = format!(r#"(language rust (inside-decl (function :name "dirty") {template}))"#);
    for (exclusion, path) in [(&local, Some("bytes.rs")), (&nonlocal, None)] {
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
            "class Assignments { int f; void test() { f = f; } }",
            "(assignment)",
            r#"(assignment :left (identifier :name "f") :not (assignment :initializer_of (call)))"#,
            "structural role absence is incomplete",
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

    let refusals = plan_refused_source_gaps(analyzer, &query.plan, |_| true, None);
    assert!(!refusals.withholds_all_difference_rows);
    assert_eq!(refusals.paths, ["src/refused.rs"]);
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
                        && diagnostic.withheld_rows_path().is_none()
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
#[hardwon("#15324: file-scoped withholding may block only the affected file's union keys")]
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
            d.code() == CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete && d.branch() == [0, 1]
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
