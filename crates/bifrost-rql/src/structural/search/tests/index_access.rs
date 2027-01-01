use super::*;
use brokk_bifrost_test_macros::hardwon;

#[test]
fn import_gap_scans_debit_unrelated_rows_in_both_in_memory_modes() {
    use crate::analyzer::{AnalyzerQueryScope, QueryScope};
    use brokk_bifrost_analysis::analyzer::structural::derived_cache::{
        DerivedLayer, DerivedLayerBuildOutcome,
    };
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    for (path, contents) in [
        (
            "package.json",
            r##"{"imports":{"#x":["./first.vue","./fallback.ts"]}}"##,
        ),
        ("first.vue", "asset"),
        ("fallback.ts", "export const target = 1;"),
        ("a.ts", "import '#x';"),
        ("b.ts", "import '#x';"),
        ("other.ts", "export const other = 1;"),
    ] {
        ProjectFile::new(root.clone(), path)
            .write(contents)
            .unwrap();
    }
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        Arc::new(TestProject::new(root.clone(), Language::TypeScript)),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let analyzer = workspace.analyzer();
    let scope = AnalyzerQueryScope::new(analyzer);
    let mut local = RequestLocalDirectImportGraph::new(analyzer);
    assert!(!local.ensure_complete(analyzer, scope.token(), 100, 100, None));
    let built = build_direct_import_topology(
        analyzer,
        scope.token(),
        &CancellationToken::default(),
        DirectImportTopologyLimits {
            max_files: 100,
            max_edges: 100,
            construction_limit_bytes: 16 * 1024 * 1024,
        },
    );
    let DerivedLayerBuildOutcome::Complete {
        layer: DerivedLayer::DirectImportTopology(snapshot),
        ..
    } = built.outcome
    else {
        panic!("topology unavailable");
    };
    let seed = ProjectFile::new(root, "other.ts");
    for access in [
        DirectImportAccess::RequestLocal(&local),
        DirectImportAccess::Snapshot(&snapshot),
    ] {
        for _ in 0..2 {
            let (gaps, inspected, exceeded) = access.gaps_for(
                std::slice::from_ref(&seed),
                PersistedImportDirection::Reverse,
                Some(1),
            );
            assert!(gaps.is_empty());
            assert_eq!(inspected, 2);
            assert!(exceeded);
        }
        let (gaps, inspected, exceeded) =
            access.gaps_for(&[], PersistedImportDirection::Reverse, Some(0));
        assert!(gaps.is_empty());
        assert_eq!(inspected, 0);
        assert!(!exceeded);
    }
}

#[test]
#[hardwon("e386d5c8ca59: an unavailable Rust import source was reported as unsupported")]
fn pending_rust_import_source_is_not_unsupported() {
    let root = tempfile::tempdir().unwrap();
    let file = ProjectFile::new(root.path().to_path_buf(), "src/lib.rs");
    let graph = RequestLocalDirectImportGraph::from_files(vec![file.clone()]);
    let access = DirectImportAccess::RequestLocal(&graph);
    assert!(matches!(
        access.imports_of(&file),
        ImportSourceRead::Incomplete(rows) if rows.is_empty()
    ));
    assert!(access.unsupported_languages().is_empty());
}

#[test]
fn shared_trace_pair_dependencies_are_rebound_before_their_parent() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let file = ProjectFile::new(root.clone(), "app.ts");
    file.write("function target() {}\n").unwrap();
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        Arc::new(TestProject::new(root, Language::TypeScript)),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let query =
        CodeQuery::from_json(&json!({"match": {"kind": "function", "name": "target"}})).unwrap();
    let provider = workspace
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == Language::TypeScript)
        .unwrap();
    let facts = provider.structural_facts(&file).unwrap();
    let fact_match = super::super::super::matcher::match_query(query.seed().unwrap(), &facts, 1)
        .into_iter()
        .next()
        .unwrap();
    let seed = Arc::new(SeedMatch {
        language: Language::TypeScript,
        native_producer: None,
        file: file.clone(),
        facts,
        fact_match,
        python_import: None,
        memory: Default::default(),
    });
    let row = |value, traces| PipelineRow {
        call_path_evidence: None,
        value,
        traces,
        provenance_truncated: false,
        row_projection: Vec::new(),
        tracked_bytes: 0,
    };
    let wrap = |pair| CrossDomainValue::Correlated {
        pair,
        key: String::new(),
        binding: cross_domain::CrossDomainBinding::Unique,
    };
    let trace = |steps| PipelineTrace {
        window_order: None,
        branch: Vec::new(),
        seed: seed.clone(),
        steps,
        tracked_bytes: 0,
    };
    let inner = BudgetedArc::new_untracked(PipelinePair {
        left: row(PipelineValue::File(file.clone()), Vec::new()),
        right: row(PipelineValue::File(file.clone()), Vec::new()),
    });
    let inner_step = BudgetedArc::new_untracked(PipelineTraceStep {
        op: Box::new(QueryStep::FileOf),
        value: PipelineTraceValue::CrossDomain(Box::new(wrap(inner))),
        via: None,
    });
    let shared_node = BudgetedArc::new_untracked(PipelineTraceStepNode {
        parent: None,
        step: inner_step,
        len: 1,
    });
    let outer = BudgetedArc::new_untracked(PipelinePair {
        left: row(PipelineValue::File(file.clone()), Vec::new()),
        right: row(
            PipelineValue::File(file.clone()),
            vec![trace(Some(shared_node.clone()))],
        ),
    });
    let outer_step = BudgetedArc::new_untracked(PipelineTraceStep {
        op: Box::new(QueryStep::FileOf),
        value: PipelineTraceValue::CrossDomain(Box::new(wrap(outer))),
        via: None,
    });
    let tail = BudgetedArc::new_untracked(PipelineTraceStepNode {
        parent: Some(shared_node),
        step: outer_step,
        len: 2,
    });
    let input = vec![vec![row(
        PipelineValue::File(file),
        vec![trace(Some(tail))],
    )]];
    let budget = ExecutionMemoryBudget::unlimited();
    let (bound, _reservation) =
        super::super::units::bind_pipeline_rows_to_budget(&input, &budget).unwrap();
    let tail = bound[0][0].traces[0].steps.as_ref().unwrap();
    let PipelineTraceValue::CrossDomain(outer) = &tail.step.value else {
        panic!("outer pair")
    };
    let CrossDomainValue::Correlated { pair: outer, .. } = outer.as_ref() else {
        panic!("outer pair")
    };
    let nested = outer.right.traces[0].steps.as_ref().unwrap();
    assert!(std::ptr::eq(
        nested.as_ref(),
        tail.parent.as_ref().unwrap().as_ref()
    ));

    // Rebinding repeated rows must stop at the shared prefix rather than
    // rediscovering the pairs or walking the prefix for every row.
    let repeated = vec![input[0][0].clone(); 32];
    assert_eq!(
        super::super::units::rebind_work_for_test(&repeated),
        (34, 2)
    );
    let mut probe = SemanticArtifactProbe::new();
    assert!(!probe.row(&repeated[0]));
    let counts = probe.walk.as_ref().unwrap().visited_counts();
    for row in &repeated[1..] {
        assert!(!probe.row(row));
    }
    assert_eq!(probe.walk.as_ref().unwrap().visited_counts(), counts);

    // Ordinary operands use the original trace rebinder and pin scan, with no
    // pair discovery or allocated pair walker.
    let step = BudgetedArc::new_untracked(PipelineTraceStep {
        op: Box::new(QueryStep::FileOf),
        value: PipelineTraceValue::File(seed.file.clone()),
        via: None,
    });
    let mut tail = None;
    for len in 1..=16 {
        tail = Some(BudgetedArc::new_untracked(PipelineTraceStepNode {
            parent: tail,
            step: step.clone(),
            len,
        }));
    }
    let ordinary = vec![row(PipelineValue::File(seed.file.clone()), vec![trace(tail)]); 32];
    assert_eq!(
        super::super::units::rebind_work_for_test(&ordinary),
        (47, 0)
    );
    let witness = PipelineValue::CrossDomain(Box::new(CrossDomainValue::CodeWitness(Box::new(
        PipelineValue::File(seed.file.clone()),
    ))));
    let witness_trace = PipelineTraceValue::CrossDomain(Box::new(CrossDomainValue::CodeWitness(
        Box::new(PipelineValue::File(seed.file.clone())),
    )));
    let mut probe = SemanticArtifactProbe::new();
    assert!(ordinary.iter().all(|row| !probe.row(row)));
    assert!(!probe.value(&witness));
    assert!(!probe.trace_value(&witness_trace));
    assert!(probe.walk.is_none());

    // Distinct pairs can share a trace prefix already rebound by an earlier
    // row. Discovery must stop at that bound tail for every later pair.
    let (bound_ordinary, _reservation) =
        super::super::units::bind_pipeline_rows_to_budget(std::slice::from_ref(&ordinary), &budget)
            .unwrap();
    let original_tail = ordinary[0].traces[0].steps.as_ref().unwrap();
    let rebound_tail = bound_ordinary[0][0].traces[0].steps.as_ref().unwrap();
    let mut rebound_nodes = HashMap::default();
    rebound_nodes.insert(
        std::ptr::from_ref(original_tail.as_ref()),
        rebound_tail.clone(),
    );
    let rebound_pairs = HashMap::default();
    for _ in 0..32 {
        let pair = BudgetedArc::new_untracked(PipelinePair {
            left: row(PipelineValue::File(seed.file.clone()), Vec::new()),
            right: row(
                PipelineValue::File(seed.file.clone()),
                vec![trace(Some(original_tail.clone()))],
            ),
        });
        let events: Vec<_> =
            PipelineRowWalk::unbound_pair(&pair, &rebound_nodes, &rebound_pairs).collect();
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, PipelineWalkEvent::Pair(_)))
                .count(),
            1
        );
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, PipelineWalkEvent::TraceValue(_)))
        );
    }
}

#[test]
fn value_flow_registration_failures_keep_their_domain_in_mixed_queries() {
    let error = QueryAnalysisContextError::ValueFlowRegistrationInvalid {
        detail: Box::new(QueryAnalysisContextError::StaleArtifact {
            path: "src/Flow.java".into(),
        }),
    };
    let result = query_analysis_context_error_result(None, error);

    assert_eq!(result.diagnostics.len(), 1);
    assert_eq!(
        result.diagnostics.semantic()[0].code,
        CodeQueryDiagnosticCode::ValueFlowRegistrationStale
    );
    assert!(
        result.diagnostics.semantic()[0]
            .message
            .contains("value-flow registration")
    );
}

#[test]
fn semantic_projection_rejects_a_newer_source_than_the_retained_scan_seed() {
    let original = "function target() { const first = 1; }\n";
    let changed = "function target() { const other = 2; }\n";
    assert_eq!(original.len(), changed.len());
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let file = ProjectFile::new(root.clone(), "src/app.ts");
    file.write(original).expect("write original source");
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        Arc::new(TestProject::new(root, Language::TypeScript)),
        AnalyzerConfig::default(),
    )
    .expect("ephemeral workspace should build");
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "match": { "kind": "function", "name": "target" },
        "steps": [{ "op": "procedure_of" }]
    }))
    .expect("valid CFG query");
    let provider = workspace
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == Language::TypeScript)
        .expect("TypeScript structural provider");
    let facts = provider
        .structural_facts(&file)
        .expect("original structural facts");
    let fact_match = super::super::super::matcher::match_query(
        query.seed().expect("structural query seed"),
        &facts,
        1,
    )
    .into_iter()
    .next()
    .expect("target structural match");
    let seed = Arc::new(SeedMatch {
        language: Language::TypeScript,
        native_producer: None,
        file: file.clone(),
        facts,
        fact_match,
        python_import: None,
        memory: Default::default(),
    });
    let (declaration, projection_omitted) =
        enclosing_declaration_value(workspace.analyzer(), &seed, &mut HashMap::default());
    assert!(projection_omitted.is_none());
    let declaration = declaration.expect("original seed has an enclosing declaration");

    file.write(changed).expect("write the changed source");
    // The saved edit advances the resident generation; the retained seed was
    // captured from the preceding one.
    let workspace = workspace.update(&BTreeSet::from([file.clone()]));
    let mut semantic = SemanticQueryContext::new(
        &workspace,
        None,
        CodeQueryExecutionLimits::default().semantic,
    );
    let composed_row = PipelineRow {
        call_path_evidence: None,
        value: PipelineValue::Declaration(declaration),
        traces: vec![PipelineTrace {
            window_order: None,
            branch: Vec::new(),
            seed: Arc::clone(&seed),
            steps: None,
            tracked_bytes: 0,
        }],
        provenance_truncated: false,
        row_projection: Vec::new(),
        tracked_bytes: 0,
    };
    assert!(
        !semantic_row_seed_generations_current(&mut semantic, &composed_row),
        "enclosing_decl composition must retain and reject the stale structural seed"
    );
    let procedures = semantic.procedure_of_match(&seed);
    let diagnostics = semantic.take_diagnostics();

    assert!(
        procedures.is_empty(),
        "a semantic row from the changed generation must not be joined to the retained seed"
    );
    assert!(diagnostics.iter().any(|diagnostic| {
        diagnostic.code == CodeQueryDiagnosticCode::SemanticResultsOmitted
            && diagnostic.message.contains("source generation changed")
    }));
}

#[test]
#[hardwon("#5297: indexed custom rules used node-plus-role work counts as node IDs")]
fn indexed_custom_rules_match_scan_with_role_edges() {
    let source = "\
function outer(value = inner()) {
    function inner() { return 1; }
    if (value) {}
    return value;
}
class Example { static run() { return outer(); } }
";
    for (language, path, source) in [
        (Language::JavaScript, "app.js", source),
        (Language::TypeScript, "app.ts", source),
        (
            Language::CSharp,
            "App.cs",
            "class Example { static int Run(int value) { if (value > 0) {} return Target(); } }",
        ),
    ] {
        let project = InlineTestProject::with_language(language)
            .file(path, source)
            .build();
        let file = project.file(path);
        let analyzer = language_analyzer(language, project.project().clone());
        let facts = analyzer.structural_fact_providers()[0]
            .structural_facts(&file)
            .expect("structural facts");
        assert!(
            facts.role_count() > 0,
            "fixture must separate nodes from work"
        );

        let relation_pattern = if language == Language::CSharp {
            json!({"kind": "block", "body_state": "empty"})
        } else {
            json!({
                "kind": "call",
                "language_rule": "js/nested-function-reference-in-default-parameter"
            })
        };
        for pattern in [
            relation_pattern,
            json!({"kind": "method", "modifier": "static"}),
        ] {
            let query = CodeQuery::from_json(&json!({"match": pattern})).expect("query");
            let scan = execute_code_query_with_access_mode(
                analyzer.as_ref(),
                &query,
                CodeQueryExecutionLimits::default(),
                StructuralAccessMode::ScanOnly,
                true,
            )
            .expect("scan access");
            let indexed = execute_code_query_with_access_mode(
                analyzer.as_ref(),
                &query,
                CodeQueryExecutionLimits::default(),
                StructuralAccessMode::IndexedRequired,
                true,
            )
            .expect("indexed access");
            for result in [&scan.result, &indexed.result] {
                assert!(!result.truncated, "{language:?} {pattern:?}: {result:?}");
                assert!(result.diagnostics.is_empty(), "{result:?}");
                assert_eq!(
                    result.results.len(),
                    1,
                    "{language:?} {pattern:?}: {result:?}"
                );
            }
            assert_eq!(
                serde_json::to_value(&indexed.result).expect("indexed result JSON"),
                serde_json::to_value(&scan.result).expect("scan result JSON"),
                "response mismatch for {language:?} {pattern:?}"
            );
            assert!(
                indexed
                    .execution_profile()
                    .expect("indexed profile")
                    .access_path
                    .selected
                    .starts_with("posting:")
            );
        }
    }
}

#[test]
fn indexed_postings_match_scan_results_in_every_structural_language() {
    let cases = [
        (
            Language::Cpp,
            "app.cpp",
            "#define AUDIT() audit()\nstruct App { void audit() {} void run() { audit(); this->audit(); AUDIT(); } };\nvoid audit() {}\nvoid run() { audit(); ::audit(); App a; a.audit(); }\n",
        ),
        (
            Language::CSharp,
            "App.cs",
            "class App { void Audit() {} void Run() { Audit(); this.Audit(); } }\n",
        ),
        (
            Language::Go,
            "app.go",
            "package app\nfunc audit() {}\ntype App struct { audit func() }\nfunc (a App) run() { audit(); a.audit() }\n",
        ),
        (
            Language::Java,
            "App.java",
            "class App { void audit() {} void run() { audit(); this.audit(); Util.audit(); } }\nclass Util { static void audit() {} }\n",
        ),
        (
            Language::JavaScript,
            "app.js",
            "function audit() {}\nconst app = { audit };\nfunction run() { audit(); app.audit(); }\n",
        ),
        (
            Language::Kotlin,
            "App.kt",
            "fun audit() {}\nobject Util { fun audit() {} }\nclass App { fun audit() {}; fun run() { audit(); this.audit(); Util.audit() } }\nfun run() { audit(); App().audit() }\n",
        ),
        (
            Language::Php,
            "app.php",
            "<?php\nfunction audit() {}\nclass App { function audit() {} function run() { audit(); \\audit(); $this->audit(); } }\n",
        ),
        (
            Language::Python,
            "app.py",
            "def audit():\n    pass\n\nclass App:\n    def audit(self): pass\n    def run(self):\n        audit()\n        self.audit()\n",
        ),
        (
            Language::Ruby,
            "app.rb",
            "def audit; end\nclass App\n def audit; end\n def run; audit(); self.audit(); end\nend\n",
        ),
        (
            Language::Rust,
            "lib.rs",
            "fn audit() {}\nstruct App; impl App { fn audit(&self) {} }\nmacro_rules! call_audit { () => { audit() }; }\nfn run() { audit(); crate::audit(); App.audit(); call_audit!(); }\n",
        ),
        (
            Language::Scala,
            "App.scala",
            "object App { def audit(): Unit = (); def run(): Unit = { audit(); this.audit(); App.audit() } }\n",
        ),
        (
            Language::TypeScript,
            "app.ts",
            "function audit(): void {}\nconst app = { audit };\nfunction run(): void { audit(); app.audit(); }\n",
        ),
    ];
    for (language, path, source) in cases {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical root");
        ProjectFile::new(root.clone(), path)
            .write(source)
            .expect("write source");
        // A trailing incomplete call forces parser recovery near the callee.
        let recovered_path = format!(
            "recovered.{ext}",
            ext = std::path::Path::new(path)
                .extension()
                .unwrap()
                .to_str()
                .unwrap()
        );
        ProjectFile::new(root.clone(), recovered_path)
            .write(format!("{source}\naudit("))
            .expect("write recovered source");
        let analyzer = language_analyzer(language, TestProject::new(root, language));
        let callee = if language == Language::CSharp {
            "Audit"
        } else {
            "audit"
        };
        let query = CodeQuery::from_json(&json!({
            "match": {
                "kind": "call",
                "callee": { "name": callee }
            }
        }))
        .expect("query");
        check_role_name_index_contains_scan(analyzer.as_ref(), &query).unwrap();
        let scan = execute_code_query_with_access_mode(
            analyzer.as_ref(),
            &query,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::ScanOnly,
            true,
        )
        .expect("scan access");
        let indexed = execute_code_query_with_access_mode(
            analyzer.as_ref(),
            &query,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::IndexedRequired,
            true,
        )
        .expect("indexed access");

        assert_eq!(
            serde_json::to_value(&indexed.result).expect("indexed result JSON"),
            serde_json::to_value(&scan.result).expect("scan result JSON"),
            "response mismatch for {language:?}"
        );
        assert_eq!(
            indexed.work.scanned_files, scan.work.scanned_files,
            "scanned-file charge mismatch for {language:?}"
        );
        assert_eq!(
            indexed.work.scanned_source_bytes, scan.work.scanned_source_bytes,
            "scanned-byte charge mismatch for {language:?}"
        );
        assert!(
            indexed.work.fact_nodes <= scan.work.fact_nodes,
            "posting access must never charge more fact work than a scan for {language:?}: \
             {} vs {}",
            indexed.work.fact_nodes,
            scan.work.fact_nodes
        );
        let profile = indexed.execution_profile().expect("indexed profile");
        assert!(
            profile.access_path.selected.starts_with("posting:"),
            "unexpected access path for {language:?}: {:?}",
            profile.access_path
        );
        assert!(profile.access_path.candidate_facts > 0);
        assert!(
            profile.access_path.candidate_facts < profile.access_path.scoped_fact_nodes,
            "fixture must prove fact reduction for {language:?}: {:?}",
            profile.access_path
        );
    }
}

#[test]
#[hardwon("e52fe21d9294: keep Rust impl-owner resolution equal through scan and posting access")]
fn rust_inside_decl_owner_resolution_matches_between_scan_and_postings() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "Cargo.toml")
        .write("[package]\nname = \"owner-index\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
        .expect("write manifest");
    ProjectFile::new(root.clone(), "src/lib.rs")
        .write("mod model;\nmod pricing;\n")
        .expect("write crate root");
    ProjectFile::new(root.clone(), "src/model.rs")
        .write(
            "pub struct PriceCalculator { pub subtotal: u64 }\n\
             pub struct TaxCalculator { pub rate: u64 }\n",
        )
        .expect("write model source");
    ProjectFile::new(root.clone(), "src/pricing.rs")
        .write(
            "use crate::model::{PriceCalculator, TaxCalculator};\n\n\
             impl PriceCalculator { pub fn total() -> u64 { 10 } }\n\
             impl TaxCalculator { pub fn total() -> u64 { 2 } }\n",
        )
        .expect("write impl source");
    let project: Arc<dyn crate::analyzer::Project> =
        Arc::new(TestProject::new(root, Language::Rust));
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default())
        .expect("build workspace");
    let analyzer = workspace.analyzer();
    let query = CodeQuery::from_source(
        r#"(inside-decl
              (class :name "PriceCalculator" :capture "owner"
                     :has (declaration :name "subtotal"))
              (method :name "total"))"#,
    )
    .expect("query");

    let scan = execute_code_query_with_access_mode(
        analyzer,
        &query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::ScanOnly,
        true,
    )
    .expect("scan query");
    let indexed = execute_code_query_with_access_mode(
        analyzer,
        &query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::IndexedRequired,
        true,
    )
    .expect("indexed query");

    assert_eq!(
        serde_json::to_value(&indexed.result).expect("indexed result JSON"),
        serde_json::to_value(&scan.result).expect("scan result JSON")
    );
    assert_eq!(indexed.result.results.len(), 1, "{:#?}", indexed.result);
    assert!(
        indexed
            .execution_profile()
            .expect("indexed profile")
            .access_path
            .selected
            .starts_with("posting:"),
        "inside-decl root method must retain posting access"
    );
}

#[test]
fn scan_only_kotlin_seed_hydrates_from_durable_facts_after_workspace_reopen() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let source = "package example\n\nopen class Table {\n    fun column() = 1\n}\n";
    ProjectFile::new(root.clone(), ".gitignore")
        .write(".bifrost/cache/\n")
        .expect("write gitignore");
    ProjectFile::new(root.clone(), "src/main/kotlin/example/Table.kt")
        .write(source)
        .expect("write Kotlin source");
    let repository = git2::Repository::init(&root).expect("initialize Git repository");
    let mut config = repository.config().expect("Git config");
    config
        .set_str("user.name", "Bifrost Test")
        .expect("Git user name");
    config
        .set_str("user.email", "bifrost@example.com")
        .expect("Git user email");
    let mut index = repository.index().expect("Git index");
    index
        .add_all(["*"], git2::IndexAddOption::DEFAULT, None)
        .expect("stage fixture");
    index.write().expect("write Git index");
    let tree_id = index.write_tree().expect("write Git tree");
    let tree = repository.find_tree(tree_id).expect("read Git tree");
    let signature =
        git2::Signature::now("Bifrost Test", "bifrost@example.com").expect("Git signature");
    repository
        .commit(
            Some("HEAD"),
            &signature,
            &signature,
            "Kotlin structural fixture",
            &tree,
            &[],
        )
        .expect("commit fixture");

    let project: Arc<dyn crate::analyzer::Project> =
        Arc::new(TestProject::new(root, Language::Kotlin));
    let query = CodeQuery::from_json(&json!({
        "languages": ["kotlin"],
        "where": ["src/main/kotlin/example/Table.kt"],
        "match": { "kind": "class", "name": "Table" },
    }))
    .expect("Kotlin class query");

    let primed =
        WorkspaceAnalyzer::build_persisted(Arc::clone(&project), AnalyzerConfig::default())
            .expect("build persisted Kotlin workspace");
    let prewarm = execute_code_query_with_access_mode(
        primed.analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::ScanOnly,
        true,
    )
    .expect("scan-only Kotlin prewarm");
    assert_eq!(prewarm.result.results.len(), 1, "{:#?}", prewarm.result);
    let prewarm_profile = prewarm.execution_profile().expect("prewarm profile");
    assert_eq!(
        (
            prewarm_profile.cache.seed_structural_facts.extractions,
            prewarm_profile
                .cache
                .seed_structural_facts
                .persisted_hydrations,
        ),
        (0, 1),
        "the first query hydrates canonical facts published during initialization"
    );
    drop(primed);

    let reopened = WorkspaceAnalyzer::build_persisted(project, AnalyzerConfig::default())
        .expect("reopen persisted Kotlin workspace");
    let hydrated = execute_code_query_with_access_mode(
        reopened.analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::ScanOnly,
        true,
    )
    .expect("scan-only Kotlin query after reopen");
    assert_eq!(hydrated.result.results.len(), 1, "{:#?}", hydrated.result);
    let hydrated_profile = hydrated.execution_profile().expect("hydrated profile");
    assert_eq!(
        hydrated_profile
            .cache
            .seed_structural_facts
            .persisted_hydrations,
        1,
        "reopened scan-only query must hydrate its Kotlin fact snapshot"
    );
    assert_eq!(
        hydrated_profile.cache.seed_structural_facts.extractions, 0,
        "reopened scan-only query must not re-extract its Kotlin fact snapshot"
    );
}

#[test]
fn anchored_alternation_regex_uses_role_name_postings_and_skips_candidate_free_files() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "hit.rs")
        .write("fn hot(mut values: Vec<u32>) {\n    for _ in 0..3 {\n        values.sort_by(|a, b| a.cmp(b));\n    }\n}\n")
        .expect("write hit source");
    // Mentions "sort" (survives the source anchor prefilter) but contains no
    // matching call, so the posting index has no candidate facts here.
    ProjectFile::new(root.clone(), "miss.rs")
        .write("/// Callers sort elsewhere.\nfn sort_free(values: &[u32]) -> usize {\n    values.len()\n}\n")
        .expect("write miss source");
    let analyzer = language_analyzer(Language::Rust, TestProject::new(root, Language::Rust));
    let query = CodeQuery::from_json(&json!({
        "match": {
            "kind": "call",
            "callee": { "name": { "regex": "^(sort|sort_by|sort_unstable)$" } }
        }
    }))
    .expect("query");

    let scan = execute_code_query_with_access_mode(
        analyzer.as_ref(),
        &query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::ScanOnly,
        true,
    )
    .expect("scan access");
    let indexed = execute_code_query_with_access_mode(
        analyzer.as_ref(),
        &query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::IndexedRequired,
        true,
    )
    .expect("indexed access");

    assert_eq!(
        serde_json::to_value(&indexed.result).expect("indexed result JSON"),
        serde_json::to_value(&scan.result).expect("scan result JSON"),
        "alternation regex results must not depend on the access path"
    );
    assert_eq!(indexed.result.results.len(), 1, "one sort_by call matches");

    let profile = indexed.execution_profile().expect("indexed profile");
    assert!(
        profile.access_path.selected.contains("role_name"),
        "callee alternation must select role-name postings: {:?}",
        profile.access_path
    );
    assert!(
        indexed.work.fact_nodes < scan.work.fact_nodes,
        "files without candidate facts must not be charged under postings: \
         indexed {:?} vs scan {:?}",
        indexed.work,
        scan.work
    );
}

#[test]
#[hardwon("a4bc8f0ea610: bound warm verification work to indexed candidates")]
fn unrestricted_warm_index_verification_work_is_bounded_by_candidate_files() {
    let target_source = "pub fn read() -> String { std::fs::read_to_string(\"input\").unwrap() }\n";
    let run = |unrelated_files: usize| {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical root");
        ProjectFile::new(root.clone(), "src/lib.rs")
            .write(target_source)
            .expect("write candidate source");
        for index in 0..unrelated_files {
            ProjectFile::new(root.clone(), format!("src/unrelated-{index}.rs"))
                .write("// read_to_string appears only in this comment.\nfn unrelated() {}\n")
                .expect("write noncandidate source");
        }
        let analyzer = language_analyzer(Language::Rust, TestProject::new(root, Language::Rust));
        let query = CodeQuery::from_json(&json!({
            "languages": ["rust"],
            "match": {
                "kind": "call",
                "callee": { "name": "read_to_string" }
            }
        }))
        .expect("query");
        let warm_query = CodeQuery::from_json(&json!({
            "languages": ["rust"],
            "match": { "kind": "function", "name": "unrelated" }
        }))
        .expect("warm-up query");
        let scan = execute_code_query_with_access_mode(
            analyzer.as_ref(),
            &query,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::ScanOnly,
            true,
        )
        .expect("scan access");
        execute_code_query_with_access_mode(
            analyzer.as_ref(),
            &warm_query,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::IndexedRequired,
            true,
        )
        .expect("warm structural index");
        let indexed = execute_code_query_with_access_mode(
            analyzer.as_ref(),
            &query,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::IndexedRequired,
            true,
        )
        .expect("indexed access");
        (scan, indexed)
    };

    let (small_scan, small_indexed) = run(0);
    let (wide_scan, wide_indexed) = run(80);
    for (scan, indexed) in [(&small_scan, &small_indexed), (&wide_scan, &wide_indexed)] {
        assert_eq!(
            serde_json::to_value(&indexed.result).expect("indexed result JSON"),
            serde_json::to_value(&scan.result).expect("scan result JSON"),
            "candidate restriction must preserve complete result semantics"
        );
        assert_eq!(indexed.result.results.len(), 1);
        assert_eq!(indexed.work.scanned_files, 1);
        assert_eq!(
            indexed.work.scanned_source_bytes,
            target_source.len() as u64
        );
        let profile = indexed.execution_profile().expect("indexed profile");
        assert!(profile.access_path.selected.starts_with("posting:"));
        assert_eq!(profile.access_path.cache_ready_lookups, 1);
        assert_eq!(profile.access_path.candidate_files, 1);
        assert_eq!(
            profile.access_path.inspected_source_bytes,
            target_source.len() as u64
        );
        assert!(profile.access_path.examined_fact_nodes > 0);
    }

    let small_profile = &small_indexed.execution_profile().unwrap().access_path;
    let wide_profile = &wide_indexed.execution_profile().unwrap().access_path;
    assert_eq!(
        small_indexed.work.scanned_files,
        wide_indexed.work.scanned_files
    );
    assert_eq!(
        small_indexed.work.scanned_source_bytes,
        wide_indexed.work.scanned_source_bytes
    );
    assert_eq!(small_indexed.work.fact_nodes, wide_indexed.work.fact_nodes);
    assert_eq!(
        small_profile.inspected_source_bytes,
        wide_profile.inspected_source_bytes
    );
    assert_eq!(
        small_profile.examined_fact_nodes,
        wide_profile.examined_fact_nodes
    );
    assert_eq!(
        small_profile.materialized_fact_nodes,
        wide_profile.materialized_fact_nodes
    );
    assert_eq!(small_profile.candidate_facts, wide_profile.candidate_facts);
    assert!(small_profile.examined_fact_nodes <= small_profile.scoped_fact_nodes);
    assert!(wide_profile.scoped_files > small_profile.scoped_files);
    assert!(wide_profile.scoped_fact_nodes > small_profile.scoped_fact_nodes);
    assert!(wide_scan.work.scanned_files > wide_indexed.work.scanned_files);
}

fn run_required_index(analyzer: &dyn IAnalyzer, name: &str) -> DetailedCodeQueryResult {
    run_class_query(analyzer, name, StructuralAccessMode::IndexedRequired)
}

fn run_class_query(
    analyzer: &dyn IAnalyzer,
    name: &str,
    access_mode: StructuralAccessMode,
) -> DetailedCodeQueryResult {
    let query = CodeQuery::from_json(&json!({
        "match": { "kind": "class", "name": name }
    }))
    .expect("class query");
    execute_code_query_with_access_mode(
        analyzer,
        &query,
        CodeQueryExecutionLimits::default(),
        access_mode,
        true,
    )
    .expect("class query")
}

fn import_query(
    analyzer: &dyn IAnalyzer,
    language: &str,
    path: &str,
    name: &str,
    step: &str,
    limits: CodeQueryExecutionLimits,
    access_mode: StructuralAccessMode,
) -> DetailedCodeQueryResult {
    let query = CodeQuery::from_json(&json!({
        "languages": [language],
        "where": [path],
        "match": { "kind": "class", "name": name },
        "steps": [{ "op": "file_of" }, { "op": step }],
        "result_detail": "full",
        "limit": 100
    }))
    .expect("import query");
    execute_code_query_with_access_mode(analyzer, &query, limits, access_mode, true)
        .expect("import query execution")
}

#[test]
fn snapshot_import_topology_matches_request_local_and_reuses_across_requests() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "bench/Target.java")
        .write("package bench; public class Target {}\n")
        .expect("write target");
    for name in ["First", "Second"] {
        ProjectFile::new(root.clone(), format!("bench/{name}.java"))
            .write(format!(
                "package bench; import bench.Target; public class {name} {{}}\n"
            ))
            .expect("write importer");
    }
    let analyzer = JavaAnalyzer::from_project(TestProject::new(root, Language::Java));
    let limits = CodeQueryExecutionLimits::default();

    let scan = import_query(
        &analyzer,
        "java",
        "bench/Target.java",
        "Target",
        "importers_of",
        limits,
        StructuralAccessMode::ScanOnly,
    );
    let built = import_query(
        &analyzer,
        "java",
        "bench/Target.java",
        "Target",
        "importers_of",
        limits,
        StructuralAccessMode::IndexedRequired,
    );
    assert_eq!(
        serde_json::to_value(&built.result).expect("snapshot result"),
        serde_json::to_value(&scan.result).expect("request-local result")
    );
    let built_profile = built.execution_profile().expect("build profile");
    assert_eq!(built_profile.cache.direct_import_topology.lookups, 1);
    assert_eq!(built_profile.cache.direct_import_topology.misses, 1);
    assert_eq!(built_profile.cache.direct_import_topology.builds, 1);
    assert_eq!(
        built_profile.cache.direct_import_topology.complete_builds,
        1
    );
    assert_eq!(built_profile.cache.direct_import_topology.build_files, 3);
    assert_eq!(built_profile.cache.direct_import_topology.build_edges, 2);
    assert!(built_profile.cache.direct_import_topology.build_ns > 0);
    assert!(built_profile.cache.direct_import_topology.retained_bytes > 0);
    assert_eq!(built_profile.work.import_files_resolved, 3);
    assert_eq!(built_profile.work.import_edges_resolved, 2);

    let reused = import_query(
        &analyzer,
        "java",
        "bench/Target.java",
        "Target",
        "importers_of",
        limits,
        StructuralAccessMode::IndexedRequired,
    );
    assert_eq!(
        serde_json::to_value(&reused.result).expect("reused result"),
        serde_json::to_value(&scan.result).expect("request-local result")
    );
    let reused_profile = reused.execution_profile().expect("reuse profile");
    assert_eq!(reused_profile.cache.direct_import_topology.lookups, 1);
    assert_eq!(reused_profile.cache.direct_import_topology.hits, 1);
    assert_eq!(reused_profile.cache.direct_import_topology.complete_hits, 1);
    assert_eq!(reused_profile.cache.direct_import_topology.builds, 0);
    assert_eq!(reused_profile.work.import_files_resolved, 0);
    assert_eq!(reused_profile.work.import_edges_resolved, 0);

    let forward_scan = import_query(
        &analyzer,
        "java",
        "bench/First.java",
        "First",
        "imports_of",
        limits,
        StructuralAccessMode::ScanOnly,
    );
    let forward_reused = import_query(
        &analyzer,
        "java",
        "bench/First.java",
        "First",
        "imports_of",
        limits,
        StructuralAccessMode::IndexedRequired,
    );
    assert_eq!(
        serde_json::to_value(&forward_reused.result).expect("snapshot forward result"),
        serde_json::to_value(&forward_scan.result).expect("request-local forward result")
    );
    let forward_profile = forward_reused.execution_profile().expect("forward profile");
    assert_eq!(forward_profile.cache.direct_import_topology.hits, 1);
    assert_eq!(forward_profile.cache.import_forward.complete_hits, 1);
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn auto_import_topology_builds_only_after_observing_reuse() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "bench/Target.java")
        .write("package bench; public class Target {}\n")
        .expect("write target");
    ProjectFile::new(root.clone(), "bench/Consumer.java")
        .write("package bench; import bench.Target; public class Consumer {}\n")
        .expect("write consumer");
    let analyzer = JavaAnalyzer::from_project(TestProject::new(root, Language::Java));
    let limits = CodeQueryExecutionLimits::default();

    let scan = import_query(
        &analyzer,
        "java",
        "bench/Target.java",
        "Target",
        "importers_of",
        limits,
        StructuralAccessMode::ScanOnly,
    );
    let first = import_query(
        &analyzer,
        "java",
        "bench/Target.java",
        "Target",
        "importers_of",
        limits,
        StructuralAccessMode::DerivedAutoForTest,
    );
    assert_eq!(
        serde_json::to_value(&first.result).expect("first Auto result"),
        serde_json::to_value(&scan.result).expect("scan result")
    );
    let first_profile = first.execution_profile().expect("first Auto profile");
    assert_eq!(first_profile.cache.direct_import_topology.builds, 0);
    assert_eq!(first_profile.cache.direct_import_topology.misses, 1);
    assert_eq!(first_profile.cache.direct_import_topology.fallbacks, 1);

    let built = import_query(
        &analyzer,
        "java",
        "bench/Target.java",
        "Target",
        "importers_of",
        limits,
        StructuralAccessMode::DerivedAutoForTest,
    );
    assert_eq!(
        serde_json::to_value(&built.result).expect("built Auto result"),
        serde_json::to_value(&scan.result).expect("scan result")
    );
    assert_eq!(
        built
            .execution_profile()
            .expect("built Auto profile")
            .cache
            .direct_import_topology
            .builds,
        1
    );

    let hit = import_query(
        &analyzer,
        "java",
        "bench/Target.java",
        "Target",
        "importers_of",
        limits,
        StructuralAccessMode::DerivedAutoForTest,
    );
    assert_eq!(
        serde_json::to_value(&hit.result).expect("hit Auto result"),
        serde_json::to_value(&scan.result).expect("scan result")
    );
    assert_eq!(
        hit.execution_profile()
            .expect("hit Auto profile")
            .cache
            .direct_import_topology
            .hits,
        1
    );
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn snapshot_import_topology_resets_on_update() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let consumer = ProjectFile::new(root.clone(), "bench/Consumer.java");
    ProjectFile::new(root.clone(), "bench/Before.java")
        .write("package bench; public class Before {}\n")
        .expect("write before");
    ProjectFile::new(root.clone(), "bench/After.java")
        .write("package bench; public class After {}\n")
        .expect("write after");
    consumer
        .write("package bench; import bench.Before; public class Consumer {}\n")
        .expect("write consumer");
    let project: Arc<dyn crate::analyzer::Project> =
        Arc::new(TestProject::new(root.clone(), Language::Java));
    let analyzer = JavaAnalyzer::new(Arc::clone(&project));
    let limits = CodeQueryExecutionLimits::default();

    let before = import_query(
        &analyzer,
        "java",
        "bench/Before.java",
        "Before",
        "importers_of",
        limits,
        StructuralAccessMode::IndexedRequired,
    );
    assert_eq!(before.result.results.len(), 1);
    assert_eq!(
        before
            .execution_profile()
            .expect("initial profile")
            .cache
            .direct_import_topology
            .builds,
        1
    );
    let cloned = analyzer.clone();
    assert_eq!(
        import_query(
            &cloned,
            "java",
            "bench/Before.java",
            "Before",
            "importers_of",
            limits,
            StructuralAccessMode::IndexedRequired,
        )
        .execution_profile()
        .expect("clone profile")
        .cache
        .direct_import_topology
        .hits,
        1
    );

    consumer
        .write("package bench; import bench.After; public class Consumer {}\n")
        .expect("update consumer");
    let updated = analyzer.update(&BTreeSet::from([consumer.clone()]));
    let after = import_query(
        &updated,
        "java",
        "bench/After.java",
        "After",
        "importers_of",
        limits,
        StructuralAccessMode::IndexedRequired,
    );
    assert_eq!(after.result.results.len(), 1);
    assert_eq!(
        after
            .execution_profile()
            .expect("updated profile")
            .cache
            .direct_import_topology
            .builds,
        1
    );
    assert!(
        import_query(
            &updated,
            "java",
            "bench/Before.java",
            "Before",
            "importers_of",
            limits,
            StructuralAccessMode::IndexedRequired,
        )
        .result
        .results
        .is_empty()
    );
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
#[hardwon("1a7880e32f73: durable workspace import adjacency bypasses snapshot-topology builds")]
fn multi_analyzer_owns_and_shares_one_workspace_import_topology() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "target.ts")
        .write("export class Target {}\n")
        .expect("write TypeScript target");
    ProjectFile::new(root.clone(), "consumer.ts")
        .write("import { Target } from './target'; export class Consumer extends Target {}\n")
        .expect("write TypeScript consumer");
    ProjectFile::new(root.clone(), "Extra.java")
        .write("public class Extra {}\n")
        .expect("write Java source");
    let project: Arc<dyn crate::analyzer::Project> = Arc::new(TestProject::with_languages(
        root,
        BTreeSet::from([Language::Java, Language::TypeScript]),
    ));
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default())
        .expect("ephemeral workspace should build");
    let limits = CodeQueryExecutionLimits::default();

    let built = import_query(
        workspace.analyzer(),
        "typescript",
        "target.ts",
        "Target",
        "importers_of",
        limits,
        StructuralAccessMode::IndexedRequired,
    );
    assert_eq!(built.result.results.len(), 1);
    // Since #4281, IndexedRequired reads the workspace's durable adjacency
    // before snapshot topology. Keep both lifecycle counters on the selected
    // import layer.
    let built_profile = built.execution_profile().expect("multi build profile");
    assert_eq!(
        built_profile.cache.import_reverse.hits, 1,
        "the first indexed query uses the workspace persisted import topology"
    );
    assert_eq!(
        built_profile.cache.direct_import_topology.builds, 0,
        "durable workspace adjacency bypasses a snapshot-topology build"
    );
    let cloned = workspace.clone();
    let reused = import_query(
        cloned.analyzer(),
        "typescript",
        "target.ts",
        "Target",
        "importers_of",
        limits,
        StructuralAccessMode::IndexedRequired,
    );
    assert_eq!(reused.result.results.len(), 1);
    let reused_profile = reused.execution_profile().expect("multi reuse profile");
    assert_eq!(
        reused_profile.cache.import_reverse.hits, 1,
        "the cloned workspace reuses its persisted import topology"
    );
    assert_eq!(
        reused_profile.cache.direct_import_topology.builds, 0,
        "the cloned workspace also bypasses snapshot-topology construction"
    );
}

#[test]
fn auto_import_topology_budget_fallback_matches_request_local_response() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "a.rb")
        .write("require_relative 'b'\ndef from_a; end\n")
        .expect("write a");
    ProjectFile::new(root.clone(), "b.rb")
        .write("require_relative 'c'\ndef from_b; end\n")
        .expect("write b");
    ProjectFile::new(root.clone(), "c.rb")
        .write("class Target; end\n")
        .expect("write c");
    let analyzer = RubyAnalyzer::from_project(TestProject::new(root, Language::Ruby));
    let limits = CodeQueryExecutionLimits {
        max_scanned_files: 1,
        ..CodeQueryExecutionLimits::default()
    };

    let scan = import_query(
        &analyzer,
        "ruby",
        "c.rb",
        "Target",
        "importers_of",
        limits,
        StructuralAccessMode::ScanOnly,
    );
    let admitted = import_query(
        &analyzer,
        "ruby",
        "c.rb",
        "Target",
        "importers_of",
        limits,
        StructuralAccessMode::DerivedAutoForTest,
    );
    assert_eq!(
        serde_json::to_value(&admitted.result).expect("admission result"),
        serde_json::to_value(&scan.result).expect("request-local result")
    );
    let admitted_profile = admitted.execution_profile().expect("admission profile");
    assert_eq!(admitted_profile.cache.direct_import_topology.builds, 0);
    assert_eq!(admitted_profile.cache.direct_import_topology.fallbacks, 1);

    let automatic = import_query(
        &analyzer,
        "ruby",
        "c.rb",
        "Target",
        "importers_of",
        limits,
        StructuralAccessMode::DerivedAutoForTest,
    );
    assert_eq!(
        serde_json::to_value(&automatic.result).expect("automatic result"),
        serde_json::to_value(&scan.result).expect("request-local result")
    );
    let profile = automatic.execution_profile().expect("fallback profile");
    assert_eq!(profile.cache.direct_import_topology.lookups, 1);
    assert_eq!(profile.cache.direct_import_topology.unavailable, 1);
    assert_eq!(profile.cache.direct_import_topology.over_budget, 1);
    assert_eq!(profile.cache.direct_import_topology.fallbacks, 1);
    assert_eq!(profile.cache.direct_import_topology.complete_builds, 0);

    let suppressed = import_query(
        &analyzer,
        "ruby",
        "c.rb",
        "Target",
        "importers_of",
        limits,
        StructuralAccessMode::DerivedAutoForTest,
    );
    assert_eq!(
        serde_json::to_value(&suppressed.result).expect("suppressed result"),
        serde_json::to_value(&scan.result).expect("request-local result")
    );
    let suppressed = suppressed.execution_profile().expect("suppressed profile");
    assert_eq!(suppressed.cache.direct_import_topology.builds, 0);
    assert_eq!(suppressed.cache.direct_import_topology.unavailable, 0);
    assert_eq!(suppressed.cache.direct_import_topology.fallbacks, 1);
}

#[test]
#[hardwon(
    "c31c422146ff: edge-budget fallback preserves complete results after partial topology work"
)]
fn late_topology_edge_limit_reuses_partial_work_for_fallback() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "target.ts")
        .write("export class Target {}\n")
        .expect("write target");
    for index in 0..4 {
        ProjectFile::new(root.clone(), format!("consumer_{index}.ts"))
            .write(format!(
                "import {{ Target }} from './target'; export class Consumer{index} extends Target {{}}\n"
            ))
            .expect("write consumer");
    }
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let limits = CodeQueryExecutionLimits {
        max_pipeline_rows: 3,
        ..CodeQueryExecutionLimits::default()
    };

    let scan = import_query(
        &analyzer,
        "typescript",
        "target.ts",
        "Target",
        "importers_of",
        limits,
        StructuralAccessMode::ScanOnly,
    );
    let admission = import_query(
        &analyzer,
        "typescript",
        "target.ts",
        "Target",
        "importers_of",
        limits,
        StructuralAccessMode::DerivedAutoForTest,
    );
    assert_eq!(
        serde_json::to_value(&admission.result).expect("admission response"),
        serde_json::to_value(&scan.result).expect("scan response")
    );
    let fallback = import_query(
        &analyzer,
        "typescript",
        "target.ts",
        "Target",
        "importers_of",
        limits,
        StructuralAccessMode::DerivedAutoForTest,
    );
    assert_eq!(
        serde_json::to_value(&fallback.result).expect("fallback response"),
        serde_json::to_value(&scan.result).expect("scan response")
    );
    let profile = fallback.execution_profile().expect("late fallback profile");
    assert_eq!(profile.cache.direct_import_topology.over_budget, 1);
    assert_eq!(profile.cache.direct_import_topology.fallbacks, 1);
    assert!(
        profile.work.import_files_resolved
            <= u64::try_from(limits.max_scanned_files).unwrap_or(u64::MAX)
    );
    // The provider materializes the whole canonical batch, but the
    // streaming work contract invokes this budget callback one file at a
    // time. Every consumer in this fixture contributes one edge, so the
    // callback that trips the budget can add exactly one attempted edge.
    let edge_work_bound = u64::try_from(limits.max_pipeline_rows)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    assert!(
        profile.work.import_edges_resolved <= edge_work_bound,
        "the per-file callback may charge one edge past the row budget: {} > {edge_work_bound}",
        profile.work.import_edges_resolved
    );
    assert_eq!(
        profile.work.import_edges_resolved, edge_work_bound,
        "the first over-budget consumer contributes the one-edge callback overshoot"
    );
    assert_eq!(
        profile.cache.direct_import_topology.build_edges, edge_work_bound,
        "derived-layer work records all materialized callback edges"
    );

    let cached_fallback = import_query(
        &analyzer,
        "typescript",
        "target.ts",
        "Target",
        "importers_of",
        limits,
        StructuralAccessMode::DerivedAutoForTest,
    );
    assert_eq!(
        serde_json::to_value(&cached_fallback.result).expect("cached fallback response"),
        serde_json::to_value(&scan.result).expect("scan response")
    );
    let cached_profile = cached_fallback
        .execution_profile()
        .expect("cached fallback profile");
    assert_eq!(cached_profile.cache.direct_import_topology.builds, 0);
    assert_eq!(cached_profile.cache.direct_import_topology.build_edges, 0);
    assert_eq!(cached_profile.cache.direct_import_topology.unavailable, 0);
    assert_eq!(cached_profile.cache.direct_import_topology.fallbacks, 1);
}

#[test]
fn snapshot_index_reuses_clones_and_resets_updates_and_project_changes() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let file = ProjectFile::new(root.clone(), "app.ts");
    file.write("class Before {}\n").expect("write source");
    let project: Arc<dyn crate::analyzer::Project> =
        Arc::new(TestProject::new(root, Language::TypeScript));
    let analyzer = TypescriptAnalyzer::new(Arc::clone(&project));

    let first = run_required_index(&analyzer, "Before");
    assert_eq!(first.result.structural_matches().len(), 1);
    assert_eq!(
        first
            .execution_profile()
            .expect("first profile")
            .access_path
            .index_builds,
        1
    );

    let clone = analyzer.clone();
    let reused = run_required_index(&clone, "Before");
    let reused_profile = reused.execution_profile().expect("clone profile");
    assert_eq!(reused.result.structural_matches().len(), 1);
    assert_eq!(reused_profile.access_path.index_hits, 1);
    assert_eq!(reused_profile.access_path.index_builds, 0);

    file.write("class After {}\n").expect("update source");
    let updated = analyzer.update(&BTreeSet::from([file.clone()]));
    let after = run_required_index(&updated, "After");
    assert_eq!(after.result.structural_matches().len(), 1);
    assert_eq!(
        after
            .execution_profile()
            .expect("update profile")
            .access_path
            .index_builds,
        1
    );
    assert!(
        run_required_index(&updated, "Before")
            .result
            .structural_matches()
            .is_empty()
    );

    file.write("class Revised {}\n").expect("revise the source");
    let snapshot = updated.update(&BTreeSet::from([file.clone()]));
    let revised_result = run_required_index(&snapshot, "Revised");
    assert_eq!(revised_result.result.structural_matches().len(), 1);
    assert_eq!(
        revised_result
            .execution_profile()
            .expect("revised profile")
            .access_path
            .index_builds,
        1
    );
}

#[test]
fn update_all_rebuilds_postings_for_added_and_deleted_files() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let before = ProjectFile::new(root.clone(), "before.ts");
    before
        .write("class Before {}\n")
        .expect("write original source");
    let project: Arc<dyn crate::analyzer::Project> =
        Arc::new(TestProject::new(root.clone(), Language::TypeScript));
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default())
        .expect("ephemeral workspace should build");
    assert_eq!(
        run_required_index(workspace.analyzer(), "Before")
            .result
            .structural_matches()
            .len(),
        1
    );

    let added = ProjectFile::new(root, "added.ts");
    added.write("class Added {}\n").expect("write added source");
    let with_added = workspace.update_all();
    let added_result = run_required_index(with_added.analyzer(), "Added");
    assert_eq!(added_result.result.structural_matches().len(), 1);
    assert_eq!(
        added_result
            .execution_profile()
            .expect("added profile")
            .access_path
            .index_builds,
        1
    );

    std::fs::remove_file(before.abs_path()).expect("delete original source");
    let without_before = with_added.update_all();
    assert!(
        run_required_index(without_before.analyzer(), "Before")
            .result
            .structural_matches()
            .is_empty()
    );
    assert_eq!(
        run_required_index(without_before.analyzer(), "Added")
            .result
            .structural_matches()
            .len(),
        1
    );
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn auto_reuses_but_does_not_build_a_whole_snapshot_for_a_narrow_scope() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "app.ts")
        .write("class App {}\n")
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));

    let first = run_class_query(&analyzer, "App", StructuralAccessMode::Auto);
    let first_profile = first.execution_profile().expect("auto profile");
    assert_eq!(first_profile.access_path.selected, "scan_only");
    assert_eq!(first_profile.access_path.index_lookups, 0);

    let built = run_required_index(&analyzer, "App");
    assert_eq!(
        built
            .execution_profile()
            .expect("build profile")
            .access_path
            .index_builds,
        1
    );

    let reused = run_class_query(&analyzer, "App", StructuralAccessMode::Auto);
    let reused_profile = reused.execution_profile().expect("reuse profile");
    assert!(reused_profile.access_path.selected.starts_with("posting:"));
    assert_eq!(reused_profile.access_path.index_hits, 1);
    assert_eq!(reused_profile.access_path.cache_ready_lookups, 1);
}

#[test]
#[hardwon("#9179: small workspaces must retain their scan Scope dependency below index admission")]
fn small_auto_scope_scans_and_records_scope() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    for index in 0..(MIN_AUTO_STRUCTURAL_INDEX_FILES - 1) {
        ProjectFile::new(root.clone(), format!("file_{index}.ts"))
            .write(format!("class Type{index} {{}}\n"))
            .expect("write source");
    }
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let (result, ledger) = crate::analyzer::capture_query_reads(&analyzer, || {
        run_class_query(&analyzer, "Type0", StructuralAccessMode::Auto)
    });
    assert_eq!(
        result
            .execution_profile()
            .expect("profile")
            .access_path
            .selected,
        "scan_only"
    );
    assert!(
        ledger.keys().iter().any(|key| matches!(
            key,
            crate::analyzer::ReadKey::Scope { languages, .. }
                if languages.as_ref() == [Language::TypeScript]
        )),
        "{:?}",
        ledger.keys()
    );
}

#[test]
#[hardwon("#9179: a ready structural index hit omitted the exact-name inventory read")]
fn ready_snapshot_index_hit_records_inventory_lookups() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    for index in 0..MIN_AUTO_STRUCTURAL_INDEX_FILES {
        ProjectFile::new(root.clone(), format!("file_{index}.ts"))
            .write(format!("class Type{index} {{}}\n"))
            .expect("write source");
    }
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let built = run_class_query(&analyzer, "Type0", StructuralAccessMode::EagerAuto);
    assert_eq!(
        built
            .execution_profile()
            .expect("build profile")
            .access_path
            .index_builds,
        1
    );
    let (hit, ledger) = crate::analyzer::capture_query_reads(&analyzer, || {
        run_class_query(&analyzer, "Type0", StructuralAccessMode::EagerAuto)
    });
    assert_eq!(
        hit.execution_profile()
            .expect("hit profile")
            .access_path
            .index_hits,
        1
    );
    let keys = ledger.keys();
    assert!(
        keys.iter().any(|key| matches!(key,
            crate::analyzer::ReadKey::Lookup {
                kind: crate::analyzer::LookupKind::StructuralNameInventory,
                question: crate::analyzer::LookupQuestion::StructuralName { name, .. },
                ..
            } if name.as_ref() == "Type0"
        )),
        "{keys:?}"
    );
    assert!(
        keys.iter().any(|key| matches!(
            key,
            crate::analyzer::ReadKey::Lookup {
                kind: crate::analyzer::LookupKind::StructuralRecoveredInventory,
                ..
            }
        )),
        "{keys:?}"
    );
    // The empty unread-item inventory is still a read: adding an emitter
    // must invalidate a complete negative answer.
    assert!(
        keys.iter().any(|key| matches!(
            key,
            crate::analyzer::ReadKey::Lookup {
                kind: crate::analyzer::LookupKind::StructuralUnreadItemInventory,
                ..
            }
        )),
        "{keys:?}"
    );
    // Other query consumers may retain an independent whole-language read.
    assert!(
        keys.iter()
            .any(|key| matches!(key, crate::analyzer::ReadKey::Scope { .. })),
        "{keys:?}"
    );
}

#[test]
#[hardwon("#9179: occurrence-role changes must invalidate a recorded exact-name inventory")]
fn occurrence_role_edit_rejects_recorded_exact_name_lookup() {
    use crate::analyzer::{
        ChangedFacts, HeadInputs, LookupMemo, LookupReplayLimits, NoSummaryAnswers, ReadKey,
        verify_read_set,
    };

    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let target = ProjectFile::new(root.clone(), "target.ts");
    target.write("class Target {}\n").expect("base source");
    for index in 1..MIN_AUTO_STRUCTURAL_INDEX_FILES {
        ProjectFile::new(root.clone(), format!("file_{index}.ts"))
            .write(format!("class Other{index} {{}}\n"))
            .expect("write source");
    }
    let base = WorkspaceAnalyzer::build_ephemeral_footgun(
        Arc::new(TestProject::new(root, Language::TypeScript)),
        AnalyzerConfig::default(),
    )
    .expect("base workspace");
    let (_, ledger) = crate::analyzer::capture_query_reads(base.analyzer(), || {
        run_class_query(base.analyzer(), "Target", StructuralAccessMode::EagerAuto)
    });
    let lookup = ledger
        .keys()
        .iter()
        .find(|key| {
            matches!(key, ReadKey::Lookup {
            kind: crate::analyzer::LookupKind::StructuralNameInventory,
            question: crate::analyzer::LookupQuestion::StructuralName { name, .. },
            ..
        } if name.as_ref() == "Target")
        })
        .expect("recorded exact-name lookup")
        .clone();
    let base_provider = base
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .next()
        .expect("base structural provider");
    let base_facts = base_provider.structural_facts(&target).expect("base facts");
    target.write("Target();\n").expect("edit occurrence role");
    let head = base.update(&BTreeSet::from([target.clone()]));
    let head_provider = head
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .next()
        .expect("head structural provider");
    let head_facts = head_provider.structural_facts(&target).expect("head facts");
    let roles = |facts: &crate::analyzer::structural::facts::FileFacts| {
        (0..facts.nodes().len())
            .flat_map(|node| facts.occurrence_roles(node as u32).iter().copied())
            .collect::<Vec<_>>()
    };
    assert_ne!(roles(&base_facts), roles(&head_facts));
    let StructuralIndexAcquisition::Ready { index, .. } = head_provider
        .snapshot_structural_index_cache()
        .expect("snapshot cache")
        .inner()
        .acquire(head_provider, &CancellationToken::default())
    else {
        panic!("head structural index");
    };
    assert_eq!(index.exact_name_inventory("Target").1, vec![target]);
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
        &[lookup],
        LookupReplayLimits::default(),
        &NoSummaryAnswers,
        &mut LookupMemo::new(),
    );
    assert!(
        !verdict.is_unchanged(),
        "changed occurrence role: {verdict:?}"
    );
}

#[test]
#[hardwon(
    "#9179: a same-name edit changed structural kind or role without moving the posting path"
)]
fn exact_name_inventory_changes_for_source_kind_role_and_content_edits() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let target = ProjectFile::new(root.clone(), "target.ts");
    target.write("class Target {}\n").expect("base source");
    for index in 1..MIN_AUTO_STRUCTURAL_INDEX_FILES {
        ProjectFile::new(root.clone(), format!("file_{index}.ts"))
            .write(format!("class Other{index} {{}}\n"))
            .expect("write source");
    }
    let project: Arc<dyn crate::analyzer::Project> =
        Arc::new(TestProject::new(root, Language::TypeScript));
    let analyzer = TypescriptAnalyzer::new(Arc::clone(&project));
    let inventory = |analyzer: &TypescriptAnalyzer| {
        let provider = analyzer
            .structural_fact_providers()
            .into_iter()
            .next()
            .expect("structural provider");
        let cache = provider
            .snapshot_structural_index_cache()
            .expect("snapshot cache");
        let StructuralIndexAcquisition::Ready { index, .. } = cache
            .inner()
            .acquire(provider, &CancellationToken::default())
        else {
            panic!("complete structural index");
        };
        index.exact_name_inventory("Target")
    };
    let (base_digest, base_paths) = inventory(&analyzer);
    assert_eq!(base_paths, vec![target.clone()]);

    target.write("function Target() {}\n").expect("edit kind");
    let changed_kind = analyzer.update(&BTreeSet::from([target.clone()]));
    let (kind_digest, kind_paths) = inventory(&changed_kind);
    assert_eq!(kind_paths, base_paths);
    assert_ne!(kind_digest, base_digest);

    target
        .write("function Target(value: string) {}\n")
        .expect("edit parameter role");
    let changed_role = changed_kind.update(&BTreeSet::from([target.clone()]));
    let (role_digest, role_paths) = inventory(&changed_role);
    assert_eq!(role_paths, base_paths);
    assert_ne!(role_digest, kind_digest);

    target
        .write("function Target(other: number) {}\n")
        .expect("write the changed declaration");
    let revised = changed_role.update(&BTreeSet::from([target.clone()]));
    let (revised_digest, revised_paths) = inventory(&revised);
    assert_eq!(revised_paths, base_paths);
    assert_ne!(revised_digest, role_digest);
}

#[test]
#[hardwon("#9179: a stopped structural inventory replay could certify an empty head")]
fn stopped_structural_inventory_replay_refuses() {
    use crate::analyzer::{LookupReplayLimits, NoSummaryAnswers, replay_lookup};

    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("target.ts", "class Target {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let provider = workspace
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .next()
        .expect("structural provider");
    let question = crate::analyzer::LookupQuestion::StructuralName {
        language: Language::TypeScript,
        name: "Target".into(),
        authority: provider
            .structural_selection_authority()
            .expect("selection authority"),
    };
    let cancellation = CancellationToken::default();
    cancellation.cancel();
    let _scope =
        crate::analyzer::AnalyzerQueryScope::with_cancellation(workspace.analyzer(), &cancellation);
    assert!(
        replay_lookup(
            &workspace,
            crate::analyzer::LookupKind::StructuralNameInventory,
            &question,
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
        )
        .is_none()
    );
}

#[test]
fn auto_builds_only_after_a_viable_scope_is_reused() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    for index in 0..MIN_AUTO_STRUCTURAL_INDEX_FILES {
        ProjectFile::new(root.clone(), format!("file_{index}.ts"))
            .write(format!("class Type{index} {{}}\n"))
            .expect("write source");
    }
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));

    let first = run_class_query(&analyzer, "Type0", StructuralAccessMode::Auto);
    let first_profile = first.execution_profile().expect("first profile");
    assert_eq!(first_profile.access_path.selected, "scan_only");
    assert_eq!(first_profile.access_path.index_lookups, 0);

    let second = run_class_query(&analyzer, "Type0", StructuralAccessMode::Auto);
    let second_profile = second.execution_profile().expect("second profile");
    assert_eq!(second_profile.access_path.index_builds, 1);
    assert!(second_profile.access_path.selected.starts_with("posting:"));

    let third = run_class_query(&analyzer, "Type0", StructuralAccessMode::Auto);
    let third_profile = third.execution_profile().expect("third profile");
    assert_eq!(third_profile.access_path.index_hits, 1);
    assert_eq!(third_profile.access_path.index_builds, 0);
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn indexed_rql_and_json_queries_are_response_equivalent() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "app.ts")
        .write("class App {}\n")
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let json_query = CodeQuery::from_json(&json!({
        "match": { "kind": "class", "name": "App" }
    }))
    .expect("JSON query");
    let rql_query = CodeQuery::from_source("(class :name \"App\")").expect("RQL query");

    let json_result = execute_code_query_with_access_mode(
        &analyzer,
        &json_query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::IndexedRequired,
        true,
    )
    .expect("indexed JSON query");
    let rql_result = execute_code_query_with_access_mode(
        &analyzer,
        &rql_query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::IndexedRequired,
        true,
    )
    .expect("indexed RQL query");

    assert_eq!(
        serde_json::to_value(&rql_result.result).expect("RQL result JSON"),
        serde_json::to_value(&json_result.result).expect("JSON result JSON")
    );
    assert_eq!(rql_result.work, json_result.work);
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn indexed_candidates_preserve_nested_capture_negation_and_budget_cutoffs() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "a.ts")
        .write(
            "class Controller { run(): void { audit(\"ok\"); } }\nfunction audit(value: string): void {}\n",
        )
        .expect("write first source");
    ProjectFile::new(root.clone(), "b.ts")
        .write(
            "class Excluded { run(): void { audit(\"bad\"); } }\nfunction audit(value: string): void {}\n",
        )
        .expect("write second source");
    ProjectFile::new(root.clone(), "c.ts")
        .write(
            "class ControllerTwo { run(): void { audit(\"also-ok\"); } }\nfunction audit(value: string): void {}\n",
        )
        .expect("write third source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = CodeQuery::from_json(&json!({
        "match": {
            "kind": "call",
            "callee": { "name": { "regex": "^audit$" } },
            "args": [{ "capture": "argument" }]
        },
        "inside": { "kind": "method", "name": "run" },
        "not_inside": { "kind": "class", "name": "Excluded" },
        "result_detail": "full",
        "limit": 1
    }))
    .expect("nested query");

    let full_scan = execute_code_query_with_access_mode(
        &analyzer,
        &query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::ScanOnly,
        true,
    )
    .expect("unconstrained scan query");
    let complete_rows =
        serde_json::to_value(&full_scan.result.results).expect("unconstrained rows");

    // Fact-node budgets legitimately diverge: posting access charges only the
    // candidates and the verifier walk, so it can finish inside a budget that
    // truncates a scan. Every other cutoff is charged identically.
    for (limits, fact_limited) in [
        (CodeQueryExecutionLimits::default(), false),
        (
            CodeQueryExecutionLimits {
                max_scanned_files: 1,
                ..CodeQueryExecutionLimits::default()
            },
            false,
        ),
        (
            CodeQueryExecutionLimits {
                max_scanned_source_bytes: 1,
                ..CodeQueryExecutionLimits::default()
            },
            false,
        ),
        (
            CodeQueryExecutionLimits {
                max_fact_nodes: 1,
                ..CodeQueryExecutionLimits::default()
            },
            true,
        ),
        (
            CodeQueryExecutionLimits {
                max_pipeline_rows: 1,
                ..CodeQueryExecutionLimits::default()
            },
            false,
        ),
    ] {
        let scan = execute_code_query_with_access_mode(
            &analyzer,
            &query,
            limits,
            StructuralAccessMode::ScanOnly,
            true,
        )
        .expect("scan query");
        let indexed = execute_code_query_with_access_mode(
            &analyzer,
            &query,
            limits,
            StructuralAccessMode::IndexedRequired,
            true,
        )
        .expect("indexed query");
        if fact_limited {
            for row in serde_json::to_value(&indexed.result.results)
                .expect("indexed rows")
                .as_array()
                .expect("rows array")
            {
                assert!(
                    complete_rows
                        .as_array()
                        .expect("complete rows array")
                        .contains(row),
                    "fact-limited indexed rows must stay sound: {row}"
                );
            }
        } else {
            // Diagnostic messages embed the charged fact counts, which
            // legitimately differ between access paths; rows, truncation,
            // and diagnostic codes must not.
            assert_eq!(
                serde_json::to_value(&indexed.result.results).expect("indexed rows"),
                serde_json::to_value(&scan.result.results).expect("scan rows")
            );
            assert_eq!(indexed.result.truncated, scan.result.truncated);
            assert_eq!(
                indexed
                    .result
                    .diagnostics
                    .iter()
                    .map(|diagnostic| diagnostic.code())
                    .collect::<Vec<_>>(),
                scan.result
                    .diagnostics
                    .iter()
                    .map(|diagnostic| diagnostic.code())
                    .collect::<Vec<_>>()
            );
            assert!(
                indexed.work.fact_nodes <= scan.work.fact_nodes,
                "posting access must never charge more fact work than a scan"
            );
        }
    }
}

#[test]
fn auto_defers_its_snapshot_build_to_the_background_warm_and_scans_until_it_lands() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    // Auto only admits a build for a scope worth indexing, so the fixture must
    // carry at least MIN_AUTO_STRUCTURAL_INDEX_FILES files.
    for index in 0..12 {
        ProjectFile::new(root.clone(), format!("bench/Unit{index}.java"))
            .write(format!(
                "package bench; public class Unit{index} {{ void run() {{ audit(); }} \
                 void audit() {{}} }}\n"
            ))
            .expect("write fixture");
    }
    let analyzer = language_analyzer(Language::Java, TestProject::new(root, Language::Java));
    let query = CodeQuery::from_json(&json!({
        "match": { "kind": "call", "callee": { "name": "audit" } }
    }))
    .expect("query");
    let run = |mode| {
        execute_code_query_with_access_mode(
            analyzer.as_ref(),
            &query,
            CodeQueryExecutionLimits::default(),
            mode,
            true,
        )
        .expect("query executes")
        .execution_profile()
        .expect("captured profile")
        .access_path
        .clone()
    };

    // Nothing has asked for a posting index yet, so there is nothing to warm.
    assert!(analyzer.structural_indexes_warm());

    let first = run(StructuralAccessMode::Auto);
    assert_eq!(first.selected, "scan_only", "{first:?}");
    assert_eq!(first.index_builds, 0, "{first:?}");
    assert!(
        !analyzer.structural_indexes_warm(),
        "the first Auto request must leave a posting index outstanding"
    );

    analyzer.warm_structural_indexes();
    assert!(
        analyzer.structural_indexes_warm(),
        "the warm must answer every outstanding posting index"
    );

    let after_warm = run(StructuralAccessMode::Auto);
    assert!(
        after_warm.selected.starts_with("posting:"),
        "the request after the warm must use the index: {after_warm:?}"
    );
    assert_eq!(after_warm.index_hits, 1, "{after_warm:?}");
    assert_eq!(after_warm.index_builds, 0, "{after_warm:?}");
}

#[hardwon("#5113: procedure rows pinned artifacts until the workspace-wide stage completed")]
#[test]
fn semantic_procedure_references_release_windows_and_reject_changed_revisions() {
    let original = "def target():\n    return 1\n";
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let file = ProjectFile::new(root.clone(), "app.py");
    file.write(original).expect("write source");
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        Arc::new(TestProject::new(root, Language::Python)),
        AnalyzerConfig::default(),
    )
    .expect("workspace");
    let mut semantic = SemanticQueryContext::new(
        &workspace,
        None,
        CodeQueryExecutionLimits::default().semantic,
    );
    let references = semantic.procedure_references(&file);
    let reference = references
        .iter()
        .find(|reference| reference.public.procedure_kind == "function")
        .expect("target reference");
    assert!(
        semantic.can_start_artifact_windows(),
        "identity inventory does not lower or retain artifacts"
    );
    semantic.start_artifact_window(file.clone());
    let procedure = semantic
        .resolve_procedure_reference(reference)
        .expect("exact reference resolves");
    let allocation = Arc::downgrade(procedure.handle.artifact());
    let snapshot = SemanticTraceSnapshot::of(&SemanticPipelineValue::Procedure(Box::new(
        procedure.clone(),
    )));
    assert_eq!(
        serde_json::to_value(snapshot.public_ref()).unwrap(),
        serde_json::to_value(reference.public_ref()).unwrap()
    );
    drop(procedure);
    semantic.release_artifact_window();
    assert!(semantic.can_start_artifact_windows());
    // The analyzer's byte-capped shared cache may retain the allocation, but
    // a pipeline reference or provenance snapshot never owns that allocation.
    let before = allocation.strong_count();
    drop(snapshot);
    assert_eq!(allocation.strong_count(), before);
}

#[test]
fn role_name_receipt_detects_a_new_callee_file() {
    use crate::analyzer::{
        ChangedFacts, HeadInputs, LookupMemo, LookupReplayLimits, NoSummaryAnswers, ReadKey,
        verify_read_set,
    };

    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    for index in 0..MIN_AUTO_STRUCTURAL_INDEX_FILES {
        ProjectFile::new(root.clone(), format!("Unit{index}.java"))
            .write(format!(
                "class Unit{index} {{ void run() {{ other(); }} void other() {{}} }}\n"
            ))
            .expect("base source");
    }
    let base = WorkspaceAnalyzer::build_ephemeral_footgun(
        Arc::new(TestProject::new(root.clone(), Language::Java)),
        AnalyzerConfig::default(),
    )
    .expect("base workspace");
    let query = CodeQuery::from_json(&json!({
        "languages": ["java"],
        "match": { "kind": "call", "callee": { "name": "audit" } }
    }))
    .expect("callee query");
    let (_, ledger) = crate::analyzer::capture_query_reads(base.analyzer(), || {
        execute_code_query_with_access_mode(
            base.analyzer(),
            &query,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::EagerAuto,
            true,
        )
        .expect("base query")
    });
    let lookup = ledger
        .keys()
        .iter()
        .find(|key| {
            matches!(key,
                ReadKey::Lookup {
                    kind: crate::analyzer::LookupKind::StructuralRoleNameInventory,
                    question: crate::analyzer::LookupQuestion::StructuralRoleName {
                        role: brokk_bifrost_core::analyzer::structural::kinds::Role::Callee,
                        name, keyword: false, ..
                    }, ..
                } if name.as_ref() == "audit"
            )
        })
        .expect("role-name inventory receipt")
        .clone();
    let added = ProjectFile::new(root, "Added.java");
    added
        .write("class Added { void run() { audit(); } void audit() {} }\n")
        .expect("new callee source");
    let head = base.update(&BTreeSet::from([added]));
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
        &[lookup],
        LookupReplayLimits::default(),
        &NoSummaryAnswers,
        &mut LookupMemo::new(),
    );
    assert!(!verdict.is_unchanged(), "new posting file: {verdict:?}");
}

#[test]
#[hardwon("#14077: indexed negative seeds skipped files with unread item macros")]
fn unread_item_files_join_indexed_negative_seed_before_elimination() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "opaque.rs")
        .write("emit_items! { fn hidden() {} }\n")
        .expect("write opaque emitter");
    ProjectFile::new(root.clone(), "ordinary.rs")
        .write("fn visible() {}\n")
        .expect("write ordinary source");
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        Arc::new(TestProject::new(root, Language::Rust)),
        AnalyzerConfig::default(),
    )
    .expect("build workspace");
    let query =
        CodeQuery::from_source(r#"(language rust (function :name "hidden"))"#).expect("query");
    let execute = |mode| {
        execute_code_query_with_access_mode(
            workspace.analyzer(),
            &query,
            CodeQueryExecutionLimits::default(),
            mode,
            true,
        )
        .expect("query execution")
    };
    let scan = execute(StructuralAccessMode::ScanOnly);
    let (indexed, reads) = crate::analyzer::capture_query_reads(workspace.analyzer(), || {
        execute(StructuralAccessMode::IndexedRequired)
    });
    assert!(scan.result.results.is_empty(), "{:?}", scan.result);
    assert_eq!(
        serde_json::to_value(&indexed.result).unwrap(),
        serde_json::to_value(&scan.result).unwrap(),
    );
    assert!(
        indexed
            .execution_profile()
            .expect("indexed profile")
            .access_path
            .selected
            .starts_with("posting:")
    );
    assert!(
        indexed
            .result
            .diagnostics
            .semantic()
            .iter()
            .any(|diagnostic| {
                diagnostic.code == CodeQueryDiagnosticCode::UnsupportedStructuralFeature
                    && diagnostic.message.contains("opaque.rs")
            })
    );
    assert!(
        reads.keys().iter().any(|key| matches!(
            key,
            crate::analyzer::ReadKey::Lookup {
                kind: crate::analyzer::LookupKind::StructuralUnreadItemInventory,
                ..
            }
        )),
        "{:?}",
        reads.keys()
    );
}

#[test]
#[hardwon("#14077: cold unread-item inventory replay could lose the opaque emitter")]
fn cold_unread_item_inventory_replay_builds_the_index() {
    use crate::analyzer::{LookupReplayLimits, NoSummaryAnswers, replay_lookup};

    let project = InlineTestProject::with_language(Language::Rust)
        .file("opaque.rs", "emit_items! { fn hidden() {} }\n")
        .file("ordinary.rs", "fn visible() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let provider = workspace
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == Language::Rust)
        .expect("Rust structural provider");
    let identity = provider
        .structural_content_identity()
        .expect("content identity");
    let cache = provider
        .snapshot_structural_index_cache()
        .expect("index cache");
    let cancellation = CancellationToken::default();
    assert!(cache.inner().get_ready(identity, &cancellation).is_none());
    let question = crate::analyzer::LookupQuestion::StructuralUnreadItem {
        language: Language::Rust,
        authority: provider
            .structural_selection_authority()
            .expect("authority"),
    };
    let digest = replay_lookup(
        &workspace,
        crate::analyzer::LookupKind::StructuralUnreadItemInventory,
        &question,
        LookupReplayLimits::default(),
        &NoSummaryAnswers,
    )
    .expect("cold replay must acquire this small index");
    let index = cache
        .inner()
        .get_ready(identity, &cancellation)
        .expect("replay built the index");
    let (expected_digest, paths) = index.unread_item_inventory();
    assert_eq!(digest, expected_digest);
    assert_eq!(paths, vec![project.file("opaque.rs")]);
    let query = CodeQuery::from_source(r#"(language rust (function :name "hidden"))"#).unwrap();
    let result = execute_code_query_with_access_mode(
        workspace.analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::IndexedRequired,
        true,
    )
    .unwrap();
    assert!(result.result.results.is_empty());
    assert!(
        result
            .result
            .diagnostics
            .semantic()
            .iter()
            .any(|diagnostic| {
                diagnostic.code == CodeQueryDiagnosticCode::UnsupportedStructuralFeature
                    && diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete
                    && diagnostic.incompleteness == brokk_bifrost_rql::Incompleteness::Content
                    && diagnostic.message.contains("opaque.rs")
            })
    );
}

#[test]
#[hardwon("#14077: unread-region scan hydrated files before budget and anchor checks")]
fn unread_item_scan_admits_work_before_hydrating() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("opaque.rs", "emit_items! {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let provider = workspace
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == Language::Rust)
        .expect("Rust structural provider");
    let before = (
        provider.structural_extraction_count(),
        provider.structural_hydration_count(),
    );
    let query = CodeQuery::from_source(r#"(language rust (function :name "hidden"))"#).unwrap();
    let run = |limits| {
        execute_code_query_with_access_mode(
            workspace.analyzer(),
            &query,
            limits,
            StructuralAccessMode::ScanOnly,
            true,
        )
        .unwrap()
        .result
    };
    let refused = run(CodeQueryExecutionLimits {
        max_scanned_files: 0,
        ..CodeQueryExecutionLimits::default()
    });
    assert!(refused.diagnostics.semantic().iter().any(|diagnostic| {
        diagnostic.code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
    }));
    assert_eq!(
        before,
        (
            provider.structural_extraction_count(),
            provider.structural_hydration_count()
        ),
        "a rejected file must not hydrate structural facts"
    );
    let anchor_negative = run(CodeQueryExecutionLimits::default());
    assert!(anchor_negative.results.is_empty());
    assert!(matches!(
        anchor_negative.completion(),
        super::super::CodeQueryCompletion::Incomplete { .. }
    ));
    assert!(
        anchor_negative
            .diagnostics
            .semantic()
            .iter()
            .any(|diagnostic| {
                diagnostic.incompleteness == brokk_bifrost_rql::Incompleteness::Content
            })
    );
    assert_eq!(
        before,
        (
            provider.structural_extraction_count(),
            provider.structural_hydration_count()
        ),
        "an admitted anchor-negative file must use the point census"
    );
}

#[test]
#[hardwon("#14077: an unpublished unsaved source was reported as corrupt")]
fn unread_item_point_read_reports_unpublished_without_store_error() {
    use brokk_bifrost_analysis::analyzer::structural::provider::StructuralUnreadItemPoint;
    let project = InlineTestProject::with_language(Language::Rust)
        .file("source.rs", "fn visible() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let provider = workspace
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == Language::Rust)
        .expect("Rust structural provider");
    let scope = crate::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
    let outcome = provider.structural_unread_item_regions_point(
        &project.file("source.rs"),
        "emit_unsaved_items! {}\n",
    );
    // #18826 fails closed when the unsaved text cannot prove the live blob
    // identity. The point read reports Unavailable rather than inventing the
    // decoded text's OID; either answer is still not a store error (#14077).
    assert!(matches!(
        outcome,
        StructuralUnreadItemPoint::Unpublished | StructuralUnreadItemPoint::Unavailable
    ));
    assert!(
        scope.store_error().is_none(),
        "an unpublished source is not corrupt"
    );
}

// The series-5 393.7 MiB index rejection is a performance gap, not a wrong
// answer, so this regression pin carries no hardwon tag.
#[test]
fn recovered_inventory_replay_verifies_from_the_store_without_the_index() {
    use crate::analyzer::{
        ChangedFacts, HeadInputs, LookupMemo, LookupReplayLimits, NoSummaryAnswers, ReadKey,
        verify_read_set,
    };

    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let clean = ProjectFile::new(root.clone(), "clean.ts");
    clean.write("class Clean {}\n").expect("clean source");
    for index in 1..MIN_AUTO_STRUCTURAL_INDEX_FILES {
        ProjectFile::new(root.clone(), format!("file_{index}.ts"))
            .write(format!("class Other{index} {{}}\n"))
            .expect("write source");
    }
    let base = WorkspaceAnalyzer::build_ephemeral_footgun(
        Arc::new(TestProject::new(root.clone(), Language::TypeScript)),
        AnalyzerConfig::default(),
    )
    .expect("base workspace");
    let (_, ledger) = crate::analyzer::capture_query_reads(base.analyzer(), || {
        run_class_query(base.analyzer(), "Clean", StructuralAccessMode::EagerAuto)
    });
    let lookup = ledger
        .keys()
        .iter()
        .find(|key| {
            matches!(
                key,
                ReadKey::Lookup {
                    kind: crate::analyzer::LookupKind::StructuralRecoveredInventory,
                    ..
                }
            )
        })
        .expect("recorded recovered inventory lookup")
        .clone();
    let digest = crate::analyzer::semantic::StableDigest::sha256(b"test inputs");
    let inputs = HeadInputs {
        models: digest,
        policy_semantic_hash: digest,
        policy_source: digest,
        configuration: digest,
        epoch: digest,
    };
    let verify = |head: &WorkspaceAnalyzer, base: &WorkspaceAnalyzer, lookup: &ReadKey| {
        verify_read_set(
            head,
            &ChangedFacts::between(base, head),
            &inputs,
            std::slice::from_ref(lookup),
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new(),
        )
    };
    let no_ready_index = |workspace: &WorkspaceAnalyzer| {
        let provider = workspace
            .analyzer()
            .structural_fact_providers()
            .into_iter()
            .next()
            .expect("structural provider");
        let identity = provider
            .structural_content_identity()
            .expect("provider content identity");
        provider
            .snapshot_structural_index_cache()
            .expect("snapshot cache")
            .inner()
            .get_ready(identity, &CancellationToken::default())
            .is_none()
    };

    // Unchanged head: the lookup verifies from the store, and the replay must
    // not build the posting index it used to acquire (#15246). Build fresh
    // heads over the same root so each head's index cache starts empty; an
    // update() clone would share the base's cache and hide the regression.
    let fresh = || {
        WorkspaceAnalyzer::build_ephemeral_footgun(
            Arc::new(TestProject::new(root.clone(), Language::TypeScript)),
            AnalyzerConfig::default(),
        )
        .expect("head workspace")
    };
    let unchanged = fresh();
    let verdict = verify(&unchanged, &base, &lookup);
    assert!(
        verdict.is_unchanged(),
        "unchanged recovered inventory: {verdict:?}"
    );
    assert!(
        no_ready_index(&unchanged),
        "replay must not build the structural index"
    );

    // Recovery appears in an unselected clean file: the recorded lookup moves.
    clean
        .write("class Clean {\n")
        .expect("introduce a recovered region");
    let recovered = fresh();
    let verdict = verify(&recovered, &unchanged, &lookup);
    assert!(
        !verdict.is_unchanged(),
        "recovery in an unselected file must invalidate: {verdict:?}"
    );
    assert!(
        no_ready_index(&recovered),
        "replay must not build the structural index"
    );
}

#[test]
fn selected_seed_receipt_ignores_recovery_introduced_outside_selection() {
    use crate::analyzer::{
        ChangedFacts, HeadInputs, LookupMemo, LookupReplayLimits, NoSummaryAnswers, verify_read_set,
    };
    let owner = InlineTestProject::with_language(Language::TypeScript)
        .file("selected.ts", "class Selected {}\n")
        .file("outside.ts", "class Outside {}\n")
        .build();
    let base = owner.workspace_analyzer(AnalyzerConfig::default());
    let provider = base
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .next()
        .unwrap();
    let acquired = provider
        .snapshot_structural_index_cache()
        .unwrap()
        .inner()
        .acquire(provider, &CancellationToken::default());
    assert!(matches!(
        acquired,
        crate::analyzer::structural::index::StructuralIndexAcquisition::Ready { .. }
    ));
    let selected = [owner.file("selected.ts")];
    let files = [selected[0].clone(), owner.file("outside.ts")];
    let query =
        CodeQuery::from_json(&json!({"match": {"kind": "class", "name": "Selected"}})).unwrap();
    let mut session = CodeQueryRowFamilySession::default();
    let (answer, ledger) = crate::analyzer::capture_query_reads(base.analyzer(), || {
        execute_code_query_detailed_eager_index_with_row_family_session_in_scope(
            base.analyzer(),
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            &mut session,
            CodeQueryExecutionScope::for_seed_files(&selected, &files),
        )
    });
    assert_eq!(answer.result.completion(), CodeQueryCompletion::Complete);
    assert!(!answer.result.results.is_empty());
    let keys = ledger.keys();
    assert!(
        !keys.iter().any(|key| matches!(
            key,
            crate::analyzer::ReadKey::Lookup {
                kind: crate::analyzer::LookupKind::StructuralRecoveredInventory,
                ..
            }
        )),
        "{keys:?}"
    );
    assert_eq!(ledger.unattributed_reads(), 0);
    owner.file("outside.ts").write("class Outside {\n").unwrap();
    let head = base.update(&BTreeSet::from([owner.file("outside.ts")]));
    let digest = crate::analyzer::semantic::StableDigest::sha256(b"selected receipt inputs");
    let mut inputs = HeadInputs {
        models: digest,
        policy_semantic_hash: digest,
        policy_source: digest,
        configuration: digest,
        epoch: digest,
    };
    for key in &keys {
        match key {
            crate::analyzer::ReadKey::Models(value) => inputs.models = *value,
            crate::analyzer::ReadKey::Policy {
                semantic_hash,
                source,
            } => {
                inputs.policy_semantic_hash = *semantic_hash;
                inputs.policy_source = *source;
            }
            crate::analyzer::ReadKey::Configuration(value) => inputs.configuration = *value,
            crate::analyzer::ReadKey::Epoch(value) => inputs.epoch = *value,
            _ => {}
        }
    }
    let verdict = verify_read_set(
        &head,
        &ChangedFacts::between(&base, &head),
        &inputs,
        &keys,
        LookupReplayLimits::default(),
        &NoSummaryAnswers,
        &mut LookupMemo::new(),
    );
    assert!(
        verdict.is_unchanged(),
        "unselected recovery must not invalidate the selected receipt: {verdict:?}"
    );
}

#[test]
#[hardwon("d3c6c2c5c19d: enclosing owner inventory missed selected file and identity receipts")]
fn enclosing_decl_located_row_records_selected_file_and_identity_receipts() {
    use crate::analyzer::CodeUnitIndex;
    let project = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.com/saved\n")
        .file(
            "main.go",
            "package main\nfunc owner() string { return \"needle\" }\n",
        )
        .build();
    let analyzer = GoAnalyzer::from_project(project.project().clone());
    let file = ProjectFile::new(project.root().to_path_buf(), "main.go");
    let (declarations, reads) = crate::analyzer::capture_query_reads(&analyzer, || {
        analyzer.selected_file_real_declarations(&file)
    });
    assert!(!declarations.expect("selected Go declarations").is_empty());
    use crate::analyzer::read_ledger::{FactSubject, LookupQuestion, WorkspaceFactFamily};
    assert!(
        reads.keys().iter().any(|key| matches!(key,
            crate::analyzer::ReadKey::File { rel_path, .. } if rel_path.as_ref() == "main.go"
        )),
        "missing selected file: {:?}",
        reads.keys()
    );
    assert!(
        reads.keys().iter().any(|key| matches!(key,
            crate::analyzer::ReadKey::Lookup { question: LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::WorkspaceMetadata,
                subject: FactSubject::File { rel_path }, .. }, .. } if rel_path.as_ref() == "go.mod"
        )),
        "missing module identity: {:?}",
        reads.keys()
    );
    assert!(
        !reads
            .keys()
            .iter()
            .any(|key| matches!(key, crate::analyzer::ReadKey::Scope { .. })),
        "{:?}",
        reads.keys()
    );
    let (owner, range) = {
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let owner = analyzer
            .get_declarations(&file)
            .into_iter()
            .find(|unit| unit.identifier() == "owner")
            .expect("indexed function");
        let range = analyzer.ranges_of(&owner)[0];
        (owner, range)
    };
    let value = PipelineValue::ReferenceSite(Box::new(ReferenceSiteValue {
        file: file.clone(),
        range,
        target: DeclarationValue::new(owner, range),
        enclosing: None,
        usage_kind: UsageHitKind::Reference,
        proof: UsageProof::Proven,
        reference_facets: brokk_bifrost_core::analyzer::usages::model::facets_from_classified(None),
    }));
    let run = |analyzer: &dyn IAnalyzer| {
        let _scope = AnalyzerQueryScope::new(analyzer);
        let mut diagnostics = Vec::new();
        let owner = enclosing_declaration_of_located_row(
            analyzer,
            &value,
            &mut HashMap::default(),
            &mut diagnostics,
        );
        (owner, diagnostics)
    };
    assert!(run(&analyzer).0.is_some());
}

#[test]
#[hardwon("60bdf5042111: a non-owning Java delegate recorded Rust content as an absent path")]
fn enclosing_decl_reads_only_the_owning_delegate_in_a_mixed_workspace() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "pub fn owner() -> &'static str { \"needle\" }\n",
        )
        .build();
    let java = JavaAnalyzer::from_project(TestProject::new(
        project.root().to_path_buf(),
        Language::Java,
    ));
    let rust = RustAnalyzer::from_project(project.project().clone());
    let analyzer = MultiAnalyzer::new(BTreeMap::from([
        (Language::Java, AnalyzerDelegate::new(java)),
        (Language::Rust, AnalyzerDelegate::new(rust)),
    ]));
    let token = crate::cancellation::CancellationToken::new();
    let prepared = crate::analyzer::IAnalyzer::ensure_resolution_for_languages_for_tool(
        &analyzer,
        &[Language::Rust],
        &token,
        &token,
    )
    .unwrap();
    assert!(
        matches!(
            prepared,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{prepared:?}"
    );
    let file = ProjectFile::new(project.root().to_path_buf(), "src/lib.rs");
    let (declarations, reads) = crate::analyzer::capture_query_reads(&analyzer, || {
        analyzer.selected_file_real_declarations(&file)
    });
    assert!(!declarations.expect("selected declarations").is_empty());
    assert!(
        reads.keys().iter().any(|key| matches!(key,
            crate::analyzer::ReadKey::File { rel_path, .. } if rel_path.as_ref() == "src/lib.rs"
        )),
        "{:?}",
        reads.keys()
    );
    assert!(
        !reads
            .keys()
            .iter()
            .any(|key| matches!(key, crate::analyzer::ReadKey::Scope { .. })),
        "selected file reads must not become a language scope: {:?}",
        reads.keys()
    );
    let query = CodeQuery::from_json(&json!({
        "languages": ["rust"], "where": ["src/lib.rs"],
        "match": {"kind": "literal"},
        "steps": [{"op": "literal_occurrences"}, {"op": "enclosing_decl"}]
    }))
    .expect("literal owner query");
    let (result, ledger) = crate::analyzer::capture_query_reads(&analyzer, || {
        execute_code_query_with_access_mode(
            &analyzer,
            &query,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::ScanOnly,
            false,
        )
        .expect("mixed literal owner query execution")
        .result
    });
    assert_eq!(result.results.len(), 1, "{result:?}");
    assert!(!ledger.keys().iter().any(|key| matches!(key,
        crate::analyzer::ReadKey::PathAbsent { rel_path, .. } if rel_path.as_ref() == "src/lib.rs"
    )), "{:?}", ledger.keys());
}

#[test]
#[hardwon("ec117c785330: equally small Go declarations silently selected a lexical owner")]
fn enclosing_decl_withholds_equal_range_go_owners() {
    let project = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.com/ties\n")
        .file("main.go", "package main\nvar first, second = 1, 2\n")
        .build();
    let analyzer = GoAnalyzer::from_project(project.project().clone());
    let file = ProjectFile::new(project.root().to_path_buf(), "main.go");
    let _scope = AnalyzerQueryScope::new(&analyzer);
    let declarations = analyzer
        .selected_file_real_declarations(&file)
        .expect("indexed Go declarations");
    let first = declarations
        .iter()
        .find(|(unit, _)| unit.identifier() == "first")
        .expect("first declaration");
    let second = declarations
        .iter()
        .find(|(unit, _)| unit.identifier() == "second")
        .expect("second declaration");
    assert_eq!(first.1, second.1, "fixture must have tied real ranges");
    // Byte 36 is the second initializer, not the first variable's value.
    let range = Range {
        start_byte: 36,
        end_byte: 37,
        start_line: 2,
        end_line: 2,
    };
    let value = PipelineValue::ReferenceSite(Box::new(ReferenceSiteValue {
        file: file.clone(),
        range,
        target: DeclarationValue::new(second.0.clone(), second.1[0]),
        enclosing: None,
        usage_kind: UsageHitKind::Reference,
        proof: UsageProof::Proven,
        reference_facets: brokk_bifrost_core::analyzer::usages::model::facets_from_classified(None),
    }));
    let mut diagnostics = Vec::new();
    let mut cache = HashMap::default();
    for _ in 0..2 {
        assert!(
            enclosing_declaration_of_located_row(&analyzer, &value, &mut cache, &mut diagnostics)
                .is_none()
        );
    }
    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    let diagnostic = &diagnostics[0];
    assert_eq!(
        diagnostic.code,
        CodeQueryDiagnosticCode::SemanticResultsOmitted
    );
    assert_eq!(diagnostic.incompleteness, Incompleteness::Content);
    assert_eq!(diagnostic.withheld_rows_path.as_deref(), Some("main.go"));
    for unit in [&first.0, &second.0] {
        assert!(
            diagnostic.message.contains(&unit.fq_name().to_string()),
            "{diagnostic:?}"
        );
        assert!(
            diagnostic
                .message
                .contains(&unit.declaration_id().to_string()),
            "{diagnostic:?}"
        );
    }
    assert!(
        diagnostic.message.contains(&format!("{:?}", first.1[0])),
        "{diagnostic:?}"
    );
}

#[test]
#[hardwon("#13921: review found enclosing_decl returned physical, not placed, Rust declarations")]
fn enclosing_decl_preserves_rust_file_placement() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"placed_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "#[path = \"mounted.rs\"] pub mod nested;\npub fn changed_fn() {}\n",
        )
        .file(
            "src/mounted.rs",
            "pub fn caller() { crate::changed_fn(); }\n",
        )
        .build();
    let analyzer = RustAnalyzer::from_project(project.project().clone());
    let query = CodeQuery::from_json(&json!({
        "languages": ["rust"], "match": {"kind":"function", "name":"changed_fn"},
        "steps": [{"op":"enclosing_decl"}, {"op":"call_sites_to"}, {"op":"enclosing_decl"}]
    }))
    .unwrap();
    let result = execute_code_query_with_access_mode(
        &analyzer,
        &query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::ScanOnly,
        false,
    )
    .unwrap()
    .result;
    let names: Vec<_> = result
        .results
        .iter()
        .filter_map(|row| match &row.value {
            CodeQueryResultValue::Declaration { value } => Some(value.fq_name.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(names, ["placed_fixture.nested.caller"], "{result:?}");
}

#[test]
#[hardwon("#13921: review found range-only tie check dropped the projected-name owner")]
fn enclosing_decl_uses_unique_projected_name_in_cpp_and_go() {
    fn inspect(analyzer: &dyn IAnalyzer, language: &str) {
        let query = CodeQuery::from_json(&json!({
            "languages": [language], "match": {"kind":"declaration", "name":"second"},
            "steps": [{"op":"enclosing_decl"}]
        }))
        .unwrap();
        let result = execute_code_query_with_access_mode(
            analyzer,
            &query,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::ScanOnly,
            false,
        )
        .unwrap()
        .result;
        let names: Vec<_> = result
            .results
            .iter()
            .filter_map(|row| match &row.value {
                CodeQueryResultValue::Declaration { value } => Some(value.fq_name.as_str()),
                _ => None,
            })
            .collect();
        if language == "cpp" && names.is_empty() {
            assert!(
                result.diagnostics.semantic().iter().any(|d| {
                    d.code == CodeQueryDiagnosticCode::SemanticResultsOmitted
                        && d.incompleteness == Incompleteness::Content
                        && d.message.contains("first")
                        && d.message.contains("second")
                }),
                "{result:?}"
            );
        } else {
            assert_eq!(names.len(), 1, "{language}: {result:?}");
            assert!(names[0].ends_with("second"), "{language}: {result:?}");
            assert!(
                !result
                    .diagnostics
                    .semantic()
                    .iter()
                    .any(|d| d.code == CodeQueryDiagnosticCode::SemanticResultsOmitted),
                "{language}: {result:?}"
            );
        }
    }
    let cpp = InlineTestProject::with_language(Language::Cpp)
        .file("main.cpp", "int first = 1, second = 2;\n")
        .build();
    inspect(&CppAnalyzer::from_project(cpp.project().clone()), "cpp");
    let go = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.com/ties\n")
        .file("main.go", "package main\nvar first, second = 1, 2\n")
        .build();
    inspect(&GoAnalyzer::from_project(go.project().clone()), "go");
}

#[test]
#[hardwon("#13921: review found exact-range decorator lookup hid a multiply placed owner")]
fn enclosing_decl_withholds_multiply_placed_attribute_owner() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"placed_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "#[path = \"shared.rs\"] pub mod left;\n#[path = \"shared.rs\"] pub mod right;\n",
        )
        .file("src/shared.rs", "#[inline]\npub fn owner() {}\n")
        .build();
    let analyzer = RustAnalyzer::from_project(project.project().clone());
    let query = CodeQuery::from_json(&json!({
        "languages": ["rust"], "where": ["src/shared.rs"],
        "match": {"kind":"decorator"}, "steps": [{"op":"enclosing_decl"}]
    }))
    .unwrap();
    let result = execute_code_query_with_access_mode(
        &analyzer,
        &query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::ScanOnly,
        false,
    )
    .unwrap()
    .result;
    assert!(result.results.is_empty(), "{result:?}");
    assert!(
        result.diagnostics.semantic().iter().any(|diagnostic| {
            diagnostic.code == CodeQueryDiagnosticCode::SemanticResultsOmitted
                && diagnostic.incompleteness == Incompleteness::Content
                && diagnostic.message.contains("placed_fixture.left.owner")
                && diagnostic.message.contains("placed_fixture.right.owner")
        }),
        "{result:?}"
    );
}

#[test]
#[hardwon("#16461: indexed C# class seeds omitted class-free undecided files")]
fn csharp_scope_unseen_branches_match_scan_and_index() {
    for class_is_undecided in [true, false] {
        let class_source = if class_is_undecided {
            "#if UNKNOWN\nclass Early {}\n#else\nclass Other {}\n#endif\n"
        } else {
            "class Early {}\n"
        };
        let project = InlineTestProject::with_language(Language::CSharp)
            .file("A.cs", class_source)
            .file(
                "Z.cs",
                "#if UNKNOWN\nusing One;\n#else\nusing Two;\n#endif\n",
            )
            .build();
        let analyzer = language_analyzer(Language::CSharp, project.project().clone());
        let query = CodeQuery::from_sexp("(language csharp (class))").unwrap();
        let execute = |mode| {
            execute_code_query_with_access_mode(
                analyzer.as_ref(),
                &query,
                CodeQueryExecutionLimits::default(),
                mode,
                true,
            )
            .expect("query")
        };
        let scan = execute(StructuralAccessMode::ScanOnly);
        let _build = execute(StructuralAccessMode::IndexedRequired);
        let index = execute(StructuralAccessMode::IndexedRequired);
        assert!(
            scan.execution_profile()
                .unwrap()
                .access_path
                .selected
                .starts_with("scan"),
            "{:?}",
            scan.execution_profile()
        );
        assert!(
            index
                .execution_profile()
                .unwrap()
                .access_path
                .selected
                .starts_with("posting:"),
            "{:?}",
            index.execution_profile()
        );
        assert!(
            index.execution_profile().unwrap().access_path.index_hits > 0,
            "{:?}",
            index.execution_profile()
        );
        assert_eq!(scan.result.completion(), index.result.completion());
        assert_ne!(scan.result.completion(), CodeQueryCompletion::Complete);
        let messages = |result: &DetailedCodeQueryResult| {
            let mut messages: Vec<_> = result
                .result
                .diagnostics
                .iter()
                .map(|diagnostic| format!("{diagnostic:?}"))
                .filter(|message| message.contains("csharp_conditional_branch_unseen"))
                .collect();
            messages.sort();
            messages
        };
        let scan_gaps = messages(&scan);
        let index_gaps = messages(&index);
        assert!(
            scan_gaps.iter().any(|gap| gap.contains("Z.cs")),
            "{scan_gaps:?}"
        );
        assert_eq!(scan_gaps, index_gaps);
    }
}

#[test]
#[hardwon("#22837: a ready index made a policy query skip the file whose gap it had to report")]
fn eager_auto_answers_do_not_depend_on_a_ready_index() {
    let project = InlineTestProject::with_language(Language::Python)
        // The scan reports the comparison chain, but the postings skip the file
        // because it has no call.
        .file(
            "chain.py",
            "def in_range(low, value, high):\n    return low < value < high\n",
        )
        .file("noisy.py", "print(\"module output\")\n")
        .build();
    let query = CodeQuery::from_sexp(
        r#"(language python (not-inside (if :test (comparison :left (name "__name__"))) (call)))"#,
    )
    .expect("guarded call query");
    let chain = project.file("chain.py");

    let answers = |workspace: &WorkspaceAnalyzer| {
        let whole = execute_code_query_with_access_mode(
            workspace.analyzer(),
            &query,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::EagerAuto,
            true,
        )
        .expect("whole-workspace policy query");
        let access = &whole.execution_profile().expect("profile").access_path;
        assert_eq!(access.selected, "scan_only");
        let unit = execute_code_query_unit(
            workspace.analyzer(),
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            None,
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::for_seed_files(
                std::slice::from_ref(&chain),
                std::slice::from_ref(&chain),
            ),
        );
        (
            whole.result.completion(),
            format!("{:?}", whole.result.results),
            format!("{:?}", whole.result.diagnostics),
            format!("{:?}", unit.diagnostics),
        )
    };

    let cold = answers(&project.workspace_analyzer(AnalyzerConfig::default()));

    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let built = execute_code_query_with_access_mode(
        workspace.analyzer(),
        &query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::IndexedRequired,
        true,
    )
    .expect("indexed query");
    assert_eq!(
        built
            .execution_profile()
            .expect("profile")
            .access_path
            .index_builds,
        1
    );
    let warm = answers(&workspace);

    assert_eq!(cold, warm);
    assert_eq!(
        cold.0,
        CodeQueryCompletion::Incomplete {
            codes: vec![CodeQueryDiagnosticCode::UnsupportedStructuralFeature],
        }
    );
    assert!(cold.1.contains("noisy.py"), "{}", cold.1);
    for diagnostics in [&cold.2, &cold.3] {
        assert!(diagnostics.contains("comparison chains"), "{diagnostics}");
    }
}

const SCALA_SELECTION: &str = r#"
class Holder { def computed: String = "ok" }
class Use { def read(holder: Holder): String = holder.computed }
"#;

fn indexed_selection_call(workspace: &WorkspaceAnalyzer, query: &str) -> DetailedCodeQueryResult {
    let parsed = CodeQuery::from_sexp(query).unwrap();
    let run = |mode| {
        execute_code_query_with_access_mode(
            workspace.analyzer(),
            &parsed,
            CodeQueryExecutionLimits::default(),
            mode,
            true,
        )
        .unwrap()
    };
    let scan = run(StructuralAccessMode::ScanOnly);
    let indexed = run(StructuralAccessMode::IndexedRequired);
    let path = &indexed.execution_profile().unwrap().access_path;
    assert!(path.selected.starts_with("posting:"), "{query}: {path:?}");
    assert_eq!(
        serde_json::to_value(&indexed.result).unwrap(),
        serde_json::to_value(&scan.result).unwrap(),
        "{query}: {path:?}",
    );
    indexed
}

#[test]
#[hardwon("#22850: call postings skipped Scala method selections and Kotlin selection gaps")]
fn selection_call_postings_match_scan() {
    for (language, file, source, name) in [
        (Language::Scala, "Use.scala", SCALA_SELECTION, "computed"),
        // Deliberately unresolved even with a local JDK.
        (
            Language::Kotlin,
            "Use.kt",
            "fun read(entry: MissingEntry): String = entry.name",
            "name",
        ),
    ] {
        let project = InlineTestProject::with_language(language)
            .file(file, source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        for query in [
            "(call)".to_owned(),
            format!(r#"(call :name "{name}")"#),
            format!(r#"(call :callee (name "{name}"))"#),
        ] {
            let result = indexed_selection_call(&workspace, &query).result;
            if language == Language::Scala {
                assert_eq!(result.results.len(), 1, "{query}: {result:?}");
                assert!(result.diagnostics.is_empty(), "{query}: {result:?}");
            } else {
                assert!(
                    result.diagnostics.semantic().iter().any(|d| d.code
                        == CodeQueryDiagnosticCode::UnsupportedStructuralFeature
                        && d.impact == CodeQueryDiagnosticImpact::Incomplete),
                    "{query}: {result:?}"
                );
            }
        }
    }
}

#[test]
#[hardwon("#22850: combined kind/name postings omitted selection calls")]
fn selection_call_kind_name_posting_matches_scan() {
    // Each declaration contributes both a function and its identifier to
    // the name posting. Only holder.computed is a candidate call.
    let mut project =
        InlineTestProject::with_language(Language::Scala).file("Use.scala", SCALA_SELECTION);
    for i in 0..64 {
        project = project.file(
            format!("Other{i}.scala"),
            format!("class Other{i} {{ def computed: Int = 0 }}"),
        );
    }
    let project = project.build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let indexed = indexed_selection_call(&workspace, r#"(call :name "computed")"#);
    let path = &indexed.execution_profile().unwrap().access_path;
    assert!(path.selected.contains("kind_name"), "{path:?}");
    assert_eq!(indexed.result.results.len(), 1);
}

#[test]
#[hardwon("#22850: a new Scala selection escaped the certified callee inventory")]
fn selection_call_changes_name_inventories() {
    let project = InlineTestProject::with_language(Language::Scala)
        .file(
            "Use.scala",
            "class Use { def read(holder: Holder): Int = 0 }",
        )
        .build();
    let file = project.file("Use.scala");
    let inventories = || {
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let provider = workspace
            .analyzer()
            .structural_fact_providers()
            .into_iter()
            .next()
            .unwrap();
        let StructuralIndexAcquisition::Ready { index, .. } = provider
            .snapshot_structural_index_cache()
            .unwrap()
            .inner()
            .acquire(provider, &CancellationToken::default())
        else {
            panic!("complete structural index");
        };
        [
            index.role_name_inventory(Role::Callee, "computed", false),
            index.exact_name_inventory("computed"),
        ]
    };
    let before = inventories();
    file.write("class Use { def read(holder: Holder): Int = holder.computed }")
        .unwrap();
    for ((old, old_paths), (new, new_paths)) in before.into_iter().zip(inventories()) {
        assert!(old_paths.is_empty());
        assert_eq!(new_paths.as_slice(), std::slice::from_ref(&file));
        assert_ne!(old, new);
    }
}
