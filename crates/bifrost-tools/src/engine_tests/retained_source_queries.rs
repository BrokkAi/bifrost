use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerStreamingFileScope, IAnalyzer};
use brokk_bifrost_analysis::analyzer::read_verification::WorkspaceFactIndex;
use brokk_bifrost_analysis::analyzer::source_admission::SourceAdmissionRefusal;
use brokk_bifrost_analysis::analyzer::store::{ConcreteAnalyzerStore, StoreLanguageAdapter};
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::{
    DirtyFileStateStatus, LanguageAdapter, ParsedFile, PreparedSyntaxPreparation,
    TreeSitterAnalyzer, prepare_exact_syntax_tree, store_context_from_store,
};
use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
use brokk_bifrost_core::analyzer::model::{CodeUnit, Language, ProjectFile};
use brokk_bifrost_core::analyzer::prepared_syntax::{PreparedSourceOrigin, PreparedSyntaxSource};
use brokk_bifrost_core::analyzer::project::{Project, TestProject};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_cpp_analysis::analyzer::cpp::adapter::CppAdapter;
use brokk_bifrost_jvm_analysis::analyzer::java::adapter::JavaAdapter;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};
use tree_sitter::Tree;

struct JavaRanges {
    reject: Arc<AtomicBool>,
    keys: Vec<&'static str>,
}

impl StoreLanguageAdapter for JavaRanges {
    // Test adapter.
    fn source_fact_writer(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::store::SourceFactWriterKind> {
        JavaAdapter.source_fact_writer()
    }
    fn produces_canonical_source_facts(&self) -> bool {
        JavaAdapter.produces_canonical_source_facts()
    }
    fn requires_source_declaration_metadata_bridges(&self) -> bool {
        JavaAdapter.requires_source_declaration_metadata_bridges()
    }
    fn declaration_visibility_facts_version(&self) -> Option<i64> {
        JavaAdapter.declaration_visibility_facts_version()
    }
    fn java_type_constructor_facts_version(&self) -> Option<i64> {
        JavaAdapter.java_type_constructor_facts_version()
    }
    fn java_source_facts_version(&self) -> Option<i64> {
        JavaAdapter.java_source_facts_version()
    }

    fn language(&self) -> Language {
        Language::Java
    }
}

impl LanguageAdapter for JavaRanges {
    fn parse_time_semantic_lowerer(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::service::ParseTimeSemanticLowerer> {
        None
    }

    fn line_data_kinds(&self) -> brokk_bifrost_core::analyzer::tree_walk::LineDataKinds {
        JavaAdapter.line_data_kinds()
    }
    fn query_directory(&self) -> &'static str {
        JavaAdapter.query_directory()
    }
    fn file_extension(&self) -> &'static str {
        "java"
    }
    fn parse_file(&self, file: &ProjectFile, source: &str, tree: &Tree) -> ParsedFile {
        JavaAdapter.parse_file(file, source, tree)
    }
    fn storage_language_keys(&self) -> Vec<(String, tree_sitter::Language)> {
        self.keys
            .iter()
            .map(|key| (key.to_string(), self.parser_language()))
            .collect()
    }
    fn parser_included_ranges_from_tree(
        &self,
        _source: &str,
        tree: &Tree,
        _should_stop: &mut dyn FnMut() -> bool,
    ) -> std::ops::ControlFlow<(), Option<Vec<tree_sitter::Range>>> {
        std::ops::ControlFlow::Continue(
            self.reject
                .load(Ordering::SeqCst)
                .then(|| vec![tree.root_node().range(), tree.root_node().range()]),
        )
    }
}

#[test]
fn exact_preparation_distinguishes_rejection_cancellation_and_timeout() {
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Java)
        .file("A.java", "class A {}\n")
        .build();
    let adapter = JavaRanges {
        reject: Arc::new(AtomicBool::new(true)),
        keys: vec!["java"],
    };
    let file = fixture.file("A.java");
    let prepare = |token: Option<&CancellationToken>, deadline| {
        prepare_exact_syntax_tree(
            &adapter,
            &file,
            PreparedSyntaxSource::Exact(Arc::from("class A {}\n")),
            PreparedSourceOrigin::Disk,
            token,
            deadline,
        )
    };
    assert!(matches!(
        prepare(None, Instant::now() + Duration::from_secs(10)),
        PreparedSyntaxPreparation::Refused(SourceAdmissionRefusal::ProofRejected)
    ));
    let token = CancellationToken::new();
    token.cancel();
    assert!(matches!(
        prepare(Some(&token), Instant::now() + Duration::from_secs(10)),
        PreparedSyntaxPreparation::Cancelled
    ));
    assert!(matches!(
        prepare(None, Instant::now()),
        PreparedSyntaxPreparation::TimedOut
    ));
}

#[test]
fn content_identity_tracks_storage_ownership_and_ignores_inventory_order() {
    let adapter = |keys| JavaRanges {
        reject: Arc::new(AtomicBool::new(false)),
        keys,
    };
    let config = AnalyzerConfig::default();
    let identity = |keys| TreeSitterAnalyzer::build_content_identity_base(&config, &adapter(keys));
    assert_eq!(
        identity(vec!["java", "other"]),
        identity(vec!["other", "java"])
    );
    assert_ne!(
        identity(vec!["java", "other"]),
        identity(vec!["java", "renamed"])
    );
}

#[test]
fn callable_metric_inventory_excludes_fields_and_containers() {
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Java)
        .file("Nested.java", "class Nested { int field; class Inner { void first() { if (true) {} } void second() {} } void last() {} }\n").build();
    let analyzer = TreeSitterAnalyzer::new(fixture.project_dyn(), JavaAdapter);
    let metrics = analyzer
        .callable_metrics_for_file(&fixture.file("Nested.java"))
        .unwrap();
    let mut names = metrics
        .into_iter()
        .map(|(unit, _)| unit.identifier().to_string())
        .collect::<Vec<_>>();
    names.sort();
    assert_eq!(names, ["first", "last", "second"]);
}

#[test]
fn streaming_reads_preserve_empty_and_single_byte_generation_sources() {
    for source in ["", " ", "  "] {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Java)
            .file("Empty.java", source)
            .build();
        let file = fixture.file("Empty.java");
        let analyzer = TreeSitterAnalyzer::new(fixture.project_dyn(), JavaAdapter);
        assert!(analyzer.source_snapshot_file_state(&file).is_some());
        assert_eq!(analyzer.file_source(&file).as_deref(), Some(source));
        let _stream = AnalyzerStreamingFileScope::new(&analyzer, &file);
        std::fs::remove_file(file.abs_path()).unwrap();
        assert_eq!(analyzer.file_source(&file).as_deref(), Some(source));
    }
}

#[test]
fn overload_projection_does_not_answer_an_absent_signature() {
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Java)
        .file(
            "Overloads.java",
            "class Overloads { void run(int value) {} void run(String value) {} }\n",
        )
        .build();
    let analyzer = TreeSitterAnalyzer::new(fixture.project_dyn(), JavaAdapter);
    let methods = analyzer
        .get_all_declarations()
        .into_iter()
        .filter(|unit| unit.identifier() == "run")
        .collect::<Vec<_>>();
    assert_eq!(methods.len(), 2);
    for unit in methods {
        assert!(!analyzer.signatures(&unit).is_empty());
        let absent = CodeUnit::with_signature(
            unit.source().clone(),
            unit.kind(),
            unit.package_name(),
            unit.short_name(),
            Some("(missing)".to_owned()),
            unit.is_synthetic(),
        );
        assert_eq!(absent.fq_name(), unit.fq_name());
        assert!(analyzer.signatures(&absent).is_empty());
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "b31f09c005a0: a refused reparse must back off rather than retry on every read"
)]
fn rejected_dirty_reparse_advances_backoff_and_preserves_declarations() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let file = ProjectFile::new(root.clone(), "Retry.java");
    file.write("class Retry {}\n").unwrap();
    let project: Arc<dyn Project> = Arc::new(TestProject::new(&root, Language::Java));
    let store = ConcreteAnalyzerStore::open_persistent(&root.join("analyzer.db")).unwrap();
    store.conn.execute(|conn| conn.execute_batch("CREATE TRIGGER reject_blob BEFORE INSERT ON blobs BEGIN SELECT RAISE(ABORT, 'publication failure'); END;").unwrap());
    let reject = Arc::new(AtomicBool::new(false));
    let analyzer = TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
        Arc::clone(&project),
        JavaRanges {
            reject: Arc::clone(&reject),
            keys: vec!["java"],
        },
        AnalyzerConfig::default(),
        store_context_from_store(project.as_ref(), std::sync::Arc::new(store), false),
        None,
    )
    .unwrap();
    let dirty = analyzer.state.dirty_snapshot();
    let (key, before) = dirty
        .iter()
        .find(|(key, _)| key.rel_path == file.rel_path())
        .unwrap();
    assert!(before.state.parse_complete);
    assert_eq!(before.status, DirtyFileStateStatus::Retryable);
    reject.store(true, Ordering::SeqCst);
    std::thread::sleep(
        before
            .next_retry_at
            .saturating_duration_since(Instant::now())
            + Duration::from_millis(5),
    );
    let retained = analyzer.retry_dirty_file_state(key, "java").unwrap();
    assert!(
        retained
            .declarations
            .iter()
            .any(|unit| unit.identifier() == "Retry")
    );
    let after = analyzer.state.dirty_snapshot();
    assert_eq!(after[key].attempts, before.attempts + 1);
    assert!(after[key].next_retry_at > Instant::now());
    assert_eq!(after[key].status, before.status);
    analyzer.retry_dirty_file_state(key, "java").unwrap();
    assert_eq!(
        analyzer.state.dirty_snapshot()[key].attempts,
        after[key].attempts
    );
}

#[test]
fn refusal_inventory_keeps_multiple_sources_per_storage_language() {
    let refused = format!("int {} = 0;\n", "x".repeat(17_000));
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Cpp)
        .file("a.cpp", &refused)
        .file("b.cpp", &refused)
        .file("a.c", &refused)
        .file("b.c", &refused)
        .file("ok.cpp", "int ok;\n")
        .build();
    let analyzer = TreeSitterAnalyzer::new(fixture.project_dyn(), CppAdapter);
    let mut paths = analyzer
        .selected_source_admission_refusals()
        .unwrap()
        .into_iter()
        .map(|row| {
            assert!(!row.reason.is_empty());
            row.file.rel_path().to_string_lossy().into_owned()
        })
        .collect::<Vec<_>>();
    paths.sort();
    assert_eq!(paths, ["a.c", "a.cpp", "b.c", "b.cpp"]);
}

#[test]
fn stale_generation_publication_retains_terminal_live_declarations() {
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Java)
        .file("Stale.java", "class Before {}\n")
        .build();
    let analyzer = TreeSitterAnalyzer::new(fixture.project_dyn(), JavaAdapter);
    let file = fixture.file("Stale.java");
    let source = "class After {}\n";
    file.write(source).unwrap();
    let analyzer = analyzer.update(&std::collections::BTreeSet::from([file.clone()]));
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        analyzer.analyzer_store().as_ref(),
    )
    .ensure_language_epoch_value("java", "different-parser-generation")
    .unwrap();

    analyzer.prepare_canonical_source_facts(&file, source.to_owned());
    let dirty = analyzer.state.dirty_snapshot();
    let (key, retained) = dirty
        .iter()
        .find(|(key, _)| key.rel_path == file.rel_path())
        .unwrap();
    assert_eq!(retained.status, DirtyFileStateStatus::TerminalStale);
    assert!(
        retained
            .state
            .declarations
            .iter()
            .any(|unit| unit.identifier() == "After")
    );
    analyzer.retry_dirty_file_state(key, "java").unwrap();
    assert_eq!(
        analyzer.state.dirty_snapshot()[key].attempts,
        retained.attempts
    );
}

#[test]
fn failed_publication_keeps_identical_source_alias_declarations() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    for path in ["First.java", "Second.java"] {
        ProjectFile::new(root.clone(), path)
            .write("class Shared {}\n")
            .unwrap();
    }
    let project: Arc<dyn Project> = Arc::new(TestProject::new(&root, Language::Java));
    let store = ConcreteAnalyzerStore::open_persistent(&root.join("analyzer.db")).unwrap();
    store.conn.execute(|conn| conn.execute_batch("CREATE TRIGGER reject_blob BEFORE INSERT ON blobs BEGIN SELECT RAISE(ABORT, 'publication failure'); END;").unwrap());
    let analyzer = TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
        Arc::clone(&project),
        JavaAdapter,
        AnalyzerConfig::default(),
        store_context_from_store(project.as_ref(), std::sync::Arc::new(store), false),
        None,
    )
    .unwrap();
    let inventory = |analyzer: &TreeSitterAnalyzer<JavaAdapter>| {
        let mut rows = analyzer
            .get_all_declarations()
            .into_iter()
            .map(|unit| {
                (
                    unit.source().rel_path().to_path_buf(),
                    unit.identifier().to_owned(),
                )
            })
            .collect::<Vec<_>>();
        rows.sort();
        rows
    };
    let dirty = analyzer.state.dirty_snapshot();
    for path in ["First.java", "Second.java"] {
        assert!(
            dirty
                .keys()
                .any(|key| key.rel_path == std::path::Path::new(path)),
            "{dirty:?}"
        );
    }
    let retained = inventory(&analyzer);
    assert_eq!(
        retained,
        [
            (std::path::PathBuf::from("First.java"), "Shared".to_owned()),
            (std::path::PathBuf::from("Second.java"), "Shared".to_owned())
        ]
    );
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        analyzer.analyzer_store().as_ref(),
    )
    .conn
    .execute(|conn| conn.execute_batch("DROP TRIGGER reject_blob").unwrap());
    let fresh = TreeSitterAnalyzer::new(Arc::clone(&project), JavaAdapter);
    assert_eq!(retained, inventory(&fresh));
}

#[test]
fn dirty_identifier_candidates_include_matches_and_exclude_disjoint_files() {
    use brokk_bifrost_ruby_analysis::analyzer::ruby::adapter::RubyAdapter;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let matching = ProjectFile::new(root.clone(), "match.rb");
    let disjoint = ProjectFile::new(root.clone(), "other.rb");
    matching
        .write("class Match\n  def value\n    Needle.new\n  end\nend\n")
        .unwrap();
    disjoint
        .write("class Other\n  def value\n    Unrelated.new\n  end\nend\n")
        .unwrap();
    let project: Arc<dyn Project> = Arc::new(TestProject::new(&root, Language::Ruby));
    let store = ConcreteAnalyzerStore::open_persistent(&root.join("analyzer.db")).unwrap();
    store.conn.execute(|conn| conn.execute_batch("CREATE TRIGGER reject_blob BEFORE INSERT ON blobs BEGIN SELECT RAISE(ABORT, 'publication failure'); END;").unwrap());
    let analyzer = TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
        Arc::clone(&project),
        RubyAdapter,
        AnalyzerConfig::default(),
        store_context_from_store(project.as_ref(), std::sync::Arc::new(store), false),
        None,
    )
    .unwrap();
    assert_eq!(analyzer.state.dirty_snapshot().len(), 2);
    let identifiers = ["Needle".to_owned()].into_iter().collect();
    let expected = [matching].into_iter().collect();
    assert_eq!(
        analyzer.reverse_identifier_candidates(&identifiers, &CancellationToken::new()),
        expected
    );
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        analyzer.analyzer_store().as_ref(),
    )
    .conn
    .execute(|conn| conn.execute_batch("DROP TRIGGER reject_blob").unwrap());
    let fresh = TreeSitterAnalyzer::new(project, RubyAdapter);
    assert_eq!(
        fresh.reverse_identifier_candidates(&identifiers, &CancellationToken::new()),
        expected
    );
}

#[test]
fn indexed_filesystem_identity_revalidates_after_an_unannounced_edit() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let file = ProjectFile::new(root.clone(), "Changed.java");
    file.write("class Before {}\n").unwrap();
    let repo = git2::Repository::init(&root).unwrap();
    let mut index = repo.index().unwrap();
    index.add_path(file.rel_path()).unwrap();
    index.write().unwrap();
    let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
    let signature = git2::Signature::now("Test", "test@example.invalid").unwrap();
    repo.commit(Some("HEAD"), &signature, &signature, "initial", &tree, &[])
        .unwrap();
    let project: Arc<dyn Project> = Arc::new(TestProject::new(&root, Language::Java));
    let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
    let mut context = store_context_from_store(project.as_ref(), std::sync::Arc::new(store), false);
    context.live_paths =
        Arc::new(brokk_bifrost_analysis::analyzer::store::liveness::LivePathMap::default());
    let analyzer = TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
        project,
        JavaAdapter,
        AnalyzerConfig::default(),
        context,
        None,
    )
    .unwrap();
    let original = analyzer.resolve_live_oid_for_file(&file).unwrap();
    let replacement = "class ChangedWithDifferentLength {}\n";
    file.write(replacement).unwrap();
    let expected = git2::Oid::hash_object(git2::ObjectType::Blob, replacement.as_bytes()).unwrap();
    assert_ne!(original, expected);
    assert_eq!(
        analyzer
            .store_context
            .live_paths
            .snapshot()
            .validated_oid_for_path(&file),
        None
    );
    // #22364: a selected path retains its generation identity until update.
    assert_eq!(analyzer.resolve_live_oid_for_file(&file), Some(original));
}

struct CancellablePython {
    delegate: brokk_bifrost_python_analysis::analyzer::python::adapter::PythonAdapter,
    token: CancellationToken,
    armed: Arc<AtomicBool>,
}
impl StoreLanguageAdapter for CancellablePython {
    // Test adapter.
    fn source_fact_writer(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::store::SourceFactWriterKind> {
        self.delegate.source_fact_writer()
    }
    // Python module units belong to path hydration, not the code_units table.
    fn should_persist_code_unit(&self, unit: &CodeUnit) -> bool {
        self.delegate.should_persist_code_unit(unit)
    }
    fn produces_canonical_source_facts(&self) -> bool {
        self.delegate.produces_canonical_source_facts()
    }
    fn requires_source_declaration_metadata_bridges(&self) -> bool {
        self.delegate.requires_source_declaration_metadata_bridges()
    }
    fn python_source_facts_version(&self) -> Option<i64> {
        self.delegate.python_source_facts_version()
    }

    fn language(&self) -> Language {
        Language::Python
    }
}
impl LanguageAdapter for CancellablePython {
    fn parse_time_semantic_lowerer(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::service::ParseTimeSemanticLowerer> {
        None
    }

    fn for_project(&self, project: Arc<dyn Project>) -> Option<Self> {
        Some(Self {
            delegate: self.delegate.for_project(project).unwrap(),
            token: self.token.clone(),
            armed: Arc::clone(&self.armed),
        })
    }

    fn query_directory(&self) -> &'static str {
        self.delegate.query_directory()
    }
    fn file_extension(&self) -> &'static str {
        "py"
    }
    fn parse_file(&self, file: &ProjectFile, source: &str, tree: &Tree) -> ParsedFile {
        self.delegate.parse_file(file, source, tree)
    }
    fn cognitive_complexity_config(
        &self,
    ) -> Option<&'static brokk_bifrost_analysis::analyzer::cognitive_complexity::Config> {
        self.delegate.cognitive_complexity_config()
    }
    fn line_data_kinds(&self) -> brokk_bifrost_core::analyzer::tree_walk::LineDataKinds {
        self.delegate.line_data_kinds()
    }
    fn parser_included_ranges_from_tree(
        &self,
        _source: &str,
        _tree: &Tree,
        _should_stop: &mut dyn FnMut() -> bool,
    ) -> std::ops::ControlFlow<(), Option<Vec<tree_sitter::Range>>> {
        if self.armed.load(Ordering::SeqCst) {
            self.token.cancel();
        }
        std::ops::ControlFlow::Continue(None)
    }
}

#[test]
fn cancellation_during_metric_admission_records_incompleteness() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerQueryScope, QueryReadIncomplete};
    let source = format!("def measured():\n    return \"{}\"\n", "x".repeat(17_000));
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file("sample.py", &source)
        .build();
    let token = CancellationToken::new();
    let armed = Arc::new(AtomicBool::new(false));
    let analyzer = TreeSitterAnalyzer::new(
        fixture.project_dyn(),
        CancellablePython {
            delegate: Default::default(),
            token: token.clone(),
            armed: Arc::clone(&armed),
        },
    );
    assert_eq!(analyzer.source_publication_error(), None);
    let scope = AnalyzerQueryScope::with_cancellation(&analyzer, &token);
    armed.store(true, Ordering::SeqCst);
    assert!(!token.is_cancelled());
    assert!(
        analyzer
            .callable_metrics_for_file(&fixture.file("sample.py"))
            .is_none()
    );
    assert!(token.is_cancelled());
    assert!(matches!(
        scope.read_completion(),
        Err(QueryReadIncomplete::Cancelled)
    ));
    drop(scope);
    armed.store(false, Ordering::SeqCst);
    let _scope = AnalyzerQueryScope::new(&analyzer);
    assert!(
        analyzer
            .callable_metrics_for_file(&fixture.file("sample.py"))
            .unwrap()
            .iter()
            .any(|(unit, _)| unit.identifier() == "measured")
    );
}

#[test]
fn cancellation_during_parseability_check_stops_without_caching_refusal() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerQueryScope, QueryReadIncomplete};
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .file("sample.py", "def before():\n    pass\n")
        .build();
    let token = CancellationToken::new();
    let armed = Arc::new(AtomicBool::new(false));
    let analyzer = TreeSitterAnalyzer::new(
        fixture.project_dyn(),
        CancellablePython {
            delegate: Default::default(),
            token: token.clone(),
            armed: Arc::clone(&armed),
        },
    );
    assert_eq!(analyzer.source_publication_error(), None);
    let file = fixture.file("sample.py");
    let replacement = format!("def after():\n    return \"{}\"\n", "x".repeat(17_000));
    file.write(&replacement).unwrap();
    let oid = git2::Oid::hash_object(git2::ObjectType::Blob, replacement.as_bytes()).unwrap();
    let scope = AnalyzerQueryScope::with_cancellation(&analyzer, &token);
    armed.store(true, Ordering::SeqCst);
    assert!(!token.is_cancelled());
    assert!(analyzer.record_structure_unavailable_if_unparseable(&file, oid));
    assert!(token.is_cancelled());
    assert!(matches!(
        scope.read_completion(),
        Err(QueryReadIncomplete::Cancelled)
    ));
    drop(scope);
    armed.store(false, Ordering::SeqCst);
    let _scope = AnalyzerQueryScope::new(&analyzer);
    assert!(!analyzer.record_structure_unavailable_if_unparseable(&file, oid));
    assert!(
        analyzer
            .selected_source_admission_refusals()
            .unwrap()
            .is_empty()
    );
}

struct CancellableStorage {
    token: CancellationToken,
    classifications: Arc<std::sync::atomic::AtomicUsize>,
    cancel_at: Arc<std::sync::atomic::AtomicUsize>,
}
impl StoreLanguageAdapter for CancellableStorage {
    // Test adapter.
    fn source_fact_writer(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::store::SourceFactWriterKind> {
        JavaAdapter.source_fact_writer()
    }
    fn produces_canonical_source_facts(&self) -> bool {
        JavaAdapter.produces_canonical_source_facts()
    }
    fn requires_source_declaration_metadata_bridges(&self) -> bool {
        JavaAdapter.requires_source_declaration_metadata_bridges()
    }
    fn declaration_visibility_facts_version(&self) -> Option<i64> {
        JavaAdapter.declaration_visibility_facts_version()
    }
    fn java_type_constructor_facts_version(&self) -> Option<i64> {
        JavaAdapter.java_type_constructor_facts_version()
    }
    fn java_source_facts_version(&self) -> Option<i64> {
        JavaAdapter.java_source_facts_version()
    }

    fn language(&self) -> Language {
        Language::Java
    }
    fn storage_language_key_for_file(&self, _file: &ProjectFile) -> &'static str {
        let count = self.classifications.fetch_add(1, Ordering::SeqCst) + 1;
        if count == self.cancel_at.load(Ordering::SeqCst) {
            self.token.cancel();
        }
        "java"
    }
}
impl LanguageAdapter for CancellableStorage {
    fn parse_time_semantic_lowerer(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::service::ParseTimeSemanticLowerer> {
        None
    }

    fn line_data_kinds(&self) -> brokk_bifrost_core::analyzer::tree_walk::LineDataKinds {
        JavaAdapter.line_data_kinds()
    }
    fn query_directory(&self) -> &'static str {
        JavaAdapter.query_directory()
    }
    fn file_extension(&self) -> &'static str {
        "java"
    }
    fn parse_file(&self, file: &ProjectFile, source: &str, tree: &Tree) -> ParsedFile {
        JavaAdapter.parse_file(file, source, tree)
    }
}

#[test]
fn cancellation_after_path_classification_discards_dirty_reference_candidates() {
    use std::sync::atomic::AtomicUsize;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let clean = ProjectFile::new(root.clone(), "Clean.java");
    clean.write("class Clean { Needle value; }\n").unwrap();
    let dirty = ProjectFile::new(root.clone(), "Dirty.java");
    let source = "class Dirty { Needle value; }\n";
    dirty.write(source).unwrap();
    let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
    let project: Arc<dyn Project> = Arc::new(TestProject::new(&root, Language::Java));
    let store = ConcreteAnalyzerStore::open_persistent(&root.join("analyzer.db")).unwrap();
    store.conn.execute(move |conn| conn.execute_batch(&format!("CREATE TRIGGER reject_blob BEFORE INSERT ON blobs WHEN NEW.blob_oid = '{oid}' BEGIN SELECT RAISE(ABORT, 'publication failure'); END;")).unwrap());
    let token = CancellationToken::new();
    let classifications = Arc::new(AtomicUsize::new(0));
    let cancel_at = Arc::new(AtomicUsize::new(usize::MAX));
    let analyzer = TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
        Arc::clone(&project),
        CancellableStorage {
            token: token.clone(),
            classifications: Arc::clone(&classifications),
            cancel_at: Arc::clone(&cancel_at),
        },
        AnalyzerConfig::default(),
        store_context_from_store(project.as_ref(), std::sync::Arc::new(store), false),
        None,
    )
    .unwrap();
    assert_eq!(analyzer.state.dirty_snapshot().len(), 1);
    let identifiers = ["Needle".to_owned()].into_iter().collect();
    let empty = Default::default();
    let live_files = analyzer.live_snapshot().all_paths().count();
    assert_eq!(live_files, 2);
    classifications.store(0, Ordering::SeqCst);
    assert_eq!(
        analyzer.reverse_reference_candidates(&empty, &empty, &identifiers, &token),
        [clean, dirty].into_iter().collect()
    );
    assert!(classifications.load(Ordering::SeqCst) >= live_files);
    classifications.store(0, Ordering::SeqCst);
    // A cold pass can classify extra times while retrying the dirty parse
    // (#11490). Cancel after each live path has been classified once; that
    // count is reached in the second pass independently of any retry or
    // fallback work.
    cancel_at.store(live_files, Ordering::SeqCst);
    let candidates = analyzer.reverse_reference_candidates(&empty, &empty, &identifiers, &token);
    assert!(
        token.is_cancelled(),
        "second pass classified {} of {live_files} live files before cancellation",
        classifications.load(Ordering::SeqCst)
    );
    assert!(candidates.is_empty(), "{candidates:?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#8126: a workspace memo refused fills on a stable missing-artifact gap and rescanned on every call"
)]
fn stable_missing_artifact_hierarchy_failure_is_replayed_until_update() {
    use brokk_bifrost_analysis::analyzer::common::complete_descendant_query;
    use brokk_bifrost_analysis::analyzer::{
        AnalyzerQueryScope, IAnalyzer, QueryReadIncomplete, ReadKey, capture_query_reads,
    };
    use brokk_bifrost_core::analyzer::capabilities::{
        DescendantIndexScope, HierarchyOpenReason, TypeHierarchyProvider,
        build_direct_descendant_index,
    };
    use brokk_bifrost_cpp_analysis::CppAnalyzer;
    use std::cell::Cell;
    use std::collections::BTreeSet;

    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Cpp)
        .file("base.cpp", "struct Base {}; struct Derived : Base {};\n")
        .build();
    let analyzer = CppAnalyzer::from_project(fixture.project().clone());
    let base = analyzer
        .get_all_declarations()
        .into_iter()
        .find(|unit| unit.identifier() == "Base")
        .unwrap();
    let cancellation = CancellationToken::default();
    let scope = DescendantIndexScope::whole_workspace(&cancellation);
    let fills = Cell::new(0);
    // Inject the stable artifact-producer outcome at the real memo's build
    // boundary. Its absence probe must survive a failed-outcome cache hit.
    let mut cold_receipt = None;
    for attempt in 0..4 {
        if attempt == 2 {
            analyzer.with_descendant_memo_for_test(|memo| {
                memo.invalidate_all();
                memo.run_pending_tasks();
            });
        }
        let reader = AnalyzerQueryScope::new(&analyzer);
        let (answer, reads) = capture_query_reads(&analyzer, || {
            analyzer.with_descendant_memo_for_test(|memo| {
                complete_descendant_query(
                    &analyzer,
                    &scope,
                    &base,
                    memo,
                    || {
                        fills.set(fills.get() + 1);
                        assert!(!fixture.root().join("dependency.hpp").exists());
                        analyzer.record_read(ReadKey::path_absent(Language::Cpp, "dependency.hpp"));
                        analyzer.record_query_incomplete(QueryReadIncomplete::ArtifactUnavailable(
                            "missing dependency.hpp".into(),
                        ));
                        build_direct_descendant_index(&analyzer, &analyzer, &scope)
                    },
                    |_| {},
                )
            })
        });
        let answer = answer.expect("an uncancelled descendant query is not cancelled");
        assert!(answer.edges.is_empty());
        assert!(matches!(
            answer.open.as_slice(),
            [HierarchyOpenReason::DescendantIndexUnavailable]
        ));
        assert_eq!(
            reader.read_completion(),
            Err(QueryReadIncomplete::ArtifactUnavailable(
                "missing dependency.hpp".into()
            ))
        );
        assert!(
            reads
                .keys()
                .contains(&ReadKey::path_absent(Language::Cpp, "dependency.hpp"))
        );
        assert_eq!(reads.execution_dependences(), 0);
        let receipt = (reads.keys(), reads.unattributed_reads());
        if let Some(cold) = &cold_receipt {
            assert_eq!(&receipt, cold, "cold and warm failure receipts must agree");
        } else {
            cold_receipt = Some(receipt);
        }
        assert_eq!(fills.get(), attempt / 2 + 1);
    }
    // The product accessor consumes the very same retained failed outcome.
    {
        let reader = AnalyzerQueryScope::new(&analyzer);
        assert!(
            !analyzer
                .get_direct_descendants_within(&base, &scope)
                .expect("an uncancelled descendant query is not cancelled")
                .is_complete()
        );
        assert!(reader.read_completion().is_err());
    }
    let artifact = fixture.file("dependency.hpp");
    artifact.write("struct Dependency {};\n").unwrap();
    let updated = analyzer.update(&BTreeSet::from([artifact]));
    for _ in 0..2 {
        let reader = AnalyzerQueryScope::new(&updated);
        let descendants = updated
            .get_direct_descendants_within(&base, &scope)
            .unwrap();
        assert!(descendants.is_complete());
        assert!(
            descendants
                .edges
                .iter()
                .any(|unit| unit.identifier() == "Derived")
        );
        assert!(reader.read_completion().is_ok());
    }
}

#[test]
fn retained_fills_share_lookup_memos_and_record_each_receipt() {
    use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, IAnalyzer, capture_query_reads};
    use brokk_bifrost_jvm_analysis::JavaAnalyzer;

    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Java)
        .file("Owner.java", "class Owner { void method() {} }\n")
        .build();
    let analyzer = JavaAnalyzer::from_project(fixture.project().clone());
    let method = analyzer
        .get_all_declarations()
        .into_iter()
        .find(|unit| unit.identifier() == "method")
        .unwrap();
    let _request = AnalyzerQueryScope::new(&analyzer);
    analyzer
        .test_hooks()
        .reset_definition_candidates_query_count_for_test();
    let mut previous_count = None;
    let mut previous = None;
    for _ in 0..2 {
        let entry = brokk_bifrost_analysis::analyzer::common::replayable_query_cache_value(
            &analyzer,
            || {
                assert!(analyzer.inner().definition_parent_unit(&method).is_some());
                assert!(!analyzer.definitions("Owner").collect::<Vec<_>>().is_empty());
            },
        )
        .unwrap();
        let (_, reads) = capture_query_reads(&analyzer, || {
            entry.replay();
        });
        let count = analyzer
            .test_hooks()
            .definition_candidates_query_count_for_test();
        assert!(count > 0, "the cold fill must execute its lookup");
        if let Some(previous_count) = previous_count {
            assert_eq!(count, previous_count, "the second fill must hit the memo");
        }
        previous_count = Some(count);
        let keys = reads.keys();
        assert!(!keys.is_empty());
        if let Some(previous) = &previous {
            assert_eq!(previous, &keys);
        }
        previous = Some(keys);
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#8191: retained fills re-hydrated file states the ordinary snapshot already held"
)]
fn retained_fill_reads_the_ordinary_file_state_snapshot_and_records_the_read() {
    use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::common::replayable_query_cache_value;
    use brokk_bifrost_analysis::analyzer::read_ledger::ReadKey;
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::{
        BulkFileStateSource, TreeSitterAnalyzer,
    };
    use brokk_bifrost_jvm_analysis::JavaAnalyzer;

    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Java)
        .file("Owner.java", "class Owner { void method() {} }\n")
        .file("Other.java", "class Other { void method() {} }\n")
        .file("Partial.java", "class Partial { void method() {} }\n")
        .build();
    let primed = fixture.file("Owner.java");
    let unprimed = fixture.file("Other.java");
    let partial = fixture.file("Partial.java");
    // Partial.java's parse times out, so it holds a parse-incomplete state.
    let _timeout =
        super::analyzer_file_states::ForcedParseTimeoutPathsGuard::push([partial.abs_path()]);
    let analyzer = JavaAnalyzer::from_project(fixture.project().clone());
    let key_of = |file: &ProjectFile| {
        let oid = git2::Oid::hash_object(
            git2::ObjectType::Blob,
            &std::fs::read(file.abs_path()).expect("read fixture source"),
        )
        .expect("fixture blob identity");
        TreeSitterAnalyzer::<JavaAdapter>::transient_cache_key(oid, file)
    };
    let reads_file = |keys: &[ReadKey], file: &ProjectFile| {
        let rel_path = brokk_bifrost_core::path_utils::rel_path_string(file);
        keys.iter()
            .any(|key| matches!(key, ReadKey::File { rel_path: read, .. } if **read == *rel_path))
    };
    let request = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
    analyzer.inner().bulk_file_states_for_query(
        [primed.clone(), partial.clone()],
        BulkFileStateSource::Include,
    );
    assert!(
        request
            .captured_read_incompleteness()
            .iter()
            .any(|reason| matches!(
                reason,
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    _
                )
            )),
        "the bulk request records the parse-incomplete state"
    );
    let published = analyzer
        .inner()
        .query_file_state_snapshot(&key_of(&primed))
        .expect("the ordinary request published the primed state");
    let partial_state = analyzer
        .inner()
        .query_file_state_snapshot(&key_of(&partial))
        .expect("the ordinary request reads the partial state as before");
    assert!(
        !partial_state.parse_complete,
        "the fixture must produce a parse-incomplete state, or this test pins nothing"
    );

    // A retained fill runs in its own request-cache domain. It must reuse the
    // ordinary snapshot's complete state rather than hydrate the file again,
    // and its receipt must record the read so an edit invalidates the fill.
    let entry = replayable_query_cache_value(&analyzer, || {
        let seen = analyzer
            .inner()
            .query_file_state_snapshot(&key_of(&primed))
            .expect("a retained fill reads the ordinary snapshot");
        assert!(
            Arc::ptr_eq(&seen, &published),
            "the fill reuses the published state"
        );
        assert!(
            analyzer
                .inner()
                .query_file_state_snapshot(&key_of(&unprimed))
                .is_none(),
            "an unprimed key is absent, so the fill loads it in its own domain"
        );
        assert!(
            analyzer
                .inner()
                .query_file_state_snapshot(&key_of(&partial))
                .is_none(),
            "the snapshot never serves a retained fill a parse-incomplete state"
        );
        assert!(analyzer.inner().fetch_file_state(&unprimed).is_some());
    })
    .unwrap();
    let (_, reads) = brokk_bifrost_analysis::analyzer::capture_query_reads(&analyzer, || {
        entry.replay();
    });
    assert!(
        reads_file(&reads.keys(), &primed),
        "the retained fill receipt must include its snapshot read: {reads:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#11385: unavailable test-file routes were classified as production"
)]
fn unavailable_production_descendant_index_reports_open_answer() {
    use brokk_bifrost_analysis::IAnalyzer;
    use brokk_bifrost_analysis::analyzer::common::{
        complete_descendant_query, new_replayable_descendant_memo,
    };
    use brokk_bifrost_core::analyzer::capabilities::{
        DescendantIndexScope, HierarchyOpenReason, SourceExclusionUnavailable,
        build_direct_descendant_index,
    };
    use brokk_bifrost_cpp_analysis::CppAnalyzer;
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Cpp)
        .file("base.cpp", "struct Base {}; struct Derived : Base {};\n")
        .build();
    let analyzer = CppAnalyzer::from_project(fixture.project().clone());
    let base = analyzer
        .get_all_declarations()
        .into_iter()
        .find(|unit| unit.identifier() == "Base")
        .unwrap();
    let cancellation = CancellationToken::default();
    let excluded = |file: &brokk_bifrost_core::analyzer::ProjectFile| {
        analyzer.record_query_incomplete(
            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StructureUnavailable(
                file.clone(),
            ),
        );
        Err(SourceExclusionUnavailable)
    };
    let scope = DescendantIndexScope::excluding_sources(&cancellation, &excluded);
    let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_tests();
    let memo = new_replayable_descendant_memo(&budget, "test.descendants.unavailable");
    for _ in 0..2 {
        let answer = complete_descendant_query(
            &analyzer,
            &scope,
            &base,
            &memo,
            || {
                let index = build_direct_descendant_index(&analyzer, &analyzer, &scope);
                assert!(
                    index.is_none(),
                    "failed classification must stop the builder"
                );
                index
            },
            |_| panic!("unavailable index must never report a complete read"),
        )
        .unwrap();
        assert!(!answer.is_complete());
        assert!(
            answer
                .open
                .iter()
                .any(|reason| matches!(reason, HierarchyOpenReason::DescendantIndexUnavailable))
        );
    }
}

/// Wraps a real C++ analyzer and replaces one class's ancestor answer.
struct ReplacedAncestorProvider<'a> {
    analyzer: &'a brokk_bifrost_cpp_analysis::CppAnalyzer,
    replaced: &'static str,
    answer: fn(base: &CodeUnit) -> brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer,
}

impl brokk_bifrost_core::analyzer::capabilities::TypeHierarchyProvider
    for ReplacedAncestorProvider<'_>
{
    fn get_direct_ancestors(
        &self,
        code_unit: &CodeUnit,
    ) -> brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer {
        let real = self.analyzer.get_direct_ancestors(code_unit);
        if code_unit.identifier() == self.replaced {
            (self.answer)(&real.edges[0])
        } else {
            real
        }
    }

    fn get_direct_descendants(
        &self,
        code_unit: &CodeUnit,
    ) -> brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer {
        self.analyzer.get_direct_descendants(code_unit)
    }
}

/// #14951: a complete whole-workspace descendant fill whose receipt is over
/// the replay cap is retained under its covering read, so a later query reuses
/// it and records only that read. A filtered fill is never covered: its answer
/// also depends on the caller's file predicate.
#[test]
fn an_over_cap_whole_workspace_fill_is_retained_under_its_covering_read() {
    use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::common::{
        complete_covered_descendant_query, new_replayable_descendant_memo,
    };
    use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, ReadLedger};
    use brokk_bifrost_analysis::analyzer::semantic::StableDigest;
    use brokk_bifrost_analysis::analyzer::{
        FactSubject, IndexFamily, LookupQuestion, ReadKey, WorkspaceFactFamily,
    };
    use brokk_bifrost_core::analyzer::capabilities::{
        DescendantIndexScope, build_direct_descendant_index,
    };
    use brokk_bifrost_cpp_analysis::CppAnalyzer;
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Cpp)
        .file("base.cpp", "struct Base {}; struct Derived : Base {};\n")
        .build();
    let analyzer = CppAnalyzer::from_project(fixture.project().clone());
    let base = analyzer
        .get_all_declarations()
        .into_iter()
        .find(|unit| unit.identifier() == "Base")
        .unwrap();
    let padding = ReadKey::Index {
        family: IndexFamily::DefinitionExact,
        key: vec![0; 2 << 20].into(),
    };
    let covering = ReadKey::lookup(
        LookupKind::WorkspaceFact,
        LookupQuestion::WorkspaceFact {
            family: WorkspaceFactFamily::PythonDescendants,
            language: Language::Cpp,
            subject: FactSubject::Whole,
        },
        StableDigest::sha256(b"the whole index"),
    );
    let cancellation = CancellationToken::default();
    let never = |_: &ProjectFile| Ok(false);
    for (scope, covered) in [
        (DescendantIndexScope::whole_workspace(&cancellation), true),
        (
            DescendantIndexScope::excluding_sources(&cancellation, &never),
            false,
        ),
    ] {
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_tests();
        let memo = new_replayable_descendant_memo(&budget, "test.descendants.covered");
        let fill = || {
            brokk_bifrost_analysis::analyzer::IAnalyzer::record_read(&analyzer, padding.clone());
            build_direct_descendant_index(&analyzer, &analyzer, &scope)
        };
        let query = |build: &dyn Fn() -> _| {
            let ledger = Arc::new(ReadLedger::new());
            let _reads = AnalyzerQueryScope::with_read_ledger(&analyzer, Arc::clone(&ledger));
            let answer = complete_covered_descendant_query(
                &analyzer,
                &scope,
                &base,
                &memo,
                scope.variant(),
                build,
                |_| {},
                Some(
                    |_: &brokk_bifrost_core::analyzer::capabilities::DirectDescendantIndex| {
                        Some(covering.clone())
                    },
                ),
            )
            .unwrap();
            assert_eq!(answer.edges.len(), 1, "{answer:?}");
            ledger.keys()
        };
        let first = query(&fill);
        assert!(
            first.contains(&padding),
            "the filling request records its reads"
        );
        let built_again = std::cell::Cell::new(false);
        let second = query(&|| {
            built_again.set(true);
            fill()
        });
        if covered {
            assert!(!built_again.get(), "the covered fill was rebuilt");
            assert_eq!(
                second,
                std::slice::from_ref(&covering),
                "a hit records only the covering read"
            );
        } else {
            assert!(built_again.get(), "a filtered over-cap fill was retained");
            assert!(second.contains(&padding));
        }
    }
}

#[test]
fn open_ancestor_candidates_are_carried_not_refused() {
    use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::common::{
        complete_descendant_query, new_replayable_descendant_memo,
    };
    use brokk_bifrost_core::analyzer::capabilities::{
        DescendantIndexScope, HierarchyAnswer, HierarchyOpenReason, UnreadMemberFamilyAncestor,
        build_direct_descendant_index,
    };
    use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason;
    use brokk_bifrost_cpp_analysis::CppAnalyzer;
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Cpp)
        .file(
            "base.cpp",
            "struct Base {}; struct Derived : Base {}; struct Open : Base, Mystery {};\n",
        )
        .build();
    let analyzer = CppAnalyzer::from_project(fixture.project().clone());
    let base = analyzer
        .get_all_declarations()
        .into_iter()
        .find(|unit| unit.identifier() == "Base")
        .unwrap();
    let cancellation = CancellationToken::default();
    let scope = DescendantIndexScope::whole_workspace(&cancellation);

    // A finished but open ancestor answer: its definite edge stays in the
    // index, and the candidate is named instead of the index being refused.
    let open_provider = ReplacedAncestorProvider {
        analyzer: &analyzer,
        replaced: "Open",
        answer: |base| HierarchyAnswer {
            edges: vec![base.clone()],
            open: vec![HierarchyOpenReason::UnreadAncestor(
                UnreadMemberFamilyAncestor {
                    name: "Mystery".into(),
                    inventory: None,
                },
            )],
            ..HierarchyAnswer::complete(Vec::new())
        },
    };
    let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_tests();
    let memo = new_replayable_descendant_memo(&budget, "test.descendants.open");
    let reader = AnalyzerQueryScope::new(&analyzer);
    let answer = complete_descendant_query(
        &analyzer,
        &scope,
        &base,
        &memo,
        || build_direct_descendant_index(&analyzer, &open_provider, &scope),
        |_| panic!("an index with open candidates must never report a complete read"),
    )
    .unwrap();
    let mut identifiers: Vec<_> = answer.edges.iter().map(CodeUnit::identifier).collect();
    identifiers.sort();
    assert_eq!(identifiers, ["Derived", "Open"]);
    let [HierarchyOpenReason::OpenAncestorCandidates(candidates)] = answer.open.as_slice() else {
        panic!("expected the open candidates, got {:?}", answer.open);
    };
    assert_eq!(
        candidates
            .iter()
            .map(CodeUnit::identifier)
            .collect::<Vec<_>>(),
        ["Open"]
    );
    assert!(!answer.is_complete());
    // The query is not poisoned: a second lookup (as in a transitive walk)
    // still returns its definite row.
    assert_eq!(reader.read_completion(), Ok(()));
    let again = complete_descendant_query(
        &analyzer,
        &scope,
        &base,
        &memo,
        || panic!("the index is memoized"),
        |_| panic!("an index with open candidates must never report a complete read"),
    )
    .unwrap();
    assert_eq!(again.edges.len(), 2, "{again:?}");
    drop(reader);

    // An answer whose work stopped short keeps the index available (#12735):
    // it contributes no proven edge and makes its class an unbounded open
    // candidate, so the answer stays incomplete instead of refusing.
    let stopped_provider = ReplacedAncestorProvider {
        analyzer: &analyzer,
        replaced: "Open",
        answer: |_| HierarchyAnswer {
            open: vec![HierarchyOpenReason::MemberFamily(
                MemberFamilyReason::HierarchyTruncated,
            )],
            ..HierarchyAnswer::complete(Vec::new())
        },
    };
    let memo = new_replayable_descendant_memo(&budget, "test.descendants.stopped");
    let answer = complete_descendant_query(
        &analyzer,
        &scope,
        &base,
        &memo,
        || build_direct_descendant_index(&analyzer, &stopped_provider, &scope),
        |_| panic!("an index with a stopped candidate must never report a complete read"),
    )
    .unwrap();
    let identifiers: Vec<_> = answer.edges.iter().map(CodeUnit::identifier).collect();
    assert_eq!(identifiers, ["Derived"]);
    let [HierarchyOpenReason::OpenAncestorCandidates(candidates)] = answer.open.as_slice() else {
        panic!(
            "expected the stopped class as an open candidate, got {:?}",
            answer.open
        );
    };
    assert_eq!(
        candidates
            .iter()
            .map(CodeUnit::identifier)
            .collect::<Vec<_>>(),
        ["Open"]
    );
    assert!(!answer.is_complete());

    // Without an open candidate the answer is the complete one.
    let memo = new_replayable_descendant_memo(&budget, "test.descendants.stopped");
    let answer = complete_descendant_query(
        &analyzer,
        &scope,
        &base,
        &memo,
        || build_direct_descendant_index(&analyzer, &analyzer, &scope),
        |_| {},
    )
    .unwrap();
    assert!(answer.is_complete(), "{answer:?}");
}
