//! Declaration index lookups under limits, budgets and cancellation, and
//! workspace publication ownership (#13346): construction selects its own
//! publication, evidence reads use the request pin, and additional-mount
//! publications do not overwrite each other. Both share the fake Python adapter.

use super::*;
use crate::analyzer::tree_sitter_analyzer::ParsedFile;
use crate::analyzer::{CodeUnit, CodeUnitType, Language, Project, ProjectFile, TestProject};
use brokk_bifrost_store::analyzer::store::StoreLanguageAdapter;
use brokk_bifrost_store::analyzer::store::file_state::FileState;
use brokk_bifrost_store::analyzer::store::{
    CandidateFlags, HydratedCandidateRow, RelationalUnitFq,
};
use brokk_bifrost_test_macros::hardwon;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[derive(Default)]
struct PythonAdapter {
    cancellation_on_storage_key: Option<Arc<CancellationToken>>,
    storage_key_calls: Option<Arc<AtomicUsize>>,
    cancellation_enabled: Option<Arc<AtomicBool>>,
    cancel_after_storage_key_calls: usize,
    alternate_storage_key_on_call: Option<usize>,
    alternate_storage_key_enabled: Option<Arc<AtomicBool>>,
    /// Test adapters that publish dependency evidence pose as another language.
    language_override: Option<Language>,
    /// Additional storage languages this adapter owns a generation for.
    extra_storage_keys: Vec<&'static str>,
    /// Declare one class per file, named by its stem, so that adding a file
    /// changes the published path-symbol revision.
    declare_file_classes: bool,
    /// Count `package_identity_available` probes so a test can prove the
    /// request memo admits one file once (#17009).
    package_identity_calls: Option<Arc<AtomicUsize>>,
    package_identity_unavailable: AtomicBool,
    /// Count `record_file_identity_inputs` probes so a test can prove one
    /// file's inputs are recorded once per request (#17009).
    identity_input_calls: Option<Arc<AtomicUsize>>,
    workspace_package_identity_inputs: bool,
    directory_probe_scope: bool,
}

impl StoreLanguageAdapter for PythonAdapter {
    // Test adapter.
    fn language(&self) -> Language {
        self.language_override.unwrap_or(Language::Python)
    }

    fn storage_language_key_for_file(&self, _file: &ProjectFile) -> &'static str {
        let call = self
            .storage_key_calls
            .as_ref()
            .map(|calls| calls.fetch_add(1, Ordering::Relaxed) + 1);
        if let (Some(token), Some(enabled)) = (
            &self.cancellation_on_storage_key,
            &self.cancellation_enabled,
        ) && enabled.load(Ordering::Relaxed)
            && call == Some(self.cancel_after_storage_key_calls)
        {
            token.cancel();
        }
        if self
            .alternate_storage_key_enabled
            .as_ref()
            .is_some_and(|enabled| enabled.load(Ordering::Relaxed))
            && call == self.alternate_storage_key_on_call
        {
            "python-alt"
        } else {
            self.language().config_label()
        }
    }
}

impl LanguageAdapter for PythonAdapter {
    fn parse_time_semantic_lowerer(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::service::ParseTimeSemanticLowerer> {
        None
    }

    fn line_data_kinds(&self) -> brokk_bifrost_core::analyzer::tree_walk::LineDataKinds {
        brokk_bifrost_core::analyzer::tree_walk::LineDataKinds {
            literals: &[],
            interpolations: &[],
            composites: &[],
        }
    }
    fn supports_cross_file_children(&self) -> bool {
        true
    }

    fn cross_file_children(
        &self,
        _analyzer: &TreeSitterAnalyzerCore,
        owner: &CodeUnit,
        _limit: usize,
    ) -> Option<crate::analyzer::tree_sitter_analyzer::CrossFileChildren> {
        (owner.identifier() == "Owner").then(|| {
            crate::analyzer::tree_sitter_analyzer::CrossFileChildren {
                children: vec![(
                    unit(&owner.source().clone(), "child", CodeUnitType::Function),
                    None,
                )],
                complete: true,
            }
        })
    }

    fn storage_language_keys(&self) -> Vec<(String, tree_sitter::Language)> {
        std::iter::once(self.language().config_label())
            .chain(self.extra_storage_keys.iter().copied())
            .map(|key| (key.to_owned(), self.parser_language()))
            .collect()
    }

    fn query_directory(&self) -> &'static str {
        "python"
    }

    fn file_extension(&self) -> &'static str {
        "py"
    }

    fn parse_file(
        &self,
        file: &crate::analyzer::ProjectFile,
        source: &str,
        _tree: &tree_sitter::Tree,
    ) -> ParsedFile {
        let mut parsed = ParsedFile::new(String::new());
        parsed.add_file_scope(file, source);
        if self.declare_file_classes {
            let stem = file
                .rel_path()
                .file_stem()
                .and_then(|stem| stem.to_str())
                .expect("fixture file stem");
            let class = unit(file, stem, CodeUnitType::Class);
            parsed.add_code_unit_with_range(
                class.clone(),
                crate::analyzer::Range {
                    start_byte: 0,
                    end_byte: source.len(),
                    start_line: 1,
                    end_line: 1,
                },
                None,
                Some(class),
            );
        }
        parsed
    }

    fn package_identity_available(&self, _file: &ProjectFile) -> bool {
        if let Some(calls) = &self.package_identity_calls {
            calls.fetch_add(1, Ordering::Relaxed);
        }
        !self.package_identity_unavailable.load(Ordering::Relaxed)
    }

    fn record_file_identity_inputs(&self, _analyzer: &TreeSitterAnalyzerCore, _file: &ProjectFile) {
        if let Some(calls) = &self.identity_input_calls {
            calls.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn has_workspace_package_identity_inputs(&self) -> bool {
        self.workspace_package_identity_inputs
    }

    fn workspace_identity_probe_scope(&self, file: &ProjectFile) -> Option<std::path::PathBuf> {
        self.directory_probe_scope.then(|| {
            file.rel_path()
                .parent()
                .unwrap_or_else(|| std::path::Path::new(""))
                .to_path_buf()
        })
    }
}

fn analyzer(sources: &[(&str, &str)]) -> (tempfile::TempDir, TreeSitterAnalyzer<PythonAdapter>) {
    let temp = tempfile::tempdir().expect("temporary workspace");
    let root = temp.path().canonicalize().expect("absolute workspace root");
    for (path, source) in sources {
        let file_path = root.join(path);
        std::fs::create_dir_all(file_path.parent().expect("fixture parent"))
            .expect("create fixture directory");
        std::fs::write(file_path, source).expect("write fixture source");
    }
    let project: Arc<dyn Project> = Arc::new(TestProject::new(root, Language::Python));
    (
        temp,
        TreeSitterAnalyzer::new(project, PythonAdapter::default()),
    )
}

#[test]
#[hardwon("#10979: a query selected a publication after its request scope had already opened")]
fn request_workspace_selection_is_bound_before_the_first_read() {
    use crate::analyzer::AnalyzerQueryScope;

    let _rules =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);
    let (_temp, analyzer) = analyzer(&[("sample.py", "value = 1\n")]);
    let first = analyzer.selected_workspace_snapshots();
    assert!(first.contains_key("python"));
    let mut successor = first.as_ref().clone();
    successor.get_mut("python").unwrap().revision += 1;
    let successor = Arc::new(successor);
    {
        let _request = AnalyzerQueryScope::new(&analyzer);
        // Only the publication pointer moves: this tests ownership/transport,
        // not whether independently opened database transactions are coherent.
        analyzer
            .relational_workspace_snapshots
            .store(Arc::clone(&successor));
        assert!(Arc::ptr_eq(
            &analyzer.request_workspace_snapshots().unwrap(),
            &first
        ));
        let _nested = AnalyzerQueryScope::new(&analyzer);
        assert!(Arc::ptr_eq(
            &analyzer.request_workspace_snapshots().unwrap(),
            &first
        ));
    }
    let _next = AnalyzerQueryScope::new(&analyzer);
    assert!(Arc::ptr_eq(
        &analyzer.request_workspace_snapshots().unwrap(),
        &successor
    ));
}

#[test]
fn stored_publication_read_distinguishes_absent_head_from_missing_authority() {
    use crate::analyzer::semantic::StoredSemanticIrRead;
    use crate::analyzer::semantic::classify;
    use crate::analyzer::semantic::read_ledger::StoredSemanticIrPublicationAnswer;

    let _rules =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);

    let (_temp, analyzer) = analyzer(&[("sample.py", "value = 1\n")]);
    let file = ProjectFile::new(analyzer.project().root().to_path_buf(), "sample.py");
    assert!(analyzer.resolve_live_oid_for_file(&file).is_some());
    let cancellation = CancellationToken::default();
    let read = crate::analyzer::semantic::service::stored_semantic_ir_publication_read(
        &analyzer,
        &file,
        |store, key| {
            store
                .semantic_ir_head_observation(key)
                .map(|head| (head, None::<()>))
        },
        None,
        &cancellation,
    );
    assert!(
        matches!(read.unwrap().0, StoredSemanticIrRead::Observed(observation)
        if matches!(classify(&observation, [0; 32]), StoredSemanticIrPublicationAnswer::NoHead))
    );

    // A source this generation never indexed has no reusable live identity,
    // so the read refuses instead of answering for different bytes.
    let outside = ProjectFile::new(analyzer.project().root(), "outside.py");
    outside.write("value = 2\n").unwrap();
    let read = crate::analyzer::semantic::service::stored_semantic_ir_publication_read(
        &analyzer,
        &outside,
        |store, key| {
            store
                .semantic_ir_head_observation(key)
                .map(|head| (head, None::<()>))
        },
        None,
        &cancellation,
    );
    assert!(matches!(read.unwrap().0, StoredSemanticIrRead::Refused));
}

#[test]
fn stored_publication_read_refuses_selection_drift() {
    use crate::analyzer::semantic::StoredSemanticIrRead;

    let _rules =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    std::fs::write(root.join("sample.py"), "value = 1\n").unwrap();
    let file = ProjectFile::new(&root, "sample.py");
    let calls = Arc::new(AtomicUsize::new(0));
    let enabled = Arc::new(AtomicBool::new(false));
    let adapter = PythonAdapter {
        storage_key_calls: Some(Arc::clone(&calls)),
        alternate_storage_key_on_call: Some(2),
        alternate_storage_key_enabled: Some(Arc::clone(&enabled)),
        ..PythonAdapter::default()
    };
    let project: Arc<dyn Project> = Arc::new(TestProject::new(root, Language::Python));
    let analyzer = TreeSitterAnalyzer::new(project, adapter);
    assert!(analyzer.resolve_live_oid_for_file(&file).is_some());
    calls.store(0, Ordering::Relaxed);
    enabled.store(true, Ordering::Relaxed);
    let read = crate::analyzer::semantic::service::stored_semantic_ir_publication_read(
        &analyzer,
        &file,
        |store, key| {
            store
                .semantic_ir_head_observation(key)
                .map(|head| (head, None::<()>))
        },
        None,
        &CancellationToken::default(),
    );
    assert!(matches!(read.unwrap().0, StoredSemanticIrRead::Refused));
}

fn dirty_state(
    analyzer: &TreeSitterAnalyzer<PythonAdapter>,
    file: &ProjectFile,
    source: &str,
    state: FileState,
) {
    assert_eq!(state.source, source);
    let oid = analyzer
        .resolve_live_oid_for_file(file)
        .expect("fixture file is live");
    let key = TreeSitterAnalyzer::<PythonAdapter>::transient_cache_key(oid, file);
    let dirty = TreeSitterAnalyzer::<PythonAdapter>::dirty_file_state(
        Arc::new(state),
        Arc::clone(&analyzer.store_context.generations),
        Vec::new(),
        1,
        "test state".to_string(),
        DirtyFileStateStatus::Retryable,
    );
    let before = analyzer.state.dirty_state_view();
    let same = analyzer.state.dirty_state_view();
    assert!(before.ptr_eq(&same));
    analyzer.state.insert_dirty_file_state_for_test(key, dirty);
    let after = analyzer.state.dirty_state_view();
    assert!(!before.ptr_eq(&after));
    assert_eq!(after.len(), before.len() + 1);
}

fn parsed_state(
    analyzer: &TreeSitterAnalyzer<PythonAdapter>,
    file: &ProjectFile,
    source: &str,
) -> FileState {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&analyzer.adapter.parser_language())
        .expect("Python grammar");
    TreeSitterAnalyzer::<PythonAdapter>::analyze_source(
        &mut parser,
        &analyzer.adapter,
        file,
        source.to_string(),
    )
    .expect("parse fixture")
    .state
}

#[test]
#[hardwon("#8474: retained fill admitted a dirty parse-incomplete file state")]
fn retained_fill_must_refuse_dirty_parse_incomplete_state() {
    let _language_hooks =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);
    let (_temp, analyzer) = analyzer(&[("main.py", "value = 1\n")]);
    let file = analyzer.analyzed_live_files().pop().expect("selected file");
    let source = String::from_utf8(
        brokk_bifrost_core::contained_read::read(file.root(), file.rel_path()).unwrap(),
    )
    .unwrap();
    let mut state = parsed_state(&analyzer, &file, &source);
    state.parse_complete = false;
    dirty_state(&analyzer, &file, &source, state);

    let fill = crate::analyzer::common::replayable_query_cache_fill(&analyzer, || {
        analyzer
            .cached_file_state_for_exact_source(&file, &source)
            .expect("dirty state is visible")
            .parse_complete
    });
    assert!(
        matches!(fill, Err(false)),
        "dirty incomplete state was retained: {fill:?}"
    );
}

fn unit(file: &ProjectFile, name: &str, kind: CodeUnitType) -> CodeUnit {
    CodeUnit::new(file.clone(), kind, "", name)
}

#[test]
#[hardwon("#17009: declaration range reads re-probed package identity per declaration")]
fn declaration_ranges_admit_package_identity_once_per_probe_scope_per_request() {
    use crate::analyzer::AnalyzerQueryScope;

    let _language_hooks =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);
    let temp = tempfile::tempdir().expect("temporary workspace");
    let root = temp.path().canonicalize().expect("absolute workspace root");
    std::fs::write(root.join("many.py"), "").expect("write fixture source");
    std::fs::write(root.join("other.py"), "").expect("write fixture source");
    let project: Arc<dyn Project> = Arc::new(TestProject::new(root.clone(), Language::Python));
    let calls = Arc::new(AtomicUsize::new(0));
    let identity_calls = Arc::new(AtomicUsize::new(0));
    let analyzer = TreeSitterAnalyzer::new(
        project,
        PythonAdapter {
            package_identity_calls: Some(Arc::clone(&calls)),
            identity_input_calls: Some(Arc::clone(&identity_calls)),
            workspace_package_identity_inputs: true,
            directory_probe_scope: true,
            ..PythonAdapter::default()
        },
    )
    .update_all();
    let file = ProjectFile::new(root.clone(), "many.py");
    let sibling = ProjectFile::new(root, "other.py");
    let declarations: Vec<CodeUnit> = (0..8)
        .map(|index| unit(&file, &format!("C{index}"), CodeUnitType::Class))
        .chain((0..8).map(|index| unit(&sibling, &format!("S{index}"), CodeUnitType::Class)))
        .collect();
    let baseline = calls.load(Ordering::Relaxed);
    let identity_baseline = identity_calls.load(Ordering::Relaxed);
    {
        let ledger = Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
        let _request = AnalyzerQueryScope::with_read_ledger(&analyzer, ledger);
        for declaration in &declarations {
            let _ = analyzer.ranges(declaration);
        }
        assert_eq!(
            calls.load(Ordering::Relaxed) - baseline,
            1,
            "one file is admitted once per request, not once per declaration range read"
        );
        assert_eq!(
            identity_calls.load(Ordering::Relaxed) - identity_baseline,
            1,
            "one file records its package-identity inputs once per request"
        );
    }
    {
        let ledger = Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
        let _request = AnalyzerQueryScope::with_read_ledger(&analyzer, ledger);
        let _ = analyzer.ranges(&declarations[0]);
        assert_eq!(
            calls.load(Ordering::Relaxed) - baseline,
            2,
            "a new request admits the file again"
        );
        assert_eq!(
            identity_calls.load(Ordering::Relaxed) - identity_baseline,
            2,
            "a new request records the file's identity inputs again"
        );
    }
}

#[test]
fn workspace_import_budget_never_inspects_an_extra_file() {
    let _language_hooks =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);
    let (_temp, analyzer) = analyzer(&[("a.py", "import os\na = 1\n"), ("b.py", "b = 2\n")]);
    let first = analyzer
        .project()
        .all_files()
        .expect("workspace files")
        .into_iter()
        .find(|file| file.rel_path() == std::path::Path::new("a.py"))
        .expect("first file");
    let source = String::from_utf8(
        brokk_bifrost_core::contained_read::read(first.root(), first.rel_path()).unwrap(),
    )
    .unwrap();
    let mut state = parsed_state(&analyzer, &first, &source);
    state.imports.push(crate::analyzer::ImportInfo {
        raw_snippet: "import os".to_string(),
        is_wildcard: false,
        is_global: false,
        identifier: Some("os".to_string()),
        alias: None,
        path: None,
        binder_span: None,
    });
    dirty_state(&analyzer, &first, &source, state);
    let result = analyzer.workspace_import_info_limited(
        crate::analyzer::AnalyzerQueryScope::new(&analyzer).token(),
        2,
        || true,
    );
    assert!(!result.complete);
    assert_eq!(result.inspected, 2);
    assert!(result.inspected <= 2);
}

#[test]
fn workspace_imports_use_dirty_selected_state_in_both_readers() {
    let _language_hooks =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);
    let (_temp, analyzer) = analyzer(&[("A.py", "value = 1\n")]);
    let file = analyzer.analyzed_live_files().pop().expect("selected file");
    let source = String::from_utf8(
        brokk_bifrost_core::contained_read::read(file.root(), file.rel_path()).unwrap(),
    )
    .unwrap();
    let mut state = parsed_state(&analyzer, &file, &source);
    state.imports.push(crate::analyzer::ImportInfo {
        raw_snippet: "import dirty".to_owned(),
        is_wildcard: false,
        is_global: false,
        identifier: Some("dirty".to_owned()),
        alias: None,
        path: None,
        binder_span: None,
    });
    dirty_state(&analyzer, &file, &source, state);
    let scope = crate::analyzer::AnalyzerQueryScope::new(&analyzer);
    let limited = analyzer.workspace_import_info_limited(scope.token(), 10, || true);
    let full = analyzer.import_info_of(scope.token(), &file);
    assert!(limited.complete, "{limited:?}");
    assert_eq!(limited.rows, full);
}

#[test]
fn bulk_query_file_state_hydration_respects_its_file_cap() {
    let _language_hooks =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);
    let sources = (0..=BULK_FILE_STATE_QUERY_LIMIT)
        .map(|index| (format!("file_{index:04}.py"), "value = 1\n"))
        .collect::<Vec<_>>();
    let temp = tempfile::tempdir().expect("temporary workspace");
    let root = temp.path().canonicalize().expect("absolute workspace root");
    for (path, source) in &sources {
        std::fs::write(root.join(path), source).expect("write workspace source");
    }
    let project: Arc<dyn Project> = Arc::new(TestProject::new(root, Language::Python));
    let analyzer = TreeSitterAnalyzer::new(project, PythonAdapter::default());
    // The byte budget would otherwise bind first whenever a FileState grows,
    // which says nothing about the file cap under test.
    analyzer.set_query_file_state_cache_budget_for_test(usize::MAX);
    let files = analyzer.project().all_files().expect("workspace files");
    let _scope = crate::analyzer::AnalyzerQueryScope::new(&analyzer);
    // Isolate the file-count cap: FileState growth must not make the query's
    // separate byte budget decide how many entries this test retains.
    analyzer
        .active_query_cache_handle(|cache| &cache.file_states)
        .expect("active query file-state cache")
        .write()
        .expect("query file-state cache lock")
        .max_bytes = usize::MAX;
    analyzer.bulk_file_states_for_query(files.iter().cloned(), BulkFileStateSource::Omit);

    let snapshot = analyzer
        .query_file_state_snapshot
        .load_full()
        .expect("query state snapshot");
    // The byte budget can admit fewer states than the file cap as FileState grows.
    assert!(!snapshot.is_empty());
    assert!(snapshot.len() <= BULK_FILE_STATE_QUERY_LIMIT);
    let live = analyzer.live_snapshot();
    let beyond_cap = analyzer.bulk_live_file_entries(
        files.iter().skip(BULK_FILE_STATE_QUERY_LIMIT).cloned(),
        &live,
    );
    assert_eq!(beyond_cap.len(), 1);
    let (file, oid, _) = &beyond_cap[0];
    let beyond_cap_key = analyzer
        .variant_cache_key(*oid, file)
        .expect("live file has a variant key");
    assert!(!snapshot.contains_key(&beyond_cap_key));
}

#[test]
fn limited_children_reports_more_children_at_the_page_boundary() {
    let _language_hooks =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);
    let (_temp, analyzer) = analyzer(&[("main.py", "value = 1\n")]);
    let file = analyzer
        .project()
        .all_files()
        .expect("workspace files")
        .into_iter()
        .next()
        .expect("one file");
    let owner = unit(&file, "Owner", CodeUnitType::Class);
    let limited = analyzer.direct_children_limited(&owner, 1);
    assert!(!limited.complete);
    assert_eq!(limited.rows.len(), 1);
    let unlimited = analyzer.direct_children_limited(&owner, 2);
    assert!(unlimited.complete);
    assert_eq!(unlimited.rows.len(), 1);
}

#[test]
fn limited_dirty_declaration_scan_never_inspects_past_its_budget() {
    let _language_hooks =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);
    let (_temp, analyzer) = analyzer(&[("main.py", "value = 1\n")]);
    let file = analyzer
        .project()
        .all_files()
        .expect("workspace files")
        .into_iter()
        .next()
        .expect("one file");
    let source = String::from_utf8(
        brokk_bifrost_core::contained_read::read(file.root(), file.rel_path()).unwrap(),
    )
    .unwrap();
    let mut state = parsed_state(&analyzer, &file, &source);
    state
        .declarations
        .insert(unit(&file, "first", CodeUnitType::Function));
    state
        .declarations
        .insert(unit(&file, "second", CodeUnitType::Function));
    dirty_state(&analyzer, &file, &source, state);

    let (limited, _) = analyzer.authoritative_units_matching_limited(false, 2, |_| true, || true);
    assert!(!limited.complete);
    assert_eq!(limited.inspected, 2);
    assert!(limited.inspected <= 2);
}

#[test]
fn candidate_alias_walk_stops_at_the_caller_budget() {
    let _language_hooks =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);
    let (_temp, analyzer) = analyzer(&[("a.py", "same = 1\n"), ("b.py", "same = 1\n")]);
    let files = analyzer.project().all_files().expect("workspace files");
    let first = files.iter().next().cloned().expect("first path");
    let oid = analyzer
        .resolve_live_oid_for_file(&first)
        .expect("live OID");
    let row = HydratedCandidateRow {
        variant: brokk_bifrost_core::gitblob::ParseVariant::Empty,
        blob_oid: oid,
        lang: "python".to_string(),
        unit_key: 1,
        kind: CodeUnitType::Class,
        short_name: "Thing".to_string(),
        content_qualifier: String::new(),
        signature: None,
        flags: CandidateFlags {
            is_type_alias: false,
            is_top_level: true,
            in_declarations: true,
            in_definition_lookup: false,
            synthetic: false,
        },
        fq: Some(RelationalUnitFq::new(
            None,
            0,
            1,
            5,
            vec![(
                crate::analyzer::fq_name::SegmentKind::Type,
                "Thing".to_string(),
            )],
        )),
    };

    let result = analyzer.resolve_candidate_rows_limited(vec![row], None, 1, || true);
    assert!(!result.complete);
    assert_eq!(result.inspected, 1);
    assert!(result.inspected <= 1);
}

#[test]
fn cancelled_reverse_identifier_lookup_does_not_return_workspace_fallback() {
    let _language_hooks =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);
    let (_temp, analyzer) = analyzer(&[("a.py", "a = 1\n"), ("b.py", "b = 2\n")]);
    assert!(analyzer.store_context.generations.contains_key("python"));
    let token = CancellationToken::new();
    token.cancel();
    let candidates =
        analyzer.reverse_identifier_candidates(&HashSet::from_iter(["target".to_string()]), &token);
    assert!(candidates.is_empty());
}

#[test]
fn cancelled_reverse_reference_walk_discards_accumulated_candidates() {
    let _language_hooks =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);
    let sources = (0..4)
        .map(|index| (format!("file_{index:05}.py"), "value = 1\n"))
        .collect::<Vec<_>>();
    let temp = tempfile::tempdir().expect("temporary workspace");
    let root = temp.path().canonicalize().expect("absolute workspace root");
    for (path, source) in &sources {
        std::fs::write(root.join(path), source).expect("write fixture source");
    }
    let token = Arc::new(CancellationToken::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let enabled = Arc::new(AtomicBool::new(false));
    let adapter = PythonAdapter {
        cancellation_on_storage_key: Some(Arc::clone(&token)),
        storage_key_calls: Some(Arc::clone(&calls)),
        cancellation_enabled: Some(Arc::clone(&enabled)),
        cancel_after_storage_key_calls: 3,
        alternate_storage_key_on_call: None,
        alternate_storage_key_enabled: None,
        ..PythonAdapter::default()
    };
    let project: Arc<dyn Project> = Arc::new(TestProject::new(root, Language::Python));
    let analyzer = TreeSitterAnalyzer::new(project, adapter);
    let files = analyzer.project().all_files().expect("workspace files");
    for file in &files {
        let source = String::from_utf8(
            brokk_bifrost_core::contained_read::read(file.root(), file.rel_path()).unwrap(),
        )
        .unwrap();
        let state = parsed_state(&analyzer, file, &source);
        dirty_state(&analyzer, file, &source, state);
    }

    calls.store(0, Ordering::Relaxed);
    let probe_token = CancellationToken::new();
    let complete_candidates = analyzer.reverse_reference_candidates(
        &HashSet::default(),
        &HashSet::default(),
        &HashSet::default(),
        &probe_token,
    );
    assert_eq!(complete_candidates.len(), files.len());
    calls.store(0, Ordering::Relaxed);
    enabled.store(true, Ordering::Relaxed);
    let candidates = analyzer.reverse_reference_candidates(
        &HashSet::default(),
        &HashSet::default(),
        &HashSet::default(),
        &token,
    );
    assert!(token.is_cancelled());
    assert!(candidates.is_empty());
}

#[test]
fn cancelled_symbol_search_is_incomplete_before_candidate_enumeration() {
    let _language_hooks =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);
    let (_temp, analyzer) = analyzer(&[("main.py", "value = 1\n")]);
    let patterns = SearchSymbolPatternBatch::compile(vec!["value".to_string()], true, None);
    let token = CancellationToken::new();
    token.cancel();

    let candidates = analyzer
        .sql_search_symbol_candidates(&patterns, Some(&token), None)
        .expect("valid pattern batch");
    assert!(!candidates.complete);
    assert!(candidates.rows.is_empty());
    assert_eq!(analyzer.full_declaration_scan_count_for_test(), 0);
}

#[test]
fn incomplete_signature_metadata_does_not_record_a_complete_lookup_digest() {
    let _language_hooks =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);
    let (_temp, analyzer) = analyzer(&[("main.py", "def value(): pass\n")]);
    let file = analyzer
        .project()
        .all_files()
        .expect("workspace files")
        .into_iter()
        .next()
        .expect("one file");
    let source = String::from_utf8(
        brokk_bifrost_core::contained_read::read(file.root(), file.rel_path()).unwrap(),
    )
    .unwrap();
    let code_unit = unit(&file, "value", CodeUnitType::Function);
    let mut state = parsed_state(&analyzer, &file, &source);
    state.signature_metadata.insert(
        code_unit.clone(),
        vec![
            SignatureMetadata::new("value()", Vec::new()),
            SignatureMetadata::new("value(x)", Vec::new()),
        ],
    );
    dirty_state(&analyzer, &file, &source, state);
    let ledger = Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
    let _scope = crate::analyzer::AnalyzerQueryScope::with_read_ledger(&analyzer, ledger.clone());

    let metadata = analyzer.signature_metadata_limited(&code_unit, 1);
    assert!(!metadata.complete);
    assert_eq!(metadata.rows.len(), 1);
    assert!(ledger.keys().iter().all(|key| {
        !matches!(key, crate::analyzer::read_ledger::ReadKey::Lookup { kind, .. }
            if *kind == crate::analyzer::read_ledger::LookupKind::SignatureMetadata)
    }));
}

#[test]
fn prepared_syntax_limit_matches_unlimited_at_the_byte_boundary() {
    let _language_hooks =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);
    let (_temp, analyzer) = analyzer(&[("main.py", "value = 1\n")]);
    let files = analyzer.project().all_files().expect("workspace files");
    let file = files.iter().next().cloned().expect("one file");
    let source_len = String::from_utf8(
        brokk_bifrost_core::contained_read::read(file.root(), file.rel_path()).unwrap(),
    )
    .unwrap()
    .len();
    let scope = crate::analyzer::AnalyzerQueryScope::new(&analyzer);

    let unlimited = analyzer.prepared_syntax_limited(scope.token(), &file, usize::MAX);
    let at_limit = analyzer.prepared_syntax_limited(scope.token(), &file, source_len);
    let under_limit = analyzer.prepared_syntax_limited(scope.token(), &file, source_len - 1);

    assert!(matches!(unlimited, Ok(Some(_))));
    assert!(matches!(at_limit, Ok(Some(_))));
    assert!(under_limit.is_err());
}

#[test]
fn cancelled_fact_mount_collection_is_unavailable_and_retryable() {
    let _language_hooks =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);
    let (_temp, analyzer) = analyzer(&[("a.py", "a = 1\n"), ("b.py", "b = 2\n")]);
    assert_eq!(
        analyzer.live_file_mounts_for_fact_publication_while(&|| false),
        None
    );
    let checks = std::cell::Cell::new(0);
    assert_eq!(
        analyzer.live_file_mounts_for_fact_publication_while(&|| {
            checks.set(checks.get() + 1);
            checks.get() < 3
        }),
        None
    );
    let complete = analyzer
        .live_file_mounts_for_fact_publication_while(&|| true)
        .expect("uncancelled mount snapshot");
    assert_eq!(complete.len(), 2);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#7876: a failed package-class index build was cached and served without its failure"
)]
fn failed_package_class_build_is_not_published_to_a_later_request() {
    use crate::analyzer::AnalyzerQueryScope;

    let _language_hooks =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);
    let (_temp, analyzer) = analyzer(&[("model.py", "class Model: pass\n")]);
    let keeper = AnalyzerQueryScope::new(&analyzer);
    crate::analyzer::store::concrete_store_for_test(analyzer.store_context.store.as_ref())
        .execute_selection_publication(|conn| {
            conn.execute(
                "UPDATE analysis_epochs SET generation = generation + 1 WHERE lang = 'python'",
                [],
            )
            .expect("make captured generation stale");
        });
    let failed = AnalyzerQueryScope::new(&analyzer);
    assert!(
        analyzer
            .persisted_top_level_classes_in_package("")
            .0
            .is_empty()
    );
    assert!(
        failed.read_completion().is_err(),
        "the failed store query ran"
    );
    assert!(
        analyzer
            .query_read_cache_lock()
            .top_level_class_units_by_package
            .get()
            .is_none()
    );
    drop(failed);
    crate::analyzer::store::concrete_store_for_test(analyzer.store_context.store.as_ref())
        .execute_selection_publication(|conn| {
            conn.execute(
                "UPDATE analysis_epochs SET generation = generation - 1 WHERE lang = 'python'",
                [],
            )
            .expect("restore captured generation");
        });
    // A new request has no enclosing context, while keeper keeps the same
    // request memo alive. It must rebuild rather than consume the failed fill.
    {
        let _independent = brokk_bifrost_core::analyzer::carried_context::push(None);
        let _independent_request =
            brokk_bifrost_core::analyzer::carried_context::push_request_state(None);
        let later = AnalyzerQueryScope::new(&analyzer);
        analyzer.persisted_top_level_classes_in_package("");
        assert!(
            later.read_completion().is_ok(),
            "{:?}",
            later.read_completion()
        );
        assert!(
            analyzer
                .query_read_cache_lock()
                .top_level_class_units_by_package
                .get()
                .is_some()
        );
    }
    assert_eq!(analyzer.package_declaration_scan_count_for_test(), 2);
    assert!(
        keeper.read_completion().is_err(),
        "nested failure stays with its parent"
    );
}

#[test]
fn cancelled_and_failed_package_fills_are_not_retained() {
    use crate::analyzer::AnalyzerQueryScope;

    let _language_hooks = brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[Language::Python]);
    let (_temp, analyzer) = analyzer(&[("model.py", "class Model: pass\n")]);
    let keeper = AnalyzerQueryScope::new(&analyzer);
    let token = CancellationToken::new();
    token.cancel();
    {
        let cancelled =
            AnalyzerQueryScope::capturing_read_incompleteness_with_cancellation(&analyzer, &token);
        analyzer.persisted_top_level_classes_in_package("");
        assert!(
            analyzer
                .query_read_cache_lock()
                .top_level_class_units_by_package
                .get()
                .is_none()
        );
        drop(cancelled);
    }
    let store =
        crate::analyzer::store::concrete_store_for_test(analyzer.store_context.store.as_ref());
    store.inject_declaration_read_failure_for_test("model.py");
    let before = analyzer.package_declaration_scan_count_for_test();
    for _ in 0..2 {
        let scope = AnalyzerQueryScope::new(&analyzer);
        analyzer.persisted_top_level_classes_in_package("");
        assert!(scope.store_error().is_some());
        assert!(
            analyzer
                .query_read_cache_lock()
                .top_level_class_units_by_package
                .get()
                .is_none()
        );
    }
    assert_eq!(
        analyzer.package_declaration_scan_count_for_test() - before,
        2
    );
    drop(keeper);
}

#[test]
#[hardwon(
    "#11098: the project's parse-variant reader held the analyzer's retention budget, so a dropped workspace kept its catalog files open"
)]
fn project_read_recorder_does_not_retain_the_analyzer_budget() {
    let _rules =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);
    let (_temp, analyzer) = analyzer(&[("main.py", "x = 1\n")]);
    // A project routinely outlives the analyzers built over it.
    let project = Arc::clone(&analyzer.project);
    let source_parseability = analyzer.source_parseability.downgrade();
    drop(analyzer);
    assert!(
        source_parseability.upgrade().is_none(),
        "the project's read slot still holds the analyzer's budget region"
    );
    drop(project);
}

#[cfg(feature = "test-support")]
#[test]
fn retention_census_deduplicates_file_states_across_generation_roots() {
    use brokk_bifrost_core::retention_census::RetentionCensus;
    let temp = tempfile::tempdir().unwrap();
    let file = ProjectFile::new(temp.path().to_path_buf(), "retained.py");
    let key = TreeSitterAnalyzer::<PythonAdapter>::transient_cache_key(Oid::zero(), &file);
    let state = Arc::new(TreeSitterAnalyzer::<PythonAdapter>::file_state_from_parsed(
        "retained source".repeat(64),
        ParsedFile::new(String::new()),
        false,
        None,
        true,
    ));
    let estimate = state.estimated_retained_bytes() as u64;
    let transient = Arc::new(Mutex::new(FileStateCache::new(usize::MAX)));
    transient
        .lock()
        .unwrap()
        .insert(key.clone(), Arc::clone(&state));
    let source = Arc::new(HashMap::from_iter([(key, Arc::clone(&state))]));
    let stats = transient.lock().unwrap().stats;
    let pins = Arc::strong_count(&state);
    let mut census = RetentionCensus::new();
    super::retention_census_support::transient(&transient, &mut census);
    super::retention_census_support::source_index(&source, &mut census);
    let report = census.finish();
    let states = report
        .allocation_groups
        .iter()
        .filter(|group| group.kind == Some("file_state_structural_estimate"))
        .collect::<Vec<_>>();
    assert_eq!(states.len(), 1, "{report:?}");
    assert_eq!(states[0].estimated_bytes, Some(estimate));
    assert_eq!(
        states[0].families,
        [
            "analyzer.source_snapshot_file_states",
            "analyzer.transient_file_states"
        ]
    );
    assert_eq!(transient.lock().unwrap().stats, stats);
    assert_eq!(Arc::strong_count(&state), pins);
}

#[cfg(feature = "test-support")]
#[test]
fn retention_census_does_not_fill_cold_file_state_roots() {
    use brokk_bifrost_core::retention_census::RetentionCensus;
    let transient = Arc::new(Mutex::new(FileStateCache::new(1024)));
    let source = Arc::new(HashMap::default());
    let mut census = RetentionCensus::new();
    super::retention_census_support::transient(&transient, &mut census);
    super::retention_census_support::source_index(&source, &mut census);
    let report = census.finish();
    assert!(transient.lock().unwrap().entries.is_empty());
    assert!(source.is_empty());
    assert!(
        report
            .resident_readings
            .iter()
            .all(|reading| reading.count == 0 && reading.weight == 0)
    );
    assert!(
        !report
            .allocation_groups
            .iter()
            .any(|group| group.kind == Some("file_state_structural_estimate"))
    );
}

fn publication_workspace() -> (tempfile::TempDir, Arc<dyn Project>, AnalyzerStoreContext) {
    let temp = tempfile::tempdir().expect("temporary workspace");
    let root = temp.path().canonicalize().expect("absolute workspace root");
    std::fs::write(root.join("sample.py"), "value = 1\n").expect("write fixture source");
    let project: Arc<dyn Project> = Arc::new(TestProject::new(root, Language::Python));
    let context = ephemeral_store_context(project.as_ref()).expect("shared store");
    (temp, project, context)
}

fn publication_analyzer(
    project: Arc<dyn Project>,
    context: AnalyzerStoreContext,
) -> TreeSitterAnalyzer<PythonAdapter> {
    TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
        project,
        PythonAdapter {
            declare_file_classes: true,
            ..PythonAdapter::default()
        },
        AnalyzerConfig::default(),
        context,
        None,
    )
    .expect("build analyzer")
}

fn install_competing_writer(
    root: std::path::PathBuf,
    context: AnalyzerStoreContext,
) -> impl FnOnce() -> Arc<WorkspaceSnapshots> {
    use std::cell::OnceCell;
    use std::rc::Rc;

    let result = Rc::new(OnceCell::new());
    let writer = Rc::clone(&result);
    // Publish on the shared store between the first writer's build_state and selection.
    super::construction_selection_observer::install_after_build_state(move || {
        std::fs::write(root.join("added.py"), "other = 3\n").expect("add fixture source");
        let project = Arc::new(TestProject::new(root, Language::Python));
        let analyzer = publication_analyzer(project, context);
        writer
            .set(analyzer.selected_workspace_snapshots())
            .expect("one publication");
    });
    move || Arc::clone(result.get().expect("the observer ran"))
}

#[test]
#[hardwon(
    "#13346: construction adopted another process's store head instead of its own publication"
)]
fn construction_selects_its_own_publication() {
    use brokk_bifrost_store::analyzer::store::language_support::neutral_fixture;

    let _rules = neutral_fixture::neutral_rules_fixture(&[Language::Python]);
    let (_temp, project, context) = publication_workspace();
    let second = install_competing_writer(
        project.root().to_path_buf(),
        context.for_second_build(project.as_ref()),
    );
    let first = publication_analyzer(project, context);
    let second = second();
    let selected = first.selected_workspace_snapshots();
    assert_ne!(
        selected.get("python"),
        second.get("python"),
        "the second analyzer must have published a different revision"
    );
    assert_eq!(
        selected,
        first.state.listed_snapshots.load_full(),
        "construction selects what it published"
    );
}

#[test]
#[hardwon(
    "#22871: rebuild_with_membership adopted another writer's store head instead of \
     its own publication"
)]
fn rebuild_with_membership_selects_its_own_publication() {
    use brokk_bifrost_store::analyzer::store::language_support::neutral_fixture;

    let _rules = neutral_fixture::neutral_rules_fixture(&[Language::Python]);
    let (_temp, project, context) = publication_workspace();
    let root = project.root().to_path_buf();
    let second_context = context.for_second_build(project.as_ref());
    let baseline = publication_analyzer(project, context);
    let original = baseline.selected_workspace_snapshots();

    std::fs::write(root.join("during.py"), "value = 2\n").expect("force a rebuild revision");
    let second = install_competing_writer(root, second_context);
    let rebuilt = baseline.update_all_with_progress(None);
    let competing = second();
    let listed = rebuilt.state.listed_snapshots.load_full();
    let selected = rebuilt.selected_workspace_snapshots();

    let before = original.get("python").expect("baseline selection");
    let published = listed.get("python").expect("rebuild publication");
    let after = competing.get("python").expect("competing publication");
    for snapshot in [
        published,
        after,
        selected.get("python").expect("rebuild selection"),
    ] {
        assert_eq!(snapshot.workspace_id, before.workspace_id);
        assert_eq!(snapshot.generation, before.generation);
    }
    assert!(before.revision < published.revision);
    assert!(published.revision < after.revision);
    assert_ne!(selected, competing, "rebuild adopted the competing head");
    assert_eq!(selected, listed, "rebuild selects what it published");
    assert_eq!(baseline.selected_workspace_snapshots(), original);
}

#[test]
#[hardwon(
    "#13346: a request's evidence reads straddled a publication that replaced the live selection"
)]
fn dependency_evidence_reads_use_the_request_pin() {
    use crate::analyzer::AnalyzerQueryScope;

    let _rules =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Ruby,
        ]);
    let temp = tempfile::tempdir().expect("temporary workspace");
    let root = temp.path().canonicalize().expect("absolute workspace root");
    std::fs::write(
        root.join("Gemfile"),
        "source \"https://rubygems.org\"\ngem \"rake\"\n",
    )
    .expect("write Gemfile");
    std::fs::write(root.join("main.rb"), "x = 1\n").expect("write main.rb");
    let project: Arc<dyn Project> = Arc::new(TestProject::new(root, Language::Ruby));
    let analyzer = TreeSitterAnalyzer::new(
        project,
        PythonAdapter {
            language_override: Some(Language::Ruby),
            ..PythonAdapter::default()
        },
    );
    let pinned = analyzer.selected_workspace_snapshots();
    let mut successor = pinned.as_ref().clone();
    successor.get_mut("ruby").unwrap().revision += 1;
    let _request = AnalyzerQueryScope::new(&analyzer);
    let before = IAnalyzer::dependency_file_evidence(&analyzer).expect("pinned evidence");
    // A publication replaces the live selection inside the request.
    analyzer
        .relational_workspace_snapshots
        .store(Arc::new(successor));
    let after = IAnalyzer::dependency_file_evidence(&analyzer).expect("pinned evidence");
    assert_eq!(before, after);
    assert_eq!(
        IAnalyzer::dependency_file_locations(&analyzer).expect("pinned locations"),
        IAnalyzer::dependency_file_locations(&analyzer).expect("pinned locations")
    );
}

#[test]
#[hardwon(
    "#13346: an additional-mount publication overwrote a concurrent publication of another language"
)]
fn concurrent_additional_mount_publications_both_survive() {
    let _rules =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);
    let temp = tempfile::tempdir().expect("temporary workspace");
    let root = temp.path().canonicalize().expect("absolute workspace root");
    std::fs::write(root.join("sample.py"), "value = 1\n").expect("write fixture source");
    let project: Arc<dyn Project> = Arc::new(TestProject::new(root.clone(), Language::Python));
    let analyzer = Arc::new(TreeSitterAnalyzer::new(
        project,
        PythonAdapter {
            extra_storage_keys: vec!["python:a", "python:b"],
            ..PythonAdapter::default()
        },
    ));
    let file = ProjectFile::new(root, "sample.py");
    let initial = analyzer.selected_workspace_snapshots();
    let competing = std::rc::Rc::new(std::cell::RefCell::new(None));
    {
        let (analyzer, file, competing) = (
            Arc::clone(&analyzer),
            file.clone(),
            std::rc::Rc::clone(&competing),
        );
        super::construction_selection_observer::install_before_mount_store(move || {
            // The competing publication lands between the first one's load
            // of the live selection and its store.
            analyzer
                .sync_content_reading_workspace_files("python:b", std::slice::from_ref(&file))
                .expect("competing publication");
            *competing.borrow_mut() = analyzer
                .selected_workspace_snapshots()
                .get("python:b")
                .cloned();
        });
    }
    analyzer
        .sync_content_reading_workspace_files("python:a", std::slice::from_ref(&file))
        .expect("first publication");
    let selected = analyzer.selected_workspace_snapshots();
    let competing = competing.borrow().clone().expect("the observer ran");
    assert_ne!(
        Some(&competing),
        initial.get("python:b"),
        "the competitor published a new revision"
    );
    assert_ne!(
        selected.get("python:a"),
        initial.get("python:a"),
        "the first published a new revision"
    );
    assert_eq!(selected.get("python:b"), Some(&competing));
}

struct ContainedPythonSupport;
impl crate::analyzer::store::StoreLanguageSupport for ContainedPythonSupport {}
impl crate::analyzer::languages::LanguageSupport for ContainedPythonSupport {
    fn build_analyzer(
        &self,
        _: Arc<dyn Project>,
        _: AnalyzerConfig,
        _: AnalyzerStoreContext,
        _: Option<BuildProgress>,
    ) -> Result<crate::analyzer::multi_analyzer::AnalyzerDelegate, StoreError> {
        unimplemented!("the fixture constructs its adapter directly")
    }
    fn forward_query_provider<'a>(
        &self,
        _: &'a dyn crate::analyzer::IAnalyzer,
    ) -> Option<&'a dyn crate::analyzer::ForwardQueryProvider> {
        None
    }
    fn declaration_ranges_limited(
        &self,
        _: &dyn crate::analyzer::IAnalyzer,
        _: &CodeUnit,
        _: usize,
    ) -> Option<crate::analyzer::store::LimitedQueryRows<Range>> {
        None
    }
    fn knowledge(
        &self,
    ) -> &'static dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge {
        &brokk_bifrost_python::PythonKnowledge
    }
    fn ecosystem(&self) -> crate::analyzer::usages::workspace_graph::UsageEcosystem {
        crate::analyzer::usages::workspace_graph::UsageEcosystem::Unknown
    }
    fn reference_usage_strategy(&self) -> &'static dyn crate::analyzer::usages::GraphUsageAnalyzer {
        unimplemented!("no usage queries")
    }
    fn reference_graph_backend(&self) -> crate::analyzer::languages::LanguageGraphBackend {
        unimplemented!("no graph queries")
    }
}

#[cfg(unix)]
#[test]
#[hardwon(
    "#14723: point, batch and build snapshots admitted a listed path after an escaping substitution"
)]
fn live_oid_point_batch_and_build_snapshot_refuse_escape() {
    use brokk_bifrost_core::analyzer::project::FilesystemProject;
    use std::os::unix::fs::symlink;
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .with_git()
        .file("victim.py", "value = 1\n")
        .build();
    let outside = tempfile::tempdir().unwrap();
    let outside_file = outside.path().join("victim.py");
    std::fs::write(&outside_file, "value = 2\n").unwrap();
    let file = fixture.file("victim.py");
    let stamp = std::fs::metadata(file.abs_path()).unwrap();
    std::fs::File::open(&outside_file)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(stamp.modified().unwrap()))
        .unwrap();
    let project = FilesystemProject::new(fixture.root()).unwrap();
    let mut context = ephemeral_store_context(&project).unwrap();
    let listing = project.all_files_with_omissions().unwrap();
    let snapshot = WorkspaceBuildSnapshot::from_listing(
        &project,
        context.liveness.as_deref(),
        &[Language::Python],
        listing.clone(),
    );
    for replace in [false, true] {
        let healthy = TreeSitterAnalyzer::<PythonAdapter>::resolve_live_oids(
            &project,
            std::slice::from_ref(&file),
            &context,
            replace,
        )
        .unwrap();
        assert_eq!(healthy.oids.len(), 1);
        assert!(healthy.incomplete.is_empty());
    }
    let store_path = fixture.root().join("store.py");
    let store_connection = brokk_bifrost_core::cache_db::open_owned_sqlite(
        &store_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_CREATE,
    )
    .unwrap();
    store_connection
        .execute_batch("CREATE TABLE sample(value INTEGER)")
        .unwrap();
    fixture.commit("track live store control");
    let fresh_liveness = Liveness::new(git2::Repository::open(fixture.root()).unwrap()).unwrap();
    assert!(matches!(
        fresh_liveness
            .oid_for_path(&fixture.file("store.py"))
            .unwrap(),
        LiveOidOutcome::OpenStore
    ));
    assert!(matches!(
        fresh_liveness
            .oids_and_stats_for_files(&[fixture.file("store.py")])
            .unwrap()[&fixture.file("store.py")],
        LiveOidOutcome::OpenStore
    ));
    for dirty in [false, true] {
        if dirty {
            std::fs::write(file.abs_path(), "value = 9\n").unwrap();
        }
        let race_liveness = Liveness::new(git2::Repository::open(fixture.root()).unwrap()).unwrap();
        let swap = file.abs_path();
        let target = outside_file.clone();
        let outcomes = brokk_bifrost_core::gitblob::with_before_working_tree_post_stat_for_test(
            move || {
                std::fs::remove_file(&swap).unwrap();
                symlink(&target, &swap).unwrap();
            },
            || {
                race_liveness
                    .oids_and_stats_for_files(std::slice::from_ref(&file))
                    .unwrap()
            },
        );
        assert!(
            matches!(outcomes[&file], LiveOidOutcome::Refused(_)),
            "post-stat denial wins over clean or hashed identity: {outcomes:?}"
        );
        std::fs::remove_file(file.abs_path()).unwrap();
        std::fs::write(file.abs_path(), "value = 1\n").unwrap();
    }
    std::fs::remove_file(file.abs_path()).unwrap();
    symlink(&outside_file, file.abs_path()).unwrap();
    for captured in [
        None,
        Some(snapshot),
        Some(WorkspaceBuildSnapshot::from_listing(
            &project,
            context.liveness.as_deref(),
            &[Language::Python],
            listing,
        )),
    ] {
        context.workspace_snapshot = captured;
        for replace in [false, true] {
            let plan = TreeSitterAnalyzer::<PythonAdapter>::resolve_live_oids(
                &project,
                std::slice::from_ref(&file),
                &context,
                replace,
            )
            .unwrap();
            assert!(plan.oids.is_empty());
            assert!(plan.refused.contains_key(&file));
            assert!(plan.incomplete.contains(&file));
            assert!(plan.retired.contains(&file));
            assert_eq!(context.live_paths.snapshot().oid_for_path(&file), None);
        }
    }
    // A repaired path is observed afresh, rather than carrying a build negative.
    context.workspace_snapshot = None;
    std::fs::remove_file(file.abs_path()).unwrap();
    std::fs::write(file.abs_path(), "value = 3\n").unwrap();
    let repaired = TreeSitterAnalyzer::<PythonAdapter>::resolve_live_oids(
        &project,
        std::slice::from_ref(&file),
        &context,
        false,
    )
    .unwrap();
    assert_eq!(
        repaired.oids[&file],
        Oid::hash_object(ObjectType::Blob, b"value = 3\n").unwrap()
    );
    assert!(repaired.incomplete.is_empty());
    // Immutable revision input remains authorized even when disk refuses it.
    let oid = repaired.oids[&file];
    context.revision_blobs = Some(Arc::new(RevisionBlobIdentities::new(
        vec![],
        vec![(file.rel_path().to_path_buf(), oid)],
    )));
    std::fs::remove_file(file.abs_path()).unwrap();
    symlink(&outside_file, file.abs_path()).unwrap();
    let revision = TreeSitterAnalyzer::<PythonAdapter>::resolve_live_oids(
        &project,
        std::slice::from_ref(&file),
        &context,
        true,
    )
    .unwrap();
    assert_eq!(revision.oids[&file], oid);
    assert!(revision.incomplete.is_empty());
}

#[cfg(unix)]
#[test]
#[hardwon(
    "#14723: incremental refusal left old selected rows and sticky incompleteness after repair"
)]
fn incremental_refusal_retires_old_binding_and_selected_rows() {
    use crate::analyzer::CodeUnitIndex;
    use crate::analyzer::read_verification::WorkspaceFactIndex;
    use std::os::unix::fs::symlink;
    let _rules = crate::analyzer::languages::neutral_fixture::language_rules_fixture(
        &ContainedPythonSupport,
    );
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    std::fs::write(root.join("victim.py"), "class Example: pass\n").unwrap();
    std::fs::write(root.join("healthy.py"), "class Example: pass\n").unwrap();
    std::fs::write(outside.path().join("victim.py"), "class Outside: pass\n").unwrap();
    let repo = brokk_bifrost_core::gitblob::test_repo::init_repo(&root);
    brokk_bifrost_core::gitblob::test_repo::commit_all(&repo, "seed tracked sources");
    let project = crate::inline_project::certified_project_at(&root);
    let adapter = || PythonAdapter {
        declare_file_classes: true,
        ..Default::default()
    };
    let store_dir = tempfile::tempdir().unwrap();
    let db = store_dir.path().join("analysis.db");
    let context = store_context_from_store(
        project.as_ref(),
        Arc::new(crate::analyzer::store::ConcreteAnalyzerStore::open_persistent(&db).unwrap()),
        false,
    );
    let analyzer = TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
        Arc::clone(&project),
        adapter(),
        AnalyzerConfig::default(),
        context,
        None,
    )
    .unwrap();
    let file = ProjectFile::new(&root, "victim.py");
    let healthy = ProjectFile::new(&root, "healthy.py");
    let old = analyzer.indexed_live_snapshot.clone();
    let old_oid = old.oid_for_path(&file).unwrap();
    assert_eq!(old.oid_for_path(&healthy), Some(old_oid));
    let file_read = crate::analyzer::ReadKey::File {
        language: Language::Python,
        rel_path: "victim.py".into(),
        blob: old_oid,
        parse_variant: brokk_bifrost_core::gitblob::ParseVariant::Empty,
    };
    assert_eq!(
        crate::analyzer::derivation_host::head_read_verifies_for_test(&analyzer, &file_read),
        (true, true)
    );
    assert!(analyzer.indexed_source_files().complete);
    let definitions_before = analyzer.get_definitions("healthy");
    assert!(
        !definitions_before.is_empty(),
        "prime the workspace name query"
    );
    let negative = crate::analyzer::ReadKey::PathAbsent {
        language: Language::Python,
        rel_path: "negative.py".into(),
    };
    assert_eq!(
        crate::analyzer::derivation_host::head_read_verifies_for_test(&analyzer, &negative),
        (true, true)
    );
    assert_eq!(
        crate::analyzer::read_verification::selected_head_path_blob(
            &analyzer,
            Language::Python,
            "negative.py"
        )
        .unwrap(),
        None
    );
    let negative_path = root.join("negative.py");
    symlink(outside.path().join("victim.py"), &negative_path).unwrap();
    assert_eq!(
        crate::analyzer::derivation_host::head_read_verifies_for_test(&analyzer, &negative),
        (false, false)
    );
    assert_eq!(
        crate::analyzer::read_verification::selected_head_path_blob(
            &analyzer,
            Language::Python,
            "negative.py"
        )
        .unwrap_err()
        .kind(),
        std::io::ErrorKind::PermissionDenied
    );
    std::fs::remove_file(negative_path).unwrap();
    let before_identity = analyzer.language_content_identity_with_omissions();
    let absent = crate::analyzer::ReadKey::PathAbsent {
        language: Language::Python,
        rel_path: "victim.py".into(),
    };
    let swap = file.abs_path();
    let target = outside.path().join("victim.py");
    before_next_captured_selection(move || {
        std::fs::remove_file(&swap).unwrap();
        symlink(&target, &swap).unwrap();
    });
    let refused = analyzer.update(&BTreeSet::from([file.clone()]));
    assert_eq!(
        old.oid_for_path(&file),
        Some(old_oid),
        "old indexed generation remains history"
    );
    assert_eq!(refused.indexed_live_snapshot.oid_for_path(&file), None);
    assert_eq!(
        refused.indexed_live_snapshot.oid_for_path(&healthy),
        Some(old_oid)
    );
    assert!(matches!(
        refused.selected_source_membership(&file),
        SelectedSourceMembership::Unavailable
    ));
    assert!(!refused.indexed_source_files().complete);
    assert!(refused.analyzed_blobs().is_none());
    assert!(refused.declarations(&file).is_empty());
    assert!(!refused.declarations(&healthy).is_empty());
    assert_eq!(
        crate::analyzer::derivation_host::head_read_verifies_for_test(&refused, &file_read),
        (false, false)
    );
    assert!(refused.resolve_live_source_for_file(&file).is_none());
    let definitions_after = refused.get_definitions("healthy");
    assert!(!definitions_after.is_empty());
    assert!(
        definitions_after.iter().all(|unit| unit.source() != &file),
        "name and alias SQL cannot select the retired placement: {definitions_after:?}"
    );
    let failed = analyzer.failed_configured_update_with_observations(
        StoreError::new("injected unrelated publication failure"),
        &refused.state,
    );
    assert!(failed.live_oid_path_denied(&file));
    assert_eq!(failed.indexed_live_snapshot.oid_for_path(&file), None);
    assert_eq!(
        failed.indexed_live_snapshot.oid_for_path(&healthy),
        Some(old_oid)
    );

    assert_ne!(
        before_identity,
        refused.language_content_identity_with_omissions()
    );
    assert_eq!(
        crate::analyzer::derivation_host::head_read_verifies_for_test(&refused, &absent),
        (false, false)
    );
    assert!(
        crate::analyzer::read_verification::selected_head_path_blob(
            &refused,
            Language::Python,
            "victim.py"
        )
        .is_err()
    );
    let snapshots = refused.selected_workspace_snapshots();
    {
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test diagnostics inspect temporal SQL selection, not a product answer"
        )]
        let conn =
            crate::analyzer::store::concrete_store_for_test(refused.store_context.store.as_ref())
                .read_conn_for_workspace(&snapshots)
                .unwrap();
        let selected: i64 = conn
            .query_row(
                "SELECT count(*) FROM selected_workspace_file_versions WHERE rel_path = ?1",
                ["victim.py"],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            selected, 0,
            "the current SQL revision closes the refused path"
        );
        let healthy_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM selected_workspace_file_versions WHERE rel_path = ?1",
                ["healthy.py"],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(healthy_count, 1);
    }
    let cold_project = crate::inline_project::certified_project_at(&root);
    let cold_context = store_context_from_store(
        cold_project.as_ref(),
        Arc::new(crate::analyzer::store::ConcreteAnalyzerStore::open_persistent(&db).unwrap()),
        false,
    );
    let cold = TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
        cold_project,
        adapter(),
        AnalyzerConfig::default(),
        cold_context,
        None,
    )
    .unwrap();
    assert!(!cold.indexed_source_files().complete);
    assert!(matches!(
        cold.selected_source_membership(&file),
        SelectedSourceMembership::Unavailable
    ));
    assert!(cold.resolve_live_source_for_file(&file).is_none());
    drop(cold);
    std::fs::remove_file(file.abs_path()).unwrap();
    std::fs::write(file.abs_path(), "class Repaired: pass\n").unwrap();
    let repaired = refused.update(&BTreeSet::from([file.clone()]));
    assert!(!repaired.live_oid_path_denied(&file));
    assert!(
        repaired.indexed_source_files().complete,
        "ordinary incremental repair heals the per-path cause"
    );
    assert!(matches!(
        repaired.selected_source_membership(&file),
        SelectedSourceMembership::Selected(_)
    ));
    // Healing one path must preserve another path's independent refusal.
    let first_swap = file.abs_path();
    let second_swap = healthy.abs_path();
    let target = outside.path().join("victim.py");
    before_next_captured_selection(move || {
        for swap in [first_swap, second_swap] {
            std::fs::remove_file(&swap).unwrap();
            symlink(&target, &swap).unwrap();
        }
    });
    let both_refused = repaired.update(&BTreeSet::from([file.clone(), healthy.clone()]));
    assert!(both_refused.live_oid_path_denied(&file));
    assert!(both_refused.live_oid_path_denied(&healthy));
    std::fs::remove_file(file.abs_path()).unwrap();
    std::fs::write(file.abs_path(), "class HealedFirst: pass\n").unwrap();
    let one_refused = both_refused.update(&BTreeSet::from([file.clone()]));
    assert!(!one_refused.live_oid_path_denied(&file));
    assert!(one_refused.live_oid_path_denied(&healthy));
    assert!(!one_refused.indexed_source_files().complete);
    {
        let snapshots = one_refused.selected_workspace_snapshots();
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test diagnostics inspect temporal SQL selection, not a product answer"
        )]
        let conn = crate::analyzer::store::concrete_store_for_test(
            one_refused.store_context.store.as_ref(),
        )
        .read_conn_for_workspace(&snapshots)
        .unwrap();
        let count: i64 = conn
            .query_row(
                "SELECT count(*) FROM selected_workspace_file_versions WHERE rel_path = ?1",
                ["healthy.py"],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            count, 0,
            "retained refusals outside the explicit edit stay closed in SQL"
        );
    }
    std::fs::remove_file(healthy.abs_path()).unwrap();
    std::fs::write(healthy.abs_path(), "class HealedSecond: pass\n").unwrap();
    let repaired = one_refused.update(&BTreeSet::from([healthy.clone()]));
    assert!(
        repaired.indexed_source_files().complete,
        "completeness heals after the last per-path cause clears"
    );
}

#[cfg(unix)]
#[test]
#[hardwon(
    "#15713: landed merge (#16232) fails the whole live-OID batch on one refused source and retires every file"
)]
fn refused_source_does_not_fail_the_live_oid_batch() {
    use std::os::unix::fs::symlink;
    let _rules = crate::analyzer::languages::neutral_fixture::language_rules_fixture(
        &ContainedPythonSupport,
    );
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    std::fs::write(root.join("healthy.py"), "class Healthy: pass\n").unwrap();
    std::fs::write(root.join("good.py"), "class Good: pass\n").unwrap();
    std::fs::write(root.join("refused.py"), "class Refused: pass\n").unwrap();
    std::fs::write(outside.path().join("x.py"), "class Outside: pass\n").unwrap();
    let project: Arc<dyn Project> = Arc::new(TestProject::new(root.clone(), Language::Python));
    let analyzer = TreeSitterAnalyzer::new(
        project,
        PythonAdapter {
            declare_file_classes: true,
            ..Default::default()
        },
    );
    let healthy = ProjectFile::new(&root, "healthy.py");
    let good = ProjectFile::new(&root, "good.py");
    let refused = ProjectFile::new(&root, "refused.py");
    let opened = analyzer.update(&BTreeSet::from([
        healthy.clone(),
        good.clone(),
        refused.clone(),
    ]));
    assert!(
        opened
            .indexed_live_snapshot
            .oid_for_path(&refused)
            .is_some()
    );
    // One disk path then becomes a link that leaves the workspace, so its
    // read is refused while it stays listed.
    std::fs::remove_file(refused.abs_path()).unwrap();
    symlink(outside.path().join("x.py"), refused.abs_path()).unwrap();
    let updated = opened.update(&BTreeSet::from([
        healthy.clone(),
        good.clone(),
        refused.clone(),
    ]));
    for file in [&healthy, &good] {
        assert!(
            updated.indexed_live_snapshot.oid_for_path(file).is_some(),
            "{file:?} keeps its identity"
        );
        assert!(!updated.live_oid_path_denied(file), "{file:?}");
    }
    assert!(!updated.get_definitions("healthy").is_empty());
    assert!(!updated.get_definitions("good").is_empty());
    assert!(updated.live_oid_path_denied(&refused));
    assert!(!updated.indexed_source_files().complete);
    let scope = crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(&updated);
    assert!(updated.file_source(&refused).is_none());
    assert!(
        scope
            .captured_read_incompleteness()
            .contains(&QueryReadIncomplete::StructureUnavailable(refused.clone()))
    );
}

#[test]
#[hardwon(
    "#14723: bounded prepared reads bypassed a retained selected-path denial after disk repair"
)]
fn bounded_source_reads_preserve_selected_path_denial_after_disk_repair() {
    let _rules = crate::analyzer::languages::neutral_fixture::language_rules_fixture(
        &ContainedPythonSupport,
    );
    let (_temp, analyzer) = analyzer(&[("victim.py", "value = 1\n")]);
    assert!(analyzer.indexed_source_inventory_is_complete());
    let file = ProjectFile::new(analyzer.project.root(), "victim.py");
    assert_eq!(
        analyzer.indexed_source_inventory_is_complete(),
        analyzer.indexed_source_files().complete
    );
    let (_, inventory_reads) = crate::analyzer::capture_query_reads(&analyzer, || {
        analyzer.indexed_source_inventory_is_complete()
    });
    assert!(inventory_reads.keys().is_empty());
    let warm = crate::analyzer::AnalyzerQueryScope::new(&analyzer);
    assert!(
        analyzer
            .source_snapshot_limited(&file, 1024)
            .unwrap()
            .is_some()
    );
    analyzer
        .state
        .live_oid_refusals
        .lock()
        .unwrap()
        .insert(file.clone(), "selected authority refused".into());
    std::fs::write(file.abs_path(), "value = 2\n").unwrap();
    assert!(!analyzer.indexed_source_inventory_is_complete());
    assert_eq!(
        analyzer.indexed_source_inventory_is_complete(),
        analyzer.indexed_source_files().complete
    );
    {
        let (_, reads) = crate::analyzer::capture_query_reads(&analyzer, || {
            let scope =
                crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert!(
                analyzer
                    .source_snapshot_limited(&file, 1024)
                    .unwrap()
                    .is_none()
            );
            assert!(matches!(
                analyzer.prepared_syntax_limited_cancellable(scope.token(), &file, 1024, None),
                PreparedSyntaxLimitedOutcome::Unavailable
            ));
            assert!(
                scope
                    .captured_read_incompleteness()
                    .contains(&QueryReadIncomplete::StructureUnavailable(file.clone()))
            );
        });
        assert!(
            reads
                .keys()
                .iter()
                .all(|key| !matches!(key, crate::analyzer::ReadKey::File { .. }))
        );
    }
    drop(warm);
    let scope = crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
    let (_, reads) = crate::analyzer::capture_query_reads(&analyzer, || {
        assert!(
            analyzer
                .source_snapshot_limited(&file, 1024)
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            analyzer.prepared_syntax_limited_cancellable(scope.token(), &file, 1024, None),
            PreparedSyntaxLimitedOutcome::Unavailable
        ));
    });
    assert!(
        scope
            .captured_read_incompleteness()
            .contains(&QueryReadIncomplete::StructureUnavailable(file.clone()))
    );
    assert!(
        reads
            .keys()
            .iter()
            .all(|key| !matches!(key, crate::analyzer::ReadKey::File { .. }))
    );
}

#[cfg(unix)]
#[test]
#[hardwon(
    "#14723: a shared startup disk batch error blocked immutable revisions in resolve_live_oids"
)]
fn resolve_live_oids_preserves_revisions_when_disk_batch_fails() {
    use brokk_bifrost_core::analyzer::project::FilesystemProject;
    use std::os::unix::fs::symlink;

    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .with_git()
        .file("revision.py", "disk_revision = 1\n")
        .file("broken.py", "disk_broken = 1\n")
        .build();
    let revision_file = fixture.file("revision.py");
    let broken_file = fixture.file("broken.py");

    let base: Arc<dyn Project> = Arc::new(FilesystemProject::new(fixture.root()).unwrap());
    let listing = base.all_files_with_omissions().unwrap();
    let revision_oid = Oid::hash_object(ObjectType::Blob, b"pinned_revision = 3\n").unwrap();

    // Cause an operational I/O error (ELOOP) on broken.py so the shared startup
    // disk batch fails while immutable revisions stay authorized.
    std::fs::remove_file(broken_file.abs_path()).unwrap();
    symlink("broken.py", broken_file.abs_path()).unwrap();

    let mut context = ephemeral_store_context(base.as_ref()).unwrap();
    context.revision_blobs = Some(Arc::new(RevisionBlobIdentities::new(
        vec![],
        vec![(revision_file.rel_path().to_path_buf(), revision_oid)],
    )));
    let snapshot = WorkspaceBuildSnapshot::from_listing_with_revisions(
        base.as_ref(),
        context.liveness.as_deref(),
        &[Language::Python],
        listing,
        context.revision_blobs.as_deref(),
    );
    assert!(
        snapshot.batch_error.is_some(),
        "expected operational ELOOP disk error in shared startup batch"
    );
    context.workspace_snapshot = Some(snapshot);

    // A language/call with only immutable revisions must succeed cleanly.
    let authorized_only = TreeSitterAnalyzer::<PythonAdapter>::resolve_live_oids(
        base.as_ref(),
        std::slice::from_ref(&revision_file),
        &context,
        true,
    )
    .unwrap();
    assert_eq!(
        authorized_only.oids.get(&revision_file),
        Some(&revision_oid)
    );
    assert!(authorized_only.incomplete.is_empty());
    let live = context.live_paths.snapshot();
    assert_eq!(live.oid_for_path(&revision_file), Some(revision_oid));

    // A mixed call with immutable revisions and a failing disk file must still
    // preserve revisions and isolate incompleteness to broken.py.
    let mixed = TreeSitterAnalyzer::<PythonAdapter>::resolve_live_oids(
        base.as_ref(),
        &[revision_file.clone(), broken_file.clone()],
        &context,
        true,
    )
    .unwrap();
    assert_eq!(mixed.oids.get(&revision_file), Some(&revision_oid));
    assert!(!mixed.oids.contains_key(&broken_file));
    assert!(!mixed.incomplete.contains(&revision_file));
    assert!(mixed.incomplete.contains(&broken_file));
    assert!(mixed.retired.contains(&broken_file));
    let live = context.live_paths.snapshot();
    assert_eq!(live.oid_for_path(&revision_file), Some(revision_oid));
    assert_eq!(live.oid_for_path(&broken_file), None);
}

#[test]
#[hardwon("#19173: a missing snapshot entry must not retire a live unplaceable source")]
fn live_unplaceable_file_without_snapshot_withdraws_inventory() {
    let _rules =
        crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Python]);
    let (temp, analyzer) = analyzer(&[("sample.py", "value = 1\n")]);
    let file = ProjectFile::new(temp.path().canonicalize().unwrap(), "sample.py");
    let context = analyzer.store_context.clone();
    context.live_paths.remove(std::iter::once(file.clone()));
    assert!(context.live_paths.snapshot().oid_for_path(&file).is_none());
    let mut snapshots = analyzer.selected_workspace_snapshots().as_ref().clone();
    let incarnations = context
        .store
        .capture_workspace_projection_incarnations(&snapshots)
        .unwrap();
    let mut inventory = WorkspaceInventoryCompleteness::COMPLETE;
    let adapter = PythonAdapter {
        package_identity_unavailable: AtomicBool::new(true),
        ..Default::default()
    };
    TreeSitterAnalyzerCore::refresh_path_symbol_units(
        analyzer.project.as_ref(),
        &adapter,
        &BTreeSet::from([file.clone()]),
        &context,
        &mut snapshots,
        &incarnations,
        &mut HashMap::default(),
        &mut inventory,
        analyzer.state.refused_sources.as_ref(),
        &mut None,
        &HashMap::default(),
        &mut HashMap::default(),
        None,
        &Mutex::new(BTreeMap::new()),
        &Mutex::new(BTreeSet::new()),
    )
    .expect("refresh path symbol units for the live unplaceable source");
    assert!(!inventory.is_listed());
    assert!(!inventory.indexed);
}

#[test]
fn selected_source_is_indexed_accounted_or_inventory_incomplete() {
    use crate::analyzer::CodeUnitIndex;

    let _rules =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);
    let long_line = format!("value = {}\n", "x".repeat(100_000));
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    for (path, source) in [
        ("binary.py", "value = 1\0"),
        ("long.py", long_line.as_str()),
        ("denied.py", "value = 1\n"),
    ] {
        std::fs::write(root.join(path), source).unwrap();
    }
    let project: Arc<dyn Project> =
        Arc::new(brokk_bifrost_core::analyzer::project::FilesystemProject::new(&root).unwrap());
    let analyzer = TreeSitterAnalyzer::new(project, PythonAdapter::default());
    let assert_accounted = |batch: &crate::analyzer::QueryBatch<ProjectFile>, path: &str| {
        assert!(
            !batch.complete
                || batch
                    .rows
                    .iter()
                    .any(|file| file.rel_path() == std::path::Path::new(path))
                || batch
                    .known_non_indexed
                    .iter()
                    .any(|entry| entry.path() == std::path::Path::new(path)),
            "{path}: {batch:?}"
        );
    };
    let inventory = analyzer.indexed_source_files();
    for path in ["binary.py", "long.py", "denied.py"] {
        assert_accounted(&inventory, path);
    }
    assert!(
        inventory
            .known_non_indexed
            .iter()
            .any(|entry| entry.path() == std::path::Path::new("binary.py"))
    );
    assert!(
        inventory
            .known_non_indexed
            .iter()
            .any(|entry| entry.path() == std::path::Path::new("long.py"))
    );

    let denied = ProjectFile::new(&root, "denied.py");
    analyzer
        .state
        .live_oid_refusals
        .lock()
        .unwrap()
        .insert(denied, "test denial".into());
    let inventory = analyzer.indexed_source_files();
    assert!(!inventory.complete, "{inventory:?}");
    assert_accounted(&inventory, "denied.py");

    let project: Arc<dyn Project> =
        Arc::new(brokk_bifrost_core::analyzer::project::FilesystemProject::new(root).unwrap());
    let keyless = TreeSitterAnalyzer::new(
        project,
        PythonAdapter {
            package_identity_unavailable: AtomicBool::new(true),
            ..PythonAdapter::default()
        },
    );
    let inventory = keyless.indexed_source_files();
    assert!(
        !inventory.complete,
        "the unavailable publication identity must leave the inventory incomplete: {inventory:?}"
    );
    assert_accounted(&inventory, "denied.py");
}

#[test]
#[hardwon(
    "#22517: file_source retained every discarded one-pass read in the request prepared-source cache"
)]
fn one_pass_file_source_reads_leave_the_prepared_source_cache_empty() {
    let _language_hooks =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);
    let (_temp, analyzer) = analyzer(&[
        ("a.py", "a = 1\n"),
        ("b.py", "b = 2\n"),
        ("c.py", "c = 3\n"),
    ]);
    let files = analyzer.project().all_files().expect("workspace files");
    let scope = crate::analyzer::AnalyzerQueryScope::new(&analyzer);
    for file in &files {
        assert!(analyzer.file_source(file).is_some(), "{file:?}");
    }
    let prepared = analyzer
        .active_query_cache_handle(|cache| &cache.prepared_sources)
        .expect("an open query scope has a prepared-source cache");
    assert!(
        prepared
            .read()
            .expect("prepared-source cache read lock")
            .is_empty()
    );
    // The same scope still caches a prepared syntax read, so the empty cache
    // above is not an inactive one.
    let first = files.iter().next().expect("one file");
    assert!(matches!(
        analyzer.prepared_syntax_limited(scope.token(), first, usize::MAX),
        Ok(Some(_))
    ));
    assert_eq!(
        prepared
            .read()
            .expect("prepared-source cache read lock")
            .len(),
        1
    );
}

#[test]
#[hardwon("#22512: omitted retained bodies must not masquerade as selected source")]
fn omitted_retained_body_does_not_answer_file_source() {
    let _language_hooks =
        brokk_bifrost_store::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
            Language::Python,
        ]);
    let (_temp, mut analyzer) = analyzer(&[("main.py", "value = 1\n")]);
    let file = analyzer.analyzed_live_files().pop().expect("selected file");
    let oid = analyzer.live_snapshot().oid_for_path(&file).unwrap();
    let key = analyzer.variant_cache_key(oid, &file).unwrap();
    let mut state = parsed_state(&analyzer, &file, "value = 1\n");
    state.source.clear();
    analyzer.clear_retained_file_states_for_test();
    analyzer.source_snapshot_file_states = Arc::new([(key, Arc::new(state))].into_iter().collect());
    assert_eq!(analyzer.file_source(&file).as_deref(), Some("value = 1\n"));
    std::fs::remove_file(file.abs_path()).unwrap();
    assert_eq!(analyzer.file_source(&file), None);
}

#[test]
#[hardwon(
    "#22519: backfill retried a denied path through the ODB before checking package identity"
)]
fn selected_resolution_requires_package_identity_even_with_exact_odb_bytes() {
    use crate::analyzer::resolution_backfill::ResolutionBackfillProvider;
    use brokk_bifrost_core::analyzer::project::FilesystemProject;

    let _rules =
        crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Python]);
    let source = "value = 1\n";
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
        .with_git()
        .file("sample.py", source)
        .build();
    let file = fixture.file("sample.py");
    let calls = Arc::new(AtomicUsize::new(0));
    let analyzer = TreeSitterAnalyzer::new(
        Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
        PythonAdapter {
            package_identity_calls: Some(calls.clone()),
            workspace_package_identity_inputs: true,
            ..Default::default()
        },
    );
    let oid = Oid::hash_object(ObjectType::Blob, source.as_bytes()).unwrap();
    let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "python");
    let token = CancellationToken::default();
    assert_eq!(analyzer.generation_read_oid(&file), Some(oid));
    assert!(
        analyzer
            .prepare_resolution(&file, &key, usize::MAX, &token)
            .unwrap()
            .is_some()
    );

    analyzer
        .adapter
        .package_identity_unavailable
        .store(true, Ordering::Relaxed);
    assert!(analyzer.admit_query_package_identity(&file).is_none());
    let repo = git2::Repository::open(fixture.root()).unwrap();
    assert_eq!(repo.find_blob(oid).unwrap().content(), source.as_bytes());

    calls.store(0, Ordering::Relaxed);
    // The ordinary path reaches the adapter's package check. A denied
    // path must stop before even that check, despite the exact Git blob.
    let direct = analyzer
        .prepare_resolution(&file, &key, usize::MAX, &token)
        .unwrap();
    analyzer.deny_live_oid_for_test(&file);
    let refused = analyzer
        .prepare_resolution(&file, &key, usize::MAX, &token)
        .unwrap();
    assert_eq!(
        (
            direct.is_some(),
            refused.is_some(),
            calls.load(Ordering::Relaxed)
        ),
        (false, false, 1)
    );
}
