use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerQueryScope, IAnalyzer};
use brokk_bifrost_analysis::analyzer::structural::provider::StructuralFactProvider;
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer;
use brokk_bifrost_core::analyzer::model::{Language, ProjectFile};
use brokk_bifrost_core::analyzer::project::{Project, TestProject};
use brokk_bifrost_core::analyzer::{code_unit_index::CodeUnitIndex, query_token::QueryScope};
use brokk_bifrost_jvm_analysis::analyzer::java::adapter::JavaAdapter;
use brokk_bifrost_test_macros::hardwon;
use std::{collections::BTreeSet, sync::Arc};

#[test]
#[hardwon(
    "#22364: a query re-parsed an edited file into the published generation, so retained answers replayed content the generation never indexed"
)]
fn selected_reads_remain_at_generation_until_update() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let file = ProjectFile::new(root.clone(), "Example.java");
    let original = "class Before {}\n";
    let edited = "class After { void run() {} }\n";
    file.write(original).unwrap();
    let repo = git2::Repository::init(&root).unwrap();
    let mut index = repo.index().unwrap();
    index.add_path(file.rel_path()).unwrap();
    index.write().unwrap();
    let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
    let sig = git2::Signature::now("Test", "test@example.invalid").unwrap();
    repo.commit(Some("HEAD"), &sig, &sig, "initial", &tree, &[])
        .unwrap();
    let project: Arc<dyn Project> = Arc::new(TestProject::new(&root, Language::Java));
    let analyzer = TreeSitterAnalyzer::new(project.clone(), JavaAdapter);
    let oid = analyzer.live_snapshot().oid_for_path(&file);
    assert!(oid.is_some());
    file.write(edited).unwrap();
    for _ in 0..2 {
        let (facts, _) = analyzer.structural_facts_with_outcome(&file);
        assert_eq!(facts.unwrap().source(), original);
        let scope = AnalyzerQueryScope::new(&analyzer);
        assert_eq!(
            analyzer
                .prepared_syntax(scope.token(), &file)
                .unwrap()
                .source(),
            original
        );
        assert_eq!(analyzer.file_source(&file).as_deref(), Some(original));
        let declarations = analyzer.location_declarations(&file);
        assert!(
            declarations
                .iter()
                .any(|unit| unit.identifier() == "Before")
        );
        assert!(declarations.iter().all(|unit| unit.identifier() != "After"));
        assert_eq!(analyzer.live_snapshot().oid_for_path(&file), oid);
    }
    let updated = analyzer.update(&BTreeSet::from([file.clone()]));
    assert_eq!(updated.file_source(&file).as_deref(), Some(edited));
    assert!(
        updated
            .location_declarations(&file)
            .iter()
            .any(|unit| unit.identifier() == "After")
    );
}

#[test]
#[hardwon("#22364: a larger replacement was charged as the indexed generation's source size")]
fn bounded_generation_read_distinguishes_replacement_size() {
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::PreparedSourceFailure;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let file = ProjectFile::new(&root, "Example.java");
    let source = "class Before {}\n";
    file.write(source).unwrap();
    let analyzer = TreeSitterAnalyzer::new(
        Arc::new(TestProject::new(&root, Language::Java)),
        JavaAdapter,
    );
    assert!(matches!(
        analyzer.source_snapshot_limited(&file, source.len() - 1),
        Err(PreparedSourceFailure::Exceeded(_))
    ));
    file.write(format!("class Replacement {{}} // {}\n", "x".repeat(1024)))
        .unwrap();
    let snapshot = analyzer
        .source_snapshot_limited(&file, source.len())
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.1.source(), source);
}

#[test]
#[hardwon(
    "#22364: reparsing generation bytes certified a changed working-tree stat for the old blob"
)]
fn transient_generation_parse_preserves_original_stat() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let file = ProjectFile::new(&root, "Example.java");
    let source = "class Before {}\n";
    file.write(source).unwrap();
    let repo = git2::Repository::init(&root).unwrap();
    let oid = repo.blob(source.as_bytes()).unwrap();
    let project: Arc<dyn Project> = Arc::new(TestProject::new(&root, Language::Java));
    let store =
        brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap();
    let mut context =
        brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store(
            project.as_ref(),
            Arc::new(store),
            false,
        );
    context.live_paths =
        Arc::new(brokk_bifrost_analysis::analyzer::store::liveness::LivePathMap::default());
    let analyzer = TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
        project,
        JavaAdapter,
        brokk_bifrost_analysis::analyzer::AnalyzerConfig::default(),
        context,
        None,
    )
    .unwrap();
    assert_eq!(analyzer.live_snapshot().oid_for_path(&file), Some(oid));
    file.write("class Changed { void newer() {} }\n").unwrap();
    let blob = repo.find_blob(oid).unwrap();
    let recovered = std::str::from_utf8(blob.content()).unwrap().to_owned();
    analyzer
        .parse_and_store_transient_for_test(&file, oid, recovered)
        .unwrap();
    assert_eq!(analyzer.live_snapshot().oid_for_path(&file), Some(oid));
    assert_eq!(analyzer.live_snapshot().validated_oid_for_path(&file), None);
}

#[test]
#[hardwon(
    "#22364: bounded generation reads performed an unbounded disk read to classify an oversized file"
)]
fn oversized_generation_uses_captured_size_after_disk_replacement() {
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::PreparedSourceFailure;
    use std::sync::atomic::Ordering;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let file = ProjectFile::new(&root, "Large.java");
    file.write(format!("class Large {{}} // {}\n", "x".repeat(4096)))
        .unwrap();
    let project = Arc::new(GuardedProject {
        inner: TestProject::new(&root, Language::Java),
        omitted: None,
        guarded: file.clone(),
        armed: false.into(),
        reads: 0.into(),
    });
    let analyzer = TreeSitterAnalyzer::new(project.clone(), JavaAdapter);
    assert!(
        analyzer
            .live_snapshot()
            .selected_byte_len(&file, analyzer.live_snapshot().oid_for_path(&file).unwrap())
            .unwrap()
            > 32
    );
    project.armed.store(true, Ordering::SeqCst);
    assert!(matches!(
        analyzer.source_snapshot_limited(&file, 32),
        Err(PreparedSourceFailure::Exceeded(_))
    ));
    file.write("class Small {}\n").unwrap();
    assert!(matches!(
        analyzer.source_snapshot_limited(&file, 32),
        Err(PreparedSourceFailure::Exceeded(_))
    ));
    assert_eq!(project.reads.load(Ordering::SeqCst), 0);
}

#[test]
#[hardwon("#22364: an omitted generation path was read and certified as current disk source")]
fn omitted_generation_path_is_unavailable_without_absence_key() {
    use brokk_bifrost_analysis::analyzer::{ReadKey, capture_query_reads};
    use brokk_bifrost_core::analyzer::project::SelectedSourceMembership;
    use brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete;
    use std::sync::atomic::Ordering;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let file = ProjectFile::new(&root, "Hidden.java");
    file.write("class Hidden {}\n").unwrap();
    let project = Arc::new(GuardedProject {
        inner: TestProject::new(&root, Language::Java),
        omitted: Some(file.clone()),
        guarded: file.clone(),
        armed: false.into(),
        reads: 0.into(),
    });
    let analyzer = TreeSitterAnalyzer::new(project.clone(), JavaAdapter);
    assert!(
        std::fs::read_to_string(file.abs_path())
            .unwrap()
            .contains("Hidden")
    );
    assert_eq!(analyzer.indexed_blob_oid(&file), None);
    assert_eq!(
        analyzer.selected_source_membership(&file),
        SelectedSourceMembership::Unavailable
    );
    project.armed.store(true, Ordering::SeqCst);
    let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
    let ((source, oid), reads) = capture_query_reads(&analyzer, || {
        (
            analyzer.source_snapshot_limited(&file, 1024),
            analyzer.resolve_live_oid_for_file(&file),
        )
    });
    assert!(matches!(source, Ok(None)));
    assert_eq!(oid, None);
    assert!(
        scope
            .captured_read_incompleteness()
            .iter()
            .any(|reason| reason.base_cause()
                == &QueryReadIncomplete::generation_source_unavailable(&file))
    );
    assert!(
        !reads
            .keys()
            .iter()
            .any(|key| matches!(key, ReadKey::PathAbsent { .. }))
    );
    assert_eq!(project.reads.load(Ordering::SeqCst), 0);
}

#[test]
#[hardwon(
    "#22364: bounded reads skipped retained generation bytes for an overwritten uncommitted file"
)]
fn generation_source_apis_agree() {
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::PreparedSourceFailure;
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    for case in [
        "unchanged",
        "odb",
        "retained",
        "unavailable",
        "deleted",
        "limit",
        "limit_minus_one",
        "binary",
        "unreadable",
        "lossy",
        "absent",
        "listed_unindexed",
        "missing_odb",
        "multiroot_odb",
        "anchor_odb",
    ] {
        for pinned in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().canonicalize().unwrap().join("workspace");
            let late = matches!(case, "absent" | "listed_unindexed");
            let child = matches!(case, "multiroot_odb" | "anchor_odb");
            let rel = if child {
                "second/Example.java"
            } else if late {
                "Late.java"
            } else {
                "Example.java"
            };
            let file = ProjectFile::new(&root, rel);
            let checkout = file.abs_path().parent().unwrap().to_path_buf();
            std::fs::create_dir_all(&checkout).unwrap();
            if late {
                std::fs::write(root.join("Example.java"), b"class Example {}\n").unwrap();
            }
            let original: &[u8] = match case {
                "binary" => b"class Before {}\0\xff\n",
                "lossy" => b"class Before {} // \xff\n",
                _ => b"class Before {}\n",
            };
            if !late {
                std::fs::write(file.abs_path(), original).unwrap();
            }
            let repo = if child || matches!(case, "odb" | "binary" | "missing_odb") {
                let repo = git2::Repository::init(&checkout).unwrap();
                // The anchor is a repository too, and only it holds the blob.
                let holder = if case == "anchor_odb" {
                    git2::Repository::init(&root).unwrap()
                } else {
                    git2::Repository::open(&checkout).unwrap()
                };
                if case != "missing_odb" {
                    holder.blob(original).unwrap();
                }
                Some(repo)
            } else {
                None
            };
            let project = Arc::new(MatrixProject {
                inner: TestProject::new(&root, Language::Java),
                unreadable: std::sync::atomic::AtomicBool::new(false),
            });
            let input: Arc<dyn Project> = if child {
                use brokk_bifrost_core::analyzer::project::MultiRootProject;
                let first = root.join("first");
                git2::Repository::init(&first).unwrap();
                Arc::new(MultiRootProject::new([first, checkout.clone()]).unwrap())
            } else {
                project.clone()
            };
            let mut analyzer = TreeSitterAnalyzer::new(input, JavaAdapter);
            let expected_oid = git2::Oid::hash_object(git2::ObjectType::Blob, original).unwrap();
            let oid = if late {
                assert_eq!(analyzer.live_snapshot().oid_for_path(&file), None);
                let budget = RetentionBudget::for_tests();
                let mut files = BTreeSet::from([ProjectFile::new(&root, "Example.java")]);
                if case == "listed_unindexed" {
                    files.insert(file.clone());
                }
                let listing =
                    brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing::new(
                        Arc::new(files),
                        Arc::new(Vec::new()),
                    );
                let membership = brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership::new(Some(listing), &budget);
                analyzer = analyzer.with_generation_membership(membership);
                std::fs::write(file.abs_path(), original).unwrap();
                let membership = analyzer.selected_source_membership(&file);
                if case == "listed_unindexed" {
                    assert_eq!(membership, brokk_bifrost_core::analyzer::project::SelectedSourceMembership::Unavailable);
                } else {
                    assert_eq!(
                        membership,
                        brokk_bifrost_core::analyzer::project::SelectedSourceMembership::Absent
                    );
                }
                expected_oid
            } else {
                analyzer
                    .live_snapshot()
                    .oid_for_path(&file)
                    .unwrap_or_else(|| panic!("no indexed OID for {case}"))
            };
            assert_eq!(oid, expected_oid);
            if case == "missing_odb" {
                assert!(!repo.as_ref().unwrap().odb().unwrap().exists(oid));
            }
            if case == "lossy" {
                let state = analyzer
                    .source_snapshot_file_state(&file)
                    .expect("generation retained decoded text");
                assert_ne!(
                    git2::Oid::hash_object(git2::ObjectType::Blob, state.source.as_bytes())
                        .unwrap(),
                    oid
                );
            }
            if child
                || matches!(
                    case,
                    "unavailable" | "deleted" | "unreadable" | "missing_odb"
                )
            {
                analyzer.clear_retained_file_states_for_test();
            }
            if case == "retained" {
                analyzer
                    .parse_and_store_transient_for_test(
                        &file,
                        oid,
                        String::from_utf8(original.to_vec()).unwrap(),
                    )
                    .unwrap();
            }
            match case {
                _ if child => std::fs::write(file.abs_path(), b"class Changed {}\n").unwrap(),
                "odb" | "retained" | "unavailable" | "lossy" | "missing_odb" => {
                    std::fs::write(file.abs_path(), b"class Changed {}\n").unwrap()
                }
                "deleted" => std::fs::remove_file(file.abs_path()).unwrap(),
                "unreadable" => project
                    .unreadable
                    .store(true, std::sync::atomic::Ordering::SeqCst),
                _ => {}
            }
            if pinned {
                let budget = RetentionBudget::for_tests();
                let listing = analyzer.generation_membership().listing().cloned();
                let paths = brokk_bifrost_analysis::analyzer::PinnedPathIndex::new(
                    &root, &listing, &budget,
                );
                let mut view = analyzer.clone_pinned_view();
                view.pin_source_bytes_for_view(
                    &budget,
                    &paths,
                    &brokk_bifrost_core::CancellationToken::new(),
                )
                .unwrap();
                analyzer = view;
            }
            let expected = if matches!(
                case,
                "unavailable"
                    | "deleted"
                    | "binary"
                    | "unreadable"
                    | "lossy"
                    | "listed_unindexed"
                    | "missing_odb"
            ) || (pinned && case == "absent")
            {
                None
            } else {
                Some(std::str::from_utf8(original).unwrap())
            };
            let lossy_text = String::from_utf8_lossy(original);
            let text_expected = if case == "lossy" {
                Some(lossy_text.as_ref())
            } else {
                expected
            };
            let check_failure = |scope: &AnalyzerQueryScope<'_>, api: &str| {
                if expected.is_some()
                    || (case == "lossy" && matches!(api, "file_source" | "source_for_oid"))
                {
                    return;
                }
                let reasons = scope.captured_read_incompleteness();
                if case == "missing_odb" {
                    assert!(
                        scope.store_error().is_none(),
                        "missing object is not an I/O failure: {reasons:?}"
                    );
                }
                let agrees = if case == "binary" {
                    reasons.iter().any(|reason| reason.base_cause() == &brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::StructureUnavailable(file.clone()))
                } else if !pinned && matches!(case, "deleted" | "unreadable") {
                    reasons.iter().any(|reason| matches!(reason.base_cause(), brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::StoreFailure(_)))
                } else {
                    reasons.iter().any(|reason| reason.base_cause() == &brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::generation_source_unavailable(&file))
                };
                assert!(agrees, "{api} {case} pinned={pinned}: {reasons:?}");
            };
            {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let source = analyzer.file_source(&file);
                assert_eq!(
                    source.as_deref(),
                    text_expected,
                    "file_source {case} pinned={pinned}"
                );
                check_failure(&scope, "file_source");
            }
            {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let by_oid = analyzer.source_for_oid(&file, oid);
                assert_eq!(
                    by_oid.as_deref(),
                    text_expected,
                    "source_for_oid {case} pinned={pinned}"
                );
                check_failure(&scope, "source_for_oid");
            }
            let limit = if case == "limit_minus_one" {
                original.len() - 1
            } else {
                original.len()
            };
            {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let bounded = analyzer.source_snapshot_limited(&file, limit);
                if case == "limit_minus_one" {
                    assert!(
                        matches!(bounded, Err(PreparedSourceFailure::Exceeded(_))),
                        "{case} pinned={pinned}"
                    );
                } else if case == "binary" {
                    assert!(
                        matches!(bounded, Err(PreparedSourceFailure::Refused(_))),
                        "{case} pinned={pinned}: {bounded:?}"
                    );
                } else {
                    assert_eq!(
                        bounded.unwrap().as_ref().map(|(_, source)| source.source()),
                        expected,
                        "bounded {case} pinned={pinned}"
                    );
                    check_failure(&scope, "bounded");
                }
            }
            {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let syntax = analyzer.prepared_syntax(scope.token(), &file);
                assert_eq!(
                    syntax.as_ref().map(|s| s.source()),
                    expected,
                    "unbounded {case} pinned={pinned}"
                );
                check_failure(&scope, "unbounded");
            }
            let base_file = analyzer.file_source(&file);
            if matches!(case, "odb" | "retained" | "multiroot_odb" | "anchor_odb") {
                assert_eq!(base_file.as_deref(), Some("class Before {}\n"));
            } else if matches!(case, "unavailable" | "missing_odb") {
                assert_eq!(base_file, None);
            }
            drop(repo);
        }
    }
}

struct GuardedProject {
    inner: TestProject,
    omitted: Option<ProjectFile>,
    guarded: ProjectFile,
    armed: std::sync::atomic::AtomicBool,
    reads: std::sync::atomic::AtomicUsize,
}

impl Project for GuardedProject {
    fn root(&self) -> &std::path::Path {
        self.inner.root()
    }
    fn analyzer_languages(&self) -> BTreeSet<Language> {
        self.inner.analyzer_languages()
    }
    fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
        let mut files = self.inner.all_files()?;
        if let Some(file) = &self.omitted {
            files.remove(file);
        }
        Ok(files)
    }
    fn analyzable_files(&self, language: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
        Ok(self
            .all_files()?
            .into_iter()
            .filter(|file| file.language() == language)
            .collect())
    }
    fn file_by_rel_path(&self, path: &std::path::Path) -> Option<ProjectFile> {
        self.inner.file_by_rel_path(path)
    }
    fn read_file_snapshot(
        &self,
        file: &ProjectFile,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot> {
        if self.armed.load(std::sync::atomic::Ordering::SeqCst) && file == &self.guarded {
            panic!("unbounded raw read of guarded source");
        }
        self.inner.read_file_snapshot(file)
    }
    fn read_source_snapshot(
        &self,
        file: &ProjectFile,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot> {
        if self.armed.load(std::sync::atomic::Ordering::SeqCst) && file == &self.guarded {
            panic!("unbounded source read of guarded source");
        }
        self.inner.read_source_snapshot(file)
    }
    fn read_file_snapshot_limited(
        &self,
        file: &ProjectFile,
        limit: usize,
    ) -> std::io::Result<Option<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot>> {
        if self.armed.load(std::sync::atomic::Ordering::SeqCst) && file == &self.guarded {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        self.inner.read_file_snapshot_limited(file, limit)
    }
    fn read_source_snapshot_limited(
        &self,
        file: &ProjectFile,
        limit: usize,
    ) -> std::io::Result<Option<brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot>> {
        if self.armed.load(std::sync::atomic::Ordering::SeqCst) && file == &self.guarded {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        self.inner.read_source_snapshot_limited(file, limit)
    }
}

struct MatrixProject {
    inner: TestProject,
    unreadable: std::sync::atomic::AtomicBool,
}
impl Project for MatrixProject {
    fn root(&self) -> &std::path::Path {
        self.inner.root()
    }
    fn analyzer_languages(&self) -> BTreeSet<Language> {
        self.inner.analyzer_languages()
    }
    fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
        self.inner.all_files()
    }
    fn analyzable_files(&self, language: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
        self.inner.analyzable_files(language)
    }
    fn file_by_rel_path(&self, path: &std::path::Path) -> Option<ProjectFile> {
        self.inner.file_by_rel_path(path)
    }
    fn read_file_snapshot(
        &self,
        file: &ProjectFile,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot> {
        if self.unreadable.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        }
        self.inner.read_file_snapshot(file)
    }
    fn read_file_snapshot_limited(
        &self,
        file: &ProjectFile,
        limit: usize,
    ) -> std::io::Result<Option<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot>> {
        if self.unreadable.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        }
        self.inner.read_file_snapshot_limited(file, limit)
    }
}

#[test]
#[hardwon("#22364: an unbounded source read charged decoded bytes against a raw-source limit")]
fn file_source_preserves_lossy_raw_byte_limit_in_one_request() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let file = ProjectFile::new(&root, "Lossy.java");
    let raw = b"class Lossy {} // \xff\n";
    std::fs::write(file.abs_path(), raw).unwrap();
    let analyzer = TreeSitterAnalyzer::new(
        Arc::new(TestProject::new(&root, Language::Java)),
        JavaAdapter,
    );
    let scope = AnalyzerQueryScope::new(&analyzer);
    let source = analyzer.file_source(&file).unwrap();
    assert_eq!(source, String::from_utf8_lossy(raw));
    assert!(source.len() > raw.len());
    let (_, bounded) = analyzer
        .source_snapshot_limited(&file, raw.len())
        .unwrap()
        .unwrap();
    assert_eq!(bounded.source(), source);
    drop(scope);
}

#[test]
#[hardwon("#22364: retained generation reads omitted the selected file from the ledger")]
fn generation_source_routes_record_selected_file() {
    use brokk_bifrost_analysis::analyzer::{ReadKey, ReadLedger};
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    for route in ["retained", "pinned", "odb"] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let file = ProjectFile::new(&root, "Example.java");
        let source = "class Before {}\n";
        file.write(source).unwrap();
        let repo = (route == "odb").then(|| git2::Repository::init(&root).unwrap());
        if let Some(repo) = &repo {
            repo.blob(source.as_bytes()).unwrap();
        }
        let mut analyzer = TreeSitterAnalyzer::new(
            Arc::new(TestProject::new(&root, Language::Java)),
            JavaAdapter,
        );
        let oid = analyzer.live_snapshot().oid_for_path(&file).unwrap();
        if route == "odb" {
            analyzer.clear_retained_file_states_for_test();
        }
        if route == "pinned" {
            let budget = RetentionBudget::for_tests();
            let listing = analyzer.generation_membership().listing().cloned();
            let paths =
                brokk_bifrost_analysis::analyzer::PinnedPathIndex::new(&root, &listing, &budget);
            let mut pinned = analyzer.clone_pinned_view();
            pinned
                .pin_source_bytes_for_view(
                    &budget,
                    &paths,
                    &brokk_bifrost_core::CancellationToken::new(),
                )
                .unwrap();
            analyzer = pinned;
        }
        file.write("class Replacement {}\n").unwrap();
        let ledger = Arc::new(ReadLedger::new());
        let _scope = AnalyzerQueryScope::with_read_ledger(&analyzer, Arc::clone(&ledger));
        assert_eq!(
            analyzer.file_source(&file).as_deref(),
            Some(source),
            "{route}"
        );
        assert!(ledger.keys().iter().any(|key| matches!(key,
            ReadKey::File { rel_path, blob, .. } if rel_path.as_ref() == "Example.java" && *blob == oid
        )), "{route}: {:?}", ledger.keys());
    }
}

#[test]
#[hardwon("#22364: rejected working-tree probes polluted the selected source ledger")]
fn edited_source_fallback_records_only_selected_blob() {
    use brokk_bifrost_analysis::analyzer::{ReadKey, ReadLedger};

    for oversized in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let file = ProjectFile::new(&root, "Example.java");
        let source = "class Before {}\n";
        file.write(source).unwrap();
        let repo = git2::Repository::init(&root).unwrap();
        let oid = repo.blob(source.as_bytes()).unwrap();
        let mut analyzer = TreeSitterAnalyzer::new(
            Arc::new(TestProject::new(&root, Language::Java)),
            JavaAdapter,
        );
        assert_eq!(analyzer.live_snapshot().oid_for_path(&file), Some(oid));
        analyzer.clear_retained_file_states_for_test();
        let replacement = if oversized {
            format!("class Changed {{}} // {}\n", "x".repeat(1024))
        } else {
            "class Other {}\n".to_owned()
        };
        let replacement_oid =
            git2::Oid::hash_object(git2::ObjectType::Blob, replacement.as_bytes()).unwrap();
        assert_ne!(replacement_oid, oid);
        file.write(replacement).unwrap();
        let ledger = Arc::new(ReadLedger::new());
        let _scope = AnalyzerQueryScope::with_read_ledger(&analyzer, Arc::clone(&ledger));
        assert_eq!(
            analyzer
                .source_snapshot_limited(&file, source.len())
                .unwrap()
                .unwrap()
                .1
                .source(),
            source
        );
        let keys = ledger.keys();
        let blobs: Vec<_> = keys
            .iter()
            .filter_map(|key| match key {
                ReadKey::File { rel_path, blob, .. } if rel_path.as_ref() == "Example.java" => {
                    Some(*blob)
                }
                _ => None,
            })
            .collect();
        assert_eq!(blobs, vec![oid], "oversized={oversized}: {keys:?}");
        assert_eq!(
            ledger.unattributed_reads(),
            0,
            "oversized={oversized}: {keys:?}"
        );
    }
}

#[test]
#[hardwon("#22364: prepared source cache charged decoded length against a raw byte limit")]
fn prepared_source_cache_preserves_raw_byte_limit() {
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::PreparedSourceFailure;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let file = ProjectFile::new(&root, "Lossy.java");
    let raw = b"class Lossy {} // \xff\n";
    std::fs::write(file.abs_path(), raw).unwrap();
    let analyzer = TreeSitterAnalyzer::new(
        Arc::new(TestProject::new(&root, Language::Java)),
        JavaAdapter,
    );
    let scope = AnalyzerQueryScope::new(&analyzer);
    let syntax = analyzer.prepared_syntax(scope.token(), &file).unwrap();
    assert_eq!(syntax.source(), String::from_utf8_lossy(raw));
    assert!(syntax.source().len() > raw.len());
    assert_eq!(
        analyzer
            .source_snapshot_limited(&file, raw.len())
            .unwrap()
            .unwrap()
            .1
            .source(),
        syntax.source()
    );
    assert!(matches!(
        analyzer.source_snapshot_limited(&file, raw.len() - 1),
        Err(PreparedSourceFailure::Exceeded(_))
    ));
}

#[test]
#[hardwon(
    "#22364: a failed update on a pinned generation exposed different source from its published generation"
)]
fn failed_update_on_pinned_generation_keeps_source() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let file = ProjectFile::new(&root, "Example.java");
    file.write("class Before {}\n").unwrap();
    let project: Arc<dyn Project> = Arc::new(TestProject::new(&root, Language::Java));
    let mut analyzer = TreeSitterAnalyzer::new(project, JavaAdapter);
    analyzer.store_context.read_only_view = true;
    analyzer.store_context.allow_hosted_writes = false;
    let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_tests();
    let listing = analyzer.generation_membership().listing().cloned();
    let paths = brokk_bifrost_analysis::analyzer::PinnedPathIndex::new(&root, &listing, &budget);
    analyzer
        .pin_source_bytes_for_view(
            &budget,
            &paths,
            &brokk_bifrost_core::CancellationToken::new(),
        )
        .unwrap();
    std::fs::remove_file(file.abs_path()).unwrap();
    let failed = analyzer.update(&BTreeSet::from([file.clone()]));
    let scope = AnalyzerQueryScope::capturing_read_incompleteness(&failed);
    assert!(
        scope.store_error().is_some(),
        "the read-only update must fail"
    );
    assert_eq!(failed.file_source(&file), analyzer.file_source(&file));
    assert_eq!(
        failed.file_source(&file).as_deref(),
        Some("class Before {}\n")
    );
}

#[cfg(unix)]
#[test]
fn selected_inventory_scopes_listing_omissions_to_delegate() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::i_analyzer::selected_generation_inventory;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    use std::os::unix::fs::symlink;

    for (link, expected) in [("legacy.py", true), ("old.js", false)] {
        let project = InlineTestProject::new()
            .file("app.js", "const marker = 0;\n")
            .file("peer.py", "marker = 0\n")
            .build();
        symlink("missing", project.root().join(link)).unwrap();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        assert!(analyzer.languages().contains(&Language::Python));
        assert!(!analyzer.indexed_source_files().complete);
        assert_eq!(
            selected_generation_inventory(analyzer, &[Language::JavaScript]).is_some(),
            expected
        );
    }
}

#[test]
fn selected_inventory_rejects_first_undelegated_typescript_writer() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::i_analyzer::selected_generation_inventory;
    use brokk_bifrost_analysis::analyzer::read_verification::{
        ChangedFacts, HeadInputs, LookupMemo, LookupReplayLimits, NoSummaryAnswers, verify_read_set,
    };
    use brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest;
    use brokk_bifrost_analysis::analyzer::{
        LookupQuestion, ReadKey, WorkspaceFactFamily, capture_query_reads,
    };

    let project = InlineTestProject::new()
        .file("app.js", "const value = 1;")
        .build();
    let base = project.certified_workspace_analyzer(Default::default());
    assert!(base.analyzer().languages().contains(&Language::JavaScript));
    assert!(!base.analyzer().languages().contains(&Language::TypeScript));
    let (inventory, reads) = capture_query_reads(base.analyzer(), || {
        selected_generation_inventory(
            base.analyzer(),
            &[Language::JavaScript, Language::TypeScript],
        )
    });
    let inventory = inventory.unwrap();
    assert!(
        inventory.reusable
            && inventory
                .files
                .iter()
                .any(|f| f.rel_path().ends_with("app.js"))
    );
    assert!(reads.keys().iter().any(|key| matches!(
        key,
        ReadKey::Lookup {
            question: LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::SelectedLanguageFileInventory,
                language: Language::TypeScript,
                ..
            },
            ..
        }
    )));
    project
        .file("writer.ts")
        .write("import * as p from 'pkg'; p.value = 1;")
        .unwrap();
    base.analyzer().project().invalidate_cached_file_listing();
    let head = project.certified_workspace_analyzer(Default::default());
    assert!(head.analyzer().languages().contains(&Language::TypeScript));
    let zero = StableDigest::sha256(b"unused verifier inputs");
    let verdict = verify_read_set(
        &head,
        &ChangedFacts::between(&base, &head),
        &HeadInputs {
            models: zero,
            policy_semantic_hash: zero,
            policy_source: zero,
            configuration: zero,
            epoch: zero,
        },
        &reads.keys(),
        LookupReplayLimits::default(),
        &NoSummaryAnswers,
        &mut LookupMemo::default(),
    );
    assert!(verdict.changed().is_some());
}

#[cfg(unix)]
#[test]
fn js_ts_scan_receipt_ignores_unrelated_omission_but_tracks_writers() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::read_verification::{
        ChangedFacts, HeadInputs, LookupMemo, LookupReplayLimits, NoSummaryAnswers, verify_read_set,
    };
    use brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest;
    use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::js_ts_mutation_closure_for_test;
    use brokk_bifrost_analysis::analyzer::{ReadKey, capture_query_reads};
    use std::os::unix::fs::symlink;
    let project = InlineTestProject::new()
        .file("app.js", "const p = require('pkg'); p.value();")
        .file("peer.py", "value = 1")
        .build();
    let base = project.certified_workspace_analyzer(Default::default());
    let (answer, reads) = capture_query_reads(base.analyzer(), || {
        js_ts_mutation_closure_for_test(base.analyzer(), "pkg", "value", true)
    });
    assert!(answer.0 && answer.2.is_some_and(|work| work > 0));
    assert!(
        !reads
            .keys()
            .iter()
            .any(|key| matches!(key, ReadKey::Scope { .. }))
    );
    let scope = base
        .analyzer()
        .workspace_scope_read_key(&[Language::JavaScript]);
    let zero = StableDigest::sha256(b"unused verifier inputs");
    let verify = |head: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer| {
        verify_read_set(
            head,
            &ChangedFacts::between(&base, head),
            &HeadInputs {
                models: zero,
                policy_semantic_hash: zero,
                policy_source: zero,
                configuration: zero,
                epoch: zero,
            },
            &reads.keys(),
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::default(),
        )
    };
    symlink("missing", project.root().join("legacy.py")).unwrap();
    base.analyzer().project().invalidate_cached_file_listing();
    let unrelated = project.certified_workspace_analyzer(Default::default());
    assert_ne!(
        scope,
        unrelated
            .analyzer()
            .workspace_scope_read_key(&[Language::JavaScript])
    );
    assert!(verify(&unrelated).is_unchanged());
    project
        .file("writer.js")
        .write("require('pkg').value = 1;")
        .unwrap();
    base.analyzer().project().invalidate_cached_file_listing();
    let added = project.certified_workspace_analyzer(Default::default());
    assert!(verify(&added).changed().is_some());
    std::fs::remove_file(project.root().join("writer.js")).unwrap();
    project
        .file("app.js")
        .write("require('pkg').value = 2;")
        .unwrap();
    base.analyzer().project().invalidate_cached_file_listing();
    let edited = project.certified_workspace_analyzer(Default::default());
    assert!(verify(&edited).changed().is_some());
}

#[test]
fn selected_inventory_multiroot_enrolled_domain_and_invalidation() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::selected_generation_inventory;
    use brokk_bifrost_analysis::analyzer::read_verification::{
        ChangedFacts, HeadInputs, LookupMemo, LookupReplayLimits, NoSummaryAnswers, verify_read_set,
    };
    use brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest;
    use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::js_ts_mutation_closure_for_test;
    use brokk_bifrost_analysis::analyzer::{
        LookupQuestion, ReadKey, WorkspaceAnalyzer, WorkspaceFactFamily, capture_query_reads,
    };
    use brokk_bifrost_core::analyzer::project::MultiRootProject;

    for count in [1, 2] {
        let temp = tempfile::tempdir().unwrap();
        let anchor = temp.path().canonicalize().unwrap();
        let roots: Vec<_> = (0..count)
            .map(|i| {
                let root = anchor.join(format!("root{i}"));
                std::fs::create_dir_all(&root).unwrap();
                std::fs::write(root.join("app.js"), "const marker = 0;\n").unwrap();
                root
            })
            .collect();
        // The common anchor is outside the enrolled domain and cannot change its inventory.
        std::fs::write(anchor.join("shared.ts"), "export const outside = 1;").unwrap();
        let project = Arc::new(MultiRootProject::new(roots.clone()).unwrap());
        let build = || {
            WorkspaceAnalyzer::build_ephemeral_footgun(
                Arc::clone(&project) as Arc<dyn Project>,
                Default::default(),
            )
            .unwrap()
        };
        let base = build();
        assert!(!base.analyzer().languages().contains(&Language::TypeScript));
        let (inventory, reads) = capture_query_reads(base.analyzer(), || {
            selected_generation_inventory(
                base.analyzer(),
                &[Language::JavaScript, Language::TypeScript],
            )
        });
        let inventory = inventory.unwrap();
        eprintln!("multi-root {count} reusable={}", inventory.reusable);
        assert_eq!(inventory.files.len(), count);
        assert!(inventory.reusable);
        assert!(reads.keys().iter().any(|key| matches!(
            key,
            ReadKey::Lookup {
                question: LookupQuestion::WorkspaceFact {
                    family: WorkspaceFactFamily::SelectedLanguageFileInventory,
                    language: Language::TypeScript,
                    ..
                },
                ..
            }
        )));
        assert!(brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::js_ts_mutation_answer_for_test(base.analyzer()).is_some());
        let answer = js_ts_mutation_closure_for_test(base.analyzer(), "pkg", "value", true);
        assert!(answer.0 && answer.2.is_some(), "{answer:?}");
        std::fs::write(
            roots.last().unwrap().join("writer.ts"),
            "import * as p from 'pkg'; p.value = 1;",
        )
        .unwrap();
        base.analyzer().project().invalidate_cached_file_listing();
        let head = build();
        let zero = StableDigest::sha256(b"unused verifier inputs");
        let verdict = verify_read_set(
            &head,
            &ChangedFacts::between(&base, &head),
            &HeadInputs {
                models: zero,
                policy_semantic_hash: zero,
                policy_source: zero,
                configuration: zero,
                epoch: zero,
            },
            &reads.keys(),
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::default(),
        );
        assert!(verdict.changed().is_some(), "{verdict:?}");
    }
}

#[cfg(unix)]
#[test]
fn selected_inventory_multiroot_dangling_typescript_refuses() {
    use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
    use brokk_bifrost_analysis::analyzer::i_analyzer::selected_generation_inventory;
    use brokk_bifrost_core::analyzer::project::MultiRootProject;
    let temp = tempfile::tempdir().unwrap();
    let first = temp.path().join("first");
    let second = temp.path().join("second");
    std::fs::create_dir_all(&first).unwrap();
    std::fs::create_dir_all(&second).unwrap();
    std::fs::write(first.join("app.js"), "const marker = 0;").unwrap();
    std::os::unix::fs::symlink("missing", second.join("old.ts")).unwrap();
    let project = Arc::new(MultiRootProject::new([first, second]).unwrap());
    let workspace =
        WorkspaceAnalyzer::build_ephemeral_footgun(project as Arc<dyn Project>, Default::default())
            .unwrap();
    assert!(
        !workspace
            .analyzer()
            .languages()
            .contains(&Language::TypeScript)
    );
    assert!(
        selected_generation_inventory(
            workspace.analyzer(),
            &[Language::JavaScript, Language::TypeScript]
        )
        .is_none()
    );
}

/// A scoped source selection (`--sources`) records its boundary as one
/// workspace-root `NotSelected` omission. Generation-scoped scans read the
/// published generation over that declared domain, so the selection row must
/// not make the inventory unavailable; a real omission inside the selection
/// still refuses it, and the whole-workspace inventory stays incomplete.
#[test]
#[hardwon(
    "447c82dbf2b1+bf778415d3cf: a scoped --sources selection's root NotSelected row withheld pinned packaging manifests and refused selected_generation_inventory, breaking Python external proofs"
)]
fn selected_inventory_accepts_only_the_scoped_selection_boundary() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
    use brokk_bifrost_analysis::analyzer::i_analyzer::selected_generation_inventory;
    use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::python_workspace_module_member_mutation_free;
    use brokk_bifrost_core::CancellationToken;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    use brokk_bifrost_core::analyzer::project::{
        FileSetProject, FilesystemProject, SelectedPathAbsence, WorkspaceFileOmission,
        WorkspaceFileOmissionReason,
    };
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
    use brokk_bifrost_python::declarations::python_module_name;
    use std::path::{Path, PathBuf};

    let fixture = InlineTestProject::new()
        .file(
            "src/app.py",
            "from urllib.request import urlopen\n\ndef fetch(address):\n    return urlopen(input(address))\n",
        )
        .file("src/other.py", "marker = 0\n")
        .build();
    let root = fixture.root().to_path_buf();
    let selected = [PathBuf::from("src/app.py")];
    let app = ProjectFile::new(root.clone(), "src/app.py");
    let selection_boundary = WorkspaceFileOmission {
        directory_entries: None,
        link_target: None,
        path: PathBuf::new(),
        reason: WorkspaceFileOmissionReason::NotSelected,
        bounded: None,
    };
    let scoped_workspace = |omissions: Vec<WorkspaceFileOmission>| {
        let project = FileSetProject::from_listing(root.clone(), selected.clone(), omissions)
            .with_project_build(Arc::new(FilesystemProject::new(&root).unwrap()))
            .with_live_sources_subset()
            .with_listing_certified(true);
        WorkspaceAnalyzer::build_scoped_persisted(Arc::new(project), AnalyzerConfig::default())
            .unwrap()
    };

    let workspace = scoped_workspace(vec![selection_boundary.clone()]);
    let analyzer = workspace.analyzer();
    assert!(
        !analyzer.indexed_source_files().complete,
        "the whole-workspace inventory must still treat a recorded selection as incomplete"
    );
    let inventory = selected_generation_inventory(analyzer, &[Language::Python])
        .expect("the scoped selection certifies its selected Python sources");
    assert!(inventory.reusable);
    assert_eq!(inventory.files, BTreeSet::from([app.clone()]));
    assert!(
        selected_generation_inventory(analyzer, &[Language::TypeScript]).is_some(),
        "an undelegated language with no selected files is empty in the declared domain"
    );
    assert_eq!(
        python_workspace_module_member_mutation_free(
            analyzer,
            "urllib.request",
            "urlopen",
            200_000,
            &|| true,
        ),
        Some(true),
        "the selected Python source does not replace the imported module member"
    );
    let pinned = workspace
        .pin_current_view(&CancellationToken::new())
        .unwrap();
    let pinned_project = pinned.analyzer().analyzer().project();
    let (manifest, kind) = pinned_project.lookup_literal(Path::new("pyproject.toml"));
    assert!(manifest.is_none());
    assert_eq!(
        kind,
        WorkspacePathKind::Absent,
        "an excluded packaging manifest is absent within a scoped selection"
    );
    assert_eq!(
        pinned_project.probe_selected_path_absence(Path::new("pyproject.toml")),
        SelectedPathAbsence::Absent
    );
    assert_eq!(
        python_module_name(pinned_project, &app)
            .expect("the scoped selection has no unavailable packaging root"),
        "src.app"
    );

    let omitted_workspace = scoped_workspace(vec![
        selection_boundary,
        WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: PathBuf::from("pyproject.toml"),
            reason: WorkspaceFileOmissionReason::Unknown,
            bounded: None,
        },
    ]);
    assert!(
        selected_generation_inventory(omitted_workspace.analyzer(), &[Language::Python]).is_none(),
        "a real omission inside the selection must still refuse the inventory"
    );
    let pinned_omitted = omitted_workspace
        .pin_current_view(&CancellationToken::new())
        .unwrap();
    let pinned_omitted_project = pinned_omitted.analyzer().analyzer().project();
    assert!(
        python_module_name(pinned_omitted_project, &app).is_err(),
        "a real omission over a packaging manifest still withholds the module name"
    );
    assert_ne!(
        pinned_omitted_project.probe_selected_path_absence(Path::new("pyproject.toml")),
        SelectedPathAbsence::Absent,
        "a real omission over a packaging manifest is not proven absent"
    );
}

#[test]
fn runtime_footprint_dirty_scan_is_not_cached() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::runtime_values::{
        WorkspaceRuntimeWriteFootprint, runtime_footprint_repeated_for_test,
    };
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::FORCED_VARIANT_STORE_FAILURE_PATHS;
    struct Guard(std::path::PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            FORCED_VARIANT_STORE_FAILURE_PATHS
                .lock()
                .unwrap()
                .retain(|p| p != &self.0);
        }
    }
    let project = InlineTestProject::new()
        .file("App.cs", "class App {}\n")
        .build();
    let workspace = project.certified_workspace_analyzer(Default::default());
    let file = project.file("App.cs");
    let guard = Guard(file.abs_path());
    FORCED_VARIANT_STORE_FAILURE_PATHS
        .lock()
        .unwrap()
        .push(guard.0.clone());
    let results = runtime_footprint_repeated_for_test(&workspace, &file, |i| {
        if i == 2 {
            FORCED_VARIANT_STORE_FAILURE_PATHS
                .lock()
                .unwrap()
                .retain(|p| p != &guard.0);
        }
    });
    for (answer, reads) in &results[..2] {
        assert_eq!(*answer, WorkspaceRuntimeWriteFootprint::Closed);
        assert!(reads.channels().store_failed, "{:?}", reads.channels());
        assert!(
            reads.channels().reuse_refused || reads.unattributed_reads() > 0,
            "{:?}",
            reads.channels()
        );
    }
    let (answer, reads) = &results[2];
    assert_eq!(*answer, WorkspaceRuntimeWriteFootprint::Closed);
    assert!(!reads.channels().store_failed);
    assert_eq!(reads.keys().len(), 1);
    assert_eq!(reads.unattributed_reads(), 0);
}

#[test]
#[hardwon("#22587: a warm runtime result skipped the blocked footprint inventory")]
fn blocked_replay_rescans_the_footprint_of_a_cached_runtime_result() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::capture_query_reads;
    use brokk_bifrost_analysis::analyzer::semantic::{
        SemanticBudget, SemanticOutcome, SemanticRequest, ir::ProcedureKind,
    };
    use brokk_bifrost_core::analyzer::project_reads::without_project_reads;
    use brokk_bifrost_core::cancellation::CancellationToken;

    let project = InlineTestProject::new()
        .file("app.js", "function read() { return 1; }")
        .file("other.js", "const marker = 0;")
        .build();
    let workspace = project.certified_workspace_analyzer(Default::default());
    let cancel = CancellationToken::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("app.js"),
            &mut SemanticRequest::new(&mut SemanticBudget::default(), &cancel),
        )
        .unwrap()
        .available_value()
        .cloned()
        .unwrap();
    let function = artifact
        .procedures()
        .iter()
        .find(|p| p.kind() == ProcedureKind::Function)
        .unwrap();
    let procedure = artifact.procedure_handle(function.id()).unwrap();
    let oracle = workspace.semantic_oracle_provider();
    let query = || {
        capture_query_reads(workspace.analyzer(), || {
            let mut budget = SemanticBudget::default();
            let result = oracle
                .runtime_reads_for_procedure(
                    &procedure,
                    &mut SemanticRequest::new(&mut budget, &cancel),
                )
                .unwrap();
            let SemanticOutcome::Complete { work, .. } = result else {
                panic!("expected a closed runtime result: {result:?}");
            };
            work
        })
    };
    let (cold, cold_reads) = without_project_reads(query);
    assert!(cold_reads.unattributed_reads() > 0);
    let (fill, fill_reads) = query();
    assert_eq!(fill.procedures, 1);
    assert_eq!(fill_reads.unattributed_reads(), 0);
    let (hit, _) = query();
    assert_eq!(hit.procedures, 0);
    let (blocked, reads) = without_project_reads(query);
    assert_eq!(reads.unattributed_reads(), cold_reads.unattributed_reads());
    assert_eq!(blocked.procedures, cold.procedures);
    assert_eq!(blocked.source_bytes, cold.source_bytes);
    assert_eq!(query().0, hit);
}
