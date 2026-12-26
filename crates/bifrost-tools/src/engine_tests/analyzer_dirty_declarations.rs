use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::i_analyzer::{
    AnalyzerQueryScope, AnalyzerStreamingFileScope,
};
use brokk_bifrost_analysis::analyzer::read_ledger::ReadLedger;
use brokk_bifrost_analysis::analyzer::read_verification::WorkspaceFactIndex;
use brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore;
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::{
    BulkFileStateSource, LanguageAdapter, TreeSitterAnalyzer, store_context_from_store,
};
use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
use brokk_bifrost_core::analyzer::model::{CodeUnitType, Language, ProjectFile};
use brokk_bifrost_core::analyzer::project::{Project, TestProject};
use brokk_bifrost_go_analysis::analyzer::go::adapter::GoAdapter;
use brokk_bifrost_jvm_analysis::analyzer::java::adapter::JavaAdapter;
use std::collections::BTreeSet;
use std::sync::Arc;

fn java_project(files: &[(&str, &str)]) -> (tempfile::TempDir, Arc<dyn Project>) {
    let temp = tempfile::tempdir().expect("temporary workspace");
    let root = temp.path().canonicalize().expect("absolute workspace");
    for (path, source) in files {
        let file = ProjectFile::new(root.clone(), *path);
        file.write(source).expect("write Java source");
    }
    let project: Arc<dyn Project> = Arc::new(TestProject::new(root, Language::Java));
    (temp, project)
}

fn persisted_java_analyzer(
    project: Arc<dyn Project>,
    db: &std::path::Path,
) -> TreeSitterAnalyzer<JavaAdapter> {
    let store = ConcreteAnalyzerStore::open_persistent(db).expect("persistent analyzer store");
    let context = store_context_from_store(project.as_ref(), std::sync::Arc::new(store), false);
    TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
        project,
        JavaAdapter,
        AnalyzerConfig::default(),
        context,
        None,
    )
    .expect("persisted Java analyzer")
}

fn persisted_go_analyzer(
    project: Arc<dyn Project>,
    db: &std::path::Path,
) -> TreeSitterAnalyzer<GoAdapter> {
    let store = ConcreteAnalyzerStore::open_persistent(db).expect("persistent analyzer store");
    let context = store_context_from_store(project.as_ref(), std::sync::Arc::new(store), false);
    TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
        project,
        GoAdapter::default(),
        AnalyzerConfig::default(),
        context,
        None,
    )
    .expect("persisted Go analyzer")
}

fn fail_blob_writes<A: LanguageAdapter>(
    analyzer: &TreeSitterAnalyzer<A>,
    language: &'static str,
    install: bool,
) {
    let sql = if install {
        format!(
            "CREATE TEMP TRIGGER lane7_fail_blob_writes BEFORE INSERT ON blobs WHEN NEW.lang = '{language}' BEGIN SELECT RAISE(FAIL, 'forced dirty state'); END;"
        )
    } else {
        "DROP TRIGGER lane7_fail_blob_writes".to_string()
    };
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        analyzer.analyzer_store().as_ref(),
    )
    .conn
    .execute(move |connection| connection.execute_batch(&sql).expect("toggle test trigger"));
}

#[test]
fn bulk_file_state_admits_each_owned_live_file_once() {
    let (_temp, project) = java_project(&[
        ("Widget.java", "package demo; class Widget {}\n"),
        ("Other.go", "package demo\ntype Other struct{}\n"),
    ]);
    let analyzer = TreeSitterAnalyzer::new(Arc::clone(&project), JavaAdapter);
    let java = ProjectFile::new(project.root().to_path_buf(), "Widget.java");
    let go = ProjectFile::new(project.root().to_path_buf(), "Other.go");
    let states = analyzer.bulk_file_states(
        [java.clone(), java.clone(), go],
        BulkFileStateSource::Include,
    );
    assert_eq!(states.len(), 1);
    assert!(states.contains_key(&java));
}

#[test]
fn dirty_declaration_queries_match_the_updated_source_inventory() {
    let temp = tempfile::tempdir().expect("temporary workspace");
    let root = temp.path().canonicalize().expect("absolute workspace");
    let file = ProjectFile::new(root.clone(), "Widget.java");
    file.write("package oldpkg; class Widget {}\n")
        .expect("initial source");
    let repo = git2::Repository::init(&root).expect("initialize Git");
    let mut index = repo.index().expect("Git index");
    index.add_path(std::path::Path::new("Widget.java")).unwrap();
    index.write().unwrap();
    let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
    let signature = git2::Signature::now("Bifrost test", "bifrost-test@example.invalid").unwrap();
    repo.commit(Some("HEAD"), &signature, &signature, "initial", &tree, &[])
        .unwrap();
    let project: Arc<dyn Project> = Arc::new(TestProject::new(root.clone(), Language::Java));
    let db = root.join("analyzer.db");
    let analyzer = persisted_java_analyzer(Arc::clone(&project), &db);
    assert!(
        analyzer
            .get_all_declarations()
            .iter()
            .any(|unit| unit.fq_name() == "oldpkg.Widget")
    );
    drop(analyzer);
    let reopened = persisted_java_analyzer(Arc::clone(&project), &db);

    file.write(
        "package newpkg; class Widget {} interface Contract {} enum Flavor { ONE } record Value(int count) {}\n",
    )
        .expect("edit source");
    index.add_path(std::path::Path::new("Widget.java")).unwrap();
    index.write().unwrap();
    fail_blob_writes(&reopened, "java", true);
    let updated = reopened.update(&BTreeSet::from([file.clone()]));
    assert!(
        !updated.state.dirty_snapshot().is_empty(),
        "write failure must retain dirty file state"
    );
    fail_blob_writes(&updated, "java", false);
    assert!(updated.persisted_package_exists("newpkg"));
    assert!(!updated.persisted_package_exists("oldpkg"));
    let qualifier = updated
        .content_qualifier_of(&file)
        .expect("live content qualifier");
    assert_eq!(qualifier, "newpkg");
    let declarations = updated.get_all_declarations();
    assert!(
        declarations
            .iter()
            .any(|unit| unit.fq_name() == "newpkg.Widget")
    );
    assert!(
        !declarations
            .iter()
            .any(|unit| unit.fq_name() == "oldpkg.Widget")
    );
    let hierarchy = updated
        .hierarchy_declaration_facts_by_kind(CodeUnitType::Class)
        .expect("complete class facts");
    assert!(
        hierarchy
            .iter()
            .any(|fact| fact.declaration.fq_name() == "newpkg.Widget")
    );
    assert!(hierarchy.iter().all(|fact| fact.declaration.is_class()));
    let file_scope = updated
        .fetch_file_state(&file)
        .unwrap()
        .declarations
        .iter()
        .filter(|unit| unit.is_file_scope())
        .cloned()
        .collect::<Vec<_>>();
    assert!(
        !file_scope.is_empty(),
        "fixture must include a file-scope unit"
    );
    let file_scope_name = file_scope[0].identifier();
    let candidates = updated.lookup_declarations_by_identifier(file_scope_name);
    assert!(candidates.iter().all(|unit| !unit.is_file_scope()));
    for name in ["Contract", "Flavor", "Value"] {
        assert!(declarations.iter().any(|unit| unit.identifier() == name));
    }
}

#[test]
fn persisted_java_startup_oids_survive_reopen_edit_delete_and_revert() {
    let temp = tempfile::tempdir().expect("temporary workspace");
    let root = temp.path().canonicalize().expect("absolute workspace");
    let first = ProjectFile::new(root.clone(), "src/First.java");
    let second = ProjectFile::new(root.clone(), "src/Second.java");
    let deleted = ProjectFile::new(root.clone(), "src/Deleted.java");
    first.write("package before; class First {}\n").unwrap();
    second.write("package before; class Second {}\n").unwrap();
    deleted.write("package before; class Deleted {}\n").unwrap();
    let second_modified = std::fs::metadata(second.abs_path())
        .unwrap()
        .modified()
        .unwrap();
    let repo = git2::Repository::init(&root).expect("initialize Git");
    let mut index = repo.index().expect("Git index");
    index
        .add_path(std::path::Path::new("src/First.java"))
        .unwrap();
    index
        .add_path(std::path::Path::new("src/Second.java"))
        .unwrap();
    index
        .add_path(std::path::Path::new("src/Deleted.java"))
        .unwrap();
    index.write().unwrap();
    let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
    let signature = git2::Signature::now("Bifrost test", "bifrost-test@example.invalid").unwrap();
    repo.commit(Some("HEAD"), &signature, &signature, "initial", &tree, &[])
        .unwrap();
    let db = root.join("analyzer.db");
    let project: Arc<dyn Project> = Arc::new(TestProject::new(root.clone(), Language::Java));
    let initial = persisted_java_analyzer(Arc::clone(&project), &db);
    let initial_declarations = initial.get_all_declarations();
    assert!(
        initial_declarations
            .iter()
            .any(|unit| unit.identifier() == "First")
    );
    assert!(
        initial_declarations
            .iter()
            .any(|unit| unit.identifier() == "Second")
    );
    drop(initial);

    let reopened = persisted_java_analyzer(Arc::clone(&project), &db);
    {
        let _stream = AnalyzerStreamingFileScope::new(&reopened, &first);
        let streamed = reopened
            .fetch_file_state(&first)
            .expect("streamed stored state");
        assert!(
            streamed
                .declarations
                .iter()
                .any(|unit| unit.identifier() == "First")
        );
    }
    first
        .write("package edited; class FirstEdited {}\n")
        .unwrap();
    second.write("package before; class Thirds {}\n").unwrap();
    std::fs::File::options()
        .write(true)
        .open(second.abs_path())
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(second_modified))
        .unwrap();
    assert_eq!(
        std::fs::metadata(second.abs_path())
            .unwrap()
            .modified()
            .unwrap(),
        second_modified,
        "same-size edit preserves the startup stat"
    );
    std::fs::remove_file(deleted.abs_path()).unwrap();
    index
        .add_path(std::path::Path::new("src/First.java"))
        .unwrap();
    index
        .add_path(std::path::Path::new("src/Second.java"))
        .unwrap();
    index
        .remove_path(std::path::Path::new("src/Deleted.java"))
        .unwrap();
    index.write().unwrap();
    let changed = BTreeSet::from([first.clone(), second.clone(), deleted.clone()]);
    fail_blob_writes(&reopened, "java", true);
    assert!(
        reopened
            .store_context
            .liveness
            .as_ref()
            .and_then(|liveness| liveness.taken_startup_identity())
            .is_some(),
        "persistent startup identity must be seeded before invalidation"
    );
    IAnalyzer::invalidate_cached_file_identities(&reopened);
    assert!(
        reopened
            .store_context
            .liveness
            .as_ref()
            .and_then(|liveness| liveness.taken_startup_identity())
            .is_none(),
        "startup identity invalidation must clear the retained identity"
    );
    let incremental = reopened.update(&changed);
    assert!(
        !incremental.state.dirty_snapshot().is_empty(),
        "failed persistence must retain dirty state"
    );
    fail_blob_writes(&incremental, "java", false);
    let fresh = TreeSitterAnalyzer::new(
        Arc::new(TestProject::new(root.clone(), Language::Java)),
        JavaAdapter,
    );
    let mut actual = incremental
        .get_all_declarations()
        .into_iter()
        .map(|unit| unit.fq_name())
        .collect::<Vec<_>>();
    let mut expected = fresh
        .get_all_declarations()
        .into_iter()
        .map(|unit| unit.fq_name())
        .collect::<Vec<_>>();
    actual.sort();
    expected.sort();
    assert_eq!(actual, expected);
    assert!(actual.iter().any(|name| name.ends_with("FirstEdited")));
    assert!(actual.iter().any(|name| name.ends_with("Thirds")));
    assert!(!actual.iter().any(|name| name.ends_with("Deleted")));
    drop(incremental);

    first.write("package before; class First {}\n").unwrap();
    second.write("package before; class Second {}\n").unwrap();
    std::fs::File::options()
        .write(true)
        .open(second.abs_path())
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(second_modified))
        .unwrap();
    deleted
        .write("package restored; class DeletedRestored {}\n")
        .unwrap();
    index
        .add_path(std::path::Path::new("src/First.java"))
        .unwrap();
    index
        .add_path(std::path::Path::new("src/Second.java"))
        .unwrap();
    index
        .add_path(std::path::Path::new("src/Deleted.java"))
        .unwrap();
    index.write().unwrap();
    let reopened = persisted_java_analyzer(Arc::clone(&project), &db);
    let changed = BTreeSet::from([first.clone(), second.clone(), deleted.clone()]);
    let liveness = reopened.store_context.liveness.as_ref().unwrap();
    let _startup = liveness
        .oids_for_files(&[first.clone(), second.clone(), deleted.clone()])
        .unwrap();
    IAnalyzer::invalidate_cached_file_identities_for(&reopened, &changed);
    let resolved = liveness
        .oids_for_files(&[first.clone(), second.clone(), deleted.clone()])
        .unwrap();
    for (file, source) in [
        (&first, "package before; class First {}\n"),
        (&second, "package before; class Second {}\n"),
        (&deleted, "package restored; class DeletedRestored {}\n"),
    ] {
        let expected_oid =
            git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
        assert_eq!(resolved.get(file), Some(&expected_oid));
    }
    let incremental = reopened.update(&changed);
    let fresh = TreeSitterAnalyzer::new(
        Arc::new(TestProject::new(root, Language::Java)),
        JavaAdapter,
    );
    let mut actual = incremental
        .get_all_declarations()
        .into_iter()
        .map(|unit| unit.fq_name())
        .collect::<Vec<_>>();
    let mut expected = fresh
        .get_all_declarations()
        .into_iter()
        .map(|unit| unit.fq_name())
        .collect::<Vec<_>>();
    actual.sort();
    expected.sort();
    assert_eq!(actual, expected);
    assert!(actual.iter().any(|name| name.ends_with("First")));
    assert!(actual.iter().any(|name| name.ends_with("Second")));
    assert!(actual.iter().any(|name| name.ends_with("DeletedRestored")));
}

#[test]
fn stored_blob_keys_use_the_generation_for_each_language() {
    let temp = tempfile::tempdir().expect("temporary workspace");
    let root = temp.path().canonicalize().expect("absolute workspace");
    let java_file = ProjectFile::new(root.clone(), "src/Widget.java");
    let go_file = ProjectFile::new(root.clone(), "src/widget.go");
    let java_source = "package sample; class Widget {}\n";
    let go_source = "package sample\ntype Widget struct{}\n";
    java_file.write(java_source).unwrap();
    go_file.write(go_source).unwrap();
    let db = root.join("analyzer.db");

    let java_project: Arc<dyn Project> = Arc::new(TestProject::new(root.clone(), Language::Java));
    let java = persisted_java_analyzer(Arc::clone(&java_project), &db);
    assert!(
        java.get_all_declarations()
            .iter()
            .any(|unit| unit.identifier() == "Widget")
    );
    let go_project: Arc<dyn Project> = Arc::new(TestProject::new(root, Language::Go));
    let store = ConcreteAnalyzerStore::open_persistent(&db).expect("shared store");
    store
        .ensure_language_epoch_value("go", "distinct-generation-for-routing-test")
        .expect("set Go generation independently");
    let context = store_context_from_store(go_project.as_ref(), std::sync::Arc::new(store), false);
    let go = TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
        Arc::clone(&go_project),
        GoAdapter::default(),
        AnalyzerConfig::default(),
        context,
        None,
    )
    .expect("persisted Go analyzer");
    assert!(
        go.get_all_declarations()
            .iter()
            .any(|unit| unit.identifier() == "Widget")
    );

    for (analyzer, file, source, language) in [
        (
            &java as &dyn WorkspaceFactIndex,
            &java_file,
            java_source,
            "java",
        ),
        (&go as &dyn WorkspaceFactIndex, &go_file, go_source, "go"),
    ] {
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
        assert_eq!(
            analyzer.fact_index_language(),
            if language == "java" {
                Language::Java
            } else {
                Language::Go
            }
        );
        let live = analyzer
            .blob_index_keys(file, oid)
            .expect("live index keys");
        let stored = analyzer
            .stored_blob_index_keys(file, oid, source)
            .expect("stored index keys");
        let stable_families = |keys: Vec<_>| {
            keys.into_iter()
                .filter(|(family, _, _)| {
                    *family != brokk_bifrost_analysis::analyzer::read_ledger::IndexFamily::Supertype
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(stable_families(live), stable_families(stored));
    }
}

#[test]
fn dirty_type_alias_classification_tracks_each_live_revision() {
    let temp = tempfile::tempdir().expect("temporary workspace");
    let root = temp.path().canonicalize().expect("absolute workspace");
    let file = ProjectFile::new(root.clone(), "alias.go");
    file.write("package sample\ntype Item = string\n")
        .expect("initial Go source");
    let repo = git2::Repository::init(&root).expect("initialize Git");
    let mut index = repo.index().expect("Git index");
    index.add_path(std::path::Path::new("alias.go")).unwrap();
    index.write().unwrap();
    let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
    let signature = git2::Signature::now("Bifrost test", "bifrost-test@example.invalid").unwrap();
    repo.commit(Some("HEAD"), &signature, &signature, "initial", &tree, &[])
        .unwrap();
    let db = root.join("analyzer.db");
    let project: Arc<dyn Project> = Arc::new(TestProject::new(root, Language::Go));
    let analyzer = persisted_go_analyzer(Arc::clone(&project), &db);
    let alias = analyzer
        .get_all_declarations()
        .into_iter()
        .find(|unit| unit.identifier() == "Item")
        .expect("type alias declaration");
    assert!(analyzer.is_type_alias(&alias));
    drop(analyzer);
    let reopened = persisted_go_analyzer(Arc::clone(&project), &db);

    file.write("package sample\ntype Item string\n")
        .expect("replace alias with defined type");
    index.add_path(std::path::Path::new("alias.go")).unwrap();
    index.write().unwrap();
    fail_blob_writes(&reopened, "go", true);
    let updated = reopened.update(&BTreeSet::from([file.clone()]));
    assert!(
        !updated.state.dirty_snapshot().is_empty(),
        "write failure must retain dirty file state"
    );
    fail_blob_writes(&updated, "go", false);
    let defined = updated
        .get_all_declarations()
        .into_iter()
        .find(|unit| unit.identifier() == "Item")
        .expect("defined type declaration");
    assert!(!updated.is_type_alias(&defined));
}

#[test]
fn analyzed_blob_identity_tracks_live_file_content() {
    let (_temp, project) = java_project(&[("Widget.java", "class Widget {}\n")]);
    let analyzer = TreeSitterAnalyzer::new(Arc::clone(&project), JavaAdapter);
    let file = ProjectFile::new(project.root().to_path_buf(), "Widget.java");
    let first = analyzer
        .analyzed_blobs()
        .expect("the listing reads")
        .into_iter()
        .find(|(path, _)| path == &file)
        .expect("analyzed file identity")
        .1;
    file.write("class Widget { void changed() {} }\n")
        .expect("edit source");
    let updated = analyzer.update(&BTreeSet::from([file.clone()]));
    let actual = updated
        .analyzed_blobs()
        .expect("the listing reads")
        .into_iter()
        .find(|(path, _)| path == &file)
        .expect("updated analyzed file identity")
        .1;
    let expected = git2::Oid::hash_object(
        git2::ObjectType::Blob,
        b"class Widget { void changed() {} }\n",
    )
    .expect("blob identity");
    assert_ne!(actual, first);
    assert_eq!(actual, expected);
}

#[test]
fn relational_identifier_request_records_identifier_index_read() {
    use brokk_bifrost_analysis::analyzer::read_ledger::{IndexFamily, ReadKey};
    use brokk_bifrost_core::analyzer::{
        DefinitionLanguageScope, RelationalDefinitionLookup, RelationalDefinitionQuery,
        RelationalDefinitionRequest, RelationalName,
    };

    let (_temp, project) = java_project(&[("Widget.java", "package demo; class Widget {}\n")]);
    let root = project.root().to_path_buf();
    let repo = git2::Repository::init(&root).expect("initialize Git");
    let mut index = repo.index().expect("Git index");
    index.add_path(std::path::Path::new("Widget.java")).unwrap();
    index.write().unwrap();
    let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
    let signature = git2::Signature::now("Bifrost test", "bifrost-test@example.invalid").unwrap();
    repo.commit(Some("HEAD"), &signature, &signature, "initial", &tree, &[])
        .unwrap();
    let analyzer = persisted_java_analyzer(Arc::clone(&project), &root.join("analyzer.db"));
    let widget = analyzer
        .get_all_declarations()
        .into_iter()
        .find(|unit| unit.identifier() == "Widget")
        .unwrap();
    let request = RelationalDefinitionRequest {
        ordinal: 0,
        language_scope: DefinitionLanguageScope::Language(Language::Java),
        name: RelationalName::stable(widget.fq().clone()),
        query: RelationalDefinitionQuery::Identifier { file: None },
    };
    let ledger = Arc::new(ReadLedger::new());
    let _scope = AnalyzerQueryScope::with_read_ledger(&analyzer, Arc::clone(&ledger));
    let outcome = RelationalDefinitionLookup::batch(
        &analyzer,
        &[request],
        &brokk_bifrost_analysis::CancellationToken::new(),
    );
    assert!(matches!(
        outcome,
        brokk_bifrost_core::analyzer::RelationalBatchOutcome::Complete(_)
    ));
    assert!(ledger.keys().iter().any(|key| matches!(
        key,
        ReadKey::Index {
            family: IndexFamily::DefinitionIdentifier,
            ..
        }
    )));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22328: a dirty declaration survives concurrent republication on either side of the SQL read"
)]
fn dirty_view_survives_republication_and_deduplicates() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::SearchSymbolPatternBatch;
    use brokk_bifrost_core::cancellation::CancellationToken;
    use std::sync::atomic::{AtomicBool, Ordering};

    for after_store in [false, true] {
        for family in 0..9 {
            let (_temp, project) = java_project(&[("Widget.java", "package demo; class Old {}\n")]);
            let file = ProjectFile::new(project.root().to_path_buf(), "Widget.java");
            let analyzer =
                persisted_java_analyzer(Arc::clone(&project), &project.root().join("db.sqlite"));
            fail_blob_writes(&analyzer, "java", true);
            file.write("package demo; class Widget { Widget field; void call() {} }\n")
                .unwrap();
            let analyzer = analyzer.update(&BTreeSet::from([file.clone()]));
            fail_blob_writes(&analyzer, "java", false);
            let dirty = analyzer.state.dirty_snapshot();
            let key = dirty
                .keys()
                .find(|key| key.rel_path == file.rel_path())
                .unwrap()
                .clone();
            analyzer.state.force_dirty_retry_for_test(&key);
            let other = analyzer.clone();
            let fired = Arc::new(AtomicBool::new(false));
            let observed = Arc::clone(&fired);
            let count = analyzer.with_dirty_query_hook_for_test(
                move |after| {
                    if after == after_store && !observed.swap(true, Ordering::SeqCst) {
                        other
                            .retry_dirty_file_state(&key, "java")
                            .expect("retained state");
                        assert!(
                            !other.state.dirty_snapshot().contains_key(&key),
                            "republication completed"
                        );
                    }
                },
                || match family {
                    0 => analyzer
                        .lookup_candidates_by_short_name("Widget")
                        .into_iter()
                        .filter(|u| u.fq_name() == "demo.Widget")
                        .count(),
                    1 => analyzer
                        .lookup_declarations_by_identifier("Widget")
                        .into_iter()
                        .filter(|u| u.fq_name() == "demo.Widget")
                        .count(),
                    2 => analyzer
                        .lookup_declarations_by_identifiers(
                            &["Widget".to_owned()].into_iter().collect(),
                            None,
                        )
                        .get("Widget")
                        .unwrap()
                        .iter()
                        .filter(|u| u.fq_name() == "demo.Widget")
                        .count(),
                    3 => analyzer
                        .hierarchy_declaration_facts_by_kind(CodeUnitType::Class)
                        .unwrap()
                        .into_iter()
                        .filter(|f| f.declaration.fq_name() == "demo.Widget")
                        .count(),
                    4 => analyzer
                        .get_definitions("demo.Widget")
                        .into_iter()
                        .filter(|u| u.fq_name() == "demo.Widget")
                        .count(),
                    5 => analyzer
                        .reverse_identifier_candidates(
                            &["Widget".to_owned()].into_iter().collect(),
                            &CancellationToken::new(),
                        )
                        .into_iter()
                        .filter(|p| p == &file)
                        .count(),
                    6 => analyzer
                        .lookup_declarations_by_identifier_limited("Widget", 100, || true)
                        .rows
                        .into_iter()
                        .filter(|u| u.fq_name() == "demo.Widget")
                        .count(),
                    7 => analyzer
                        .search_symbol_candidates(
                            &SearchSymbolPatternBatch::compile(
                                vec!["Widget".to_owned()],
                                false,
                                None,
                            ),
                            None,
                        )
                        .rows
                        .into_iter()
                        .filter(|u| u.code_unit.fq_name() == "demo.Widget")
                        .count(),
                    _ => analyzer
                        .class_declarations_in_package("demo")
                        .into_iter()
                        .filter(|u| u.fq_name() == "demo.Widget")
                        .count(),
                },
            );
            assert!(
                fired.load(Ordering::SeqCst),
                "hook missed family {family}, after={after_store}"
            );
            assert_eq!(count, 1, "family {family}, after={after_store}");
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22328: multi-file queries do not repair due dirty entries, including unrelated files"
)]
fn dirty_queries_do_not_retry_due_entries() {
    use brokk_bifrost_core::cancellation::CancellationToken;
    let (_temp, project) = java_project(&[
        ("One.java", "class OldOne {}\n"),
        ("Two.java", "class OldTwo {}\n"),
    ]);
    let files: BTreeSet<_> = ["One.java", "Two.java"]
        .into_iter()
        .map(|p| ProjectFile::new(project.root().to_path_buf(), p))
        .collect();
    let analyzer = persisted_java_analyzer(Arc::clone(&project), &project.root().join("db.sqlite"));
    fail_blob_writes(&analyzer, "java", true);
    for file in &files {
        file.write(if file.rel_path().ends_with("One.java") {
            "class One {}\n"
        } else {
            "class Two {}\n"
        })
        .unwrap();
    }
    let analyzer = analyzer.update(&files);
    fail_blob_writes(&analyzer, "java", false);
    let before = analyzer.state.dirty_snapshot();
    assert_eq!(before.len(), 2);
    for key in before.keys() {
        analyzer.state.force_dirty_retry_for_test(key);
    }
    assert_eq!(analyzer.lookup_declarations_by_identifier("One").len(), 1);
    assert_eq!(analyzer.get_definitions("One").len(), 1);
    assert!(
        analyzer
            .class_declarations_in_package("")
            .iter()
            .any(|unit| unit.identifier() == "One")
    );
    let patterns = brokk_bifrost_analysis::analyzer::i_analyzer::SearchSymbolPatternBatch::compile(
        vec!["One".to_owned()],
        false,
        None,
    );
    assert!(
        !analyzer
            .search_symbol_candidates(&patterns, None)
            .rows
            .is_empty()
    );
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    assert!(
        analyzer
            .lookup_declarations_by_identifiers(
                &["One".to_owned()].into_iter().collect(),
                Some(&cancellation),
            )
            .is_empty()
    );
    let after = analyzer.state.dirty_snapshot();
    assert_eq!(before.len(), after.len());
    for (key, value) in before {
        assert_eq!(value.attempts, after[&key].attempts);
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22328: concurrent pinned readers retain a captured dirty declaration while its peer republishes"
)]
fn dirty_view_survives_republication_between_pinned_readers() {
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    use brokk_bifrost_core::cancellation::CancellationToken;
    use brokk_bifrost_jvm_analysis::analyzer::java::JavaAnalyzer;
    use std::sync::{Mutex, mpsc};
    use std::time::Duration;

    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Java)
        .file("Widget.java", "package demo; class Old {}\n")
        .build();
    let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
    let java = resolve_analyzer::<JavaAnalyzer>(workspace.analyzer()).unwrap();
    fail_blob_writes(java.inner(), "java", true);
    let file = fixture.file("Widget.java");
    file.write("package demo; class Widget {}\n").unwrap();
    let workspace = workspace.update(&BTreeSet::from([file.clone()]));
    let java = resolve_analyzer::<JavaAnalyzer>(workspace.analyzer()).unwrap();
    assert!(!java.inner().state.dirty_snapshot().is_empty());
    let token = CancellationToken::new();
    let first = workspace.pin_current_view(&token).unwrap();
    let second = workspace.pin_current_view(&token).unwrap();
    let first = resolve_analyzer::<JavaAnalyzer>(first.analyzer().analyzer())
        .unwrap()
        .inner();
    let second = resolve_analyzer::<JavaAnalyzer>(second.analyzer().analyzer())
        .unwrap()
        .inner();
    fail_blob_writes(second, "java", false);
    let dirty = second.state.dirty_snapshot();
    let key = dirty
        .keys()
        .find(|key| key.rel_path == file.rel_path())
        .unwrap()
        .clone();
    second.state.force_dirty_retry_for_test(&key);
    let (ready_tx, ready_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    let resume_rx = Mutex::new(resume_rx);
    first.with_dirty_query_hook_for_test(
        move |after| {
            if after {
                ready_tx.send(()).unwrap();
                resume_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(30))
                    .unwrap();
            }
        },
        || {
            std::thread::scope(|scope| {
                let reader = scope.spawn(|| first.lookup_declarations_by_identifier("Widget"));
                ready_rx
                    .recv_timeout(Duration::from_secs(30))
                    .expect("reader completed its SQL read");
                second
                    .retry_dirty_file_state(&key, "java")
                    .expect("peer retained state");
                assert!(!second.state.dirty_snapshot().contains_key(&key));
                resume_tx.send(()).unwrap();
                let result = reader.join().unwrap();
                assert_eq!(
                    result
                        .iter()
                        .filter(|unit| unit.fq_name() == "demo.Widget")
                        .count(),
                    1
                );
            })
        },
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22328: bounded lookups reject oversized dirty views before cloning or reading SQL"
)]
fn limited_dirty_view_is_bounded_before_persisted_read() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut sources = Vec::new();
    for i in 0..4 {
        sources.push((format!("Dirty{i}.java"), format!("class Old{i} {{}}\n")));
        sources.push((format!("Clean{i}.java"), "class Wanted {}\n".to_owned()));
    }
    let borrowed: Vec<_> = sources
        .iter()
        .map(|(path, source)| (path.as_str(), source.as_str()))
        .collect();
    let (_temp, project) = java_project(&borrowed);
    let analyzer = persisted_java_analyzer(Arc::clone(&project), &project.root().join("db.sqlite"));
    fail_blob_writes(&analyzer, "java", true);
    let files: BTreeSet<_> = (0..4)
        .map(|i| {
            let file = ProjectFile::new(project.root().to_path_buf(), format!("Dirty{i}.java"));
            file.write(format!("class New{i} {{}}\n")).unwrap();
            file
        })
        .collect();
    let analyzer = analyzer.update(&files);
    fail_blob_writes(&analyzer, "java", false);
    assert_eq!(analyzer.state.dirty_snapshot().len(), 4);
    let hook_calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&hook_calls);
    analyzer.with_dirty_query_hook_for_test(
        move |_| {
            observed.fetch_add(1, Ordering::SeqCst);
        },
        || {
            for (limit, allowed) in [(0, true), (10, false)] {
                let (result, reads) =
                    brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(
                        &analyzer,
                        || {
                            analyzer.lookup_non_module_declarations_by_identifier_limited(
                                "Wanted",
                                limit,
                                || allowed,
                            )
                        },
                    );
                assert!(reads.keys().is_empty());
                assert!(!result.complete);
                assert_eq!(result.inspected, 0);
                assert_eq!(hook_calls.load(Ordering::SeqCst), 0);
            }
            let checks = std::cell::Cell::new(0);
            let bounded =
                analyzer.lookup_non_module_declarations_by_identifier_limited("Absent", 2, || {
                    assert_eq!(analyzer.state.dirty_snapshot().len(), 4);
                    checks.set(checks.get() + 1);
                    true
                });
            assert!(!bounded.complete);
            assert_eq!(bounded.inspected, 2);
            assert!(checks.get() > 0);
            let dirty_key = analyzer
                .state
                .dirty_snapshot()
                .into_keys()
                .find(|key| key.rel_path.ends_with("Dirty3.java"))
                .unwrap();
            analyzer.state.force_dirty_retry_for_test(&dirty_key);
            analyzer
                .retry_dirty_file_state(&dirty_key, "java")
                .expect("publish dirty state");
            assert_eq!(analyzer.state.dirty_snapshot().len(), 3);
            let exhausted =
                analyzer.lookup_non_module_declarations_by_identifier_limited("Wanted", 4, || true);
            assert!(!exhausted.complete);
            assert_eq!(exhausted.inspected, 4);
            assert!(hook_calls.load(Ordering::SeqCst) > 0);
        },
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22328: an exact FQN memo hit skips the uncached dirty-view capture"
)]
fn dirty_fqn_memo_hit_skips_uncached_capture() {
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::DirtyFileStateStatus;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "pub struct Target;\n")
        .file("foreign.go", "package foreign\n")
        .build();
    let rust = brokk_bifrost_rust_analysis::analyzer::rust::RustAnalyzer::new(
        fixture.project_dyn() as Arc<dyn Project>,
    );
    crate::engine_tests::ensure_test_analyzer_resolution(&rust);
    let analyzer = rust.inner;
    let source = fixture.file("src/lib.rs");
    let state = analyzer
        .fetch_file_state(&source)
        .expect("Rust source state");
    let oid = analyzer
        .resolve_live_oid_for_file(&source)
        .expect("Rust source OID");
    let key = TreeSitterAnalyzer::<brokk_bifrost_rust_analysis::analyzer::rust::adapter::RustAdapter>::transient_cache_key(oid, &fixture.file("foreign.go"));
    let dirty = TreeSitterAnalyzer::<
        brokk_bifrost_rust_analysis::analyzer::rust::adapter::RustAdapter,
    >::dirty_file_state(
        state,
        Arc::clone(&analyzer.store_context.generations),
        Vec::new(),
        1,
        "test state".to_owned(),
        DirtyFileStateStatus::Retryable,
    );
    analyzer.state.insert_dirty_file_state_for_test(key, dirty);
    let _scope = AnalyzerQueryScope::new(&analyzer);
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    analyzer.with_dirty_query_hook_for_test(
        move |_| {
            observed.fetch_add(1, Ordering::Relaxed);
        },
        || {
            let zero = analyzer.lookup_declarations_by_fqn_limited("Target", 0, || true);
            assert!(!zero.complete);
            assert_eq!(zero.inspected, 0);
            let stopped = analyzer.lookup_declarations_by_fqn_limited("Target", 100, || false);
            assert!(!stopped.complete);
            assert_eq!(stopped.inspected, 0);
            assert_eq!(calls.load(Ordering::Relaxed), 0);
            let first = analyzer.lookup_declarations_by_fqn_limited("Target", 100, || true);
            assert!(first.complete, "{first:?}");
            let miss_calls = calls.load(Ordering::Relaxed);
            assert!(miss_calls > 0);
            let executions = || {
                analyzer
                    .query_read_cache_lock()
                    .exact_fqn_declaration_query_executions
                    .load(Ordering::Relaxed)
            };
            assert_eq!(executions(), 1);
            let second = analyzer.lookup_declarations_by_fqn_limited("Target", 100, || true);
            let hit_calls = calls.load(Ordering::Relaxed) - miss_calls;
            assert_eq!(executions(), 1);
            assert_eq!(first.rows, second.rows);
            assert_eq!(first.inspected, second.inspected);
            assert!(hit_calls < miss_calls, "hit={hit_calls}, miss={miss_calls}");
        },
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22328: ambient cancellation after SQL must not discard the dirty half of a stopless merge"
)]
fn cancelled_scope_does_not_drop_stopless_dirty_declarations() {
    use brokk_bifrost_core::cancellation::CancellationToken;
    use std::sync::atomic::{AtomicBool, Ordering};

    for family in 0..3 {
        let (_temp, project) = java_project(&[("Widget.java", "package demo; class Old {}\n")]);
        let file = ProjectFile::new(project.root().to_path_buf(), "Widget.java");
        let analyzer =
            persisted_java_analyzer(Arc::clone(&project), &project.root().join("db.sqlite"));
        fail_blob_writes(&analyzer, "java", true);
        file.write("package demo; class Widget {}\n").unwrap();
        let analyzer = analyzer.update(&BTreeSet::from([file]));
        fail_blob_writes(&analyzer, "java", false);
        assert!(!analyzer.state.dirty_snapshot().is_empty());
        let token = CancellationToken::new();
        let scope = AnalyzerQueryScope::with_cancellation(&analyzer, &token);
        let hook_token = token.clone();
        let fired = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&fired);
        let count = analyzer.with_dirty_query_hook_for_test(
            move |after_store| {
                if after_store {
                    observed.store(true, Ordering::SeqCst);
                    hook_token.cancel();
                }
            },
            || match family {
                0 => analyzer
                    .hierarchy_declaration_facts_by_kind(CodeUnitType::Class)
                    .unwrap()
                    .into_iter()
                    .filter(|fact| fact.declaration.fq_name() == "demo.Widget")
                    .count(),
                1 => analyzer
                    .forward_definition_fqn("demo.Widget")
                    .into_iter()
                    .filter(|unit| unit.fq_name() == "demo.Widget")
                    .count(),
                _ => analyzer
                    .lookup_declarations_by_identifier("Widget")
                    .into_iter()
                    .filter(|unit| unit.fq_name() == "demo.Widget")
                    .count(),
            },
        );
        assert!(
            fired.load(Ordering::SeqCst),
            "missing post-SQL hook for family {family}"
        );
        assert_eq!(count, 1, "dirty declaration lost for family {family}");
        drop(scope);
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22328: ambient cancellation must not drop Rust placed declarations in stopless lookups"
)]
fn cancelled_scope_keeps_rust_placed_dirty_and_persisted_declarations() {
    use brokk_bifrost_core::cancellation::CancellationToken;
    use brokk_bifrost_store::analyzer::store::liveness::LivePathEntry;
    use std::sync::atomic::{AtomicBool, Ordering};

    for (name, short_name) in [
        ("DirtyTarget", false),
        ("PersistedTarget", false),
        ("DirtyTarget", true),
        ("PersistedTarget", true),
    ] {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='dirty_scope'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub struct PersistedTarget;\nmod nested;\n")
            .file("src/nested.rs", "pub struct OldTarget;\n")
            .build();
        let project = fixture.certified_project_dyn();
        let store = Arc::new(
            ConcreteAnalyzerStore::open_persistent(&project.root().join("analyzer.db"))
                .expect("persistent analyzer store"),
        );
        let context = store_context_from_store(project.as_ref(), store, false);
        let mut rust = brokk_bifrost_rust_analysis::analyzer::rust::RustAnalyzer::new_with_config_store_context(
            project, AnalyzerConfig::default(), context, None,
        ).expect("persisted Rust analyzer");
        crate::engine_tests::ensure_test_analyzer_resolution(&rust);
        let file = fixture.file("src/nested.rs");
        let source = "pub struct DirtyTarget;\n";
        file.write(source).unwrap();
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
        let analyzer = &mut rust.inner;
        fail_blob_writes(analyzer, "rust", true);
        analyzer
            .store_context
            .live_paths
            .refresh([LivePathEntry::filesystem_hashed(file.clone(), oid)]);
        analyzer.indexed_live_snapshot = analyzer.store_context.live_paths.snapshot();
        analyzer
            .fetch_file_state(&file)
            .expect("parse dirty source despite failed publication");
        fail_blob_writes(analyzer, "rust", false);
        assert!(
            !analyzer.state.dirty_snapshot().is_empty(),
            "failed blob publication must remain dirty"
        );
        let before = if short_name {
            analyzer.lookup_candidates_by_short_name(name)
        } else {
            analyzer.lookup_declarations_by_identifier(name)
        };
        assert!(
            before.iter().any(|unit| unit.identifier() == name),
            "pre-cancellation placement absent for {name}, short={short_name}: {before:?}"
        );
        assert!(
            !analyzer.state.dirty_snapshot().is_empty(),
            "lookup must preserve dirty state"
        );
        let token = CancellationToken::new();
        let scope = AnalyzerQueryScope::with_cancellation(analyzer, &token);
        let hook_token = token.clone();
        let fired = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&fired);
        let matches = analyzer.with_dirty_query_hook_for_test(
            move |after_store| {
                if after_store {
                    observed.store(true, Ordering::SeqCst);
                    hook_token.cancel();
                }
            },
            || {
                if short_name {
                    analyzer.lookup_candidates_by_short_name(name)
                } else {
                    analyzer.lookup_declarations_by_identifier(name)
                }
            },
        );
        assert!(
            fired.load(Ordering::SeqCst),
            "hook did not fire for {name}, short={short_name}"
        );
        assert!(
            matches.iter().any(|unit| unit.identifier() == name
                && if name == "DirtyTarget" {
                    unit.fq_name().contains("nested")
                } else {
                    !unit.fq_name().contains("nested")
                }),
            "placement missing for {name}: {matches:?}"
        );
        drop(scope);
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22328: matched dirty and overlay metadata records its file input"
)]
fn authoritative_definition_metadata_records_only_matched_file() {
    use brokk_bifrost_analysis::analyzer::read_ledger::ReadKey;
    use brokk_bifrost_store::analyzer::store::liveness::LivePathEntry;

    for overlay in [false, true] {
        let (_temp, project) = java_project(&[
            ("Matched.java", "package demo; class OldMatched {}\n"),
            ("Unrelated.java", "package other; class OldUnrelated {}\n"),
        ]);
        let root = project.root().to_path_buf();
        let matched = ProjectFile::new(&root, "Matched.java");
        let unrelated = ProjectFile::new(&root, "Unrelated.java");
        let matched_source = "package demo; class Matched {}\n";
        let unrelated_source = "package other; class Unrelated {}\n";
        let oid =
            git2::Oid::hash_object(git2::ObjectType::Blob, matched_source.as_bytes()).unwrap();
        if overlay {
            let mut analyzer =
                persisted_java_analyzer(Arc::clone(&project), &root.join("ledger.db"));
            for (file, source) in [(&matched, matched_source), (&unrelated, unrelated_source)] {
                file.write(source).unwrap();
                let oid =
                    git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
                analyzer
                    .store_context
                    .live_paths
                    .refresh([LivePathEntry::overlay(file.clone(), oid)]);
                analyzer.indexed_live_snapshot = analyzer.store_context.live_paths.snapshot();
                analyzer.declarations(file);
                analyzer
                    .store_context
                    .live_paths
                    .refresh([LivePathEntry::overlay(file.clone(), oid)]);
                analyzer.indexed_live_snapshot = analyzer.store_context.live_paths.snapshot();
            }
            assert_definition_ledger(&analyzer, &matched, &unrelated, oid);
        } else {
            let analyzer = persisted_java_analyzer(Arc::clone(&project), &root.join("ledger.db"));
            fail_blob_writes(&analyzer, "java", true);
            for (file, source) in [(&matched, matched_source), (&unrelated, unrelated_source)] {
                file.write(source).unwrap();
            }
            let analyzer = analyzer.update(&BTreeSet::from([matched.clone(), unrelated.clone()]));
            fail_blob_writes(&analyzer, "java", false);
            assert_definition_ledger(&analyzer, &matched, &unrelated, oid);
        }
    }

    fn assert_definition_ledger(
        analyzer: &TreeSitterAnalyzer<JavaAdapter>,
        matched: &ProjectFile,
        unrelated: &ProjectFile,
        oid: git2::Oid,
    ) {
        use brokk_bifrost_analysis::analyzer::i_analyzer::SearchSymbolPatternBatch;
        use brokk_bifrost_analysis::analyzer::read_ledger::LookupKind;
        use brokk_bifrost_core::analyzer::model::CodeUnit;

        for search in [false, true] {
            let ledger = Arc::new(ReadLedger::new());
            let scope = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
            let found = if search {
                let patterns =
                    SearchSymbolPatternBatch::compile(vec!["Matched".to_owned()], false, None);
                analyzer
                    .search_symbol_candidates(&patterns, None)
                    .rows
                    .into_iter()
                    .any(|candidate| candidate.code_unit.source() == matched)
            } else {
                let module = CodeUnit::new(matched.clone(), CodeUnitType::Module, "", "demo");
                analyzer
                    .direct_children(&module)
                    .iter()
                    .any(|unit| unit.source() == matched)
            };
            drop(scope);
            assert!(found, "missing candidate, search={search}");
            let keys = ledger.keys();
            assert!(keys.iter().any(|key| matches!(key, ReadKey::File { rel_path, blob, .. } if rel_path.as_ref() == "Matched.java" && *blob == oid)), "search={search}: {keys:?}");
            assert!(!keys.iter().any(|key| matches!(key, ReadKey::File { rel_path, .. } if rel_path.as_ref() == "Unrelated.java")), "unmatched {unrelated:?}, search={search}: {keys:?}");
        }
        let ledger = Arc::new(ReadLedger::new());
        let scope = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
        let definitions = analyzer.get_definitions("demo.Matched");
        drop(scope);
        assert!(
            definitions.iter().any(|unit| unit.source() == matched),
            "{definitions:?}"
        );
        let keys = ledger.keys();
        assert!(
            keys.iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::Definitions,
                    ..
                }
            )),
            "{keys:?}"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22328: discarded normalized definition twins do not add file-read dependencies"
)]
fn exact_definition_and_prefetch_exclude_dirty_normalized_twin_reads() {
    use brokk_bifrost_analysis::analyzer::read_ledger::ReadKey;

    let (_temp, project) = java_project(&[
        ("Exact.java", "package demo; class OldExact {}\n"),
        ("Twin.java", "package demo; class OldTwin {}\n"),
    ]);
    let root = project.root().to_path_buf();
    let analyzer = persisted_java_analyzer(Arc::clone(&project), &root.join("ledger.db"));
    let exact = ProjectFile::new(&root, "Exact.java");
    let twin = ProjectFile::new(&root, "Twin.java");
    let exact_source = "package demo; class Outer { static class Inner {} }\n";
    let twin_source = "package demo; class Outer$Inner {}\n";
    fail_blob_writes(&analyzer, "java", true);
    for (file, source) in [(&exact, exact_source), (&twin, twin_source)] {
        file.write(source).unwrap();
    }
    let analyzer = analyzer.update(&BTreeSet::from([exact.clone(), twin.clone()]));
    fail_blob_writes(&analyzer, "java", false);
    let query = "demo.Outer.Inner";
    let twin_units = analyzer.declarations(&twin);
    assert!(
        twin_units.iter().any(|unit| {
            unit.fq_name() != query
                && brokk_bifrost_jvm::java::declarations::normalize_java_full_name(&unit.fq_name())
                    == query
        }),
        "fixture must contain a distinct normalized twin: {twin_units:?}"
    );
    for prefetch in [false, true] {
        let ledger = Arc::new(ReadLedger::new());
        let scope = AnalyzerQueryScope::with_read_ledger(&analyzer, Arc::clone(&ledger));
        // Definitions capture their implementation reads behind a nested ledger.
        let captured = Arc::new(std::sync::Mutex::new(None));
        let hook_captured = Arc::clone(&captured);
        let hook_analyzer = analyzer.clone();
        let definitions = analyzer.with_dirty_query_hook_for_test(
            move |after| {
                if after {
                    *hook_captured.lock().unwrap() = hook_analyzer.current_thread_read_ledger();
                }
            },
            || {
                if prefetch {
                    analyzer.prefetch_definitions(&[query.to_string()]);
                }
                CodeUnitIndex::definitions(&analyzer, query).collect::<Vec<_>>()
            },
        );
        drop(scope);
        assert!(
            definitions.iter().any(|unit| unit.source() == &exact),
            "{definitions:?}"
        );
        assert!(
            !definitions.iter().any(|unit| unit.source() == &twin),
            "{definitions:?}"
        );
        let keys = captured
            .lock()
            .unwrap()
            .as_ref()
            .expect("query hook")
            .keys();
        let has_file = |path: &str| {
            keys.iter().any(
                |key| matches!(key, ReadKey::File { rel_path, .. } if rel_path.as_ref() == path),
            )
        };
        assert!(has_file("Exact.java"), "prefetch={prefetch}: {keys:?}");
        assert!(!has_file("Twin.java"), "prefetch={prefetch}: {keys:?}");
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22328: dirty entries inserted after pre-SQL capture remain visible to declaration lookups"
)]
fn dirty_entry_inserted_after_capture_is_visible_to_declaration_lookups() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::SearchSymbolPatternBatch;
    use brokk_bifrost_core::analyzer::model::CodeUnit;
    use brokk_bifrost_store::analyzer::store::liveness::LivePathEntry;
    use std::sync::atomic::{AtomicBool, Ordering};

    for family in 0..5 {
        let (_temp, project) = java_project(&[("Widget.java", "package demo; class Old {}\n")]);
        let file = ProjectFile::new(project.root().to_path_buf(), "Widget.java");
        let analyzer =
            persisted_java_analyzer(Arc::clone(&project), &project.root().join("db.sqlite"));
        assert!(
            analyzer.state.dirty_snapshot().is_empty(),
            "the persisted baseline starts with no dirty entries"
        );
        let other = analyzer.clone();
        let hook_file = file.clone();
        let fired = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&fired);
        let source = "package demo; class Widget {}\n";
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
        let found = analyzer.with_dirty_query_hook_for_test(
            move |after_store| {
                if after_store || observed.swap(true, Ordering::SeqCst) {
                    return;
                }
                // The query captured an empty dirty map; a failed write now
                // publishes a brand-new dirty entry for the newly selected
                // content while it reads SQLite.
                fail_blob_writes(&other, "java", true);
                hook_file.write(source).unwrap();
                other
                    .store_context
                    .live_paths
                    .refresh([LivePathEntry::filesystem_hashed(hook_file.clone(), oid)]);
                other
                    .parse_and_store_transient_for_test(&hook_file, oid, source.to_owned())
                    .expect("parse dirty source despite failed publication");
                fail_blob_writes(&other, "java", false);
                assert!(
                    !other.state.dirty_snapshot().is_empty(),
                    "failed blob publication must remain dirty"
                );
            },
            || match family {
                0 => analyzer
                    .get_definitions("demo.Widget")
                    .iter()
                    .any(|unit| unit.fq_name() == "demo.Widget"),
                1 => analyzer
                    .lookup_declarations_by_identifier("Widget")
                    .iter()
                    .any(|unit| unit.fq_name() == "demo.Widget"),
                2 => analyzer
                    .search_symbol_candidates(
                        &SearchSymbolPatternBatch::compile(vec!["Widget".to_owned()], false, None),
                        None,
                    )
                    .rows
                    .iter()
                    .any(|candidate| {
                        candidate.code_unit.fq_name() == "demo.Widget"
                            && candidate.primary_range.is_some()
                    }),
                3 => analyzer
                    .direct_children(&CodeUnit::new(
                        file.clone(),
                        CodeUnitType::Module,
                        "",
                        "demo",
                    ))
                    .iter()
                    .any(|unit| unit.fq_name() == "demo.Widget"),
                _ => analyzer
                    .class_declarations_in_package("demo")
                    .iter()
                    .any(|unit| unit.fq_name() == "demo.Widget"),
            },
        );
        assert!(fired.load(Ordering::SeqCst), "hook missed family {family}");
        assert!(found, "family {family} missed the post-capture dirty entry");
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22328: unchanged dirty map must be walked and charged once in limited lookups"
)]
fn unchanged_dirty_map_is_charged_once_in_limited_lookups() {
    let (_temp, project) = java_project(&[("Widget.java", "package demo; class Old {}\n")]);
    let file = ProjectFile::new(project.root().to_path_buf(), "Widget.java");
    let analyzer = persisted_java_analyzer(Arc::clone(&project), &project.root().join("db.sqlite"));
    let source = "package demo; class Widget {}\n";
    fail_blob_writes(&analyzer, "java", true);
    file.write(source).unwrap();
    let analyzer = analyzer.update(&BTreeSet::from([file]));
    fail_blob_writes(&analyzer, "java", false);

    let dirty_snapshot = analyzer.state.dirty_snapshot();
    assert_eq!(dirty_snapshot.len(), 1, "{dirty_snapshot:?}");
    let dirty_decl_count: usize = dirty_snapshot
        .values()
        .map(|entry| entry.state.declarations.len())
        .sum();
    let expected_inspected = 1 + dirty_decl_count;

    let exact =
        analyzer.lookup_declarations_by_identifier_limited("Widget", expected_inspected, || true);
    assert!(
        exact.complete,
        "exact single-pass limit ({expected_inspected}) must stay complete: {exact:?}"
    );
    assert_eq!(exact.inspected, expected_inspected, "{exact:?}");
    assert!(
        exact
            .rows
            .iter()
            .any(|unit| unit.fq_name() == "demo.Widget"),
        "{exact:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22328: package class memo refreshes after dirty repair within one query"
)]
fn package_class_memo_refreshes_after_dirty_repair() {
    let (_temp, project) = java_project(&[
        ("Keep.java", "package demo; class Keep {}\n"),
        ("Widget.java", "package demo; class Widget {}\n"),
    ]);
    let file = ProjectFile::new(project.root().to_path_buf(), "Widget.java");
    let analyzer = persisted_java_analyzer(Arc::clone(&project), &project.root().join("db.sqlite"));
    let source = "package demo; class Widget {}\n";
    let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
    let oid_text = oid.to_string();
    // Deliberately simulate a missing blob through a separate connection.
    {
        let connection = rusqlite::Connection::open(project.root().join("db.sqlite")).unwrap();
        connection
            .pragma_update(None, "foreign_keys", true)
            .unwrap();
        let selected: i64 = connection
            .query_row(
                "SELECT count(*) FROM workspace_file_versions \
             WHERE rel_path = 'Widget.java' AND lang = 'java' AND blob_oid = ?1",
                [&oid_text],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(selected, 1);
        let deleted = connection
            .execute(
                "DELETE FROM blobs WHERE lang = 'java' AND blob_oid = ?1",
                [&oid_text],
            )
            .unwrap();
        assert_eq!(deleted, 1);
        let remaining: i64 = connection
            .query_row(
                "SELECT count(*) FROM blobs WHERE lang = 'java' AND blob_oid = ?1",
                [&oid_text],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(remaining, 0);
        let still_selected: i64 = connection
            .query_row(
                "SELECT count(*) FROM workspace_file_versions \
             WHERE rel_path = 'Widget.java' AND lang = 'java' AND blob_oid = ?1",
                [&oid_text],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(still_selected, 1);
    }
    fail_blob_writes(&analyzer, "java", true);
    analyzer
        .parse_and_store_transient_for_test(&file, oid, source.to_owned())
        .unwrap();
    let dirty = analyzer.state.dirty_snapshot();
    assert_eq!(dirty.len(), 1);
    assert!(analyzer.source_publication_error().is_none());
    let key = dirty.keys().next().unwrap().clone();
    fail_blob_writes(&analyzer, "java", false);
    analyzer.reset_package_declaration_scan_count_for_test();
    let _scope = AnalyzerQueryScope::new(&analyzer);
    let assert_classes = |expected_scans| {
        let classes = analyzer.class_declarations_in_package("demo");
        for name in ["demo.Keep", "demo.Widget"] {
            assert!(
                classes.iter().any(|unit| unit.fq_name() == name),
                "{classes:?}"
            );
        }
        assert_eq!(
            analyzer.package_declaration_scan_count_for_test(),
            expected_scans
        );
    };
    assert_classes(1);
    assert_classes(1);
    analyzer.state.force_dirty_retry_for_test(&key);
    analyzer.retry_dirty_file_state(&key, "java").unwrap();
    assert!(analyzer.state.dirty_snapshot().is_empty());
    assert_classes(2);
    assert_classes(2);
}
