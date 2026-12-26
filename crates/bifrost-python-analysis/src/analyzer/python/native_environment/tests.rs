use super::*;
use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};
use brokk_bifrost_analysis::analyzer::store::python_unit_summaries::{
    PythonSummaryAuthority, PythonSummaryObservation,
};
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer;
use brokk_bifrost_core::analyzer::project::TestProject;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Instant;

fn profile() -> PythonSummaryProfile {
    PythonSummaryProfile {
        authority: PythonSummaryAuthority::SuppliedAnalysis,
        observation: PythonSummaryObservation::Runtime,
        roots: vec![PathBuf::from("src")],
        ordered: true,
        target_digest: [0; 32],
        python_version: None,
    }
}
fn workspace_profile() -> PythonSummaryProfile {
    PythonSummaryProfile {
        authority: PythonSummaryAuthority::Workspace,
        roots: Vec::new(),
        ordered: false,
        ..profile()
    }
}
fn build(environment: &PythonNativeEnvironment, fixture: &BuiltInlineTestProject) -> (i64, String) {
    let revision = environment.publish_project(fixture.project_dyn()).unwrap();
    let receipt = environment
        .reconcile(revision, &CancellationToken::default())
        .unwrap();
    assert!(receipt.failed.is_empty(), "{receipt:?}");
    (revision, environment.render(revision).unwrap())
}

#[test]
fn python_environment_profiles_reopen_withdraw_cancel_and_shuffle() {
    let fixture = InlineTestProject::with_language(Language::Python)
        .file("src/pkg/__init__.py", "from .model import Widget\n")
        .file("src/pkg/model.py", "class Widget: pass\n_private = 1\n")
        .file("src/user.py", "from pkg.model import Widget\n")
        .build();
    let database = fixture.root().join("environment.db");
    let environment = PythonNativeEnvironment::open(&database, fixture.root(), profile()).unwrap();
    let (first, initial) = build(&environment, &fixture);
    assert!(
        initial.contains("pkg.model | module | selected"),
        "{initial}"
    );
    let warm = environment
        .reconcile(first, &CancellationToken::default())
        .unwrap();
    assert_eq!(warm.unchanged, 1, "{warm:?}");
    let mut typing = profile();
    typing.observation = PythonSummaryObservation::Typing;
    let other = PythonNativeEnvironment::open(&database, fixture.root(), typing.clone()).unwrap();
    let (typing_revision, typing_render) = build(&other, &fixture);
    assert_eq!(typing_revision, first);
    assert!(typing_render.starts_with("authority=supplied_analysis observation=typing"));
    assert_eq!(environment.render(first).unwrap(), initial);
    drop(other);
    drop(environment);
    let environment = PythonNativeEnvironment::open(&database, fixture.root(), profile()).unwrap();
    assert_eq!(
        environment.render(first).unwrap(),
        initial,
        "reopen needs no TEMP metadata"
    );
    fixture
        .file("src/pkg/model.py")
        .write("class Widget: pass\n# edit\n")
        .unwrap();
    let revision = environment
        .publish_project(fixture.certified_project_dyn())
        .unwrap();
    assert!(revision > first);
    // Cancel while the first file is being placed, after the stream reached it.
    let cancelled = CancellationToken::default();
    let cancel_at_root = cancelled.clone();
    let reached = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reached_root = reached.clone();
    let root = python_environment_root(fixture.root().to_owned());
    let mut snapshot = environment.publication.snapshot.clone();
    snapshot.revision = revision;
    let receipt = environment
        .publication
        .store
        .reconcile_python_environment(
            &snapshot,
            workspace_profile(),
            move |path, inputs| {
                reached_root.store(true, std::sync::atomic::Ordering::SeqCst);
                cancel_at_root.cancel();
                root(path, inputs)
            },
            &cancelled,
        )
        .unwrap();
    assert!(receipt.cancelled, "{receipt:?}");
    assert!(
        reached.load(std::sync::atomic::Ordering::SeqCst),
        "selected file placement ran"
    );
    assert_eq!(environment.render(first).unwrap(), initial);
    environment.publication.store.conn.execute(move |conn| {
        let staged: i64 = conn
            .query_row("SELECT count(*) FROM temp.py_env_files", [], |r| r.get(0))
            .unwrap();
        assert_eq!(staged, 0);
        let published: i64 = conn
            .query_row(
                "SELECT count(*) FROM resolution_unit_summary_versions WHERE valid_from=?1",
                [revision],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            published, 0,
            "cancellation must not publish a partial summary"
        );
    });
    let edited = environment
        .reconcile(revision, &CancellationToken::default())
        .unwrap();
    assert_eq!(edited.derived, 1, "{edited:?}");
    let empty = environment
        .publish_sources(fixture.project_dyn(), &BTreeSet::new())
        .unwrap();
    let withdrawal = environment
        .reconcile(empty, &CancellationToken::default())
        .unwrap();
    assert!(withdrawal.failed.is_empty(), "{withdrawal:?}");
    assert_eq!(
        environment.render(empty).unwrap(),
        "no live Python environment\n"
    );
    assert_eq!(environment.render(first).unwrap(), initial);
    let other = PythonNativeEnvironment::open(&database, fixture.root(), typing).unwrap();
    assert_eq!(
        other.render(first).unwrap(),
        typing_render,
        "withdrawal is profile-local"
    );
    fixture
        .file("src/pkg/model.py")
        .write("class Widget: pass\n_private = 1\n")
        .unwrap();
    let shuffled = PythonNativeEnvironment::open(
        &fixture.root().join("shuffled.db"),
        fixture.root(),
        profile(),
    )
    .unwrap();
    let (shuffled_revision, shuffled_render) = build(&shuffled, &fixture);
    assert_eq!(
        shuffled_render, initial,
        "allocation order must not select providers"
    );
    assert_eq!(
        shuffled
            .reconcile(shuffled_revision, &CancellationToken::default())
            .unwrap()
            .unchanged,
        1
    );
}

#[test]
fn python_environment_snapshot_root_and_marker_edits_match_fresh() {
    let fixture = InlineTestProject::with_language(Language::Python)
        .file(
            "pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere = ['source']\n",
        )
        .file("source/pkg/model.py", "class Widget: pass\n")
        .file("source/app.py", "from pkg.model import Widget\n")
        .build();
    let environment = PythonNativeEnvironment::open(
        &fixture.root().join("edits.db"),
        fixture.root(),
        workspace_profile(),
    )
    .unwrap();
    let first = environment.publish_project(fixture.project_dyn()).unwrap();
    // Publish B before deriving A: A's roots must still read its own exact bytes.
    fixture
        .file("pyproject.toml")
        .write("[tool.setuptools.packages.find]\nwhere = ['.']\n")
        .unwrap();
    let selected = fixture.certified_project_dyn();
    let second = environment.publish_project(selected.clone()).unwrap();
    assert!(second > first);
    // Make every source/configuration read fail on disk. Reconcile has no Project.
    for path in ["pyproject.toml", "source/pkg/model.py", "source/app.py"] {
        std::fs::remove_file(fixture.root().join(path)).unwrap();
    }
    let derived = environment
        .reconcile(first, &CancellationToken::default())
        .unwrap();
    assert_eq!(derived.derived, 1, "nonempty SQL-only derive: {derived:?}");
    let initial = environment.render(first).unwrap();
    assert!(
        initial.contains("pkg.model | module | selected"),
        "{initial}"
    );
    let warm = environment
        .reconcile(first, &CancellationToken::default())
        .unwrap();
    assert_eq!(warm.unchanged, 1, "nonempty SQL-only reuse: {warm:?}");
    assert!(
        environment
            .reconcile(second, &CancellationToken::default())
            .unwrap()
            .failed
            .is_empty()
    );
    let changed = environment.render(second).unwrap();
    assert!(changed.contains("source.pkg.model | module"), "{changed}");
    assert_eq!(environment.render(first).unwrap(), initial);
}

#[test]
fn competing_routes_match_fresh_after_marker_and_importer_deletion() {
    // Multiple import contexts, each with competing providers.
    let imports = (0..67)
        .map(|index| format!("from shared import value as value{index}\n"))
        .collect::<String>();
    let fixture = InlineTestProject::with_language(Language::Python)
        .file(
            "a/pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere = ['.']\n",
        )
        .file(
            "a/deep/pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere = ['.']\n",
        )
        .file(
            "other/pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere = ['.']\n",
        )
        .file("a/deep/main.py", &imports)
        .file("a/deep/shared.py", "value = 1\n")
        .file("a/shared.py", "value = 2\n")
        .file("other/shared.py", "value = 3\n")
        .file("off/main.py", "from shared import value\n")
        .build();
    let directory = tempfile::tempdir().unwrap();
    let selected = workspace_profile();
    let environment = PythonNativeEnvironment::open(
        &directory.path().join("incremental.db"),
        fixture.root(),
        selected.clone(),
    )
    .unwrap();
    fn routes(environment: &PythonNativeEnvironment, revision: i64) -> Vec<String> {
        let summary = environment
            .publication
            .selected_summary(revision)
            .unwrap()
            .expect("selected summary");
        environment.publication.store.conn.execute(move |conn| {
            let mut statement = conn.prepare(
                "SELECT json_array(m.rel_path,r.import_surface_ordinal,r.importer_container,r.target_container,
                 r.module_name,r.relative_level,r.requested_name,r.bound_name,r.form,r.state)
                 FROM python_unit_summary_imports r JOIN resolution_unit_summary_members m
                 ON m.summary_id=r.summary_id AND m.member_ordinal=r.member_ordinal
                 WHERE r.summary_id=?1 ORDER BY 1"
            )?;
            statement.query_map([summary], |row| row.get(0))?.collect::<rusqlite::Result<Vec<String>>>()
        }).unwrap()
    }
    for step in 0..4 {
        match step {
            1 => std::fs::write(fixture.root().join("a/deep/__init__.py"), "").unwrap(),
            2 => std::fs::remove_file(fixture.root().join("off/main.py")).unwrap(),
            3 => std::fs::remove_file(fixture.root().join("a/deep/__init__.py")).unwrap(),
            _ => {}
        }
        let project = fixture.certified_project_dyn();
        let revision = environment.publish_project(project.clone()).unwrap();
        let receipt = environment
            .reconcile(revision, &CancellationToken::default())
            .unwrap();
        assert!(receipt.failed.is_empty(), "{receipt:?}");
        let actual = routes(&environment, revision);
        assert!(
            !actual.is_empty(),
            "route production must run at step {step}"
        );
        let owned_contexts = actual
            .iter()
            .filter(|row| {
                let row: Vec<serde_json::Value> = serde_json::from_str(row).unwrap();
                row[0] == "a/deep/main.py" && row[4] == "shared"
            })
            .count();
        assert_eq!(owned_contexts, 67, "each owning context retains one route");
        let targets = |path: &str| {
            let mut result = actual
                .iter()
                .filter_map(|row| {
                    let row: Vec<serde_json::Value> = serde_json::from_str(row).unwrap();
                    (row[0] == path && row[1] == 0 && row[4] == "shared")
                        .then(|| row[3].as_str().unwrap().to_owned())
                })
                .collect::<Vec<_>>();
            result.sort();
            result
        };
        let owned = targets("a/deep/main.py");
        let ambiguous = targets("off/main.py");
        assert_eq!(
            owned.len(),
            1,
            "nearest owner must narrow routes: {actual:?}"
        );
        if step < 2 {
            assert_eq!(
                ambiguous.len(),
                3,
                "non-owning importer must keep all providers: {actual:?}"
            );
            assert!(
                ambiguous.contains(&owned[0]),
                "owning provider must be among competing routes"
            );
        } else {
            assert!(ambiguous.is_empty(), "deleted importer must have no routes");
        }
        let fresh = PythonNativeEnvironment::open(
            &directory.path().join(format!("fresh-{step}.db")),
            fixture.root(),
            selected.clone(),
        )
        .unwrap();
        let fresh_revision = fresh.publish_project(project).unwrap();
        let receipt = fresh
            .reconcile(fresh_revision, &CancellationToken::default())
            .unwrap();
        assert!(receipt.failed.is_empty(), "{receipt:?}");
        assert_eq!(actual, routes(&fresh, fresh_revision), "step {step}");
    }
}

#[test]
fn nested_pyproject_change_matches_fresh_environment() {
    let fixture = InlineTestProject::with_language(Language::Python)
        .file(
            "nested/pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere = ['src']\n",
        )
        .file("nested/src/mod.py", "value = 1\n")
        .file("nested/src/user.py", "from mod import value\n")
        .build();
    let directory = tempfile::tempdir().unwrap();
    let environment = PythonNativeEnvironment::open(
        &directory.path().join("incremental.db"),
        fixture.root(),
        workspace_profile(),
    )
    .unwrap();
    let (first, initial) = build(&environment, &fixture);
    assert!(initial.contains("[imports]"), "{initial}");
    fixture
        .file("nested/pyproject.toml")
        .write("[tool.setuptools.packages.find]\nwhere = ['.']\n")
        .unwrap();
    let project = fixture.certified_project_dyn();
    let revision = environment.publish_project(project.clone()).unwrap();
    assert!(revision > first);
    let receipt = environment
        .reconcile(revision, &CancellationToken::default())
        .unwrap();
    assert!(receipt.failed.is_empty(), "{receipt:?}");
    let current = environment.render(revision).unwrap();
    let fresh = PythonNativeEnvironment::open(
        &directory.path().join("fresh.db"),
        fixture.root(),
        workspace_profile(),
    )
    .unwrap();
    let fresh_revision = fresh.publish_project(project).unwrap();
    let receipt = fresh
        .reconcile(fresh_revision, &CancellationToken::default())
        .unwrap();
    assert!(receipt.failed.is_empty(), "{receipt:?}");
    assert_eq!(current, fresh.render(fresh_revision).unwrap());
}

#[test]
fn python_environment_setup_root_and_marker_lifecycle() {
    let fixture = InlineTestProject::with_language(Language::Python)
        .file("setup.py", "from setuptools import setup as configure\nconfigure(packages=['pkg'], package_dir={'': 'source'})\n")
        .file("source/pkg/model.py", "x = 1\n")
        .build();
    let environment = PythonNativeEnvironment::open(
        &fixture.root().join("markers.db"),
        fixture.root(),
        workspace_profile(),
    )
    .unwrap();
    let (first, initial) = build(&environment, &fixture);
    assert!(
        initial.contains("pkg.model | module | selected"),
        "{initial}"
    );
    assert!(initial.contains("pkg | namespace | selected"), "{initial}");
    fixture
        .file("source/pkg/__init__.py")
        .write("x = 2\n")
        .unwrap();
    let project = fixture.certified_project_dyn();
    let second = environment.publish_project(project.clone()).unwrap();
    assert!(
        environment
            .reconcile(second, &CancellationToken::default())
            .unwrap()
            .failed
            .is_empty()
    );
    let marked = environment.render(second).unwrap();
    assert!(marked.contains("pkg | package | selected"), "{marked}");
    assert!(marked.contains("pkg | namespace | shadowed"), "{marked}");
    assert_eq!(environment.render(first).unwrap(), initial);
    let fresh = PythonNativeEnvironment::open(
        &fixture.root().join("fresh.db"),
        fixture.root(),
        workspace_profile(),
    )
    .unwrap();
    let fresh_revision = fresh.publish_project(project).unwrap();
    assert!(
        fresh
            .reconcile(fresh_revision, &CancellationToken::default())
            .unwrap()
            .failed
            .is_empty()
    );
    assert_eq!(fresh.render(fresh_revision).unwrap(), marked);
    std::fs::remove_file(fixture.root().join("source/pkg/__init__.py")).unwrap();
    assert_eq!(
        build(&environment, &fixture).1,
        initial,
        "removed marker restores namespace"
    );
}

#[test]
fn python_environment_failed_publication_rolls_back() {
    let fixture = InlineTestProject::with_language(Language::Python)
        .file("src/a.py", "x = 1\n")
        .build();
    let environment = PythonNativeEnvironment::open(
        &fixture.root().join("failure.db"),
        fixture.root(),
        profile(),
    )
    .unwrap();
    let revision = environment.publish_project(fixture.project_dyn()).unwrap();
    environment.publication.store.conn.execute(|conn| conn.execute_batch("CREATE TRIGGER refuse_python_summary BEFORE INSERT ON python_unit_summary_roots BEGIN SELECT RAISE(ABORT,'injected summary publication failure'); END;")).unwrap();
    assert!(
        environment
            .reconcile(revision, &CancellationToken::default())
            .is_err()
    );
    assert_eq!(
        environment.render(revision).unwrap(),
        "no live Python environment\n"
    );
    environment.publication.store.conn.execute(move |conn| {
        let summaries: i64 = conn
            .query_row(
                "SELECT count(*) FROM resolution_unit_summaries WHERE lang='python'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(summaries, 0);
        conn.execute_batch("DROP TRIGGER refuse_python_summary")
            .unwrap();
    });
    assert!(
        build(&environment, &fixture)
            .1
            .contains("a | module | selected")
    );
}

#[test]
fn python_environment_selected_configuration_requires_retained_bytes() {
    let fixture = InlineTestProject::with_language(Language::Python)
        .file(
            "pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere = ['src']\n",
        )
        .file("src/a.py", "x = 1\n")
        .build();
    let environment = PythonNativeEnvironment::open(
        &fixture.root().join("missing.db"),
        fixture.root(),
        workspace_profile(),
    )
    .unwrap();
    let revision = environment.publish_project(fixture.project_dyn()).unwrap();
    environment
        .publication
        .store
        .conn
        .execute(|conn| conn.execute("DELETE FROM workspace_input_sources", []))
        .unwrap();
    let error = environment
        .reconcile(revision, &CancellationToken::default())
        .unwrap_err();
    assert!(error.is_missing_required_source_facts(), "{error}");
    assert!(error.to_string().contains("pyproject.toml"), "{error}");
    assert_eq!(
        environment.render(revision).unwrap(),
        "no live Python environment\n"
    );
}

#[test]
fn python_environment_concurrent_profiles_are_independent() {
    let fixture = Arc::new(
        InlineTestProject::with_language(Language::Python)
            .file("src/a.py", "x = 1\n")
            .build(),
    );
    let database = fixture.root().join("concurrent.db");
    std::thread::scope(|scope| {
        let runtime = scope.spawn(|| {
            let environment =
                PythonNativeEnvironment::open(&database, fixture.root(), profile()).unwrap();
            build(&environment, &fixture).1
        });
        let typing = scope.spawn(|| {
            let mut selected = profile();
            selected.observation = PythonSummaryObservation::Typing;
            let environment =
                PythonNativeEnvironment::open(&database, fixture.root(), selected).unwrap();
            build(&environment, &fixture).1
        });
        assert!(runtime.join().unwrap().contains("observation=runtime"));
        assert!(typing.join().unwrap().contains("observation=typing"));
    });
}

#[test]
fn body_edit_update_statement_growth_is_bounded() {
    use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store;
    use brokk_bifrost_store::analyzer::store::AnalyzerStore;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn statements(files_count: usize) -> usize {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("project");
        std::fs::create_dir_all(root.join("src")).unwrap();
        for index in 0..files_count {
            let path = format!("src/file{index}.py");
            std::fs::write(
                root.join(&path),
                format!("from . import file0\ndef value():\n    return {index}\n"),
            )
            .unwrap();
        }
        let project: Arc<dyn Project> = Arc::new(TestProject::new(root.clone(), Language::Python));
        let store = Arc::new(
            AnalyzerStore::open_persistent(&directory.path().join("workspace.db")).unwrap(),
        );
        let count = Arc::new(AtomicUsize::new(0));
        *store.crate_statement_counter.lock().unwrap() = Some(count.clone());
        let context = store_context_from_store(project.as_ref(), store, false);
        let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
            project,
            Default::default(),
            context,
        )
        .unwrap();
        let token = brokk_bifrost_core::CancellationToken::new();
        assert!(matches!(
            workspace
                .ensure_resolution_for_languages(&[Language::Python], &token, &token)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        count.store(0, Ordering::Relaxed);
        std::fs::write(
            root.join("src/file0.py"),
            "from . import file0\ndef value():\n    return 0 + 1\n",
        )
        .unwrap();
        let updated = workspace.update(&BTreeSet::from([ProjectFile::new(&root, "src/file0.py")]));
        assert!(
            !updated.has_update_failure(),
            "the {files_count}-file body edit must update successfully"
        );
        // Deferred Python resolution backfills the edited file's rows without
        // re-running summary reconciliation when the admitted surface is unchanged.
        assert!(matches!(
            updated
                .ensure_resolution_for_languages(&[Language::Python], &token, &token)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        assert_eq!(
            count.load(Ordering::Relaxed),
            0,
            "body-only edit reuses the existing Python summary without reconciling"
        );
        // Explicitly exercise the production reconciliation path on the updated
        // snapshot to keep statement growth bounded as workspace file count grows.
        let python = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
            crate::analyzer::PythonAnalyzer,
        >(updated.analyzer())
        .expect("Python delegate");
        let profile =
            crate::analyzer::python::native_request::workspace_profile(python, &token).unwrap();
        python
            .reconcile_prepared_runtime_environment(profile, &token)
            .unwrap();
        let statements = count.load(Ordering::Relaxed);
        assert!(statements > 0, "the production reconciliation must run");
        statements
    }
    let small = statements(50);
    let large = statements(500);
    assert!(
        large <= small + 160,
        "statement growth: 50 files={small}, 500 files={large}"
    );
}

/// A receipt, deliberately not a timing gate. Never scans a checkout by default.
#[test]
#[ignore = "requires BIFROST_PYTHON_ENV_ROOT and BIFROST_PYTHON_ENV_FILES"]
fn measure_python_environment_reconcile() {
    let root =
        PathBuf::from(std::env::var_os("BIFROST_PYTHON_ENV_ROOT").expect("selected corpus root"));
    let manifest = std::fs::read_to_string(
        std::env::var_os("BIFROST_PYTHON_ENV_FILES").expect("selected file manifest"),
    )
    .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let mut selected = profile();
    selected.roots = vec![PathBuf::new()];
    let environment =
        PythonNativeEnvironment::open_scoped(&directory.path().join("corpus.db"), &root, selected)
            .unwrap();
    let base: Arc<dyn Project> = Arc::new(TestProject::new(root.clone(), Language::Python));
    let files: BTreeSet<_> = manifest
        .lines()
        .map(|relative| ProjectFile::new(&root, relative))
        .collect();
    let first = files.first().expect("nonempty corpus");
    let original = base.read_source(first).unwrap();
    let publish = || {
        let started = Instant::now();
        let revision = environment.publish_sources(base.clone(), &files).unwrap();
        let publication = started.elapsed();
        let receipt = environment
            .reconcile(revision, &CancellationToken::default())
            .unwrap();
        assert!(receipt.failed.is_empty(), "{receipt:?}");
        println!(
            "PYTHON_ENV_RECEIPT root={} files={} revision={revision} input_seconds={} reconcile={receipt:?}",
            root.display(),
            files.len(),
            publication.as_secs_f64()
        );
        assert!(
            receipt.statements > 0,
            "actual SQL statements must be counted"
        );
    };
    publish();
    std::fs::write(
        first.abs_path(),
        format!("{original}\n# native environment receipt edit\n"),
    )
    .unwrap();
    publish();
}

use brokk_bifrost_test_macros::hardwon;

#[test]
#[hardwon(
    "#2053: retained event commits must exclude the current RHS and preserve conditional rebinding arms"
)]
fn module_rebindings_retained_temporal_selection() {
    let source = "def convert(value):\n    return value\nconvert = decorate(convert)\nafter = convert(1)\nif enabled:\n    convert = native\nelse:\n    convert = fallback\nfinal = convert\n";
    let fixture = InlineTestProject::with_language(Language::Python)
        .file("src/timeline.py", source)
        .build();
    let database = fixture.root().join("bindings.db");
    let environment = PythonNativeEnvironment::open(
        &database,
        fixture.root(),
        PythonSummaryProfile {
            authority: PythonSummaryAuthority::SuppliedAnalysis,
            observation: PythonSummaryObservation::Runtime,
            roots: vec![PathBuf::from("src")],
            ordered: true,
            target_digest: [0; 32],
            python_version: None,
        },
    )
    .unwrap();
    let revision = environment.publish_project(fixture.project_dyn()).unwrap();
    let receipt = environment
        .reconcile(revision, &CancellationToken::default())
        .unwrap();
    assert!(receipt.failed.is_empty(), "{receipt:?}");
    let rhs = source.find("decorate(convert)").unwrap() + "decorate(".len();
    let after = source.find("convert(1)").unwrap();
    let final_read = source.rfind("convert").unwrap();
    let rhs_trace = environment
        .temporal_binding_trace(revision, "src/timeline.py", rhs, "convert")
        .unwrap();
    let after_trace = environment
        .temporal_binding_trace(revision, "src/timeline.py", after, "convert")
        .unwrap();
    let final_trace = environment
        .temporal_binding_trace(revision, "src/timeline.py", final_read, "convert")
        .unwrap();
    let function = format!("Function@{}:", source.find("def convert").unwrap());
    let assignment = format!("Assign@{}:", source.find("convert = decorate").unwrap());
    let native = format!("Assign@{}:", source.find("convert = native").unwrap());
    let fallback = format!("Assign@{}:", source.find("convert = fallback").unwrap());
    assert!(rhs_trace.contains(&function), "{rhs_trace}");
    assert!(
        !rhs_trace.contains(&assignment),
        "uncommitted write: {rhs_trace}"
    );
    assert!(after_trace.contains(&assignment), "{after_trace}");
    assert!(
        !after_trace.contains(&function),
        "shadowed declaration: {after_trace}"
    );
    assert!(
        final_trace.contains(&native) && final_trace.contains(&fallback),
        "{final_trace}"
    );
    assert!(
        !final_trace.contains(&assignment),
        "exhaustive arms: {final_trace}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#6108: cold bulk publication skipped Python native binding rows"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn python_production_cold_index_publishes_scoped_blobs() {
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store;
    use brokk_bifrost_store::analyzer::store::AnalyzerStore;
    // The project is authored inline: this crate is open core, and the root
    // `tests/` tree is private and absent from the projected public workspace.
    let fixture = InlineTestProject::with_language(Language::Python)
        .file(
            "pkg/__init__.py",
            "from .model import Widget\n__all__ = [\"Widget\"]\n",
        )
        .file("pkg/model.py", "class Widget: pass\nx = 1\n")
        .file(
            "api.py",
            "from pkg import model\nfrom pkg.model import Widget\nimport absent.provider as unknown\n",
        )
        .file("reexport.py", "from pkg import *\n")
        .build();
    let project = fixture.project_dyn();
    let expected = project.analyzable_files(Language::Python).unwrap().len();
    assert!(
        expected > 1,
        "the cold index must visit multiple Python files"
    );
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("cold.db");
    let store = AnalyzerStore::open_persistent(&database).unwrap();
    let context = store_context_from_store(project.as_ref(), std::sync::Arc::new(store), false);
    let store = context.store.clone();
    let _analyzer = TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
        project,
        PythonAdapter::default(),
        Default::default(),
        context,
        None,
    )
    .unwrap();
    let sql = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
        .read_conn()
        .unwrap();
    let indexed: usize = sql
        .query_row(
            "SELECT count(*) FROM blobs WHERE lang='python'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(indexed, expected, "prove the cold indexing path ran");
    let published: usize = sql.query_row(
        "SELECT count(*) FROM python_binding_source source JOIN blobs ON blobs.id=source.blob_id WHERE blobs.lang='python'",
        [], |row| row.get(0),
    ).unwrap();
    assert_eq!(published, 0, "cold indexing defers Python resolution");
}

#[test]
fn python_configuration_input_names_agree_with_staging() {
    use brokk_bifrost_analysis::analyzer::store::StoreLanguageSupport;
    use brokk_bifrost_python::declarations::PYTHON_CONFIGURATION_INPUT_NAMES;
    for name in PYTHON_CONFIGURATION_INPUT_NAMES {
        for path in [PathBuf::from(name), Path::new("nested").join(name)] {
            assert!(
                super::super::PythonSupport.is_configuration_input_path(&path),
                "{path:?}"
            );
        }
    }
    for name in ["setup.cfg", ".python-version"] {
        assert!(super::super::PythonSupport.is_configuration_input_path(Path::new(name)));
        assert!(
            super::super::PythonSupport
                .is_configuration_input_path(Path::new(".").join(name).as_path())
        );
        assert!(!PYTHON_CONFIGURATION_INPUT_NAMES.contains(&name));
    }
    for name in [
        "fixtures/setup.cfg",
        "examples/.python-version",
        "not-pyproject.toml",
        "pyproject.toml.bak",
        "model.py",
    ] {
        assert!(
            !super::super::PythonSupport.is_configuration_input_path(Path::new(name)),
            "{name}"
        );
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn python_workspace_native_environment_lifecycle() {
    use super::super::PythonAnalyzer;
    use super::super::native_request::{PythonNativeOpen, open_python_native_request};
    use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store;
    use brokk_bifrost_store::analyzer::store::AnalyzerStore;

    let fixture = InlineTestProject::with_language(Language::Python)
        .file(
            "pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere = ['src']\n",
        )
        .file("src/pkg/__init__.py", "")
        .file("src/pkg/model.py", "class Widget: pass\n")
        .build();
    let directory = tempfile::tempdir().unwrap();
    let store = AnalyzerStore::open_persistent(&directory.path().join("workspace.db")).unwrap();
    let context = store_context_from_store(
        fixture.project_dyn().as_ref(),
        std::sync::Arc::new(store),
        false,
    );
    let store = context.store.clone();
    let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
        fixture.project_dyn(),
        Default::default(),
        context,
    )
    .unwrap();
    let token = CancellationToken::new();
    fn selected(workspace: &WorkspaceAnalyzer, token: &CancellationToken) -> i64 {
        crate::prepare_python_workspace_for_test(workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        match open_python_native_request(python, token).unwrap() {
            PythonNativeOpen::Ready(request) => {
                assert_eq!(request.environment.python_version, None);
                request.environment.summary
            }
            PythonNativeOpen::Unavailable { kind, message } => panic!("{kind}: {message}"),
            PythonNativeOpen::Cancelled => panic!("unexpected cancellation"),
        }
    }
    let first = selected(&workspace, &token);
    std::fs::write(
        fixture.root().join("src/pkg/model.py"),
        "class Widget:\n    def render(self): pass\n",
    )
    .unwrap();
    let workspace = workspace.update(&BTreeSet::from([ProjectFile::new(
        fixture.root(),
        "src/pkg/model.py",
    )]));
    // The environment summary is keyed on member surface fingerprints (#11183).
    // A method added inside a class body is not a module-level surface change,
    // so the summary is reused; a new module-level class changes the surface.
    assert_eq!(selected(&workspace, &token), first);
    std::fs::write(
        fixture.root().join("src/pkg/model.py"),
        "class Widget:\n    def render(self): pass\nclass Gadget: pass\n",
    )
    .unwrap();
    let workspace = workspace.update(&BTreeSet::from([ProjectFile::new(
        fixture.root(),
        "src/pkg/model.py",
    )]));
    let second = selected(&workspace, &token);
    assert_ne!(second, first);
    std::fs::write(
        fixture.root().join("pyproject.toml"),
        "[tool.setuptools.packages.find]\nwhere = ['.']\n",
    )
    .unwrap();
    let workspace = workspace.update(&BTreeSet::from([ProjectFile::new(
        fixture.root(),
        "pyproject.toml",
    )]));
    let third = selected(&workspace, &token);
    assert_ne!(third, second);
    // A standalone delegate update publishes new inputs but does not run the
    // workspace's environment lifecycle hook. Its fresh instance must not use
    // the previous summary's still-open validity interval.
    use brokk_bifrost_analysis::IAnalyzer;
    let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
    std::fs::write(
        fixture.root().join("src/pkg/model.py"),
        "class Latest: pass\n",
    )
    .unwrap();
    let standalone = python.update(&BTreeSet::from([ProjectFile::new(
        fixture.root(),
        "src/pkg/model.py",
    )]));
    match open_python_native_request(&standalone, &token).unwrap() {
        PythonNativeOpen::Unavailable { kind, .. } => {
            assert_eq!(kind, "python_environment_unreconciled")
        }
        _ => panic!("standalone update must require reconciliation"),
    }
    let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
        .read_conn()
        .unwrap();
    let roots = |summary| {
        conn.prepare("SELECT root_path FROM python_unit_summary_roots WHERE summary_id=?1 ORDER BY root_path").unwrap()
            .query_map([summary], |row| row.get::<_, String>(0)).unwrap()
            .collect::<rusqlite::Result<Vec<_>>>().unwrap()
    };
    assert_eq!(roots(first), vec!["src"]);
    assert_eq!(roots(third), vec![""]);
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
    assert!(matches!(
        open_python_native_request(python, &cancelled).unwrap(),
        PythonNativeOpen::Cancelled
    ));
}

/// A memo hit on the selected summary must leave the caller's read ledger
/// exactly as the cold lookup did.
#[test]
fn python_native_request_summary_memo_replays_the_cold_reads() {
    use super::super::PythonAnalyzer;
    use super::super::native_request::{
        PythonNativeOpen, PythonSelectedSummaryRequestMemo, open_python_native_request,
    };
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store;
    use brokk_bifrost_analysis::analyzer::{
        AnalyzerQueryScope, WorkspaceAnalyzer, capture_query_reads,
    };
    use brokk_bifrost_store::analyzer::store::AnalyzerStore;

    let fixture = InlineTestProject::with_language(Language::Python)
        .file("src/pkg/__init__.py", "")
        .file("src/pkg/model.py", "class Widget: pass\n")
        .build();
    let directory = tempfile::tempdir().unwrap();
    let store = AnalyzerStore::open_persistent(&directory.path().join("workspace.db")).unwrap();
    let context = store_context_from_store(
        fixture.project_dyn().as_ref(),
        std::sync::Arc::new(store),
        false,
    );
    let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
        fixture.project_dyn(),
        Default::default(),
        context,
    )
    .unwrap();
    crate::prepare_python_workspace_for_test(&workspace);
    let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
    let token = CancellationToken::new();
    let open = || {
        capture_query_reads(python, || {
            match open_python_native_request(python, &token).unwrap() {
                PythonNativeOpen::Ready(request) => request.environment.summary,
                PythonNativeOpen::Unavailable { kind, message } => panic!("{kind}: {message}"),
                PythonNativeOpen::Cancelled => panic!("unexpected cancellation"),
            }
        })
    };
    let _scope = AnalyzerQueryScope::new(python);
    let memo = python
        .active_query_request_memo::<PythonSelectedSummaryRequestMemo>()
        .unwrap();
    let (cold, cold_reads) = open();
    assert_eq!(memo.hits.load(std::sync::atomic::Ordering::Relaxed), 0);
    let (warm, warm_reads) = open();
    assert_eq!(
        memo.hits.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "cross-request readiness receipt supplies the summary"
    );
    assert_eq!(warm, cold);
    assert!(!cold_reads.keys().is_empty());
    assert_eq!(warm_reads.keys(), cold_reads.keys());
    assert_eq!(
        warm_reads.unattributed_reads(),
        cold_reads.unattributed_reads()
    );
    assert_eq!(
        warm_reads.execution_dependences(),
        cold_reads.execution_dependences()
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#5658: review found that a module-qualified external call lost python_provider_open"
)]
fn external_callee_import_forms_retain_provider_obligations() {
    let source = "from missing_m2_provider import direct\nimport missing_m2_provider\n\ndef probe():\n    direct()\n    missing_m2_provider.qualified()\n";
    let fixture = InlineTestProject::with_language(Language::Python)
        .file("src/probe.py", source)
        .build();
    let directory = tempfile::tempdir().unwrap();
    let environment = PythonNativeEnvironment::open(
        &directory.path().join("native.db"),
        fixture.root(),
        profile(),
    )
    .unwrap();
    let revision = environment.publish_project(fixture.project_dyn()).unwrap();
    let receipt = environment
        .reconcile(revision, &CancellationToken::default())
        .unwrap();
    assert!(receipt.failed.is_empty(), "{receipt:?}");
    let output = environment
        .route_probe(fixture.project_dyn().as_ref(), revision)
        .unwrap();
    for name in ["direct", "qualified"] {
        let start = source.rfind(name).unwrap();
        let locator = format!("src/probe.py:{start}..{} ", start + name.len());
        let answer = output
            .lines()
            .find(|line| line.starts_with(&locator))
            .unwrap();
        assert!(
            answer.contains("targets=0 complete=false"),
            "{answer}\n{output}"
        );
        assert!(
            answer.contains("(\"python_provider_open\", \"python_provider_open:src/probe.py:site=")
                && answer.contains(":provider_open\")"),
            "{answer}\n{output}"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17023: a private segment in a dotted module operand keeps its native provider"
)]
fn dotted_private_module_operand_resolves_native_provider() {
    let source = "class C:\n    def run(self):\n        import pkg.__child as child\n        return child.target()\n";
    let fixture = InlineTestProject::with_language(Language::Python)
        .file("src/pkg/__init__.py", "")
        .file("src/pkg/__child.py", "def target(): pass\n")
        .file("src/probe.py", source)
        .build();
    let directory = tempfile::tempdir().unwrap();
    let environment = PythonNativeEnvironment::open(
        &directory.path().join("native.db"),
        fixture.root(),
        profile(),
    )
    .unwrap();
    let (revision, _) = build(&environment, &fixture);
    let output = environment
        .route_probe(fixture.project_dyn().as_ref(), revision)
        .unwrap();
    let start = source.rfind("target").unwrap();
    let locator = format!("src/probe.py:{start}..{} ", start + "target".len());
    let answer = output
        .lines()
        .find(|line| line.starts_with(&locator))
        .unwrap();
    assert!(
        answer.contains("targets=1 complete=true "),
        "{answer}\n{output}"
    );
    assert!(
        answer.contains("selected=[\"src/pkg/__child.py:4..10\"]"),
        "{answer}\n{output}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#9575: a preexisting selected operation must refuse reuse in its current capture, including errors"
)]
fn python_native_operation_marks_later_consumers_and_error_forwarding() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads;

    let fixture = InlineTestProject::with_language(Language::Python)
        .file("src/probe.py", "from pkg import value\nvalue\n")
        .file("src/pkg.py", "value = 1\n")
        .build();
    let directory = tempfile::tempdir().unwrap();
    let environment = PythonNativeEnvironment::open(
        &directory.path().join("native.db"),
        fixture.root(),
        profile(),
    )
    .unwrap();
    let (revision, _) = build(&environment, &fixture);
    let project = fixture.project_dyn();
    let capture_owner = brokk_bifrost_analysis::MultiAnalyzer::default();
    let (result, outer) = capture_query_reads(&capture_owner, || {
        brokk_bifrost_analysis::native_resolution_test_support::with_python_native_operation(
            &environment.publication,
            project.as_ref(),
            revision,
            |operation, summary, cancellation| {
                // The real operation already exists before either consumer.
                // A warm operation must mark its new consumer, not its builder.
                let mut previous = None;
                for _ in 0..2 {
                    let (answer, consumer) = capture_query_reads(&capture_owner, || {
                        operation.python_native_route_probe(
                            summary,
                            environment.publication.profile.python_version,
                            cancellation,
                        )
                    });
                    let answer = answer?;
                    assert!(consumer.reuse_refused(), "{consumer:?}");
                    assert!(!consumer.is_bounded());
                    if let Some(previous) = &previous {
                        assert_eq!(previous, &answer);
                    }
                    previous = Some(answer);
                }
                Err::<(), _>(brokk_bifrost_analysis::analyzer::store::StoreError::new(
                    "9575 deliberate consumer error",
                ))
            },
        )
    });
    let error = result.expect_err("deliberate error must remain an error");
    assert!(error.to_string().contains("9575 deliberate consumer error"));
    assert!(
        outer.reuse_refused(),
        "error results must forward the real capture"
    );
    assert!(!outer.is_bounded());
}

#[test]
fn missing_python_native_binding_rows_remain_incomplete() {
    let source = "from pkg import value\nvalue\n";
    for (name, mutation, reason) in [
        (
            "missing-rows",
            "DELETE FROM python_binding_source",
            "python_binding_rows_missing",
        ),
        (
            "stale-format",
            "UPDATE python_binding_source SET format=999",
            "python_binding_format_stale",
        ),
    ] {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("src/probe.py", source)
            .file("src/pkg.py", "value = 1\n")
            .build();
        let directory = tempfile::tempdir().unwrap();
        let environment = PythonNativeEnvironment::open(
            &directory.path().join("native.db"),
            fixture.root(),
            profile(),
        )
        .unwrap();
        let revision = environment.publish_project(fixture.project_dyn()).unwrap();
        let receipt = environment
            .reconcile(revision, &CancellationToken::default())
            .unwrap();
        assert!(receipt.failed.is_empty(), "{name}: {receipt:?}");
        environment
            .publication
            .store
            .conn
            .execute(|conn| conn.execute_batch(mutation))
            .unwrap();
        let output = environment
            .route_probe(fixture.project_dyn().as_ref(), revision)
            .unwrap();
        assert!(output.contains(reason), "{name}: {output}");
        assert!(!output.contains("Cancelled"), "{name}: {output}");
    }
}

#[test]
fn stopped_python_native_half_remains_cancelled() {
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
    use brokk_bifrost_core::analyzer::usages::resolution_session::{
        BoundedResolution, ResolutionSession,
    };

    let fixture = InlineTestProject::with_language(Language::Python)
        .file("src/probe.py", "from pkg import value\nvalue\n")
        .file("src/pkg.py", "value = 1\n")
        .build();
    let directory = tempfile::tempdir().unwrap();
    let environment = PythonNativeEnvironment::open(
        &directory.path().join("native.db"),
        fixture.root(),
        profile(),
    )
    .unwrap();
    let revision = environment.publish_project(fixture.project_dyn()).unwrap();
    let receipt = environment
        .reconcile(revision, &CancellationToken::default())
        .unwrap();
    assert!(receipt.failed.is_empty(), "{receipt:?}");
    let budget = ReceiverAnalysisBudget {
        max_summary_expansions: usize::MAX,
        max_resolution_rounds: usize::MAX,
        ..ReceiverAnalysisBudget::default()
    };
    let baseline = ResolutionSession::bounded(budget, None);
    environment
        .route_probe_in_session(fixture.project_dyn().as_ref(), revision, &baseline)
        .unwrap();
    let work = baseline.finish(()).work();
    let mut stopped_demand = false;
    for cutoff in 0..work.scope_nodes {
        let cancellation = CancellationToken::cancel_after_checks_for_test(cutoff);
        let session = ResolutionSession::bounded(budget, Some(&cancellation));
        let result =
            environment.route_probe_in_session(fixture.project_dyn().as_ref(), revision, &session);
        if result.as_ref().err().is_some_and(|error| {
            error
                .to_string()
                .contains("Python reference probe cancelled")
        }) {
            assert!(matches!(
                session.finish(result),
                BoundedResolution::Cancelled { .. }
            ));
            stopped_demand = true;
            break;
        }
    }
    assert!(
        stopped_demand,
        "a cancellation cutoff must stop a demand half; baseline={work:?}"
    );
}

#[test]
fn python_owner_hook_cache_hit_preserves_selected_read_ledger() {
    use super::super::PythonAnalyzer;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    use brokk_bifrost_analysis::analyzer::resolution::FactDemandResolution;
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store;
    use brokk_bifrost_analysis::analyzer::{
        AnalyzerQueryScope, IAnalyzer, WorkspaceAnalyzer, capture_query_reads,
    };
    use brokk_bifrost_store::analyzer::store::AnalyzerStore;

    let source =
        "class C:\n    def field(self): pass\n\ndef f():\n    x = C()\n    x.field\n    x.field\n";
    let fixture = InlineTestProject::with_language(Language::Python)
        .file("src/probe.py", source)
        .build();
    let directory = tempfile::tempdir().unwrap();
    let environment = PythonNativeEnvironment::open(
        &directory.path().join("native.db"),
        fixture.root(),
        profile(),
    )
    .unwrap();
    let (revision, _) = build(&environment, &fixture);
    let project = fixture.project_dyn();
    let store = AnalyzerStore::open_persistent(&directory.path().join("workspace.db")).unwrap();
    let context = store_context_from_store(project.as_ref(), std::sync::Arc::new(store), false);
    let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
        project.clone(),
        Default::default(),
        context,
    )
    .unwrap();
    let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
    assert!(python.supports_selected_read_recording());
    let _scope = AnalyzerQueryScope::new(python);
    brokk_bifrost_analysis::native_resolution_test_support::with_recorded_python_native_operation(
        &environment.publication,
        project.as_ref(),
        revision,
        python,
        |operation, summary, cancellation| {
            let run = |warm: bool| {
                operation.python_native_member_reads_for_test(
                    summary,
                    environment.publication.profile.python_version,
                    cancellation,
                    |spans, resolve| {
                        let occurrences = spans
                            .iter()
                            .enumerate()
                            .filter_map(|(i, (path, start, end))| {
                                (path == "src/probe.py"
                                    && source.get(*start..*end) == Some("field")
                                    && *start > source.find("x = C()").unwrap())
                                .then_some(i)
                            })
                            .collect::<Vec<_>>();
                        assert_eq!(occurrences.len(), 2, "reference spans: {spans:?}");
                        let warmup = if warm {
                            Some(resolve(occurrences[0])?)
                        } else {
                            None
                        };
                        let (measured, ledger) =
                            capture_query_reads(python, || resolve(occurrences[1]));
                        Ok((warmup, measured?, ledger))
                    },
                )
            };
            let (cold_warmup, (cold, cold_reads), cold_ledger) = run(false)?;
            assert!(cold_warmup.is_none());
            let (warmup, (warm, warm_reads), warm_ledger) = run(true)?;
            let (_, warmup_reads) = warmup.expect("warmup reference was resolved");
            let (FactDemandResolution::Ready(cold), FactDemandResolution::Ready(warm)) =
                (cold, warm)
            else {
                panic!("expected resolved answers")
            };
            assert_eq!(cold.binding().targets(), warm.binding().targets());
            assert_eq!(cold.completion(), warm.completion());
            // Real selected services leave one UnsupportedSemantic reason; this checks cold/warm ledger neutrality, not completeness.
            let brokk_bifrost_analysis::analyzer::resolution::ResolutionCompletion::Incomplete(reasons) = cold.completion() else {
                panic!("expected the fixture's unsupported-semantic completion");
            };
            assert_eq!(reasons.iter().count(), 1);
            assert!(matches!(reasons.iter().next(), Some(brokk_bifrost_analysis::analyzer::resolution::ResolutionIncompleteReason::UnsupportedSemantic(_))));
            assert!(!cold.binding().targets().is_empty());
            assert!(
                !cold_ledger.keys().is_empty(),
                "the real selected recorder must be active"
            );
            assert_eq!(cold_ledger.keys(), warm_ledger.keys());
            assert_eq!(
                cold_ledger.unattributed_reads(),
                warm_ledger.unattributed_reads()
            );
            assert_eq!(
                cold_ledger.execution_dependences(),
                warm_ledger.execution_dependences()
            );
            assert!(
                cold_reads.iter().any(|(_, hit)| !hit),
                "cold hook must miss: {cold_reads:?}"
            );
            assert!(
                warm_reads.iter().any(|(owners, hit)| *hit
                    && warmup_reads
                        .iter()
                        .any(|(earlier, _)| owners.iter().any(|owner| earlier.contains(owner)))),
                "warm hook must reuse a warmup owner: warmup={warmup_reads:?}, warm={warm_reads:?}"
            );
            Ok(())
        },
    )
    .unwrap();
}

#[test]
#[hardwon(
    "#21881: a source subset whose ancestor manifest lies outside the source set lost the manifest to unavailable evidence"
)]
fn a_source_subset_captures_an_ancestor_manifest_outside_the_source_set() {
    use brokk_bifrost_core::analyzer::project::{FileSetProject, FilesystemProject};
    use std::sync::Arc;

    let fixture = InlineTestProject::with_language(Language::Python)
        .file(
            "pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere = ['src']\n",
        )
        .file("src/pkg/a.py", "x = 1\n")
        .file("src/pkg/b.py", "y = 2\n")
        .build();
    // The source set holds one file; the live delegate is the full build
    // authority that owns the manifest outside it.
    let delegate = Arc::new(FilesystemProject::new(fixture.root()).unwrap());
    let project: Arc<dyn brokk_bifrost_core::analyzer::project::Project> = Arc::new(
        FileSetProject::new(fixture.root(), [PathBuf::from("src/pkg/a.py")])
            .with_project_build(delegate),
    );
    let environment = PythonNativeEnvironment::open(
        &fixture.root().join("subset.db"),
        fixture.root(),
        workspace_profile(),
    )
    .unwrap();
    let revision = environment.publish_project(project).unwrap();
    let unavailable: i64 = environment.publication.store.conn.execute(|conn| {
        conn.query_row(
            "SELECT count(*) FROM workspace_unavailable_configuration_inputs",
            [],
            |row| row.get(0),
        )
        .unwrap()
    });
    assert_eq!(unavailable, 0, "the manifest is readable, not unavailable");
    assert!(
        environment
            .reconcile(revision, &CancellationToken::default())
            .unwrap()
            .failed
            .is_empty()
    );
    let rendered = environment.render(revision).unwrap();
    assert!(
        rendered.contains("pkg.a | module"),
        "the outside manifest sets the source root: {rendered}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21881: one source blob can have an unresolved and a placed Python mount"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: inspect projection rows in a regression fixture"
)]
fn python_unresolved_mount_preserves_shared_blob_and_healthy_name() {
    use super::super::PythonAnalyzer;
    use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store;
    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
    use brokk_bifrost_store::analyzer::store::AnalyzerStore;
    for (bad, good) in [("bad", "good"), ("zbad", "agood")] {
        for (manifest_name, broken, repaired) in [
            (
                "pyproject.toml",
                &b"[broken"[..],
                "[tool.setuptools.packages.find]\nwhere=['src']\n",
            ),
            (
                "pyproject.toml",
                &b"[tool.setuptools.packages.find]\nwhere=['src', 7]\n"[..],
                "[tool.setuptools.packages.find]\nwhere=['src']\n",
            ),
            (
                "pyproject.toml",
                &b"[tool.setuptools.package-dir]\npkg='src'\n"[..],
                "[tool.setuptools.packages.find]\nwhere=['src']\n",
            ),
            (
                "pyproject.toml",
                &b"# \xff\n"[..],
                "[tool.setuptools.packages.find]\nwhere=['src']\n",
            ),
            (
                "setup.py",
                &b"from setuptools import setup\nsetup("[..],
                "from setuptools import setup\nsetup(packages=['x'], package_dir={'': 'src'})\n",
            ),
            (
                "setup.py",
                &b"from setuptools import setup\nsetup(packages=discover())\n"[..],
                "from setuptools import setup\nsetup(packages=['x'], package_dir={'': 'src'})\n",
            ),
        ] {
            let bad_manifest = format!("{bad}/{manifest_name}");
            let good_manifest = format!("{good}/pyproject.toml");
            let bad_file = format!("{bad}/src/x.py");
            let good_file = format!("{good}/src/y.py");
            let bad_init = format!("{bad}/__init__.py");
            let fixture = InlineTestProject::with_language(Language::Python)
                .file(&bad_manifest, "[broken")
                .file(
                    &good_manifest,
                    "[tool.setuptools.packages.find]\nwhere=['src']\n",
                )
                .file(&bad_file, "class Widget: pass\n")
                .file(&good_file, "class Widget: pass\n")
                .file(&bad_init, "")
                .build();
            std::fs::write(fixture.root().join(&bad_manifest), broken).unwrap();
            let project = fixture.certified_project_dyn();
            let directory = tempfile::tempdir().unwrap();
            let store = AnalyzerStore::open_persistent(&directory.path().join("test.db")).unwrap();
            let context =
                store_context_from_store(project.as_ref(), std::sync::Arc::new(store), false);
            let store = context.store.clone();
            let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
                project,
                Default::default(),
                context,
            )
            .unwrap();
            crate::prepare_python_workspace_for_test(&workspace);
            let analyzer = &resolve_analyzer::<PythonAnalyzer>(workspace.analyzer())
                .unwrap()
                .inner;
            assert!(analyzer.declarations(&fixture.file(&bad_file)).is_empty());
            assert!(
                analyzer
                    .declarations(&fixture.file(&good_file))
                    .iter()
                    .any(|unit| unit.fq_name() == "y.Widget")
            );
            assert!(
                analyzer
                    .definitions("y.Widget")
                    .any(|unit| unit.source() == &fixture.file(&good_file))
            );
            assert!(analyzer.definitions("Widget").next().is_none());
            let bad_source = fixture.file(&bad_file);
            let good_source = fixture.file(&good_file);
            let candidates = analyzer.lookup_declarations_by_identifier("Widget");
            assert!(candidates.iter().all(|unit| unit.source() != &bad_source));
            assert!(candidates.iter().any(|unit| unit.source() == &good_source));
            let batch = analyzer.declarations_of_files(&[bad_source.clone(), good_source.clone()]);
            assert!(batch.get(&bad_source).is_none_or(BTreeSet::is_empty));
            assert!(
                batch
                    .get(&good_source)
                    .is_some_and(|units| units.iter().any(|unit| unit.fq_name() == "y.Widget"))
            );
            let bad_module =
                brokk_bifrost_python::declarations::module_code_unit_from_name(&bad_source, "x")
                    .unwrap();
            assert!(analyzer.direct_children(&bad_module).is_empty());
            let sql =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
                    .read_conn()
                    .unwrap();
            let select = |path: &str| {
                sql.query_row(
            "SELECT blob_oid, definition_inventory_state, (SELECT count(*) FROM workspace_file_anchor_rows a WHERE a.file_version_id=v.file_version_id), (SELECT count(*) FROM workspace_file_definition_name_rows n WHERE n.file_version_id=v.file_version_id) FROM workspace_file_versions v WHERE lang='python' AND input_kind='source' AND valid_until IS NULL AND rel_path=?1",
            [path], |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?, row.get::<_, i64>(2)?, row.get::<_, i64>(3)?)),
        ).unwrap()
            };
            let bad_row = select(&bad_file);
            let good_row = select(&good_file);
            let empty_row = select(&bad_init);
            assert_eq!(bad_row.0, good_row.0, "same source bytes share their blob");
            let blob_count: i64 = sql
                .query_row(
                    "SELECT count(*) FROM blobs WHERE lang='python' AND blob_oid=?1",
                    [&bad_row.0],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(blob_count, 1, "one content blob is retained");
            for path in [&bad_file, &bad_init] {
                let path_rows: i64 = sql.query_row("SELECT count(*) FROM workspace_file_path_symbol_rows p JOIN workspace_file_versions v ON v.file_version_id=p.file_version_id WHERE v.lang='python' AND v.valid_until IS NULL AND v.rel_path=?1", [path], |row| row.get(0)).unwrap();
                assert_eq!(path_rows, 0, "unplaced file has no path symbol: {path}");
            }
            assert_eq!(
                (&bad_row.1, bad_row.2, bad_row.3),
                (&Some("unresolved_anchor".to_owned()), 0, 0)
            );
            assert_eq!(
                (&empty_row.1, empty_row.2, empty_row.3),
                (&Some("unresolved_anchor".to_owned()), 0, 0)
            );
            assert!(good_row.2 > 0 && good_row.3 > 0, "{good_row:?}");
            let gap_count: i64 = sql.query_row("SELECT count(*) FROM resolution_unit_summary_gaps WHERE gap_kind='python_manifest_unknown' AND subject=?1", [&bad_file], |row| row.get(0)).unwrap();
            assert!(
                gap_count > 0,
                "the staged summary must retain the unknown placement"
            );
            drop(sql);
            if manifest_name == "pyproject.toml" && broken == b"[broken" {
                // A published generation is immutable, so the dirty write uses a
                // path the generation does not select, under the same unresolved
                // mount, with content no stored blob has.
                let changed = "class Widget: pass\n# dirty content\n";
                let file = fixture.file(format!("{bad}/src/dirty.py"));
                file.write(changed).unwrap();
                let changed_oid =
                    git2::Oid::hash_object(git2::ObjectType::Blob, changed.as_bytes()).unwrap();
                let concrete = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    store.as_ref(),
                );
                concrete.conn.execute(|conn| conn.execute_batch("CREATE TEMP TRIGGER issue_21881_dirty BEFORE INSERT ON blobs WHEN NEW.lang='python' BEGIN SELECT RAISE(FAIL, 'forced write failure'); END;").unwrap());
                analyzer
                    .parse_and_store_transient_for_test(&file, changed_oid, changed.to_owned())
                    .expect("transient parse retains source facts");
                assert!(
                    !analyzer.state.dirty_snapshot().is_empty(),
                    "failed write must remain dirty"
                );
                assert!(
                    analyzer.declarations(&file).is_empty(),
                    "dirty content must not acquire a fallback identity"
                );
                concrete.conn.execute(|conn| {
                    conn.execute_batch("DROP TRIGGER issue_21881_dirty")
                        .unwrap()
                });
                let key =
                    TreeSitterAnalyzer::<PythonAdapter>::transient_cache_key(changed_oid, &file);
                analyzer.state.force_dirty_retry_for_test(&key);
                assert!(
                    analyzer.retry_dirty_file_state(&key, "python").is_some(),
                    "dirty source must be repairable"
                );
                assert!(
                    analyzer.declarations(&file).is_empty(),
                    "repaired content still lacks placement"
                );
            }
            let manifest = fixture.file(&bad_manifest);
            manifest.write(repaired).unwrap();
            let workspace = workspace.update(&BTreeSet::from([manifest.clone()]));
            crate::prepare_python_workspace_for_test(&workspace);
            let analyzer = &resolve_analyzer::<PythonAnalyzer>(workspace.analyzer())
                .unwrap()
                .inner;
            assert!(
                analyzer
                    .declarations(&fixture.file(&bad_file))
                    .iter()
                    .any(|unit| unit.fq_name() == "x.Widget")
            );
            assert!(
                analyzer
                    .definitions("y.Widget")
                    .any(|unit| unit.source() == &fixture.file(&good_file))
            );
            std::fs::write(manifest.abs_path(), broken).unwrap();
            let workspace = workspace.update(&BTreeSet::from([manifest]));
            crate::prepare_python_workspace_for_test(&workspace);
            let analyzer = &resolve_analyzer::<PythonAnalyzer>(workspace.analyzer())
                .unwrap()
                .inner;
            assert!(analyzer.declarations(&fixture.file(&bad_file)).is_empty());
            assert!(analyzer.definitions("x.Widget").next().is_none());
            assert!(
                analyzer
                    .definitions("y.Widget")
                    .any(|unit| unit.source() == &fixture.file(&good_file))
            );
            drop(workspace);
            let project = fixture.certified_project_dyn();
            let context = store_context_from_store(project.as_ref(), store, false);
            let reopened = WorkspaceAnalyzer::build_with_store_context_for_test(
                project,
                Default::default(),
                context,
            )
            .unwrap();
            crate::prepare_python_workspace_for_test(&reopened);
            let analyzer = &resolve_analyzer::<PythonAnalyzer>(reopened.analyzer())
                .unwrap()
                .inner;
            assert!(analyzer.declarations(&fixture.file(&bad_file)).is_empty());
            assert!(
                analyzer
                    .definitions("y.Widget")
                    .any(|unit| unit.source() == &fixture.file(&good_file))
            );
        }
    }
}

#[cfg(unix)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21881: unavailable packaging and package markers cannot place Python declarations"
)]
fn python_unavailable_manifest_or_marker_withholds_only_its_mount() {
    use super::super::PythonAnalyzer;
    use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
    use std::os::unix::fs::symlink;

    for name in ["pyproject.toml", "__init__.py"] {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("bad/src/x.py", "class Widget: pass\n")
            .file(
                "good/pyproject.toml",
                "[tool.setuptools.packages.find]\nwhere=['src']\n",
            )
            .file("good/src/y.py", "class Widget: pass\n")
            .build();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join(name);
        std::fs::write(&target, "outside\n").unwrap();
        let parent = if name == "__init__.py" {
            "bad/src"
        } else {
            "bad"
        };
        symlink(target, fixture.root().join(parent).join(name)).unwrap();
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            fixture.certified_project_dyn(),
            Default::default(),
        )
        .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let analyzer = &resolve_analyzer::<PythonAnalyzer>(workspace.analyzer())
            .unwrap()
            .inner;
        assert!(
            analyzer
                .declarations(&fixture.file("bad/src/x.py"))
                .is_empty(),
            "{name}"
        );
        assert!(
            analyzer
                .definitions("y.Widget")
                .any(|unit| unit.source() == &fixture.file("good/src/y.py")),
            "{name}"
        );
        assert!(analyzer.definitions("Widget").next().is_none(), "{name}");
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21881: unpublished Python overlays cannot invent an anchor for an unknown root"
)]
fn python_unpublished_overlay_with_unknown_manifest_has_no_declarations() {
    use super::super::PythonAnalyzer;
    use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    use brokk_bifrost_analysis::analyzer::tree_identity::{HostExternalContext, TreeScope};
    use brokk_bifrost_analysis::revision_input::image::{
        RevisionImageProject, RevisionObjectDatabase,
    };
    use brokk_bifrost_analysis::revision_input::tree_builder::{SyntheticTreeBuilder, TreeChange};
    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

    let fixture = InlineTestProject::with_language(Language::Python)
        .file(
            "good/pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere=['src']\n",
        )
        .file("good/src/y.py", "class Widget: pass\n")
        .build();
    let objects = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
    let changes = [
        (
            "good/pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere=['src']\n",
        ),
        ("good/src/y.py", "class Widget: pass\n"),
        ("bad/pyproject.toml", "[broken"),
        ("bad/src/x.py", "class Widget: pass\n"),
    ]
    .into_iter()
    .map(|(path, source)| TreeChange::UpsertBytes {
        rel_path: path.into(),
        bytes: source.as_bytes().to_vec(),
        mode: 0o100644,
    })
    .collect::<Vec<_>>();
    let tree = SyntheticTreeBuilder::build(&objects, None, &changes).unwrap();
    let image: Arc<dyn brokk_bifrost_core::analyzer::project::Project> = Arc::new(
        RevisionImageProject::from_tree(
            objects,
            tree,
            fixture.root().to_path_buf(),
            TreeScope::Whole,
            HostExternalContext {
                host_root: Some(fixture.root().to_path_buf()),
                ..Default::default()
            },
            Vec::new(),
            None,
        )
        .unwrap(),
    );
    let overlay = WorkspaceAnalyzer::build_ephemeral_footgun(image, Default::default()).unwrap();
    let analyzer = &resolve_analyzer::<PythonAnalyzer>(overlay.analyzer())
        .unwrap()
        .inner;
    assert!(
        analyzer
            .declarations(&fixture.file("bad/src/x.py"))
            .is_empty()
    );
    assert!(analyzer.definitions("Widget").next().is_none());
    assert!(
        analyzer
            .declarations(&fixture.file("good/src/y.py"))
            .iter()
            .any(|unit| unit.fq_name() == "y.Widget")
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21881: python_workspace_module_exists stays true when a packaging root is unavailable"
)]
fn python_workspace_module_exists_stays_true_for_an_unavailable_packaging_root() {
    use crate::analyzer::PythonAnalyzer;
    use crate::analyzer::python::lookup_helpers::python_workspace_module_exists;
    use brokk_bifrost_analysis::analyzer::AnalyzerDefinitionLookup;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

    let fixture = InlineTestProject::with_language(Language::Python)
        .file("pkg/pyproject.toml", "[broken")
        .file("pkg/src/app/mod.py", "def f(): pass\n")
        .build();
    let workspace = fixture.workspace_analyzer(Default::default());
    let analyzer = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
    let support = AnalyzerDefinitionLookup::new(workspace.analyzer(), Language::None);
    assert!(python_workspace_module_exists(
        analyzer, &support, "app.mod"
    ));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21881: unresolved Python mounts must make bounded symbol and child hydration incomplete"
)]
fn python_unresolved_mount_bounded_queries_are_incomplete() {
    use super::super::PythonAnalyzer;
    use brokk_bifrost_analysis::IAnalyzer;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    use brokk_bifrost_analysis::analyzer::{SearchSymbolPatternBatch, WorkspaceAnalyzer};
    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
    let valid = "[tool.setuptools.packages.find]\nwhere=['src']\n";
    let fixture = InlineTestProject::with_language(Language::Python)
        .file("bad/pyproject.toml", valid)
        .file(
            "bad/src/mod.py",
            "class HiddenTarget:\n    def method(self): pass\n",
        )
        .file("good/pyproject.toml", valid)
        .file("good/src/visible.py", "class VisibleTarget: pass\n")
        .build();
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        fixture.certified_project_dyn(),
        Default::default(),
    )
    .unwrap();
    let analyzer = &resolve_analyzer::<PythonAnalyzer>(workspace.analyzer())
        .unwrap()
        .inner;
    let hidden = analyzer
        .declarations(&fixture.file("bad/src/mod.py"))
        .into_iter()
        .find(|u| u.identifier() == "HiddenTarget")
        .unwrap();
    let manifest = fixture.file("bad/pyproject.toml");
    manifest.write("[broken").unwrap();
    let broken = workspace.update(&BTreeSet::from([manifest.clone()]));
    let analyzer = &resolve_analyzer::<PythonAnalyzer>(broken.analyzer())
        .unwrap()
        .inner;
    let patterns = SearchSymbolPatternBatch::compile(vec!["Target".to_owned()], false, None);
    let mixed = analyzer.search_symbol_candidates(&patterns, None);
    assert!(!mixed.complete, "{mixed:?}");
    assert!(
        mixed
            .rows
            .iter()
            .any(|row| row.code_unit.identifier() == "VisibleTarget"),
        "{mixed:?}"
    );
    let patterns = SearchSymbolPatternBatch::compile(vec!["HiddenTarget".to_owned()], false, None);
    let missing = analyzer.search_symbol_candidates(&patterns, None);
    assert!(!missing.complete, "{missing:?}");
    let children = analyzer.direct_children_limited(&hidden, 32);
    assert!(!children.complete, "{children:?}");
    manifest.write(valid).unwrap();
    let repaired = broken.update(&BTreeSet::from([manifest]));
    let analyzer = &resolve_analyzer::<PythonAnalyzer>(repaired.analyzer())
        .unwrap()
        .inner;
    assert!(analyzer.search_symbol_candidates(&patterns, None).complete);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21881: one unresolved shared-blob mount leaves bounded hydration incomplete without dropping healthy mounts"
)]
fn python_query_resolver_preserves_healthy_mount_and_reports_incomplete() {
    use brokk_bifrost_analysis::analyzer::store::declaration_candidates::{
        CandidateRow, RelationalUnitFq,
    };
    use brokk_bifrost_analysis::analyzer::store::language_adapter::StoreLanguageAdapter;
    use brokk_bifrost_analysis::analyzer::store::liveness::{LivePathEntry, LivePathMap};
    use brokk_bifrost_analysis::analyzer::store::query::QueryResolver;
    use brokk_bifrost_analysis::analyzer::store::{CandidateFlags, SearchCandidateNameRow};
    use brokk_bifrost_core::analyzer::fq_name::{FqName, SegmentKind};
    use brokk_bifrost_core::analyzer::model::{CodeUnitType, PackageAnchor};
    use brokk_bifrost_core::gitblob::ParseVariant;
    struct Adapter;
    impl StoreLanguageAdapter for Adapter {
        fn language(&self) -> Language {
            Language::Python
        }
        fn hydrate_package_anchor(
            &self,
            _: PackageAnchor,
            _: &str,
            file: &ProjectFile,
        ) -> brokk_bifrost_analysis::analyzer::store::Result<Option<FqName>> {
            if file.rel_path().starts_with("bad") {
                Err(
                    brokk_bifrost_analysis::analyzer::store::StoreError::unresolved_anchor(
                        "unknown",
                    ),
                )
            } else {
                Ok(Some(FqName::from_package_components(&["good".to_owned()])))
            }
        }
    }
    let root = tempfile::tempdir().unwrap();
    let bad = ProjectFile::new(root.path(), "bad/mod.py");
    let good = ProjectFile::new(root.path(), "good/mod.py");
    let oid = git2::Oid::zero();
    let paths = LivePathMap::default();
    paths.replace_all([
        LivePathEntry::overlay(bad, oid),
        LivePathEntry::overlay(good, oid),
    ]);
    let adapter = Adapter;
    let resolver = QueryResolver::from_snapshot(&adapter, root.path(), paths.snapshot(), &|_| {
        Some(ParseVariant::Empty)
    });
    let name = SearchCandidateNameRow {
        lang_index: 0,
        blob_oid: oid,
        variant: ParseVariant::Empty,
        unit_key: 1,
        short_name: "Widget".to_owned(),
        content_qualifier: String::new(),
        rust_tail: None,
        rust_anchor: Some(PackageAnchor::OwnModule { pop: 0 }),
    };
    let names = resolver
        .match_candidate_names_cancellable(
            &["python".to_owned()],
            &[name.clone(), name],
            |file, _| {
                if file.rel_path().starts_with("bad") {
                    Err(
                        brokk_bifrost_analysis::analyzer::store::StoreError::unresolved_anchor(
                            "unknown",
                        ),
                    )
                } else {
                    Ok(vec!["good".to_owned()])
                }
            },
            |_, _| true,
            None,
        )
        .unwrap();
    assert!(!names.complete);
    assert_eq!(names.rows.len(), 2);
    let row = CandidateRow {
        blob_oid: oid,
        variant: ParseVariant::Empty,
        lang: "python".to_owned(),
        unit_key: 1,
        kind: CodeUnitType::Class,
        short_name: "Widget".to_owned(),
        content_qualifier: String::new(),
        signature: None,
        flags: CandidateFlags {
            is_type_alias: false,
            is_top_level: true,
            in_declarations: true,
            in_definition_lookup: true,
            synthetic: false,
        },
        fq: Some(RelationalUnitFq {
            anchor: Some(PackageAnchor::OwnModule { pop: 0 }),
            package_tail_segments: 0,
            expected_segment_count: 1,
            expected_segment_bytes: 6,
            segments: vec![(SegmentKind::Type, "Widget".to_owned())],
        }),
    };
    let hydrated = resolver
        .resolve_rows_with_payload_cancellable([(row, ())], None)
        .unwrap();
    assert!(!hydrated.complete, "{hydrated:?}");
    assert_eq!(hydrated.rows.len(), 1);
    assert_eq!(hydrated.rows[0].0.fq_name(), "good.Widget");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21881: unresolved Python identities retain source facts and report declaration gaps"
)]
fn unresolved_python_content_hydration_reports_inventory_gaps() {
    use super::super::PythonAnalyzer;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, IAnalyzer, WorkspaceAnalyzer};
    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

    let fixture = InlineTestProject::with_language(Language::Python)
        .file("bad/pyproject.toml", "[broken")
        .file("bad/__init__.py", "")
        .file("bad/src/x.py", "class Widget: pass\n")
        .file(
            "good/pyproject.toml",
            "[tool.setuptools.packages.find]\nwhere=['src']\n",
        )
        .file("good/src/y.py", "class Widget: pass\n")
        .build();
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        fixture.certified_project_dyn(),
        Default::default(),
    )
    .unwrap();
    crate::prepare_python_workspace_for_test(&workspace);
    let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
    let analyzer = &python.inner;
    let bad = fixture.file("bad/src/x.py");
    let empty = fixture.file("bad/__init__.py");
    let good = fixture.file("good/src/y.py");
    for file in [&bad, &empty] {
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        assert!(analyzer.summary_file_projection(file).is_none());
        assert!(scope.store_error().is_none(), "{:?}", scope.store_error());
        assert!(
            scope.captured_read_incompleteness().iter().any(|gap| {
                matches!(
                    gap,
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceGap(_)
                )
            }),
            "{:?}",
            scope.captured_read_incompleteness()
        );
    }
    assert!(analyzer.summary_file_projection(&good).is_some());
    let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
    let batch = analyzer.declarations_of_files(&[bad.clone(), empty.clone(), good.clone()]);
    assert!(
        batch
            .get(&good)
            .is_some_and(|units| units.iter().any(|u| u.fq_name() == "y.Widget"))
    );
    assert!(batch.get(&bad).is_none_or(BTreeSet::is_empty));
    assert!(batch.get(&empty).is_none_or(BTreeSet::is_empty));
    assert!(scope.store_error().is_none());
    assert!(!scope.captured_read_incompleteness().is_empty());
    drop(scope);
    {
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        let selected = analyzer.declarations_of_files(std::slice::from_ref(&good));
        assert!(selected.get(&good).is_some_and(|units| !units.is_empty()));
        assert!(scope.captured_read_incompleteness().is_empty());
    }
    for _ in 0..2 {
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        let rows = analyzer.lookup_declarations_by_identifier("Widget");
        assert!(rows.iter().any(|unit| unit.source() == &good));
        assert!(rows.iter().all(|unit| unit.source() != &bad));
        assert!(!scope.captured_read_incompleteness().is_empty());
    }
    {
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        let rows = analyzer.all_declarations().collect::<Vec<_>>();
        assert!(rows.iter().any(|unit| unit.source() == &good));
        assert!(rows.iter().all(|unit| unit.source() != &bad));
        assert!(!scope.captured_read_incompleteness().is_empty());
    }
    for prefetch in [false, true, false] {
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        if prefetch {
            analyzer.prefetch_definitions(&["y.Widget".to_owned()]);
        }
        assert!(
            analyzer
                .definitions("y.Widget")
                .any(|unit| unit.source() == &good)
        );
        assert!(!scope.captured_read_incompleteness().is_empty());
        assert!(scope.store_error().is_none());
    }
    for provider in [python as &dyn IAnalyzer, analyzer as &dyn IAnalyzer] {
        let inventory = provider
            .workspace_declarations_with_primary_ranges(&CancellationToken::new())
            .unwrap();
        assert!(
            inventory.completeness.partial_files.contains(&bad),
            "{inventory:?}"
        );
        assert!(
            inventory.completeness.partial_files.contains(&empty),
            "{inventory:?}"
        );
        assert!(
            !inventory.completeness.partial_files.contains(&good),
            "{inventory:?}"
        );
        assert!(
            inventory
                .rows
                .iter()
                .any(|(unit, _)| unit.fq_name() == "y.Widget")
        );
    }
    assert!(analyzer.selected_file_real_declarations(&bad).is_err());
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21881: an empty root initializer does not report an unresolved declaration anchor"
)]
fn healthy_empty_root_initializer_has_no_unresolved_gap() {
    use super::super::PythonAnalyzer;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, WorkspaceAnalyzer};
    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

    let fixture = InlineTestProject::with_language(Language::Python)
        .file("__init__.py", "")
        .build();
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        fixture.certified_project_dyn(),
        Default::default(),
    )
    .unwrap();
    crate::prepare_python_workspace_for_test(&workspace);
    let analyzer = &resolve_analyzer::<PythonAnalyzer>(workspace.analyzer())
        .unwrap()
        .inner;
    let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
    assert!(
        analyzer
            .summary_file_projection(&fixture.file("__init__.py"))
            .is_some()
    );
    assert!(scope.store_error().is_none());
    assert!(scope.captured_read_incompleteness().is_empty());
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21881: an empty unresolved Python file reports a declaration inventory gap"
)]
fn empty_unresolved_initializer_alone_reports_inventory_gap() {
    use super::super::PythonAnalyzer;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, WorkspaceAnalyzer};
    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

    let fixture = InlineTestProject::with_language(Language::Python)
        .file("bad/pyproject.toml", "[broken")
        .file("bad/__init__.py", "")
        .build();
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        fixture.certified_project_dyn(),
        Default::default(),
    )
    .unwrap();
    crate::prepare_python_workspace_for_test(&workspace);
    let analyzer = &resolve_analyzer::<PythonAnalyzer>(workspace.analyzer())
        .unwrap()
        .inner;
    let file = fixture.file("bad/__init__.py");
    {
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        let _ = analyzer.declarations_of_files(std::slice::from_ref(&file));
        assert!(format!("{:?}", scope.captured_read_incompleteness()).contains("bad/__init__.py"));
    }
    {
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        let _ = analyzer.all_declarations_with_primary_ranges();
        assert!(
            format!("{:?}", scope.captured_read_incompleteness()).contains("bad/pyproject.toml")
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21881: known empty package relative imports do not manufacture unknown-root gaps"
)]
fn root_relative_import_does_not_report_unknown_root() {
    use crate::analyzer::python::PythonAnalyzer;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, QueryScope, WorkspaceAnalyzer};
    use brokk_bifrost_core::analyzer::capabilities::{
        ImportAnalysisProvider, WorkspaceImportGapCause,
    };

    let fixture = InlineTestProject::with_language(Language::Python)
        .file("top.py", "from . import relative_script\n")
        .file("relative_script.py", "VALUE = 1\n")
        .file("good/__init__.py", "")
        .file("good/client.py", "from . import relative_script\n")
        .file("good/relative_script.py", "VALUE = 2\n")
        .file("bad/pyproject.toml", "[broken")
        .file("bad/pkg/__init__.py", "")
        .file("bad/pkg/client.py", "from . import relative_script\n")
        .file("bad/pkg/relative_script.py", "VALUE = 3\n")
        .build();
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        fixture.certified_project_dyn(),
        Default::default(),
    )
    .unwrap();
    crate::prepare_python_workspace_for_test(&workspace);
    let analyzer = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
    let scope = AnalyzerQueryScope::new(analyzer);
    let answer = |path: &str| {
        let file = fixture.file(path);
        let infos = analyzer.import_info_of(scope.token(), &file);
        assert!(!infos.is_empty(), "fixture must exercise an import");
        analyzer.workspace_imported_files_from_infos(&file, &infos)
    };
    let top = answer("top.py");
    assert!(top.gaps.is_empty(), "{top:?}");
    let good = answer("good/client.py");
    assert!(good.gaps.is_empty(), "{good:?}");
    assert!(
        good.files
            .contains(&fixture.file("good/relative_script.py")),
        "{good:?}"
    );
    let bad = answer("bad/pkg/client.py");
    assert!(
        bad.gaps
            .iter()
            .any(|gap| { gap.cause == WorkspaceImportGapCause::PythonImportRootUnavailable }),
        "{bad:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21881: module spelling lookup keeps unrelated workspace inventory out of its receipt"
)]
fn python_module_spelling_receipt_is_language_scoped() {
    use crate::analyzer::python::PythonAnalyzer;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    use brokk_bifrost_analysis::analyzer::read_ledger::{
        LookupQuestion, ReadKey, WorkspaceFactFamily,
    };
    use brokk_bifrost_analysis::analyzer::{
        AnalyzerQueryScope, WorkspaceAnalyzer, capture_query_reads,
    };
    use brokk_bifrost_python::source_support::resolve_module_code_unit;

    let fixture = InlineTestProject::with_language(Language::Python)
        .file("client.py", "import pkg.mod\n")
        .file("pkg/__init__.py", "")
        .file("pkg/mod.py", "class Target: pass\n")
        .file("pkg/pyproject.toml", "[project]\nname = 'demo'\n")
        .build();
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        fixture.certified_project_dyn(),
        Default::default(),
    )
    .unwrap();
    crate::prepare_python_workspace_for_test(&workspace);
    let analyzer = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
    let _scope = AnalyzerQueryScope::new(analyzer);
    let (unit, reads) = capture_query_reads(analyzer, || {
        resolve_module_code_unit(analyzer, Some(&fixture.file("client.py")), "pkg.mod")
    });
    assert_eq!(unit.unwrap().source(), &fixture.file("pkg/mod.py"));
    assert!(
        !reads.keys().iter().any(|key| matches!(
            key,
            ReadKey::Lookup {
                question: LookupQuestion::WorkspaceFact {
                    family: WorkspaceFactFamily::WorkspaceFileInventory,
                    ..
                },
                ..
            }
        )),
        "{reads:?}"
    );
    let before = analyzer
        .workspace_authority_answer(WorkspaceFactFamily::PythonModuleSpellings)
        .expect("healthy spelling authority");
    fixture.file("new.py").write("value = 1\n").unwrap();
    let changed = workspace.update(&BTreeSet::from([fixture.file("new.py")]));
    let changed_analyzer = resolve_analyzer::<PythonAnalyzer>(changed.analyzer()).unwrap();
    let after = changed_analyzer
        .workspace_authority_answer(WorkspaceFactFamily::PythonModuleSpellings)
        .expect("updated spelling authority");
    assert_ne!(before, after);
    std::fs::remove_file(fixture.file("new.py").abs_path()).unwrap();
    let removed = changed.update(&BTreeSet::from([fixture.file("new.py")]));
    let removed_analyzer = resolve_analyzer::<PythonAnalyzer>(removed.analyzer()).unwrap();
    let restored = removed_analyzer
        .workspace_authority_answer(WorkspaceFactFamily::PythonModuleSpellings)
        .expect("removed-file spelling authority");
    assert_eq!(before, restored);
    std::fs::remove_file(fixture.file("pkg/pyproject.toml").abs_path()).unwrap();
    std::fs::create_dir(fixture.file("pkg/pyproject.toml").abs_path()).unwrap();
    let broken = removed.update(&BTreeSet::from([fixture.file("pkg/pyproject.toml")]));
    let broken_analyzer = resolve_analyzer::<PythonAnalyzer>(broken.analyzer()).unwrap();
    let broken_digest = broken_analyzer
        .workspace_authority_answer(WorkspaceFactFamily::PythonModuleSpellings)
        .expect("unknown-root spelling authority");
    assert_ne!(restored, broken_digest);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21881: a failed Python listing cannot certify a complete module-spelling authority"
)]
fn unavailable_python_listing_withholds_module_resolution() {
    use crate::analyzer::python::PythonAnalyzer;
    use brokk_bifrost_core::analyzer::project::Project;
    use brokk_bifrost_core::analyzer::project_reads::{ProjectReadSlot, ReadCapability};
    use brokk_bifrost_python::source_support::{PythonSource, resolve_module_code_unit};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct FailingProject {
        delegate: Arc<dyn Project>,
        project_reads: ProjectReadSlot,
        fail: Arc<AtomicBool>,
        calls: Arc<AtomicUsize>,
    }
    impl Project for FailingProject {
        fn root(&self) -> &Path {
            self.delegate.root()
        }
        fn analyzer_languages(&self) -> BTreeSet<Language> {
            self.delegate.analyzer_languages()
        }
        fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
            if self.fail.load(Ordering::Relaxed) {
                return Err(std::io::Error::other("listing"));
            }
            self.delegate.all_files()
        }
        fn all_files_shared(&self) -> std::io::Result<Arc<BTreeSet<ProjectFile>>> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.fail.load(Ordering::Relaxed) {
                return Err(std::io::Error::other("listing"));
            }
            self.delegate.all_files_shared()
        }
        fn analyzable_files(&self, lang: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
            self.delegate.analyzable_files(lang)
        }
        fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
            self.delegate.file_by_rel_path(path)
        }
        fn project_read_slot(&self) -> Option<&ProjectReadSlot> {
            Some(&self.project_reads)
        }
        fn install_read_recorder(&self, capability: ReadCapability) -> bool {
            self.delegate.install_read_recorder(capability.clone());
            self.project_reads.install(capability);
            true
        }
    }
    let fixture = InlineTestProject::with_language(Language::Python)
        .file("client.py", "import target\n")
        .file("target.py", "class Target: pass\n")
        .build();
    let fail = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicUsize::new(0));
    let project = Arc::new(FailingProject {
        delegate: fixture.project_dyn(),
        project_reads: ProjectReadSlot::default(),
        fail: Arc::clone(&fail),
        calls: Arc::clone(&calls),
    });
    let analyzer = PythonAnalyzer::new(project);
    fail.store(true, Ordering::Relaxed);
    let spellings = analyzer.module_spellings();
    assert!(spellings.listing_unavailable());
    use brokk_bifrost_analysis::analyzer::read_ledger::WorkspaceFactFamily;
    assert!(
        analyzer
            .workspace_authority_answer(WorkspaceFactFamily::PythonModuleSpellings)
            .is_none()
    );
    assert!(
        resolve_module_code_unit(&analyzer, Some(&fixture.file("client.py")), "target").is_none()
    );
    // Transient listing failures stay retryable on the same generation rather than
    // poisoning the memo; once healthy, subsequent lookups reuse the cached memo.
    fail.store(false, Ordering::Relaxed);
    let recovered = analyzer.module_spellings();
    assert!(!recovered.listing_unavailable());
    assert!(
        analyzer
            .workspace_authority_answer(WorkspaceFactFamily::PythonModuleSpellings)
            .is_some()
    );
    let after_recovery = calls.load(Ordering::Relaxed);
    assert_eq!(
        resolve_module_code_unit(&analyzer, Some(&fixture.file("client.py")), "target")
            .unwrap()
            .source(),
        &fixture.file("target.py")
    );
    assert_eq!(calls.load(Ordering::Relaxed), after_recovery);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#22691: a missing module row hid withheld Python declarations on hits and misses"
)]
fn withheld_python_module_solo_and_twin() {
    use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, WorkspaceAnalyzer};

    for twin in [false, true] {
        let mut project = InlineTestProject::with_language(Language::Python)
            .file("bad/pyproject.toml", "[broken\n")
            .file("bad/unique_mod.py", "class Widget: pass\n")
            .file("bad/foo.bar.py", "")
            .file("bad/pkg.v1/__init__.py", "")
            .file("clean.py", "class Clean: pass\n");
        if twin {
            project = project.file("unique_mod.py", "class Widget: pass\n");
        }
        let fixture = project.build();
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            fixture.certified_project_dyn(),
            Default::default(),
        )
        .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::store::StoreLanguageAdapter;
        let core = &resolve_analyzer::<super::super::PythonAnalyzer>(workspace.analyzer())
            .unwrap()
            .inner;
        let names = ["unique_mod", "foo.bar", "bar", "pkg.v1", "v1", "clean"].map(str::to_owned);
        let prefetched = {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(core);
            let batch = core.prefetch_path_symbols(&names, &[], &CancellationToken::new());
            assert!(scope.captured_read_incompleteness().is_empty());
            batch
        };
        for name in &names {
            let healthy = name == "clean";
            let expected = usize::from(healthy || (twin && name == "unique_mod"));
            let bounded = || core.lookup_path_modules_by_fqn_limited(name, 100, || true);
            let without_scope = bounded();
            assert_eq!(without_scope.complete, healthy, "{name}");
            assert_eq!(without_scope.rows.len(), expected, "{name}");
            for mode in 0..4 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(core);
                let rows = match mode {
                    0 => core.forward_path_module_fqn(name).unwrap(),
                    1 => core
                        .forward_path_module_fqns_batch(std::slice::from_ref(name))
                        .pop()
                        .unwrap()
                        .unwrap(),
                    2 => core
                        .forward_prefetched_path_module_fqn(&prefetched, name, &|file, _| {
                            core.adapter().hydrate_path_synthetic_module_unit(file)
                        })
                        .unwrap(),
                    _ => {
                        let value = bounded();
                        assert_eq!(value.complete, healthy, "{name}");
                        value.rows
                    }
                };
                assert_eq!(rows.len(), expected, "{mode}: {name}");
                let gaps = scope.captured_read_incompleteness();
                assert_eq!(gaps.is_empty(), healthy, "{mode}: {name}: {gaps:?}");
            }
        }
        {
            use brokk_bifrost_analysis::analyzer::WorkspaceFactIndex;
            let analyzer = workspace.analyzer();
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
            core.reset_workspace_path_scan_count_for_test();
            assert_eq!(analyzer.lookup_candidates_by_short_name("clean").len(), 1);
            assert!(
                analyzer
                    .lookup_candidates_by_short_name("unrelated_a")
                    .is_empty()
            );
            assert!(
                analyzer
                    .lookup_candidates_by_short_name("unrelated_b")
                    .is_empty()
            );
            assert_eq!(core.workspace_path_scan_count_for_test(), 1);
            assert!(scope.captured_read_incompleteness().is_empty());
            assert!(WorkspaceFactIndex::path_synthetic_modules_answer_digest(core).is_none());
        }
        let all = core
            .path_synthetic_modules_cancellable_for_test(None)
            .unwrap();
        assert!(!all.complete);
        assert!(
            all.rows
                .iter()
                .any(|unit| unit.source() == &fixture.file("clean.py"))
        );
        let analyzer = workspace.analyzer();
        let ranges = analyzer
            .workspace_declarations_with_primary_ranges(&CancellationToken::new())
            .unwrap();
        assert!(
            ranges
                .completeness
                .partial_files
                .contains(&fixture.file("bad/unique_mod.py"))
        );
        assert!(
            ranges
                .rows
                .iter()
                .any(|(unit, _)| unit.source() == &fixture.file("clean.py"))
        );
        for name in ["unique_mod", "unique_mod.Widget"] {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
            let hits = analyzer.get_definitions(name);
            assert_eq!(hits.len(), usize::from(twin), "{name}: {hits:?}");
            assert!(
                hits.iter()
                    .all(|hit| hit.source() == &fixture.file("unique_mod.py"))
            );
            let gaps = format!("{:?}", scope.captured_read_incompleteness());
            assert!(gaps.contains("bad/pyproject.toml"), "{name}: {gaps}");
            assert!(scope.store_error().is_none());
        }
    }
}

#[test]
fn python_withheld_identity_probe_reuses_manifest_and_preserves_outcomes_and_errors() {
    use crate::analyzer::python::PythonAdapter;
    use brokk_bifrost_analysis::analyzer::store::StoreLanguageAdapter;
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter;
    use brokk_bifrost_core::analyzer::store_error::{StoreError, StoreErrorKind};
    use std::sync::Mutex;

    struct CountingPythonProject {
        inner: Arc<dyn Project>,
        reads: Mutex<std::collections::HashMap<PathBuf, usize>>,
        injected: Mutex<Option<(PathBuf, StoreError)>>,
    }

    impl Project for CountingPythonProject {
        fn root(&self) -> &Path {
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
        fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
            self.inner.file_by_rel_path(path)
        }
        fn selected_configuration_bytes(&self, path: &Path) -> std::io::Result<Option<Vec<u8>>> {
            *self
                .reads
                .lock()
                .unwrap()
                .entry(path.to_path_buf())
                .or_default() += 1;
            if let Some((target, error)) = self.injected.lock().unwrap().as_ref()
                && target == path
            {
                return Err(std::io::Error::other(error.clone()));
            }
            self.inner.selected_configuration_bytes(path)
        }
    }

    let fixture = InlineTestProject::with_language(Language::Python)
        .file("pyproject.toml", "[project]\nname = 'demo'\n")
        .file("pkg/a/one.py", "def one(): pass\n")
        .file("pkg/a/two.py", "def two(): pass\n")
        .file("pkg/b/three.py", "def three(): pass\n")
        .file("broken/pyproject.toml", "[invalid\n")
        .file("broken/bad1.py", "def bad1(): pass\n")
        .file("broken/bad2.py", "def bad2(): pass\n")
        .file("err/pyproject.toml", "[project]\nname = 'err'\n")
        .file("err/fail.py", "def fail(): pass\n")
        .build();

    let counting = Arc::new(CountingPythonProject {
        inner: fixture.certified_project_dyn(),
        reads: Mutex::new(std::collections::HashMap::new()),
        injected: Mutex::new(None),
    });
    let project: Arc<dyn Project> = counting.clone();
    let adapter = PythonAdapter::default().for_project(project).unwrap();
    let mut probe = adapter.withheld_identity_probe();

    for rel in ["pkg/a/one.py", "pkg/a/two.py", "pkg/b/three.py"] {
        assert!(probe(&fixture.file(rel)).unwrap().is_none(), "{rel}");
    }
    for rel in ["broken/bad1.py", "broken/bad2.py"] {
        let withheld = probe(&fixture.file(rel)).unwrap().expect(rel);
        assert_eq!(
            withheld.input_path.as_deref(),
            Some("broken/pyproject.toml")
        );
        assert_eq!(withheld.detail.as_deref(), Some("InvalidToml"));
    }
    {
        let reads = counting.reads.lock().unwrap();
        assert_eq!(
            reads.get(Path::new("pyproject.toml")),
            Some(&1),
            "{reads:?}"
        );
        assert_eq!(
            reads.get(Path::new("broken/pyproject.toml")),
            Some(&1),
            "{reads:?}"
        );
    }

    for (injected, expected_kind) in [
        (StoreError::corrupt("corrupt py"), StoreErrorKind::Corrupt),
        (
            StoreError::cancelled("cancelled py"),
            StoreErrorKind::Cancelled,
        ),
    ] {
        *counting.injected.lock().unwrap() = Some((PathBuf::from("err/pyproject.toml"), injected));
        let err = probe(&fixture.file("err/fail.py")).unwrap_err();
        assert_eq!(err.kind, expected_kind);
    }
    *counting.injected.lock().unwrap() = None;
    assert!(probe(&fixture.file("err/fail.py")).unwrap().is_none());
}

#[test]
#[hardwon(
    "#22691: withheld Python files with dirty file states must stay empty across sibling readers"
)]
fn withheld_python_dirty_sibling_declaration_readers_stay_empty() {
    use super::super::PythonAnalyzer;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    use brokk_bifrost_analysis::analyzer::store::CandidateFlags;
    use brokk_bifrost_analysis::analyzer::store::declaration_candidates::CandidateRow;
    use brokk_bifrost_analysis::analyzer::store::language_adapter::StoreLanguageAdapter;
    use brokk_bifrost_analysis::analyzer::store::liveness::{LivePathEntry, LivePathMap};
    use brokk_bifrost_analysis::analyzer::store::query::QueryResolver;
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store;
    use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, WorkspaceAnalyzer};
    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
    use brokk_bifrost_core::analyzer::model::CodeUnitType;
    use brokk_bifrost_core::analyzer::store_error::{StoreError, StoreErrorKind};
    use brokk_bifrost_core::gitblob::ParseVariant;
    use brokk_bifrost_store::analyzer::store::AnalyzerStore;

    let fixture = InlineTestProject::with_language(Language::Python)
        .file("pyproject.toml", "[project]\nname = 'good'\n")
        .file(
            "good/mod.py",
            "class Good:\n    def ok(self):\n        pass\n",
        )
        .file("bad/pyproject.toml", "[broken")
        .file(
            "bad/mod.py",
            "class Hidden:\n    def secret(self):\n        pass\n",
        )
        .build();
    let project = fixture.project_dyn();
    let good = fixture.file("good/mod.py");
    let bad = fixture.file("bad/mod.py");
    let bad_source = std::fs::read_to_string(bad.abs_path()).unwrap();
    let bad_oid = git2::Oid::hash_object(git2::ObjectType::Blob, bad_source.as_bytes()).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let db_path = directory.path().join("test.db");
    let store = AnalyzerStore::open_persistent(&db_path).unwrap();
    let context = store_context_from_store(project.as_ref(), std::sync::Arc::new(store), false);
    let workspace =
        WorkspaceAnalyzer::build_with_store_context_for_test(project, Default::default(), context)
            .unwrap();
    crate::prepare_python_workspace_for_test(&workspace);
    let analyzer = &resolve_analyzer::<PythonAnalyzer>(workspace.analyzer())
        .unwrap()
        .inner;
    // Remove the withheld file's blob and fail a transient write via an
    // external SQLite connection so its FileState lives in dirty_file_states
    // while its mount is withheld.
    let db = rusqlite::Connection::open(&db_path).unwrap();
    db.execute_batch(&format!(
        "PRAGMA foreign_keys = ON;
         DELETE FROM blobs WHERE lang='python' AND blob_oid='{bad_oid}';
         CREATE TRIGGER fail_py_blob BEFORE INSERT ON blobs
         WHEN NEW.blob_oid = '{bad_oid}'
         BEGIN SELECT RAISE(ABORT, 'injected py blob write failure'); END;"
    ))
    .unwrap();
    let _ = analyzer.parse_and_store_transient_for_test(&bad, bad_oid, bad_source);
    db.execute_batch("DROP TRIGGER fail_py_blob;").unwrap();
    assert!(!analyzer.state.dirty_snapshot().is_empty());

    let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
    assert!(analyzer.declarations(&bad).is_empty());
    assert!(analyzer.declarations_named(&bad, "Hidden").is_empty());
    assert!(analyzer.top_level_declarations(&bad).is_empty());
    assert!(analyzer.location_declarations(&bad).is_empty());
    assert!(analyzer.summary_file_projection(&bad).is_none());
    let bulk = analyzer.declarations_of_files(&[good.clone(), bad.clone()]);
    assert!(!bulk[&good].is_empty());
    assert!(bulk[&bad].is_empty());
    let gaps = format!("{:?}", scope.captured_read_incompleteness());
    assert!(gaps.contains("bad/pyproject.toml"), "{gaps}");

    // QueryResolver must return operational hydration errors instead of panicking.
    struct FailingAdapter(StoreError);
    impl StoreLanguageAdapter for FailingAdapter {
        fn language(&self) -> Language {
            Language::Python
        }
        fn hydrate_package_anchor(
            &self,
            _: brokk_bifrost_core::analyzer::model::PackageAnchor,
            _: &str,
            _: &ProjectFile,
        ) -> brokk_bifrost_analysis::analyzer::store::Result<
            Option<brokk_bifrost_core::analyzer::fq_name::FqName>,
        > {
            Err(self.0.clone())
        }
    }
    let oid = git2::Oid::zero();
    let paths = LivePathMap::default();
    paths.replace_all([LivePathEntry::overlay(bad.clone(), oid)]);
    let row = CandidateRow {
        blob_oid: oid,
        variant: ParseVariant::Empty,
        lang: "python".to_owned(),
        unit_key: 1,
        kind: CodeUnitType::Class,
        short_name: "Hidden".to_owned(),
        content_qualifier: String::new(),
        signature: None,
        flags: CandidateFlags {
            is_type_alias: false,
            is_top_level: true,
            in_declarations: true,
            in_definition_lookup: true,
            synthetic: false,
        },
        fq: Some(
            brokk_bifrost_analysis::analyzer::store::declaration_candidates::RelationalUnitFq {
                anchor: Some(
                    brokk_bifrost_core::analyzer::model::PackageAnchor::OwnModule { pop: 0 },
                ),
                package_tail_segments: 0,
                expected_segment_count: 1,
                expected_segment_bytes: 6,
                segments: vec![(
                    brokk_bifrost_core::analyzer::fq_name::SegmentKind::Type,
                    "Hidden".to_owned(),
                )],
            },
        ),
    };
    for (injected, kind) in [
        (StoreError::corrupt("corrupt"), StoreErrorKind::Corrupt),
        (StoreError::cancelled("stopped"), StoreErrorKind::Cancelled),
    ] {
        let failing = FailingAdapter(injected);
        let resolver =
            QueryResolver::from_snapshot(&failing, fixture.root(), paths.snapshot(), &|_| {
                Some(ParseVariant::Empty)
            });
        assert_eq!(
            resolver
                .resolve_rows_with_payload_observing([(row.clone(), ())], |_| {})
                .unwrap_err()
                .kind,
            kind
        );
        assert_eq!(
            resolver
                .resolve_rows_with_payload_cancellable([(row.clone(), ())], None)
                .unwrap_err()
                .kind,
            kind
        );
    }
}
