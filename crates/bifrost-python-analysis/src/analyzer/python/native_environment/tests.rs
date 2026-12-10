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
    for name in [
        "setup.cfg",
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
