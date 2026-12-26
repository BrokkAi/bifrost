//! #16135: the listing of a `sources` selection records the selection.
//!
//! A scoped project states one `NotSelected` row at the workspace root even
//! when the selection is the listed tree. These tests pin the builder, the whole-tree answers through both
//! entry points (the CLI's scoped service and the MCP `run_policy` `sources`
//! argument), and the persisted policy-evaluation rows across an upgrade from
//! the old `Unknown` listing.

use super::*;
use crate::path_normalization::NormalizePath;
use crate::test_ignore_home::IsolatedIgnoreHome;
use brokk_bifrost_analysis::analyzer::store::{
    WorkspaceSnapshotId, rust_source_listing_derivation_identity,
};
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::analyzer::project::{WorkspaceFileOmission, WorkspaceFileOmissionReason};
use brokk_bifrost_policy::{
    PolicyEvaluationDate, PolicyEvaluationInput, PolicyEvaluationOptions, PolicySourceIdentity,
};
use brokk_bifrost_test_macros::hardwon;
use serde_json::json;

#[test]
#[hardwon("#18292: scoped UNC paths must be refused before any filesystem probe")]
fn scoped_unc_refused_before_probe() {
    crate::mcp_common::FAIL_PATH_PROBE.with(|fail| fail.set(true));
    let root = Path::new("C:/workspace");
    assert!(normalize_literal_source_path(r"\\attacker\share\a", root).is_err());
    assert!(normalize_source_pattern(r"\\attacker\share\*.rs", root).is_err());
    crate::mcp_common::FAIL_PATH_PROBE.with(|fail| fail.set(false));
}

#[test]
fn scoped_construction_carries_existing_listing_receipt() {
    let fixture = fixture_with_ignore(&[], false);
    let delegate = live_filesystem(&fixture.root).unwrap();
    let ((observed, guard), receipts) =
        brokk_bifrost_core::analyzer::project::measure_matcher_receipts(|| {
            let (observed, guard) = delegate.capture_construction_listing().unwrap();
            delegate.ignore_rules_digest().unwrap();
            (observed, guard)
        });
    assert!(
        observed
            .listing
            .files()
            .iter()
            .any(|file| file.rel_path() == Path::new("py/m.py"))
    );
    assert_eq!(receipts, 0, "the captured receipt must not be rebuilt");
    drop(guard);
}

#[test]
fn scoped_build_inventory_is_released_after_construction() {
    use brokk_bifrost_core::analyzer::project::ProjectBuildAuthority;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    std::fs::write(root.join("selected.py"), "def selected(): pass\n").unwrap();
    let (project, guard) = live_subset(&root, &["selected.py".into()]).unwrap();
    std::fs::write(root.join("pyproject.toml"), "[project]\nname = 'test'\n").unwrap();
    let ProjectBuildAuthority::Full { project: build, .. } = project.build_authority() else {
        panic!("expected live build authority");
    };
    assert!(
        !build
            .authoritative_files()
            .unwrap()
            .iter()
            .any(|file| file.rel_path() == Path::new("pyproject.toml"))
    );
    drop(guard);
    assert!(
        build
            .authoritative_files()
            .unwrap()
            .iter()
            .any(|file| file.rel_path() == Path::new("pyproject.toml"))
    );
}

#[test]
fn scoped_construction_reuses_one_root_listing() {
    let fixture = fixture_with_ignore(&[], false);
    let ((service, statuses), walks) =
        brokk_bifrost_core::analyzer::project_reads::measure_workspace_walks(&fixture.root, || {
            brokk_bifrost_core::gitblob::measure_status_scans(|| {
                create_scoped_service(fixture.root.clone(), &sources(&["py/m.py"]), None).unwrap()
            })
        });
    assert_eq!(walks, 1);
    // The listing and startup identity each take a status scan.
    assert_eq!(statuses, 2);
    drop(service);
}

#[test]
fn scoped_rust_construction_reuses_directory_git_snapshot() {
    let fixture = fixture_with_ignore(
        &[
            ("tests/check.rs", "#[test] fn check() {}"),
            ("examples/demo.rs", "fn main() {}"),
            ("src/bin/tool.rs", "fn main() {}"),
        ],
        false,
    );
    let (_, count) = brokk_bifrost_core::analyzer::project::measure_directory_git_snapshots(
        &fixture.root,
        || {
            for _ in 0..2 {
                let service =
                    create_scoped_service(fixture.root.clone(), &sources(&["src/lib.rs"]), None)
                        .unwrap();
                drop(service);
            }
        },
    );
    assert_eq!(
        count, 2,
        "each construction must create exactly one snapshot"
    );
}

#[test]
fn scoped_policy_keeps_independent_fence_listing() {
    let fixture = fixture_with_ignore(&[], false);
    let resident = SearchToolsService::new_manual_ephemeral(fixture.root.clone()).unwrap();
    let start = std::rc::Rc::new(std::cell::Cell::new(None));
    let end = std::rc::Rc::new(std::cell::Cell::new(None));
    let (run, _) =
        brokk_bifrost_core::analyzer::project_reads::measure_workspace_walks(&fixture.root, || {
            let root = fixture.root.clone();
            let ignore_home = fixture._home.home().to_path_buf();
            let start = start.clone();
            SOURCE_FENCE_START_HOOK.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move || {
                    // A recent ignore proxy requires a confirmation walk; age
                    // the separate HOME after resident setup before counting.
                    brokk_bifrost_core::analyzer::project::age_ignore_test_inputs(&ignore_home);
                    start.set(Some((
                        brokk_bifrost_core::analyzer::project_reads::measured_workspace_walk_count(
                            &root,
                        ),
                        brokk_bifrost_core::gitblob::current_status_scan_count(),
                    )));
                }));
            });
            let root = fixture.root.clone();
            let end = end.clone();
            crate::searchtools_service::before_policy_evaluation(move || {
                end.set(Some((
                    brokk_bifrost_core::analyzer::project_reads::measured_workspace_walk_count(
                        &root,
                    ),
                    brokk_bifrost_core::gitblob::current_status_scan_count(),
                )));
            });
            tool_run(&resident, &["py/m.py"])
        });
    assert!(run["findings"].is_array());
    let (start_walks, start_statuses) = start.get().expect("entered source fence");
    let (end_walks, end_statuses) = end.get().expect("reached policy evaluation");
    assert_eq!(end_walks - start_walks, 2);
    assert_eq!(end_statuses - start_statuses, 3);
}

#[test]
fn next_scoped_construction_observes_changed_gitignore() {
    let fixture = fixture_with_ignore(&[], false);
    std::fs::write(fixture.root.join("py/new.py"), "def new(): pass\n").unwrap();
    let (first, guard) = live_subset(&fixture.root, &["py".into()]).unwrap();
    assert!(
        first
            .all_files()
            .unwrap()
            .iter()
            .any(|file| file.rel_path() == Path::new("py/new.py"))
    );
    drop(guard);
    drop(first);
    std::fs::write(fixture.root.join(".gitignore"), "py/new.py\n").unwrap();
    let (second, _guard) = live_subset(&fixture.root, &["py".into()]).unwrap();
    assert!(
        !second
            .all_files()
            .unwrap()
            .iter()
            .any(|file| file.rel_path() == Path::new("py/new.py"))
    );
    assert!(
        second
            .all_files()
            .unwrap()
            .iter()
            .any(|file| file.rel_path() == Path::new("py/m.py"))
    );
}

#[cfg(windows)]
#[test]
fn explicit_live_reserved_source_reports_its_path() {
    let root = tempfile::tempdir().unwrap();
    let error = resolve_sources_in_files(root.path(), &["src/nul.ts".into()], &BTreeSet::new())
        .expect_err("a literal device name must be refused before probing for existence");
    assert!(
        error.contains("src/nul.ts") && error.contains("reserved"),
        "{error}"
    );
}

#[cfg(windows)]
#[test]
fn absolute_live_reserved_sources_are_refused_lexically() {
    for (root, input, remainder) in [
        (
            r"C:\workspace",
            r"\\?\C:\workspace\src\nul.ts",
            "src/nul.ts",
        ),
        (
            r"\\?\C:\workspace",
            r"C:\workspace\src\NuL.ts",
            "src/NuL.ts",
        ),
        (
            r"\\server\share\workspace",
            r"\\?\UNC\server\share\workspace\src\COM0\file.ts",
            "src/COM0/file.ts",
        ),
        (
            r"\\?\UNC\server\share\workspace",
            r"\\server\share\workspace\src\nul.ts",
            "src/nul.ts",
        ),
        (r"C:\workspace", r"D:\elsewhere\nul.ts", "elsewhere/nul.ts"),
    ] {
        let error = normalize_live_literal_source_path(input, Path::new(root)).unwrap_err();
        assert!(
            error.contains("reserved Windows device name"),
            "{input}: {error}"
        );
        assert!(error.contains(remainder), "{input}: {error}");
    }
    let device = r"\\.\NUL";
    let root = Path::new(r"C:\workspace");
    for error in [
        resolve_sources_in_files(root, &sources(&[device]), &BTreeSet::new()).unwrap_err(),
        prepare_policy_source_request(root, &sources(&[device]), None, options()).unwrap_err(),
    ] {
        assert!(
            error.contains(device) && error.contains("reserved Windows device name"),
            "{error}"
        );
    }
    // The trusted root's own reserved spelling is not a source component.
    assert!(refuse_live_reserved_source(r"C:\COM0\normal.ts", Path::new(r"\\?\C:\COM0")).is_ok());

    // A normal absolute source under a differently spelled root still resolves.
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    std::fs::write(temp.path().join("ok.ts"), "export {};\n").unwrap();
    let input = temp.path().join("ok.ts").to_string_lossy().into_owned();
    assert_eq!(
        normalize_live_literal_source_path(&input, &root).unwrap(),
        PathBuf::from("ok.ts")
    );
}

#[cfg(windows)]
#[test]
fn verbatim_prefix_is_not_a_glob_at_live_source_entry_points() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    std::fs::create_dir(root.join("src")).unwrap();
    std::fs::write(root.join("src").join("ok.ts"), "export {};\n").unwrap();

    let literal = root
        .join("src")
        .join("nul.ts")
        .to_string_lossy()
        .into_owned();
    let error =
        resolve_sources_in_files(&root, &sources(&[&literal]), &BTreeSet::new()).unwrap_err();
    assert!(error.contains("reserved"), "{error}");
    let error =
        prepare_policy_source_request(&root, &sources(&[&literal]), None, options()).unwrap_err();
    assert!(error.contains("reserved"), "{error}");

    let pattern = root.join("src").join("*.ts").to_string_lossy().into_owned();
    let inventory = BTreeSet::from([ProjectFile::new(root.clone(), "src/ok.ts")]);
    let selected = resolve_sources_in_files(&root, &sources(&[&pattern]), &inventory).unwrap();
    assert_eq!(selected, vec![PathBuf::from("src/ok.ts")]);
    let (sources, _) =
        prepare_policy_source_request(&root, &sources(&[&pattern]), None, options()).unwrap();
    assert_eq!(sources, vec!["src/*.ts"]);
}

#[cfg(windows)]
#[test]
fn mixed_separator_verbatim_reserved_sources_are_refused_at_entry_points() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    for input in [
        root.join("src").to_string_lossy().into_owned() + "/nul.ts",
        root.with_file_name("outside")
            .join("src")
            .to_string_lossy()
            .into_owned()
            + "/nul.ts",
    ] {
        assert!(refuse_live_reserved_source(&input, &root).is_err());
        let error =
            resolve_sources_in_files(&root, &sources(&[&input]), &BTreeSet::new()).unwrap_err();
        assert!(error.contains("reserved"), "{input}: {error}");
        let error =
            prepare_policy_source_request(&root, &sources(&[&input]), None, options()).unwrap_err();
        assert!(error.contains("reserved"), "{input}: {error}");
    }
}

/// A Rust function named `target`, so one Rust finding exists per `fn target`.
const POLICY: &str = r#"(policy :schema-version 1 :id "test.scoped-selection" :name "Scoped selection" :message "hit" :severity warning :analysis (analysis :type match :selector (rql :schema-version 1 (language rust (function :name "target")))))"#;
#[cfg(unix)]
const PYTHON_EXACTLY_ONE: &str = r#"(policy
  :schema-version 1 :id "test.symlink-selection" :name "One Python target"
  :message "unexpected target count" :severity warning
  :analysis (analysis :type assertion
    (bind :name fns :query (rql :schema-version 1 (language python (function :name "target"))))
    (group :name by-kind :by (fns.kind)
      (aggregate :name total :op count))
    (assert :group by-kind :value total :cardinality (exactly 1))))"#;
const WHOLE_IGNORED: &[&str] = &[
    ".bifrostignore",
    ".gitignore",
    "Cargo.toml",
    "policy.rqlp",
    "py/m.py",
    "src/a.rs",
    "src/lib.rs",
];
const WHOLE_NO_IGNORE: &[&str] = &[
    "Cargo.toml",
    "policy.rqlp",
    "py/m.py",
    "src/a.rs",
    "src/gen.rs",
    "src/lib.rs",
];

struct Fixture {
    _temp: tempfile::TempDir,
    _home: IsolatedIgnoreHome,
    root: PathBuf,
}

/// A committed git repository holding `files`, with a `.bifrostignore` that
/// excludes `src/gen.rs`. A random line in `src/lib.rs` gives every fixture a
/// tree id no earlier run has persisted rows for.
fn fixture(files: &[(&str, &str)]) -> Fixture {
    fixture_with_ignore(files, true)
}

fn fixture_with_ignore(files: &[(&str, &str)], ignore: bool) -> Fixture {
    let temp = tempfile::tempdir().unwrap();
    let home = IsolatedIgnoreHome::in_dir(&temp.path().join("home"));
    let root = temp.path().join("workspace");
    std::fs::create_dir(&root).unwrap();
    let root = root.canonicalize().unwrap().normalize();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let mut all = vec![
        (
            "Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n".to_owned(),
        ),
        (
            "src/lib.rs",
            format!("mod a;\npub fn target() {{}}\n// {nonce}\n"),
        ),
        ("src/a.rs", "pub fn in_a() {}\n".to_owned()),
        ("src/gen.rs", "pub fn generated() {}\n".to_owned()),
        ("py/m.py", "def target():\n    pass\n".to_owned()),
        ("policy.rqlp", POLICY.to_owned()),
    ];
    if ignore {
        all.push((".bifrostignore", "src/gen.rs\n".to_owned()));
        // Only Git ignore removes an untracked file from the listing.
        all.push((".gitignore", "src/gen.rs\n".to_owned()));
    }
    all.extend(
        files
            .iter()
            .map(|(path, contents)| (*path, (*contents).to_owned())),
    );
    for (path, contents) in &all {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }
    let repo = git2::Repository::init(&root).unwrap();
    crate::test_git_support::commit_all_without_parent(
        &repo,
        "initial",
        &git2::Signature::now("Bifrost Test", "test@example.com").unwrap(),
    );
    brokk_bifrost_core::analyzer::project::age_ignore_test_inputs(&root);
    Fixture {
        _temp: temp,
        _home: home,
        root,
    }
}

// Reproduction: a complete file selection must not publish an evaluation
// under the whole-workspace key, even when the repository has no ignore file.
// The legacy builder exercises the behavior before #16135 as well.
#[test]
fn scoped_full_selection_does_not_publish_whole_workspace_evaluation_without_ignore_rules() {
    let control = fixture_with_ignore(&[], false);
    let whole = SearchToolsService::new_manual_persisted(control.root.clone()).unwrap();
    evaluate(&whole, &control.root);
    assert_eq!(
        evaluation_rows(&whole, &head_tree(&control.root)),
        1,
        "whole-root control must publish"
    );
    drop(whole);
    drop(control);

    let fixture = fixture_with_ignore(&[], false);
    let root = &fixture.root;
    let tree = head_tree(root);
    let selection = sources(WHOLE_NO_IGNORE);
    let scoped = legacy_scoped_service(root, &selection);
    evaluate(&scoped, root);
    assert_eq!(
        evaluation_rows(&scoped, &tree),
        0,
        "legacy full selection published a whole-root evaluation"
    );
    let current = current_scoped_service(root, &selection);
    assert_eq!(
        rust_certificate(&current),
        (
            false,
            vec![(String::new(), "omission: NotSelected".to_owned())]
        )
    );
    evaluate(&current, root);
    assert_eq!(
        evaluation_rows(&current, &tree),
        0,
        "current full selection published a whole-root evaluation"
    );
}

fn sources(paths: &[&str]) -> Vec<String> {
    paths.iter().map(|path| (*path).to_owned()).collect()
}

fn omissions_of(project: &FileSetProject) -> Vec<(String, WorkspaceFileOmissionReason)> {
    project
        .all_files_with_omissions()
        .unwrap()
        .omissions()
        .iter()
        .map(|omission| (omission.path.display().to_string(), omission.reason))
        .collect()
}

const NOT_SELECTED_ROW: (&str, WorkspaceFileOmissionReason) =
    ("", WorkspaceFileOmissionReason::NotSelected);

fn rows(project: &FileSetProject) -> Vec<(String, WorkspaceFileOmissionReason)> {
    omissions_of(project)
}

#[test]
fn a_partial_selection_states_exactly_one_not_selected_row() {
    let fixture = fixture(&[]);
    let (project, _guard) =
        live_subset(&fixture.root, &sources(&["Cargo.toml", "src/lib.rs"])).unwrap();
    assert!(project.is_live_sources_subset());
    assert!(!FileSetProject::new(&fixture.root, Vec::new()).is_live_sources_subset());
    let delegate = live_filesystem(&fixture.root).unwrap();
    let inventory = Arc::new(delegate.all_files().unwrap());
    let frozen =
        FileSetProject::new(&fixture.root, Vec::new()).with_live_delegate(delegate, inventory);
    assert!(!frozen.is_live_sources_subset());
    assert_eq!(
        rows(&project),
        vec![(NOT_SELECTED_ROW.0.to_owned(), NOT_SELECTED_ROW.1)]
    );
}

#[test]
fn the_whole_tree_states_a_not_selected_row() {
    let fixture = fixture(&[]);
    for selection in [
        sources(&[
            ".bifrostignore",
            ".gitignore",
            "Cargo.toml",
            "policy.rqlp",
            "py",
            "src",
        ]),
        // Every listed file, by name: the ignored `src/gen.rs` is not listed.
        sources(&[
            ".bifrostignore",
            ".gitignore",
            "Cargo.toml",
            "policy.rqlp",
            "py/m.py",
            "src/a.rs",
            "src/lib.rs",
        ]),
    ] {
        let (project, _guard) = live_subset(&fixture.root, &selection).unwrap();
        assert_eq!(
            rows(&project),
            vec![(NOT_SELECTED_ROW.0.to_owned(), NOT_SELECTED_ROW.1)],
            "{selection:?}"
        );
    }
}

#[test]
fn an_explicitly_selected_ignored_file_keeps_the_row() {
    let fixture = fixture(&[]);
    let delegate = live_filesystem(&fixture.root).unwrap();
    assert!(
        !delegate
            .all_files()
            .unwrap()
            .iter()
            .any(|file| file.rel_path() == Path::new("src/gen.rs")),
        "the fixture's ignore rule must exclude src/gen.rs"
    );
    let mut selection = sources(WHOLE_IGNORED);
    selection.push("src/gen.rs".to_owned());
    let (project, _guard) = live_subset(&fixture.root, &selection).unwrap();
    assert!(
        project
            .all_files()
            .unwrap()
            .iter()
            .any(|file| file.rel_path() == Path::new("src/gen.rs")),
        "an explicitly named ignored file is selected"
    );
    assert_eq!(
        rows(&project),
        vec![(NOT_SELECTED_ROW.0.to_owned(), NOT_SELECTED_ROW.1)]
    );
}

#[cfg(unix)]
#[test]
#[hardwon("#20757: saved captures and live listings must not certify ignored hidden sources")]
fn certified_directory_saved_capture_hidden_rust_gap() {
    use brokk_bifrost_analysis::analyzer::selected_source_gaps::{
        RefusalCoverage, refused_source_coverage, refused_sources,
    };
    let temp = tempfile::tempdir().unwrap();
    let _home = IsolatedIgnoreHome::in_dir(&temp.path().join("home"));
    let root = temp.path().join("workspace");
    std::fs::create_dir_all(root.join("data")).unwrap();
    std::fs::create_dir_all(root.join("src")).unwrap();
    let root = root.canonicalize().unwrap();
    std::fs::write(root.join("data/README.md"), "notes").unwrap();
    std::fs::write(root.join("src/lib.rs"), "pub fn example() {}\n").unwrap();
    std::fs::write(root.join(".gitignore"), "/data/hidden.rs\n").unwrap();
    std::os::unix::fs::symlink("data", root.join("link")).unwrap();
    let repo = git2::Repository::init(&root).unwrap();
    crate::test_git_support::commit_all_without_parent(
        &repo,
        "initial",
        &git2::Signature::now("Bifrost Test", "test@example.com").unwrap(),
    );
    std::fs::write(root.join("data/hidden.rs"), "pub fn hidden() {}\n").unwrap();
    let objects =
        Arc::new(RevisionObjectDatabase::new_ephemeral(&[repo.path().join("objects")]).unwrap());
    let capture = SavedDiskCapture::capture(&root, &objects, u64::MAX).unwrap();
    let image = Arc::new(
        RevisionImageProject::from_tree(
            objects,
            capture.tree_oid,
            root.clone(),
            TreeScope::Whole,
            HostExternalContext::default(),
            capture.omissions,
            Some(root.clone()),
        )
        .unwrap(),
    );
    let blobs = image.blob_identities();
    let live: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
    let image: Arc<dyn Project> = image;
    for (project, identities) in [(image, Some(blobs)), (live, None)] {
        let listing = project.all_files_with_omissions().unwrap();
        let link = listing
            .omissions()
            .iter()
            .find(|o| o.path == Path::new("link"))
            .unwrap();
        assert!(link.directory_entries.is_none(), "{link:?}");
        let service = SearchToolsService::new_manual_scoped_persisted_for_project_with_host_activation_context(
            project, ScopedProjectOptions::default().analyzer_config(),
            ScopedProjectOptions::default().host_activation, identities,
        ).unwrap();
        let snapshot = service.analyzer_snapshot().unwrap();
        let gaps = refused_sources(snapshot.analyzer());
        assert!(
            gaps.iter().any(|gap| gap.path == "link"
                && gap.refusal() == "a listing omission that may hide source"
                && matches!(
                    refused_source_coverage(gap, Language::Rust, &BTreeSet::from([Language::Rust])),
                    RefusalCoverage::AnyLanguage
                )),
            "{gaps:?}"
        );
    }
}

#[cfg(unix)]
#[test]
#[hardwon("#20757: pinned committed scoped trees leave directory links uncertified")]
fn pinned_commit_tree_keeps_directory_link_uncertified() {
    let temp = tempfile::tempdir().unwrap();
    let _home = IsolatedIgnoreHome::in_dir(&temp.path().join("home"));
    let root = temp.path().join("workspace");
    std::fs::create_dir_all(root.join("data")).unwrap();
    let root = root.canonicalize().unwrap();
    std::fs::write(root.join("data/notes.txt"), "notes\n").unwrap();
    std::fs::write(root.join("app.py"), "def target(): pass\n").unwrap();
    std::os::unix::fs::symlink("data", root.join("link")).unwrap();
    let repo = git2::Repository::init(&root).unwrap();
    crate::test_git_support::commit_all_without_parent(
        &repo,
        "initial",
        &git2::Signature::now("Bifrost Test", "test@example.com").unwrap(),
    );
    let service = create_scoped_service_with_options(
        root,
        &sources(&["app.py"]),
        Some("HEAD"),
        ScopedProjectOptions::default(),
    )
    .unwrap();
    let snapshot = service.analyzer_snapshot().unwrap();
    let gaps = brokk_bifrost_analysis::analyzer::selected_source_gaps::refused_sources(
        snapshot.analyzer(),
    );
    assert!(
        gaps.iter()
            .any(|gap| gap.path == "link" || gap.path.starts_with("link/")),
        "{gaps:?}"
    );
}

#[cfg(unix)]
#[test]
#[hardwon(
    "#20757: a fully enumerated text-only directory link must not poison scoped source discovery"
)]
fn certified_text_directory_link_keeps_scoped_python_and_cpp_complete() {
    let temp = tempfile::tempdir().unwrap();
    let _home = IsolatedIgnoreHome::in_dir(&temp.path().join("home"));
    let root = temp.path().join("workspace");
    std::fs::create_dir_all(root.join("data")).unwrap();
    let root = root.canonicalize().unwrap();
    std::fs::write(root.join("data/notes.txt"), "notes\n").unwrap();
    std::fs::write(root.join("app.py"), "def target(): pass\n").unwrap();
    std::os::unix::fs::symlink("data", root.join("link")).unwrap();
    let repo = git2::Repository::init(&root).unwrap();
    crate::test_git_support::commit_all_without_parent(
        &repo,
        "initial",
        &git2::Signature::now("Bifrost Test", "test@example.com").unwrap(),
    );
    let selection = sources(&["app.py"]);
    let (project, _guard) = live_subset(&root, &selection).unwrap();
    let listing = project.all_files_with_omissions().unwrap();
    let link = listing
        .omissions()
        .iter()
        .find(|o| o.path == Path::new("link"))
        .unwrap();
    assert_eq!(link.reason, WorkspaceFileOmissionReason::SymlinkToDirectory);
    assert_eq!(
        link.directory_entries.as_deref(),
        Some([PathBuf::from("notes.txt")].as_slice())
    );
    let service = current_scoped_service(&root, &selection);
    let snapshot = service.analyzer_snapshot().unwrap();
    let refused = brokk_bifrost_analysis::analyzer::selected_source_gaps::refused_sources(
        snapshot.analyzer(),
    );
    assert!(refused.is_empty(), "{refused:?}");
    let policies = [
        PolicyEvaluationInput::embedded(
            PolicySourceIdentity::new("test:20757-python"),
            PYTHON_EXACTLY_ONE,
        ),
        PolicyEvaluationInput::embedded(
            PolicySourceIdentity::new("test:20757-cpp"),
            r#"(policy :schema-version 1 :id "test.empty-cpp" :name "Empty Cpp" :message "hit" :severity warning :analysis (analysis :type match :selector (rql :schema-version 1 (language cpp (function)))))"#,
        ),
    ];
    let outcome = service
        .evaluate_policy_inputs(&root, &policies, &options(), &CancellationToken::default())
        .unwrap();
    let runs = serde_json::to_value(outcome.report().runs()).unwrap();
    assert_eq!(runs.as_array().unwrap().len(), 2, "{runs}");
    for run in runs.as_array().unwrap() {
        assert_eq!(run["completion"]["type"], json!("complete"), "{run}");
    }
}

#[cfg(unix)]
#[test]
#[hardwon(
    "#20757: index-only Python and JS/TS import resolution can silently miss a directory-link alias"
)]
fn certified_source_directory_links_are_language_wide_gaps() {
    use brokk_bifrost_core::analyzer::Language;
    let fixture = fixture_with_ignore(
        &[
            ("real_pkg/helper.py", "def f(): pass\n"),
            ("real_pkg/second.py", "def g(): pass\n"),
            ("real_dir/helper.ts", "export function f() {}\n"),
            (
                "caller.py",
                "from link_pkg import helper\nimport link_pkg.helper\ndef target(): return helper.f()\n",
            ),
            (
                "caller.ts",
                "import { f } from './link_dir/helper'; export function target() { f(); }\n",
            ),
            ("text/notes.txt", "notes\n"),
        ],
        false,
    );
    let root = &fixture.root;
    for (target, name) in [
        ("real_pkg", "link_pkg"),
        ("real_dir", "link_dir"),
        ("text", "text_link"),
    ] {
        std::os::unix::fs::symlink(target, root.join(name)).unwrap();
    }
    for (selected, path, language, link) in [
        (
            "caller.py",
            "link_pkg/helper.py",
            Language::Python,
            "link_pkg",
        ),
        (
            "caller.ts",
            "link_dir/helper.ts",
            Language::TypeScript,
            "link_dir",
        ),
    ] {
        let (project, guard) = live_subset(root, &sources(&[selected])).unwrap();
        let listing = project.all_files_with_omissions().unwrap();
        let row = listing
            .omissions()
            .iter()
            .find(|o| o.path == Path::new(link))
            .unwrap();
        assert!(row.directory_entries.is_some(), "{row:?}");
        drop(guard);
        let service = current_scoped_service(root, &sources(&[selected]));
        let snapshot = service.analyzer_snapshot().unwrap();
        let refused = brokk_bifrost_analysis::analyzer::selected_source_gaps::refused_sources(
            snapshot.analyzer(),
        );
        let gap = refused
            .iter()
            .find(|gap| gap.path == path)
            .expect("virtual source gap");
        assert_eq!(gap.owner, Some(language));
        assert!(gap.language_wide() && gap.is_unattributable(), "{gap:?}");
        assert_eq!(
            gap.refusal(),
            format!("an unsupplied path behind symlink directory `{link}`")
        );
        assert!(
            refused.iter().all(|gap| gap.path != "text_link/notes.txt"),
            "{refused:?}"
        );
        if language == Language::Python {
            assert_eq!(
                refused
                    .iter()
                    .filter(|gap| gap.refusal().contains("`link_pkg`"))
                    .count(),
                1,
                "{refused:?}"
            );
        }
        let language_name = if language == Language::Python {
            "python"
        } else {
            "typescript"
        };
        let policy = format!(
            r#"(policy :schema-version 1 :id "test.source-link" :name "Source link" :message "hit" :severity warning :analysis (analysis :type match :selector (rql :schema-version 1 (language {language_name} (function :name "target")))))"#
        );
        let input = PolicyEvaluationInput::embedded(
            PolicySourceIdentity::new("test:20757-source-link"),
            policy,
        );
        let outcome = service
            .evaluate_policy_inputs(root, &[input], &options(), &CancellationToken::default())
            .unwrap();
        let runs = serde_json::to_value(outcome.report().runs()).unwrap();
        assert_ne!(runs[0]["completion"]["type"], json!("complete"), "{runs}");
        assert!(
            runs.to_string().contains("source_admission_refused"),
            "{runs}"
        );
    }
}

#[cfg(unix)]
#[test]
#[hardwon(
    "#20757: scoped Rust module probes can report absence through a certified directory link"
)]
fn certified_rust_directory_link_fails_closed_for_scoped_file() {
    let fixture = fixture_with_ignore(
        &[
            ("real_core/mod.rs", "pub fn target() {}\n"),
            ("src/other.rs", "pub fn unrelated() {}\n"),
        ],
        false,
    );
    let root = &fixture.root;
    std::fs::write(
        root.join("src/lib.rs"),
        "#[path = \"core/mod.rs\"] mod core;\n",
    )
    .unwrap();
    std::os::unix::fs::symlink("../real_core", root.join("src/core")).unwrap();
    let selected = sources(&["src/other.rs"]);
    let (project, guard) = live_subset(root, &selected).unwrap();
    let listing = project.all_files_with_omissions().unwrap();
    let row = listing
        .omissions()
        .iter()
        .find(|o| o.path == Path::new("src/core"))
        .unwrap();
    assert!(row.directory_entries.is_some(), "{row:?}");
    assert_eq!(
        project.lookup_literal(Path::new("src/core/mod.rs")).1,
        brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::Refused
    );
    drop(guard);
    let service = current_scoped_service(root, &selected);
    let input = PolicyEvaluationInput::embedded(
        PolicySourceIdentity::new("test:20757-rust-other"),
        r#"(policy :schema-version 1 :id "test.rust-other" :name "Other Rust" :message "hit" :severity warning :analysis (analysis :type match :selector (rql :schema-version 1 (language rust (function :name "unrelated")))))"#,
    );
    let outcome = service
        .evaluate_policy_inputs(root, &[input], &options(), &CancellationToken::default())
        .unwrap();
    let runs = serde_json::to_value(outcome.report().runs()).unwrap();
    assert_ne!(runs[0]["completion"]["type"], json!("complete"), "{runs}");
}

#[cfg(unix)]
#[test]
#[hardwon("#20757: uncertified escaping directory links retain the original global refusal")]
fn escaping_and_dangling_directory_links_keep_original_gaps() {
    let fixture = fixture_with_ignore(&[("caller.py", "def target(): pass\n")], false);
    let outside = fixture._temp.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink("../outside", fixture.root.join("escape")).unwrap();
    std::os::unix::fs::symlink("missing", fixture.root.join("dangling")).unwrap();
    let selection = sources(&["caller.py"]);
    let (project, guard) = live_subset(&fixture.root, &selection).unwrap();
    let listing = project.all_files_with_omissions().unwrap();
    let escape = listing
        .omissions()
        .iter()
        .find(|o| o.path == Path::new("escape"))
        .unwrap();
    assert_eq!(
        escape.reason,
        WorkspaceFileOmissionReason::SymlinkToDirectory
    );
    assert!(escape.directory_entries.is_none());
    let dangling = listing
        .omissions()
        .iter()
        .find(|o| o.path == Path::new("dangling"))
        .unwrap();
    assert_eq!(
        dangling.reason,
        WorkspaceFileOmissionReason::DanglingSymlink
    );
    drop(guard);
    let service = current_scoped_service(&fixture.root, &selection);
    let snapshot = service.analyzer_snapshot().unwrap();
    let gaps = brokk_bifrost_analysis::analyzer::selected_source_gaps::refused_sources(
        snapshot.analyzer(),
    );
    let gap = gaps.iter().find(|g| g.path == "escape").unwrap();
    assert_eq!(gap.refusal(), "a listing omission that may hide source");
    assert!(gap.covers_any_language());
    assert!(gaps.iter().all(|g| g.path != "dangling"));
}

#[cfg(unix)]
#[test]
fn a_delegate_omission_keeps_the_row_and_passes_through() {
    let fixture = fixture(&[]);
    std::os::unix::fs::symlink(fixture.root.join("src"), fixture.root.join("link")).unwrap();
    let delegate = live_filesystem(&fixture.root).unwrap();
    let root_omissions = delegate
        .all_files_with_omissions()
        .unwrap()
        .omissions()
        .clone();
    assert!(
        root_omissions
            .iter()
            .any(|omission| omission.path == Path::new("link")
                && omission.reason == WorkspaceFileOmissionReason::SymlinkToDirectory),
        "{root_omissions:?}"
    );
    let (project, _guard) = live_subset(&fixture.root, &sources(WHOLE_IGNORED)).unwrap();
    let rows = rows(&project);
    assert!(
        rows.contains(&(
            "link".to_owned(),
            WorkspaceFileOmissionReason::SymlinkToDirectory
        )),
        "{rows:?}"
    );
    assert!(
        rows.contains(&(NOT_SELECTED_ROW.0.to_owned(), NOT_SELECTED_ROW.1)),
        "{rows:?}"
    );
}

fn selection_omissions_for_test(
    root: &Path,
    inventory: &BTreeSet<ProjectFile>,
    selected: &[PathBuf],
    omissions: &[WorkspaceFileOmission],
) -> Vec<WorkspaceFileOmission> {
    let subset = FileSetProject::new(root, selected.to_vec());
    selection_omissions(
        root,
        inventory,
        selected,
        omissions,
        &subset.analyzer_languages(),
    )
}

#[test]
fn selection_omissions_preserves_delegate_rows() {
    let root = brokk_bifrost_core::test_support::absolute_test_root("workspace");
    let root = root.as_path();
    let inventory = BTreeSet::from([ProjectFile::new(root.to_path_buf(), "notes-link.py")]);
    assert_eq!(
        selection_omissions_for_test(root, &inventory, &[], &[]).len(),
        1
    );
    let walk_error = WorkspaceFileOmission {
        directory_entries: None,
        link_target: None,
        path: PathBuf::from("blocked"),
        reason: WorkspaceFileOmissionReason::WalkError,
        bounded: None,
    };
    let with_error =
        selection_omissions_for_test(root, &inventory, &[], std::slice::from_ref(&walk_error));
    assert_eq!(with_error.len(), 2);
    assert_eq!(with_error[0], walk_error);
    assert_eq!(
        with_error[1].reason,
        WorkspaceFileOmissionReason::NotSelected
    );
    let supplied_alias = WorkspaceFileOmission {
        directory_entries: None,
        link_target: None,
        path: PathBuf::from("notes-link.py"),
        reason: WorkspaceFileOmissionReason::Symlink,
        bounded: None,
    };
    assert_eq!(
        selection_omissions_for_test(root, &inventory, &[], std::slice::from_ref(&supplied_alias))
            .len(),
        1,
        "a supplied, unselected known-path row is covered by NotSelected"
    );
    assert_eq!(
        selection_omissions_for_test(
            root,
            &inventory,
            &[PathBuf::from("notes-link.py")],
            std::slice::from_ref(&supplied_alias)
        )
        .len(),
        2,
        "a selected path keeps its row"
    );
    let unsupplied_alias = WorkspaceFileOmission {
        directory_entries: None,
        link_target: None,
        path: PathBuf::from("ghost-link"),
        reason: WorkspaceFileOmissionReason::NotSupplied,
        bounded: None,
    };
    assert_eq!(
        selection_omissions_for_test(
            root,
            &inventory,
            &[],
            std::slice::from_ref(&unsupplied_alias)
        )
        .len(),
        2,
        "a known path the root did not supply stays a real gap"
    );
    // The delegate supplies build inputs independently of the selection.
    let manifest_inventory = BTreeSet::from([ProjectFile::new(root.to_path_buf(), "Cargo.toml")]);
    let supplied_manifest = WorkspaceFileOmission {
        directory_entries: None,
        link_target: None,
        path: PathBuf::from("Cargo.toml"),
        reason: WorkspaceFileOmissionReason::Symlink,
        bounded: None,
    };
    assert_eq!(
        selection_omissions_for_test(
            root,
            &manifest_inventory,
            &[],
            std::slice::from_ref(&supplied_manifest)
        )
        .len(),
        1,
        "a supplied unselected build input is not a gap"
    );
}

#[cfg(unix)]
#[test]
#[hardwon("#17169: a supplied unselected symlink became a source gap in a --sources projection")]
fn a_supplied_unselected_symlink_is_not_a_source_gap() {
    let fixture = fixture(&[("keep.py", "def target():\n    pass\n")]);
    let root = &fixture.root;
    std::os::unix::fs::symlink("keep.py", root.join("alias.py")).unwrap();
    // The root walk supplies a readable in-workspace file symlink as a file
    // and also records its Symlink nature; the projection selects only keep.py.
    let delegate = live_filesystem(root).unwrap();
    assert!(
        delegate
            .all_files()
            .unwrap()
            .iter()
            .any(|file| file.rel_path() == Path::new("alias.py")),
        "the root listing must supply the readable symlink"
    );
    let (project, _guard) = live_subset(root, &sources(&["keep.py"])).unwrap();
    let rows = rows(&project);
    assert!(
        !rows.contains(&("alias.py".to_owned(), WorkspaceFileOmissionReason::Symlink)),
        "the supplied-but-unselected alias is not a hidden source: {rows:?}"
    );
    assert!(
        rows.contains(&(NOT_SELECTED_ROW.0.to_owned(), NOT_SELECTED_ROW.1)),
        "{rows:?}"
    );

    // The selected file's single Python target satisfies exactly one without a
    // source-admission refusal.
    let service = current_scoped_service(root, &sources(&["keep.py"]));
    let input = PolicyEvaluationInput::embedded(
        PolicySourceIdentity::new("test:symlink-selection"),
        PYTHON_EXACTLY_ONE,
    );
    let outcome = service
        .evaluate_policy_inputs(
            root,
            std::slice::from_ref(&input),
            &options(),
            &CancellationToken::default(),
        )
        .unwrap();
    let runs = serde_json::to_value(outcome.report().runs()).unwrap();
    let run = &runs[0];
    assert_eq!(run["completion"]["type"], json!("complete"), "{run}");
    assert!(
        !run["diagnostics"]
            .to_string()
            .contains("source_admission_refused"),
        "{run}"
    );
}

#[cfg(unix)]
#[test]
#[hardwon("#17389: a supplied unselected C++ include alias was silently dropped")]
fn unselected_cpp_include_alias_remains_a_gap() {
    let fixture = fixture_with_ignore(
        &[
            (
                "a.cpp",
                "#include \"detail.inc\"\nint target() { return helper(); }\n",
            ),
            ("real.inc", "inline int helper() { return 1; }\n"),
        ],
        false,
    );
    let root = &fixture.root;
    std::os::unix::fs::symlink("real.inc", root.join("detail.inc")).unwrap();
    let delegate = live_filesystem(root).unwrap();
    assert!(
        delegate
            .all_files()
            .unwrap()
            .iter()
            .any(|file| file.rel_path() == Path::new("detail.inc"))
    );
    let (project, _guard) = live_subset(root, &sources(&["a.cpp"])).unwrap();
    assert!(rows(&project).contains(&(
        "detail.inc".to_owned(),
        WorkspaceFileOmissionReason::Symlink
    )));
    let service = current_scoped_service(root, &sources(&["a.cpp"]));
    let input = PolicyEvaluationInput::embedded(
        PolicySourceIdentity::new("test:17389-cpp"),
        r#"(policy :schema-version 1 :id "test.scoped-cpp" :name "Scoped Cpp" :message "hit" :severity warning :analysis (analysis :type match :selector (rql :schema-version 1 (language cpp (function :name "target")))))"#,
    );
    let outcome = service
        .evaluate_policy_inputs(root, &[input], &options(), &CancellationToken::default())
        .unwrap();
    let runs = serde_json::to_value(outcome.report().runs()).unwrap();
    assert_ne!(runs[0]["completion"]["type"], json!("complete"), "{runs}");
    assert!(runs.to_string().contains("detail.inc"), "{runs}");
    assert!(
        !runs[0]["findings"].as_array().unwrap().is_empty(),
        "{runs}"
    );
}

#[cfg(unix)]
#[test]
#[hardwon("#17389: a supplied manifest symlink caused a scoped source gap")]
fn manifest_symlink_root_authority() {
    let fixture = fixture_with_ignore(&[], false);
    let root = &fixture.root;
    std::fs::rename(root.join("Cargo.toml"), root.join("manifest.txt")).unwrap();
    std::os::unix::fs::symlink("manifest.txt", root.join("Cargo.toml")).unwrap();
    let whole = SearchToolsService::new_manual_ephemeral(root.clone()).unwrap();
    let runs = evaluate(&whole, root);
    assert_eq!(runs[0]["completion"]["type"], json!("complete"), "{runs}");
    assert!(
        !runs[0]["findings"].as_array().unwrap().is_empty(),
        "{runs}"
    );
    drop(whole);
    let scoped = current_scoped_service(root, &sources(&["src/lib.rs"]));
    let runs = evaluate(&scoped, root);
    assert_eq!(runs[0]["completion"]["type"], json!("complete"), "{runs}");
    assert!(
        !runs[0]["findings"].as_array().unwrap().is_empty(),
        "{runs}"
    );
    drop(scoped);
    std::fs::remove_file(root.join("Cargo.toml")).unwrap();
    std::os::unix::fs::symlink(
        fixture._temp.path().join("outside.toml"),
        root.join("Cargo.toml"),
    )
    .unwrap();
    std::fs::write(
        fixture._temp.path().join("outside.toml"),
        "[package]\nname = \"outside\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    let scoped = current_scoped_service(root, &sources(&["src/lib.rs"]));
    let runs = evaluate(&scoped, root);
    assert_eq!(runs[0]["completion"]["type"], "inconclusive", "{runs}");
    let text = runs.to_string();
    for required in [
        "partial_discovery",
        "source_admission_refused",
        "Cargo.toml",
    ] {
        assert!(text.contains(required), "{text}");
    }
    assert!(!text.contains("outside"), "{text}");
    let workspace = scoped.analyzer_snapshot().unwrap();
    let db = rusqlite::Connection::open(workspace.persisted_store_path().unwrap()).unwrap();
    let cause: String = db
        .query_row(
            "SELECT cause FROM workspace_unavailable_configuration_inputs
         WHERE rel_path='Cargo.toml' AND lang='rust' AND valid_until IS NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(cause, "refused");
    let lookup = scoped
        .call_tool_value("get_symbol_locations", json!({"symbols": ["app.target"]}))
        .unwrap();
    assert!(
        lookup["incomplete"]
            .as_array()
            .is_some_and(|v| !v.is_empty()),
        "{lookup}"
    );
    assert!(lookup.to_string().contains("Cargo.toml"), "{lookup}");
    assert!(!lookup.to_string().contains("outside"), "{lookup}");
}

#[test]
#[hardwon("#17389: an unselected pinned file made a scoped Python query incomplete")]
fn pinned_subset_excludes_unselected_files_from_query_gaps() {
    let fixture = fixture_with_ignore(
        &[
            ("py/b.py", "def other():\n    pass\n"),
            ("py/binary.py", "\0binary"),
        ],
        false,
    );
    let root = &fixture.root;
    let service = create_scoped_service_with_options(
        root.clone(),
        &sources(&["py/m.py"]),
        Some("HEAD"),
        ScopedProjectOptions::default(),
    )
    .unwrap();
    let input = PolicyEvaluationInput::embedded(
        PolicySourceIdentity::new("test:17389"),
        r#"(policy :schema-version 1 :id "test.pinned" :name "Pinned" :message "hit" :severity warning :analysis (analysis :type match :selector (rql :schema-version 1 (language python (function :name "target")))))"#,
    );
    let outcome = service
        .evaluate_policy_inputs(
            root,
            std::slice::from_ref(&input),
            &options(),
            &CancellationToken::default(),
        )
        .unwrap();
    let runs = serde_json::to_value(outcome.report().runs()).unwrap();
    assert_eq!(runs[0]["completion"]["type"], json!("complete"), "{runs}");
    assert_eq!(runs[0]["findings"].as_array().unwrap().len(), 1, "{runs}");
    let service = create_scoped_service_with_options(
        root.clone(),
        &sources(&["py/m.py", "py/binary.py"]),
        Some("HEAD"),
        ScopedProjectOptions::default(),
    )
    .unwrap();
    let outcome = service
        .evaluate_policy_inputs(root, &[input], &options(), &CancellationToken::default())
        .unwrap();
    let runs = serde_json::to_value(outcome.report().runs()).unwrap();
    assert_ne!(runs[0]["completion"]["type"], json!("complete"), "{runs}");
}

#[test]
#[hardwon("#17389: a pinned subset silently dropped an unselected C# project input")]
fn pinned_subset_keeps_unselected_csharp_project_gap() {
    let fixture = fixture_with_ignore(
        &[
            (
                "app/App.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>",
            ),
            ("app/Target.cs", "public class Target {}\n"),
        ],
        false,
    );
    let root = &fixture.root;
    let service = create_scoped_service_with_options(
        root.clone(),
        &sources(&["app/Target.cs"]),
        Some("HEAD"),
        ScopedProjectOptions::default(),
    )
    .unwrap();
    let input = PolicyEvaluationInput::embedded(
        PolicySourceIdentity::new("test:17389-csharp"),
        r#"(policy :schema-version 1 :id "test.pinned-csharp" :name "Pinned CSharp" :message "hit" :severity warning :analysis (analysis :type match :selector (rql :schema-version 1 (language csharp (class :name "Target")))))"#,
    );
    let outcome = service
        .evaluate_policy_inputs(root, &[input], &options(), &CancellationToken::default())
        .unwrap();
    let runs = serde_json::to_value(outcome.report().runs()).unwrap();
    assert_ne!(runs[0]["completion"]["type"], json!("complete"), "{runs}");
    assert!(runs.to_string().contains("App.csproj"), "{runs}");
    assert!(
        !runs[0]["findings"].as_array().unwrap().is_empty(),
        "{runs}"
    );
}

fn policy_input() -> [PolicyEvaluationInput; 1] {
    [PolicyEvaluationInput::embedded(
        PolicySourceIdentity::new("test:scoped-selection"),
        POLICY,
    )]
}

fn options() -> PolicyEvaluationOptions {
    PolicyEvaluationOptions::new(PolicyEvaluationDate::from_ymd(2026, 11, 26).unwrap())
}

/// The legacy builder: every listed-or-not file outside the selection is
/// `Unknown`. A binary from before this change built exactly this project.
fn legacy_scoped_service(root: &Path, selection: &[String]) -> SearchToolsService {
    let delegate = live_filesystem(root).unwrap();
    let inventory = delegate.all_files_shared().unwrap();
    let selected = resolve_sources_in_files(root, selection, &inventory).unwrap();
    let project = Arc::new(FileSetProject::new(root, selected).with_project_build(delegate));
    assert_eq!(
        project.all_files_with_omissions().unwrap().omissions()[0].reason,
        WorkspaceFileOmissionReason::Unknown
    );
    SearchToolsService::new_manual_scoped_persisted_for_project_with_host_activation_context(
        project,
        ScopedProjectOptions::default().analyzer_config(),
        ScopedProjectOptions::default().host_activation,
        None,
    )
    .unwrap()
}

fn current_scoped_service(root: &Path, selection: &[String]) -> SearchToolsService {
    create_scoped_service_with_options(
        root.to_path_buf(),
        selection,
        None,
        ScopedProjectOptions::default(),
    )
    .unwrap()
}

/// The Rust listing certificate of the service's selected head.
fn rust_certificate(service: &SearchToolsService) -> (bool, Vec<(String, String)>) {
    let analyzer = service.analyzer_snapshot().unwrap();
    let store = analyzer.store().expect("a scoped persisted store");
    let snapshots = analyzer
        .analyzer()
        .selected_workspace_snapshots_for_reads()
        .expect("selected snapshots");
    let snapshot: &WorkspaceSnapshotId = snapshots.get("rust").expect("a Rust head");
    let identity = rust_source_listing_derivation_identity();
    (
        store
            .rust_source_listing_complete(snapshot, identity)
            .unwrap(),
        store
            .rust_source_listing_failures(snapshot, identity)
            .unwrap()
            .unwrap(),
    )
}

fn evaluate(service: &SearchToolsService, root: &Path) -> serde_json::Value {
    evaluate_with_incremental(service, root, true)
}

fn evaluate_with_incremental(
    service: &SearchToolsService,
    root: &Path,
    incremental: bool,
) -> serde_json::Value {
    let outcome = service
        .evaluate_policy_inputs(
            root,
            &policy_input(),
            &options().with_incremental(incremental),
            &CancellationToken::default(),
        )
        .unwrap();
    serde_json::to_value(outcome.report().runs()).unwrap()
}

fn observe(service: &SearchToolsService, root: &Path, incremental: bool) -> serde_json::Value {
    let outcome = service
        .evaluate_policy_inputs(
            root,
            &policy_input(),
            &options().with_incremental(incremental),
            &CancellationToken::default(),
        )
        .unwrap();
    json!({"runs": outcome.report().runs(), "diagnostics": outcome.report().diagnostics()})
}

fn without_work(mut observation: serde_json::Value) -> serde_json::Value {
    for run in observation["runs"].as_array_mut().unwrap() {
        run.as_object_mut().unwrap().remove("work");
    }
    observation
}

// Persisted evaluation content, excluding the database-local row id and write
// timestamp. Compare every column of the parent and policy/identity children.
#[expect(
    clippy::disallowed_methods,
    reason = "#16135: test compares persisted evaluation evidence; not an answer"
)]
fn evaluation_content(service: &SearchToolsService) -> Vec<Vec<String>> {
    let analyzer = service.analyzer_snapshot().unwrap();
    let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        analyzer.store().unwrap().as_ref(),
    )
    .read_conn()
    .unwrap();
    let queries = [
        "SELECT base_tree_oid, options_digest, configuration_fingerprint, active_model_set_hash, engine_epoch, policy_set_digest, unreliable_detail, aggregate_unreliable, resolved_commit, hex(base_content_identity), effective_grant, census_files, census_bytes, evidence_complete, selection_export_tree, hex(cut_hint_digest) FROM policy_evaluations ORDER BY base_tree_oid, options_digest, configuration_fingerprint, active_model_set_hash, engine_epoch",
        "SELECT policy_id, source_hash, semantic_hash, completion, completion_detail, qualified, qualification_detail, diagnostics, effective_grant, census_files, census_bytes FROM policy_evaluation_policies ORDER BY policy_id",
        "SELECT policy_id, hex(finding_id) FROM policy_evaluation_identities ORDER BY policy_id, finding_id",
        "SELECT k.key_digest, k.kind, k.family, k.languages, k.rel_path, k.name, r.basis_platform_override FROM policy_evaluation_reads r JOIN policy_read_keys k USING(read_id) ORDER BY k.key_digest",
    ];
    queries
        .iter()
        .map(|query| {
            let mut stmt = conn.prepare(query).unwrap();
            let count = stmt.column_count();
            stmt.query_map([], |row| {
                (0..count)
                    .map(|i| {
                        row.get::<_, rusqlite::types::Value>(i)
                            .map(|v| format!("{v:?}"))
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .unwrap()
            .map(|row| format!("{:?}", row.unwrap()))
            .collect()
        })
        .collect()
}

fn clear_policy_cache(service: &SearchToolsService) {
    let analyzer = service.analyzer_snapshot().unwrap();
    let path = analyzer.persisted_store_path().unwrap();
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(
        "PRAGMA foreign_keys=ON; DELETE FROM policy_evaluations; DELETE FROM policy_units;",
    )
    .unwrap();
}

#[test]
fn warm_store_compares_scoped_and_whole_outputs_and_evaluations_in_both_orders() {
    let mut comparisons = Vec::new();
    for scoped_first in [true, false] {
        let fixture = fixture_with_ignore(&[], false);
        let root = &fixture.root;
        let selection = sources(WHOLE_NO_IGNORE);
        let scoped = current_scoped_service(root, &selection);
        assert_eq!(
            rust_certificate(&scoped),
            (
                false,
                vec![(String::new(), "omission: NotSelected".to_owned())]
            )
        );
        let whole = SearchToolsService::new_manual_persisted(root.clone()).unwrap();
        let (first, second) = if scoped_first {
            (&scoped, &whole)
        } else {
            (&whole, &scoped)
        };
        let first_output = observe(first, root, true);
        let first_row = evaluation_content(first);
        assert_eq!(
            evaluation_rows(first, &head_tree(root)),
            i64::from(!scoped_first)
        );
        let second_output = observe(second, root, true);
        let second_row = evaluation_content(second);
        assert_eq!(evaluation_rows(second, &head_tree(root)), 1);
        if !scoped_first {
            assert_eq!(
                first_row, second_row,
                "scoped evaluation replaced the whole-root row"
            );
        }
        let scratch_output = observe(second, root, false);
        clear_policy_cache(second);
        let fresh_output = observe(second, root, true);
        let fresh_row = evaluation_content(second);
        assert_eq!(
            evaluation_rows(second, &head_tree(root)),
            i64::from(scoped_first)
        );
        let raw_outputs_equal = second_output == scratch_output;
        let outputs_equal =
            without_work(second_output.clone()) == without_work(scratch_output.clone());
        let row_equal = if scoped_first {
            second_row == fresh_row
        } else {
            fresh_row.iter().all(Vec::is_empty)
        };
        eprintln!(
            "ORDER scoped_first={scoped_first}\nFIRST_OUTPUT={}\nSECOND_OUTPUT={}\nSCRATCH_OUTPUT={}\nFRESH_OUTPUT={}\nRAW_OUTPUTS_EQUAL={raw_outputs_equal} OUTPUTS_WITHOUT_WORK_EQUAL={outputs_equal} FIRST_SECOND_ROWS_EQUAL={} ROWS_EQUAL={row_equal}",
            without_work(first_output),
            without_work(second_output),
            without_work(scratch_output),
            without_work(fresh_output),
            first_row == second_row
        );
        comparisons.push((scoped_first, outputs_equal, row_equal));
    }
    assert!(
        comparisons.iter().all(|(_, output, row)| *output && *row),
        "{comparisons:?}"
    );
}

#[test]
fn scoped_diff_can_read_a_whole_root_policy_baseline() {
    let fixture = fixture_with_ignore(&[], false);
    let root = &fixture.root;
    let whole = SearchToolsService::new_manual_persisted(root.clone()).unwrap();
    evaluate(&whole, root);
    assert_eq!(evaluation_rows(&whole, &head_tree(root)), 1);
    let scoped = current_scoped_service(root, &sources(WHOLE_NO_IGNORE));
    let outcome = scoped
        .evaluate_policy_inputs(
            root,
            &policy_input(),
            &options().with_diff_base("HEAD".to_owned()),
            &CancellationToken::default(),
        )
        .unwrap();
    let incremental = serde_json::to_value(outcome.report().incremental()).unwrap();
    eprintln!("SCOPED_DIFF_INCREMENTAL={incremental}");
    // #16316: a scoped diff base is evaluated over the head's selection. A
    // scoped selection is a partial source universe even when it names every
    // file, so its base is never reused from the whole-root publication.
    assert_eq!(incremental["base"], "evaluated");
}

#[test]
#[hardwon(
    "#16902: a non-default hosted AnalyzerConfig made every policy run rebuild the resident workspace"
)]
fn hosted_policy_reuses_resident_workspace() {
    const CHILD: &str = "BIFROST_TEST_HOSTED_POLICY_REUSE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "scoped_project::selection_tests::hosted_policy_reuses_resident_workspace",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("BIFROST_TIMING", "1")
            .output()
            .unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{stderr}");
        assert!(
            stderr.contains("policy.host_configuration reused=true"),
            "{stderr}"
        );
        return;
    }
    brokk_bifrost_core::hosted_resident::configure(true).unwrap();
    let fixture = fixture_with_ignore(&[], false);
    let service = SearchToolsService::new_manual_persisted(fixture.root.clone()).unwrap();
    let run = tool_run(&service, &[]);
    assert!(run["findings"].is_array(), "{run}");
}

fn tool_run(service: &SearchToolsService, sources: &[&str]) -> serde_json::Value {
    let mut arguments = json!({"policy_files": ["policy.rqlp"], "evaluation_date": "2026-11-26"});
    if !sources.is_empty() {
        arguments["sources"] = json!(sources);
    }
    service
        .call_tool_value("run_policy", arguments.clone())
        .unwrap_or_else(|error| panic!("{arguments}: {error:?}"))["report"]["runs"][0]
        .clone()
}

fn finding_paths(run: &serde_json::Value) -> Vec<String> {
    let mut paths = run["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| {
            finding["primary"]["path"]
                .as_str()
                .unwrap_or("?")
                .to_owned()
        })
        .collect::<Vec<_>>();
    paths.sort();
    paths
}

/// Whole-tree `sources` through both entry points. The scoped service is what
/// the CLI builds for `--sources`, and `run_policy`'s `sources` argument builds
/// the same service. The certificate stays incomplete, and no verdict is less
/// conservative than the whole-root run's: a scoped run may report
/// `inconclusive` where whole-root completes (the scoped project cannot prove
/// exact path absence) but never reports a finding or completion the
/// whole-root run does not.
#[test]
fn the_whole_tree_through_both_entry_points_stays_conservative() {
    let fixture = fixture(&[]);
    let root = &fixture.root;
    let whole_tree = sources(WHOLE_IGNORED);

    // CLI entry: the scoped service `--sources` builds.
    let cli = current_scoped_service(root, &whole_tree);
    assert_eq!(
        rust_certificate(&cli),
        (
            false,
            vec![(String::new(), "omission: NotSelected".to_owned())]
        ),
        "whole-tree certificate"
    );
    let cli_run = evaluate(&cli, root);

    // A partial selection keeps the certificate incomplete with the row.
    let partial = current_scoped_service(root, &sources(&["Cargo.toml", "src/lib.rs"]));
    assert_eq!(
        rust_certificate(&partial),
        (
            false,
            vec![(String::new(), "omission: NotSelected".to_owned())]
        )
    );
    drop(partial);

    // The ignored file selected by name keeps the row: not a whole tree.
    let mut with_ignored_selection = whole_tree.clone();
    with_ignored_selection.push("src/gen.rs".to_owned());
    let with_ignored = current_scoped_service(root, &with_ignored_selection);
    assert_eq!(
        rust_certificate(&with_ignored),
        (
            false,
            vec![(String::new(), "omission: NotSelected".to_owned())]
        )
    );
    drop(with_ignored);

    // MCP entry: `run_policy` with `sources`, against a whole-root service.
    let whole = SearchToolsService::new_manual_ephemeral(root.clone()).unwrap();
    let whole_run = tool_run(&whole, &[]);
    let mcp_run = tool_run(&whole, WHOLE_IGNORED);

    for (name, run) in [("cli", cli_run[0].clone()), ("mcp", mcp_run.clone())] {
        let complete = run["completion"]["type"] == json!("complete");
        if complete {
            assert_eq!(
                whole_run["completion"]["type"],
                json!("complete"),
                "{name}: complete only where whole-root is: {run}"
            );
            assert_eq!(
                finding_paths(&run),
                finding_paths(&whole_run),
                "{name}: {run}"
            );
        } else {
            assert_eq!(
                run["completion"]["type"],
                json!("inconclusive"),
                "{name}: {run}"
            );
        }
        // No false absence: every whole-root finding in a scoped file stays.
        for path in finding_paths(&whole_run) {
            if path != "src/gen.rs" {
                assert!(
                    finding_paths(&run).contains(&path),
                    "{name}: lost {path}: {run}"
                );
            }
        }
    }
}

fn head_tree(root: &Path) -> String {
    git2::Repository::open(root)
        .unwrap()
        .head()
        .unwrap()
        .peel_to_tree()
        .unwrap()
        .id()
        .to_string()
}

#[expect(
    clippy::disallowed_methods,
    reason = "#16135: test counts persisted policy evaluations; not an answer"
)]
fn evaluation_rows(service: &SearchToolsService, tree: &str) -> i64 {
    let analyzer = service.analyzer_snapshot().unwrap();
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        analyzer.store().expect("a persisted store").as_ref(),
    )
    .read_conn()
    .unwrap()
    .query_row(
        "SELECT count(*) FROM policy_evaluations WHERE base_tree_oid = ?1",
        [tree],
        |row| row.get(0),
    )
    .unwrap()
}

/// One store holds a scoped run persisted under the old `Unknown` listing, a
/// scoped run under the new `NotSelected` listing (partial and whole tree),
/// and a whole-root run. A stored evaluation is selected by its key alone, and
/// the key does not hash the listing, so what keeps these runs apart is that a
/// scoped run publishes no evaluation (gate at
/// `committed_source_coverage` and `head_evaluation_publication`). The
/// whole-root run is the control that shows the instrument sees a published
/// row.
#[test]
fn scoped_runs_publish_no_policy_evaluation_before_or_after_the_listing_change() {
    let fixture = fixture(&[]);
    let root = &fixture.root;
    let tree = head_tree(root);
    let whole_tree = sources(WHOLE_IGNORED);
    let partial = sources(&["Cargo.toml", "src/lib.rs"]);

    let legacy_whole = legacy_scoped_service(root, &whole_tree);
    evaluate(&legacy_whole, root);
    assert_eq!(
        evaluation_rows(&legacy_whole, &tree),
        0,
        "legacy whole tree"
    );
    let legacy_partial = legacy_scoped_service(root, &partial);
    evaluate(&legacy_partial, root);
    assert_eq!(evaluation_rows(&legacy_whole, &tree), 0, "legacy partial");

    let current_whole = current_scoped_service(root, &whole_tree);
    evaluate(&current_whole, root);
    assert_eq!(
        evaluation_rows(&legacy_whole, &tree),
        0,
        "current whole tree"
    );
    let current_partial = current_scoped_service(root, &partial);
    evaluate(&current_partial, root);
    assert_eq!(evaluation_rows(&legacy_whole, &tree), 0, "current partial");

    // Control: the whole-root persisted run publishes the evaluation.
    let whole_root = SearchToolsService::new_manual_persisted(root.clone()).unwrap();
    evaluate(&whole_root, root);
    assert_eq!(evaluation_rows(&whole_root, &tree), 1, "whole-root control");

    // After that row exists, scoped runs add none and replace none.
    for selection in [&whole_tree, &partial] {
        let again = current_scoped_service(root, selection);
        evaluate(&again, root);
        assert_eq!(evaluation_rows(&whole_root, &tree), 1, "{selection:?}");
    }
}

/// #16624 + #21442: a glob `--sources` value tries the literal probe first and
/// expands from the listing when the probe proves absence (including Windows
/// `ERROR_INVALID_NAME` via `is_absent_entry_error`).
#[test]
fn source_glob_expands_from_the_listing_after_absent_live_probe() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("other")).unwrap();
    for rel in ["src/A.java", "src/notes.txt", "other/C.java"] {
        std::fs::write(root.join(rel), "class C {}\n").unwrap();
    }
    let inventory: BTreeSet<ProjectFile> = ["src/A.java", "src/notes.txt", "other/C.java"]
        .into_iter()
        .map(|rel| ProjectFile::new(root.clone(), rel))
        .collect();

    let selected = resolve_sources_in_files(&root, &["src/*.java".to_owned()], &inventory).unwrap();

    assert_eq!(selected, vec![PathBuf::from("src/A.java")]);
}

/// Fail-closed half of #16624 + #21442: an indeterminate live probe always
/// refuses, even when the input contains glob metacharacters and a glob match
/// exists in the listing.
#[test]
fn source_literal_stays_fail_closed_when_the_workspace_kind_is_indeterminate() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("missing-workspace");
    let inventory: BTreeSet<ProjectFile> = ["src/A.java", "app/[id]/page.tsx", "app/i/page.tsx"]
        .into_iter()
        .map(|rel| ProjectFile::new(root.clone(), rel))
        .collect();

    for input in ["src/A.java", "app/[id]/page.tsx"] {
        let error = resolve_sources_in_files(&root, &[input.to_owned()], &inventory).unwrap_err();
        assert!(
            error.contains("cannot determine whether it exists"),
            "{input}: {error}"
        );
    }
}

#[test]
#[hardwon("#21442: all source selection authorities prefer literal paths over globs")]
fn source_literal_selection_agrees_across_authorities() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let files = ["app/[id]/page.tsx", "app/i/page.tsx", "src/A.java", "sub/i"];
    for file in files {
        let path = root.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "content").unwrap();
    }
    let paths: Vec<PathBuf> = files.iter().map(PathBuf::from).collect();
    let inventory: BTreeSet<ProjectFile> = files
        .iter()
        .map(|file| ProjectFile::new(root.clone(), file))
        .collect();
    let mut entries = BTreeMap::new();
    for (path, mode) in [
        ("app", RevisionEntryMode::Directory),
        ("app/[id]", RevisionEntryMode::Directory),
        ("app/i", RevisionEntryMode::Directory),
        ("src", RevisionEntryMode::Directory),
        ("sub", RevisionEntryMode::Directory),
        ("sub/[id]", RevisionEntryMode::Gitlink),
        (files[0], RevisionEntryMode::Regular),
        (files[1], RevisionEntryMode::Regular),
        (files[2], RevisionEntryMode::Regular),
        (files[3], RevisionEntryMode::Regular),
    ] {
        entries.insert(path.to_owned(), (mode, git2::Oid::zero()));
    }
    let authority = ScopedRevisionAuthority { entries };
    let revision_paths: Vec<String> = files.iter().map(|s| (*s).to_owned()).collect();
    for (input, expected) in [
        (files[0], files[0]),
        ("app/[id]", files[0]),
        ("app/[[]id[]]/page.tsx", files[0]),
        ("src/*.java", files[2]),
    ] {
        let expected = vec![PathBuf::from(expected)];
        let input_vec = vec![input.to_owned()];
        let (prepared, _) =
            prepare_policy_source_request(&root, &input_vec, None, options()).unwrap();
        assert_eq!(
            resolve_sources_in_files(&root, &prepared, &inventory).unwrap(),
            expected,
            "{input}"
        );
        assert_eq!(
            resident_source_members(&root, &prepared[0], &paths).unwrap(),
            expected.iter().cloned().collect(),
            "{input}"
        );
        assert_eq!(
            resolve_sources_from_rel_paths(&root, &input_vec, "rev", &revision_paths, &authority)
                .unwrap(),
            expected,
            "{input}"
        );
    }

    // Pinned revision gitlinks stay fail-closed even when their name contains
    // glob metacharacters and a glob-matching sibling exists.
    let gitlink_error = resolve_sources_from_rel_paths(
        &root,
        &["sub/[id]".to_owned()],
        "rev",
        &revision_paths,
        &authority,
    )
    .unwrap_err();
    assert!(
        gitlink_error.contains("gitlink or opaque entry"),
        "{gitlink_error}"
    );
}

#[cfg(unix)]
#[test]
#[hardwon("#21442: literal wildcard filenames select literally and refused symlinks never glob")]
fn source_literal_wildcards_and_refused_symlinks_behave_consistently() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("workspace");
    let outside = temp.path().join("outside");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let root = root.canonicalize().unwrap();

    let files = [
        "app/a*b.tsx",
        "app/a?b.tsx",
        "app/axb.tsx",
        "app/i/escape.tsx",
    ];
    for file in files {
        let path = root.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "content").unwrap();
    }
    std::fs::create_dir_all(root.join("app/[id]")).unwrap();
    // Dangling escaping symlink so workspace_path_kind observes Refused.
    symlink(
        outside.join("missing.tsx"),
        root.join("app/[id]/escape.tsx"),
    )
    .unwrap();
    symlink(&outside, root.join("escape_dir")).unwrap();

    let paths: Vec<PathBuf> = files.iter().map(PathBuf::from).collect();
    let inventory: BTreeSet<ProjectFile> = files
        .iter()
        .map(|file| ProjectFile::new(root.clone(), file))
        .collect();
    let mut entries = BTreeMap::new();
    entries.insert(
        "app".to_owned(),
        (RevisionEntryMode::Directory, git2::Oid::zero()),
    );
    entries.insert(
        "app/i".to_owned(),
        (RevisionEntryMode::Directory, git2::Oid::zero()),
    );
    for file in files {
        entries.insert(
            file.to_owned(),
            (RevisionEntryMode::Regular, git2::Oid::zero()),
        );
    }
    let authority = ScopedRevisionAuthority { entries };
    let revision_paths: Vec<String> = files.iter().map(|s| (*s).to_owned()).collect();

    for literal in ["app/a*b.tsx", "app/a?b.tsx"] {
        let expected = vec![PathBuf::from(literal)];
        let input_vec = vec![literal.to_owned()];
        let (prepared, _) =
            prepare_policy_source_request(&root, &input_vec, None, options()).unwrap();
        assert_eq!(
            resolve_sources_in_files(&root, &prepared, &inventory).unwrap(),
            expected,
            "{literal}"
        );
        assert_eq!(
            resident_source_members(&root, &prepared[0], &paths).unwrap(),
            expected.iter().cloned().collect(),
            "{literal}"
        );
        assert_eq!(
            resolve_sources_from_rel_paths(&root, &input_vec, "rev", &revision_paths, &authority)
                .unwrap(),
            expected,
            "{literal}"
        );
    }

    for refused in ["app/[id]/escape.tsx", "escape_dir/*.tsx"] {
        let error = resolve_sources_in_files(&root, &[refused.to_owned()], &inventory).unwrap_err();
        assert!(
            error.contains("outside the workspace"),
            "{refused}: {error}"
        );
    }

    // On an existing Unix workspace, an overlong component triggers
    // ENAMETOOLONG -> Indeterminate even though as a glob `[iii...]` would
    // match `app/i/escape.tsx`. It must fail closed rather than globbing.
    let overlong_glob = format!("app/[{}]/escape.tsx", "i".repeat(300));
    let indeterminate =
        resolve_sources_in_files(&root, std::slice::from_ref(&overlong_glob), &inventory)
            .unwrap_err();
    assert!(
        indeterminate.contains("cannot determine whether it exists"),
        "{overlong_glob}: {indeterminate}"
    );
}

#[test]
#[hardwon("#21950: MCP scoped JavaScript policy runs must tolerate an unattested pinned view")]
fn scoped_javascript_run_policy_preserves_the_selected_finding() {
    const MAIN_JS: &str =
        "function sink(value) {}\nexport function loader([request]) { sink(request); }\n";
    const POLICY_RQLP: &str = r#"(policy :schema-version 1 :id "test.issue-17117" :name "Request parameter flow"
 :message "Request reaches sink" :severity warning
 :analysis (analysis :type taint :mode may
  :call-modeling (call-modeling :unmodeled optimistic)
  :sources (endpoint-set :entries [(source :id input :display-name "input" :categories [input.user-controlled] :selector (rql :schema-version 1 (language javascript (call :callee (name "source")))) :bind return-value :labels [attacker-controlled])])
  :entry-points (endpoint-set :entries [(entry-point :id handler :selector (rql :schema-version 1 (language javascript (function (name "loader")))) :parameter (argument :index 0) :labels [attacker-controlled])])
  :sinks (endpoint-set :entries [(sink :id sink :display-name "sink" :categories [data.sensitive] :selector (rql :schema-version 1 (language javascript (call :callee (name "sink")))) :dangerous-operand (argument :index 0) :accepts [attacker-controlled])])))
"#;
    let fixture = fixture(&[
        ("src/main.js", MAIN_JS),
        ("policy.rqlp", POLICY_RQLP),
        ("package.json", "{\"type\":\"module\"}"),
        ("tsconfig.json", "{\"compilerOptions\":{}}"),
    ]);
    let service = SearchToolsService::new_manual_ephemeral(fixture.root.clone()).unwrap();
    let run = tool_run(&service, &["src/main.js"]);
    assert_eq!(run["completion"]["type"], "inconclusive", "{run}");
    assert_eq!(finding_paths(&run), ["src/main.js"]);
}

fn check_withheld_tools(service: &SearchToolsService, name: &str, config: &str) {
    for (tool, args) in [
        ("get_symbol_locations", json!({"symbols": [name]})),
        ("get_symbol_sources", json!({"symbols": [name]})),
        ("get_summaries", json!({"targets": [name]})),
    ] {
        let value = service.call_tool_value(tool, args).unwrap();
        if tool != "get_symbol_locations" {
            assert_eq!(value["complete"], false, "{tool} {name}: {value}");
        }
        if tool == "get_summaries" {
            assert_eq!(
                value["incomplete_reason"], "semantic_evidence_gap",
                "{name}: {value}"
            );
        } else {
            assert!(
                value["incomplete"].to_string().contains(config),
                "{tool} {name}: {value}"
            );
        }
    }
}

#[test]
#[hardwon("#22691: MCP symbol and enclosing names must follow manifest-only updates")]
fn withheld_rust_tools_follow_manifest() {
    let fixture = fixture_with_ignore(&[], false);
    let root = &fixture.root;
    let manifest = root.join("Cargo.toml");
    let original = std::fs::read(&manifest).unwrap();
    let service = SearchToolsService::new_manual_ephemeral(root.clone()).unwrap();
    let query = json!({
        "schema_version": 1, "languages": ["rust"],
        "match": {"kind": "function", "name": "target"}
    });
    let locations = || {
        service
            .call_tool_value("get_symbol_locations", json!({"symbols": ["app.target"]}))
            .unwrap()
    };
    let before = locations();
    assert!(before["incomplete"].is_null(), "{before}");
    assert_eq!(before["locations"].as_array().unwrap().len(), 1, "{before}");
    let healthy = service
        .call_tool_value("query_code", query.clone())
        .unwrap();
    assert_eq!(healthy["results"].as_array().unwrap().len(), 1, "{healthy}");
    let update = || {
        service
            .call_tool_value("update_paths", json!({"paths": ["Cargo.toml"]}))
            .unwrap()
    };
    std::fs::write(&manifest, vec![b' '; 4 * 1024 * 1024 + 1]).unwrap();
    update();
    let check = |current: &SearchToolsService| {
        check_withheld_tools(current, "app.target", "Cargo.toml");
        let summary = current
            .call_tool_value("get_summaries", json!({"targets":["app"]}))
            .unwrap();
        assert_eq!(summary["complete"], false, "{summary}");
        assert_eq!(
            summary["incomplete_reason"], "semantic_evidence_gap",
            "{summary}"
        );
        let search = current
            .call_tool_value("search_symbols", json!({"patterns":["target"]}))
            .unwrap();
        assert_eq!(search["truncated"], true, "{search}");
        assert!(search.to_string().contains("Cargo.toml"), "{search}");
        let note = search["note"].as_str().unwrap();
        assert!(
            !note.contains("cancelled") && !note.contains("No files matched"),
            "{note}"
        );
        let result = current
            .call_tool_value("query_code", query.clone())
            .unwrap();
        let rows = result["results"].as_array().unwrap();
        assert_eq!(rows.len(), 1, "{result}");
        assert!(rows[0]["enclosing_symbol"].is_null(), "{result}");
        let text = result.to_string();
        assert!(
            text.contains("semantic_analysis_partial") && text.contains("Cargo.toml"),
            "{text}"
        );
    };
    check(&service);
    check(&SearchToolsService::new_manual_ephemeral(root.clone()).unwrap());
    std::fs::write(&manifest, original).unwrap();
    update();
    let after = locations();
    assert!(after["incomplete"].is_null(), "{after}");
    assert_eq!(after["locations"], before["locations"]);
    let restored = service.call_tool_value("query_code", query).unwrap();
    assert_eq!(restored["results"], healthy["results"]);
}

#[test]
#[hardwon("#22691: withheld Python modules stay visible as gaps beside a healthy twin")]
fn withheld_python_tools_solo_and_twin() {
    for config in ["[broken\n".to_owned(), " ".repeat(4 * 1024 * 1024 + 1)] {
        for twin in [false, true] {
            let mut files = vec![
                ("bad/unique_mod.py", "class Widget: pass\n"),
                ("bad/pyproject.toml", config.as_str()),
            ];
            if twin {
                files.push(("unique_mod.py", "class Widget: pass\n"));
            }
            let fixture = fixture_with_ignore(&files, false);
            let service = SearchToolsService::new_manual_ephemeral(fixture.root.clone()).unwrap();
            for name in ["unique_mod", "unique_mod.Widget"] {
                check_withheld_tools(&service, name, "bad/pyproject.toml");
                let result = service
                    .call_tool_value("get_symbol_locations", json!({"symbols":[name]}))
                    .unwrap();
                let rows = result["locations"].as_array().unwrap();
                assert_eq!(rows.len(), usize::from(twin), "{result}");
                assert!(
                    !rows.iter().any(|row| row.to_string().contains("bad/")),
                    "{result}"
                );
            }
        }
    }
}
