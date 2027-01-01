//! A recorded selection's `NotSelected` omission is `Unknown` for every
//! consumer: nothing reads the cause yet, so no completeness verdict may move.
//!
//! The first test states the predicates over every language hook. The second
//! builds the same scoped workspace under each reason and compares what each
//! language and the Rust listing certificate conclude, on a fresh build and
//! after a point update.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use brokk_bifrost_analysis::analyzer::languages::{
    omission_hides_source, omission_hides_workspace_source,
};
use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
use brokk_bifrost_core::analyzer::model::{Language, ProjectFile};
use brokk_bifrost_core::analyzer::project::{
    FileSetProject, WorkspaceFileOmission, WorkspaceFileOmissionReason, omission_may_hide_source,
};
use brokk_bifrost_rust::cargo_routes::rust_listing_failure_is_path_bounded;
use brokk_bifrost_store::analyzer::store::{
    GenerationId, WorkspaceId, WorkspaceSnapshotId, rust_source_listing_derivation_identity,
};

#[cfg(unix)]
use brokk_bifrost_test_macros::hardwon;

use crate::inline_project::InlineTestProject;

use WorkspaceFileOmissionReason as Reason;

/// Every reason. The match has no wildcard, so a new reason fails to compile
/// here until the parity below states it.
const ALL_REASONS: [Reason; 14] = [
    Reason::Unknown,
    Reason::NotSupplied,
    Reason::WalkError,
    Reason::NonUtf8GitPath,
    Reason::Symlink,
    Reason::SymlinkToDirectory,
    Reason::DanglingSymlink,
    Reason::UnreadableSymlink,
    Reason::NonRegular,
    Reason::NonUtf8Name,
    Reason::NonUtf8Directory,
    Reason::BoundedTree,
    Reason::NotSelected,
    Reason::SymlinkToNonRegular,
];

#[test]
fn every_reason_is_listed() {
    fn index(reason: Reason) -> usize {
        match reason {
            Reason::Unknown => 0,
            Reason::NotSupplied => 1,
            Reason::WalkError => 2,
            Reason::NonUtf8GitPath => 3,
            Reason::Symlink => 4,
            Reason::SymlinkToDirectory => 5,
            Reason::DanglingSymlink => 6,
            Reason::UnreadableSymlink => 7,
            Reason::NonRegular => 8,
            Reason::NonUtf8Name => 9,
            Reason::NonUtf8Directory => 10,
            Reason::BoundedTree => 11,
            Reason::NotSelected => 12,
            Reason::SymlinkToNonRegular => 13,
        }
    }
    use brokk_bifrost_analysis::analyzer::store::{
        listing_omission_reason_is_known, listing_omission_reason_text,
    };
    for reason in ALL_REASONS {
        let stored = listing_omission_reason_text(reason);
        assert!(
            listing_omission_reason_is_known(stored),
            "{reason:?}: {stored}"
        );
    }
    let indexes = ALL_REASONS.map(index);
    assert_eq!(indexes, std::array::from_fn(|i| i), "{ALL_REASONS:?}");
}

fn omission(path: &str, reason: Reason) -> WorkspaceFileOmission {
    WorkspaceFileOmission {
        directory_entries: None,
        link_target: None,
        path: PathBuf::from(path),
        reason,
        bounded: None,
    }
}

#[test]
fn not_selected_is_unknown_in_every_language_predicate() {
    assert!(omission_may_hide_source(Reason::NotSelected));
    assert_eq!(
        omission_may_hide_source(Reason::NotSelected),
        omission_may_hide_source(Reason::Unknown)
    );
    let paths = [
        "",
        "src/a.rs",
        "Cargo.toml",
        "go.mod",
        "pkg/Hidden.java",
        "app/index.ts",
        "view/page.vue",
        "view/page.html.erb",
        "docs/readme.txt",
    ];
    for language in Language::ANALYZABLE {
        for path in paths {
            let unknown = omission(path, Reason::Unknown);
            let not_selected = omission(path, Reason::NotSelected);
            assert!(
                omission_hides_source(language, &not_selected),
                "{language:?} {path:?}: a recorded selection hides source"
            );
            assert_eq!(
                omission_hides_source(language, &not_selected),
                omission_hides_source(language, &unknown),
                "{language:?} {path:?}"
            );
            assert!(
                omission_hides_workspace_source([language], &not_selected),
                "{language:?} {path:?}: the workspace inventory is incomplete"
            );
            assert_eq!(
                omission_hides_workspace_source([language], &not_selected),
                omission_hides_workspace_source([language], &unknown),
                "{language:?} {path:?}"
            );
        }
    }
    // The failure rows the Rust certificate persists carry the reason's name,
    // and an unrecognized or global name is never bounded to a path.
    for path in ["", "crates/foo/bar"] {
        assert!(
            !rust_listing_failure_is_path_bounded(
                path,
                &format!("omission: {:?}", Reason::NotSelected)
            ),
            "{path:?}"
        );
        assert_eq!(
            rust_listing_failure_is_path_bounded(
                path,
                &format!("omission: {:?}", Reason::NotSelected)
            ),
            rust_listing_failure_is_path_bounded(path, &format!("omission: {:?}", Reason::Unknown)),
            "{path:?}"
        );
    }
}

/// Everything a scoped workspace concludes about its own listing, with the
/// reason's name replaced so two builds can be compared.
#[derive(Debug, PartialEq, Eq)]
struct Verdict {
    inventory_complete: bool,
    inventory_incomplete_paths: Vec<String>,
    analyzed: Vec<String>,
    rust_certificate: Option<(bool, Vec<(String, String)>)>,
    rust_contexts: Vec<(String, String, bool, String)>,
}

#[expect(
    clippy::disallowed_methods,
    reason = "#16135: test reads the persisted Rust listing certificate and topologies"
)]
fn verdict(analyzer: &WorkspaceAnalyzer) -> Verdict {
    let inventory = analyzer.analyzer().indexed_source_files();
    let mut incomplete_paths = inventory
        .incomplete_reasons
        .iter()
        .map(|reason| match reason {
            brokk_bifrost_core::analyzer::query_batch::QueryIncompleteReason::WorkspaceFileOmission(
                omission,
            ) => omission.path.display().to_string(),
            brokk_bifrost_core::analyzer::query_batch::QueryIncompleteReason::SourceAdmissionRefusal {
                path,
            } => path.display().to_string(),
        })
        .collect::<Vec<_>>();
    incomplete_paths.sort();
    let mut analyzed = analyzer
        .analyzer()
        .analyzed_files()
        .iter()
        .map(|file| file.rel_path().display().to_string())
        .collect::<Vec<_>>();
    analyzed.sort();
    let mut rust_certificate = None;
    let mut rust_contexts = Vec::new();
    if let Some(store) = analyzer.store() {
        let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
            .read_conn()
            .unwrap();
        let head = conn
            .prepare(
                "SELECT workspace_id,generation,revision FROM workspace_heads WHERE lang='rust'",
            )
            .unwrap()
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        if let Some((workspace, generation, revision)) = head.into_iter().next() {
            let snapshot = WorkspaceSnapshotId {
                workspace_id: WorkspaceId(workspace),
                lang: "rust".into(),
                generation: GenerationId::from_persisted(generation),
                revision,
            };
            let identity = rust_source_listing_derivation_identity();
            let mut failures = store
                .rust_source_listing_failures(&snapshot, identity)
                .unwrap()
                .unwrap();
            for (_, reason) in &mut failures {
                *reason = reason.replace("NotSelected", "Unknown");
            }
            failures.sort();
            rust_certificate = Some((
                store
                    .rust_source_listing_complete(&snapshot, identity)
                    .unwrap(),
                failures,
            ));
        }
        rust_contexts = conn
            .prepare(
                "SELECT t.crate_name, t.target_kind, t.broad_complete, t.broad_partial_scope
                 FROM resolution_unit_summary_versions v
                 JOIN rust_resolution_unit_summary_contexts t USING(summary_id)
                 WHERE v.valid_until IS NULL ORDER BY 1, 2, 3, 4",
            )
            .unwrap()
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, bool>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
    }
    Verdict {
        inventory_complete: inventory.complete,
        inventory_incomplete_paths: incomplete_paths,
        analyzed,
        rust_certificate,
        rust_contexts,
    }
}

struct Fixture {
    name: &'static str,
    files: &'static [(&'static str, &'static str)],
    selected: &'static [&'static str],
}

const RUST_MEMBER: &str =
    "[package]\nname = 'member'\nversion = '0.1.0'\nedition.workspace = true\n";

const FIXTURES: &[Fixture] = &[
    Fixture {
        name: "rust partial, unselected module",
        files: &[
            (
                "Cargo.toml",
                "[package]\nname = 'app'\nversion = '0.1.0'\nedition = '2021'\n",
            ),
            ("src/lib.rs", "mod a;\nuse a::*;\npub fn f() {}\n"),
            ("src/a.rs", "pub struct Shadow;\n"),
        ],
        selected: &["Cargo.toml", "src/lib.rs"],
    },
    Fixture {
        name: "rust whole tree",
        files: &[
            (
                "Cargo.toml",
                "[package]\nname = 'app'\nversion = '0.1.0'\nedition = '2021'\n",
            ),
            ("src/lib.rs", "mod a;\npub fn f() {}\n"),
            ("src/a.rs", "pub struct Shadow;\n"),
        ],
        selected: &["Cargo.toml", "src/lib.rs", "src/a.rs"],
    },
    Fixture {
        name: "unselected go.mod",
        files: &[
            ("go.mod", "module example.test/m\n\ngo 1.22\n"),
            ("main.go", "package main\n\nfunc main() {}\n"),
            ("util/util.go", "package util\n\nfunc U() {}\n"),
        ],
        selected: &["main.go"],
    },
    Fixture {
        name: "unselected nested package.json",
        files: &[
            (
                "package.json",
                "{\"name\": \"root\", \"workspaces\": [\"packages/*\"]}\n",
            ),
            (
                "packages/app/package.json",
                "{\"name\": \"app\", \"main\": \"src/index.ts\"}\n",
            ),
            ("packages/app/src/index.ts", "export const x = 1;\n"),
            ("packages/app/src/other.ts", "export const y = 2;\n"),
        ],
        selected: &["packages/app/src/index.ts"],
    },
    Fixture {
        name: "unselected cargo-config include target",
        files: &[
            (
                "Cargo.toml",
                "[package]\nname = 'app'\nversion = '0.1.0'\nedition = '2021'\n",
            ),
            ("src/lib.rs", "pub fn f() {}\n"),
            (".cargo/config.toml", "include = [\"extra.toml\"]\n"),
            (
                ".cargo/extra.toml",
                "[build]\nrustflags = [\"--cfg\", \"extra\"]\n",
            ),
        ],
        selected: &["Cargo.toml", "src/lib.rs"],
    },
    Fixture {
        name: "unselected rust-toolchain file",
        files: &[
            (
                "Cargo.toml",
                "[package]\nname = 'app'\nversion = '0.1.0'\nedition = '2021'\n",
            ),
            ("src/lib.rs", "pub fn f() {}\n"),
            ("rust-toolchain.toml", "[toolchain]\nchannel = \"1.99.1\"\n"),
        ],
        selected: &["Cargo.toml", "src/lib.rs"],
    },
    Fixture {
        name: "unselected vue template",
        files: &[
            ("src/main.ts", "export const main = 1;\n"),
            (
                "src/App.vue",
                "<template><div/></template>\n<script lang=\"ts\">export default {};</script>\n",
            ),
        ],
        selected: &["src/main.ts"],
    },
    Fixture {
        name: "unselected erb template",
        files: &[
            ("app.rb", "class App\n  def run; end\nend\n"),
            ("views/index.html.erb", "<%= App.new.run %>\n"),
        ],
        selected: &["app.rb"],
    },
    Fixture {
        name: "unselected workspace-root Cargo.toml, member inherits edition",
        files: &[
            (
                "Cargo.toml",
                "[workspace]\nmembers = ['member']\nresolver = '2'\n[workspace.package]\nedition = '2021'\n",
            ),
            ("member/Cargo.toml", RUST_MEMBER),
            ("member/src/lib.rs", "pub fn m() {}\n"),
        ],
        selected: &["member/Cargo.toml", "member/src/lib.rs"],
    },
    Fixture {
        name: "mixed languages with unselected siblings",
        files: &[
            (
                "Cargo.toml",
                "[package]\nname = 'app'\nversion = '0.1.0'\nedition = '2021'\n",
            ),
            ("src/lib.rs", "pub fn f() {}\n"),
            ("src/Main.java", "class Main {}\n"),
            ("src/Other.java", "class Other {}\n"),
            (
                "pom.xml",
                "<project><modelVersion>4.0.0</modelVersion></project>\n",
            ),
            ("lib/Lib.cs", "class Lib {}\n"),
            (
                "lib/Lib.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n",
            ),
            ("lib/Other.cs", "class Other {}\n"),
            ("py/a.py", "def a(): pass\n"),
            ("py/b.py", "def b(): pass\n"),
            ("web/a.php", "<?php function a() {}\n"),
            ("native/a.cpp", "int a() { return 1; }\n"),
        ],
        selected: &[
            "Cargo.toml",
            "src/lib.rs",
            "src/Main.java",
            "lib/Lib.cs",
            "py/a.py",
            "web/a.php",
            "native/a.cpp",
        ],
    },
];

fn scoped(root: &Path, selected: &[&str], reason: Reason) -> WorkspaceAnalyzer {
    let project = FileSetProject::from_listing(
        root,
        selected.iter().map(PathBuf::from),
        vec![omission("", reason)],
    );
    WorkspaceAnalyzer::build_ephemeral_footgun(Arc::new(project), AnalyzerConfig::default())
        .unwrap()
}

#[test]
fn scoped_workspace_verdicts_do_not_depend_on_unknown_versus_not_selected() {
    let mut incomplete = 0;
    for fixture in FIXTURES {
        let mut builder = InlineTestProject::new();
        for (path, contents) in fixture.files {
            builder = builder.file(*path, *contents);
        }
        let built = builder.build();
        let root = built.root();

        let unknown = scoped(root, fixture.selected, Reason::Unknown);
        let not_selected = scoped(root, fixture.selected, Reason::NotSelected);
        let (unknown_verdict, not_selected_verdict) = (verdict(&unknown), verdict(&not_selected));
        assert_eq!(unknown_verdict, not_selected_verdict, "{}", fixture.name);
        // The listing is a selection, so no verdict is complete: this is the
        // behavior the parity preserves, not a property of the fixtures.
        assert!(!not_selected_verdict.inventory_complete, "{}", fixture.name);
        incomplete += 1;

        // A point update recomputes the certificate rows from the listing.
        let first = fixture.selected[0];
        let changed = ProjectFile::new(root.to_path_buf(), first);
        let contents = std::fs::read_to_string(changed.abs_path()).unwrap();
        std::fs::write(changed.abs_path(), format!("{contents}\n")).unwrap();
        let changed = BTreeSet::from([changed]);
        let (unknown, not_selected) = (unknown.update(&changed), not_selected.update(&changed));
        assert_eq!(
            verdict(&unknown),
            verdict(&not_selected),
            "{} after an update",
            fixture.name
        );
    }
    assert_eq!(incomplete, FIXTURES.len());
}

#[cfg(unix)]
#[test]
#[hardwon("#22577: a symlink to a special file lost its distinct listing omission reason")]
#[expect(
    clippy::disallowed_methods,
    reason = "inspect the persisted Go listing omission across store reopen"
)]
fn go_work_symlink_to_non_regular_survives_store_reopen() {
    let project = InlineTestProject::new()
        .file("go.mod", "module example.test/m\n\ngo 1.22\n")
        .file("main.go", "package main\n\nfunc main() {}\n")
        .build();
    let _socket = std::os::unix::net::UnixListener::bind(project.root().join("sock")).unwrap();
    // A root go.work is probed directly. A nested one exercises listing evidence.
    std::fs::create_dir(project.root().join("nested")).unwrap();
    std::os::unix::fs::symlink("../sock", project.root().join("nested/go.work")).unwrap();

    let build_and_read = || {
        let workspace = WorkspaceAnalyzer::build_persisted_without_automatic_gc(
            project.certified_project_dyn(),
            AnalyzerConfig::default(),
        )
        .unwrap();
        if let Some(error) = workspace.source_publication_error() {
            panic!("Go publication failed: {error}");
        }
        assert!(
            workspace
                .analyzer()
                .analyzed_files()
                .contains(&project.file("main.go"))
        );
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        store
            .read_conn()
            .unwrap()
            .query_row(
                "SELECT workspace_id, generation, valid_from, reason
                 FROM workspace_configuration_listing_omissions
                 WHERE lang='go' AND rel_path='nested/go.work' AND valid_until IS NULL",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                },
            )
            .unwrap()
    };
    let row = build_and_read();
    assert_eq!(row.3, "symlink_to_non_regular");

    // The first workspace has dropped. Replacing the Go listing on reopen
    // decodes the existing open omissions and retains the original interval.
    assert_eq!(build_and_read(), row);
}
