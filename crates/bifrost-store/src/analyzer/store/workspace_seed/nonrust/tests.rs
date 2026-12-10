//! Seeding the C#, JVM, Go and dependency-evidence families: the destination's
//! selected reads equal the source's at the seeded revision, the source is
//! unchanged, the copy is foreign-key consistent, and tearing the destination
//! down returns every copied table to its prior row count.

use super::super::super::{AnalyzerStore, WorkspaceId, WorkspaceSnapshotId, WorkspaceSnapshots};
use super::super::tests::{
    COLLECTED_SET_FAMILIES, assert_destination_drained, assert_destination_teardown_drained,
};
use super::fixtures::*;
use brokk_bifrost_core::cache_leases::{Lease, RevisionKey};
use brokk_bifrost_store_api::snapshot::{
    SeedWorkspaceEpochs, SeedWorkspaceOutcome, SeedWorkspaceRefusal,
};

/// Every table this module copies into.
const COPIED_TABLES: &[&str] = &[
    "csharp_compilation_items",
    "csharp_compilation_members",
    "csharp_compilation_selections",
    "csharp_compilation_sets",
    "csharp_compilation_symbols",
    "csharp_compilation_using_coverage",
    "csharp_compilations",
    "csharp_global_using_extent",
    "csharp_project_references",
    "dependency_evidence_selections",
    "dependency_evidence_sets",
    "dependency_file_evidence",
    "dependency_file_gaps",
    "go_context_domain_modules",
    "go_context_publications",
    "go_context_selections",
    "go_package_files",
    "go_package_imports",
    "go_package_instances",
    "jvm_context_gaps",
    "jvm_context_revisions",
    "jvm_direct_dependencies",
    "jvm_projects",
    "jvm_source_root_files",
    "jvm_source_roots",
];

fn counts(store: &AnalyzerStore) -> Vec<(String, i64)> {
    store.conn.execute(|conn| {
        COPIED_TABLES
            .iter()
            .map(|table| {
                let count = conn
                    .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                        row.get(0)
                    })
                    .unwrap();
                ((*table).to_owned(), count)
            })
            .collect()
    })
}

fn observe(store: &AnalyzerStore, snapshot: &WorkspaceSnapshotId) -> Vec<String> {
    let mut rows = match snapshot.lang.as_str() {
        "java" => jvm_selected_rows(store, snapshot),
        "go" => go_selected_rows(store, snapshot),
        "csharp" => csharp_selected_rows(store, snapshot),
        other => unreachable!("{other}"),
    };
    rows.extend(dependency_evidence_rows(store, snapshot));
    rows
}

/// Hold every source revision so collection leaves the source workspace alone
/// while it drains the destination's copied C# compilation set family.
fn hold_source_revisions(store: &AnalyzerStore, source: &WorkspaceId) -> Lease {
    let db = store
        .db_path()
        .expect("the teardown test uses a persistent store");
    let conn = rusqlite::Connection::open(db).unwrap();
    let mut statement = conn
        .prepare(
            "SELECT DISTINCT workspace_id, lang, generation, revision
             FROM workspace_revisions WHERE workspace_id = ?1",
        )
        .unwrap();
    let keys = statement
        .query_map([source.as_str()], |row| {
            Ok(RevisionKey {
                workspace_id: row.get(0)?,
                lang: row.get(1)?,
                generation: row.get(2)?,
                revision: row.get(3)?,
            })
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    store
        .leases
        .as_ref()
        .expect("the persistent store owns a lease registry")
        .acquire(keys)
        .unwrap()
}

#[test]
fn seeded_non_rust_families_read_like_their_source_revision() {
    let temp = tempfile::tempdir().unwrap();
    let db = temp.path().join("cache.db");
    let store = AnalyzerStore::open_persistent(&db).unwrap();
    let repository = git2::Repository::init(temp.path()).unwrap();
    let observer = rusqlite::Connection::open(&db).unwrap();
    store
        .initialize_candidate_build_epochs(
            &["java", "go", "csharp"]
                .map(|lang| (lang.to_owned(), "workspace-seed-test".to_owned())),
            "seed-resolution",
            None,
        )
        .unwrap();
    let source = WorkspaceId("1".repeat(64));
    let destination = WorkspaceId("2".repeat(64));

    let jvm_at_seed = populate_jvm(&store, &source);
    let go = populate_go(&store, &source);
    let csharp = populate_csharp(&store, &source);
    populate_dependency_evidence(&store, &go);
    populate_dependency_evidence(&store, &csharp);
    // The source moves on: the seed must copy revision `jvm_at_seed`, not the head.
    let jvm_head = advance_jvm(&store, &source);
    assert_eq!(jvm_head.revision, jvm_at_seed.revision + 1);
    let source_lease = hold_source_revisions(&store, &source);

    let snapshots: WorkspaceSnapshots = [&jvm_at_seed, &go, &csharp]
        .into_iter()
        .map(|snapshot| (snapshot.lang.clone(), snapshot.clone()))
        .collect();
    let epochs: Vec<SeedWorkspaceEpochs> = snapshots
        .keys()
        .map(|lang| SeedWorkspaceEpochs {
            lang: lang.clone(),
            analysis: "workspace-seed-test".to_owned(),
            resolution: "seed-resolution".to_owned(),
            semantic_ir: None,
        })
        .collect();
    let expected: Vec<_> = snapshots
        .values()
        .map(|snapshot| (snapshot.lang.clone(), observe(&store, snapshot)))
        .collect();
    for (lang, rows) in &expected {
        assert!(
            rows.len() > 3,
            "{lang} fixture must populate the family: {rows:#?}"
        );
    }
    let jvm_head_rows = jvm_selected_rows(&store, &jvm_head);
    assert_ne!(
        jvm_head_rows,
        expected.iter().find(|(lang, _)| lang == "java").unwrap().1,
        "the head revision differs from the revision being seeded"
    );
    let before = counts(&store);

    let outcome = store
        .seed_workspace(&snapshots, &destination, &epochs)
        .unwrap();
    let SeedWorkspaceOutcome::Seeded {
        snapshots: seeded, ..
    } = outcome
    else {
        panic!("seed refused: {outcome:?}");
    };
    for (lang, rows) in &expected {
        assert_eq!(
            &observe(&store, &seeded[lang]),
            rows,
            "{lang} seeded rows equal the source revision's"
        );
        assert_eq!(seeded[lang].revision, 1);
        assert_eq!(seeded[lang].workspace_id, destination);
    }
    // The source did not change.
    for (snapshot, (_, rows)) in snapshots.values().zip(&expected) {
        assert_eq!(&observe(&store, snapshot), rows);
    }
    assert_eq!(jvm_selected_rows(&store, &jvm_head), jvm_head_rows);

    store.conn.execute(|conn| {
        let violations: i64 = conn
            .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(violations, 0, "the seeded copy is foreign-key consistent");
    });
    let seeded_counts = counts(&store);
    assert!(
        seeded_counts
            .iter()
            .zip(&before)
            .all(|((_, after), (_, before))| after >= before),
        "{before:?} -> {seeded_counts:?}"
    );

    store.delete_workspace_projection(&destination).unwrap();
    let after_teardown = counts(&store);
    for ((table, before), (_, after)) in before.iter().zip(&after_teardown) {
        if COLLECTED_SET_FAMILIES.contains(&table.as_str()) {
            assert!(
                after >= before,
                "{table}: teardown leaves the set families for collection"
            );
        } else {
            assert_eq!(
                after, before,
                "{table}: teardown leaves no copied row behind"
            );
        }
    }
    assert_destination_teardown_drained(&observer, &destination, 3);
    brokk_bifrost_core::cache_gc::force_gc(&db, &repository, temp.path()).unwrap();
    assert_eq!(
        counts(&store),
        before,
        "collection drains the copied set families too"
    );
    assert_destination_drained(&observer, &destination, 3);
    for (snapshot, (_, rows)) in snapshots.values().zip(&expected) {
        assert_eq!(&observe(&store, snapshot), rows);
    }
    drop(source_lease);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16342: M4b review round 3: seed moved a stale Go context origin to revision 1 and approved stale membership reuse"
)]
fn workspace_seed_refuses_stale_go_context() {
    assert_seed_refuses_after_go_change(
        &[
            file("app/main.go", "package changed\nimport \"fmt\"\n"),
            file("lib/lib.go", "package lib\n"),
        ],
        &[],
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16342: M4b review round 4: a refusal-only Go change after the context origin was rebased to revision 1"
)]
fn workspace_seed_refuses_go_context_older_than_a_refusal() {
    use crate::analyzer::semantic::source_admission::SourceAdmissionRefusal;
    use brokk_bifrost_store_api::workspace_inputs::WorkspaceSourceRefusalRow;
    assert_seed_refuses_after_go_change(
        &[
            file("app/main.go", "package main\n"),
            file("lib/lib.go", "package lib\n"),
        ],
        &[WorkspaceSourceRefusalRow {
            rel_path: "lib/huge.go".into(),
            blob_oid: git2::Oid::hash_object(git2::ObjectType::Blob, b"package lib\n// huge\n")
                .unwrap(),
            reason: SourceAdmissionRefusal::Binary,
        }],
    );
}

/// Publish a Go change after the fixture's context origin without refreshing
/// the context; the seed must refuse and write no destination rows.
fn assert_seed_refuses_after_go_change(
    files: &[crate::analyzer::store::WorkspaceFileRow],
    refusals: &[brokk_bifrost_store_api::workspace_inputs::WorkspaceSourceRefusalRow],
) {
    let store = AnalyzerStore::open_ephemeral().unwrap();
    store
        .initialize_candidate_build_epochs(
            &[("go".to_owned(), "workspace-seed-test".to_owned())],
            "seed-resolution",
            None,
        )
        .unwrap();
    let source = WorkspaceId("3".repeat(64));
    let destination = WorkspaceId("4".repeat(64));
    let origin = populate_go(&store, &source);
    let changed = store
        .sync_workspace_inputs_for_workspace(
            &source,
            "go",
            origin.generation,
            files,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[configuration("go.mod", "module example.com/m\n")],
            &[],
            refusals,
        )
        .unwrap();
    assert!(changed.revision > origin.revision);
    let snapshots = [("go".to_owned(), changed)].into_iter().collect();
    let epochs = [SeedWorkspaceEpochs {
        lang: "go".into(),
        analysis: "workspace-seed-test".into(),
        resolution: "seed-resolution".into(),
        semantic_ir: None,
    }];
    assert!(
        matches!(store.seed_workspace(&snapshots, &destination, &epochs).unwrap(),
        SeedWorkspaceOutcome::Refused(SeedWorkspaceRefusal::StaleLanguageContext { lang }) if lang == "go")
    );
    let mut conn = store.conn.lock().unwrap();
    let tx = conn.transaction().unwrap();
    assert_eq!(
        super::super::destination_occupied(&tx, &destination).unwrap(),
        None
    );
}

#[test]
fn selected_placements_refuses_csharp_source_without_decision() {
    use brokk_bifrost_resolution::store_api::AnalyzerStoreApi;
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let workspace = WorkspaceId::for_session();
    let snapshot = populate_csharp(&store, &workspace);
    let paths = vec!["App/Program.cs".to_owned()];
    assert_eq!(
        store
            .selected_placements(&snapshot, &paths, &crate::CancellationToken::new())
            .unwrap()
            .len(),
        1
    );
    store.conn.execute_fixture(|conn| {
        conn.execute("UPDATE workspace_file_versions SET decision_digest=NULL, assignment_digest=NULL WHERE rel_path='App/Program.cs'", [])?;
        Ok::<(), rusqlite::Error>(())
    }).unwrap();
    let error = store
        .selected_placements(&snapshot, &paths, &crate::CancellationToken::new())
        .unwrap_err();
    assert!(error.is_corrupt(), "{error:?}");
}
