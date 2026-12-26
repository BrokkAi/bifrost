use git2::{ObjectType, Oid};
use rusqlite::params;

use super::super::csharp_compilation::FileVersionDecision;
use super::super::workspace_inputs::WorkspaceConfigurationInput;
use super::super::{AnalyzerStore, WorkspaceFileRow, WorkspaceId, WorkspaceSnapshots};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_store_api::error::StoreErrorKind;
use brokk_bifrost_store_api::snapshot::{
    SeedWorkspaceEpochs, SeedWorkspaceOutcome, SeedWorkspaceRefusal,
};

fn fixture() -> (AnalyzerStore, WorkspaceSnapshots, Vec<SeedWorkspaceEpochs>) {
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let (snapshots, epochs) = populate(&store);
    (store, snapshots, epochs)
}

fn persistent_fixture() -> (
    tempfile::TempDir,
    AnalyzerStore,
    WorkspaceSnapshots,
    Vec<SeedWorkspaceEpochs>,
) {
    let temp = tempfile::tempdir().unwrap();
    let store = AnalyzerStore::open_persistent(&temp.path().join("cache.db")).unwrap();
    let (snapshots, epochs) = populate(&store);
    (temp, store, snapshots, epochs)
}

fn populate(store: &AnalyzerStore) -> (WorkspaceSnapshots, Vec<SeedWorkspaceEpochs>) {
    let source = WorkspaceId("a".repeat(64));
    let epochs = vec![
        ("rust".to_owned(), "rust-seed-fixture".to_owned()),
        ("csharp".to_owned(), "csharp-seed-fixture".to_owned()),
    ];
    let generations = store
        .initialize_candidate_build_epochs(&epochs, "seed-resolution", None)
        .unwrap();
    let rust_file = WorkspaceFileRow {
        rel_path: "src/lib.rs".into(),
        blob_oid: Oid::hash_object(ObjectType::Blob, b"pub fn seeded() -> u32 { 42 }").unwrap(),
        decision: None,
    };
    let csharp_file = WorkspaceFileRow {
        rel_path: "App.cs".into(),
        blob_oid: Oid::hash_object(ObjectType::Blob, b"public class App {} ").unwrap(),
        decision: Some(FileVersionDecision {
            decision_digest: [5; 32],
            assignment_digest: [6; 32],
        }),
    };
    let rust_config = WorkspaceConfigurationInput::new(
        "Cargo.toml".into(),
        b"[package]\nname='seed'\nversion='0.1.0'\n"
            .to_vec()
            .into_boxed_slice(),
    );
    let csharp_config = WorkspaceConfigurationInput::new("App.csproj".into(), b"<Project Sdk='Microsoft.NET.Sdk'><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>".to_vec().into_boxed_slice());
    let rust = store
        .sync_workspace_inputs_for_workspace(
            &source,
            "rust",
            generations["rust"],
            &[rust_file],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[rust_config],
            &[],
            &[],
        )
        .unwrap();
    let csharp = store
        .sync_workspace_inputs_for_workspace(
            &source,
            "csharp",
            generations["csharp"],
            &[csharp_file],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[csharp_config],
            &[],
            &[],
        )
        .unwrap();
    let snapshots = [("rust".to_owned(), rust), ("csharp".to_owned(), csharp)]
        .into_iter()
        .collect();
    let epochs = epochs
        .into_iter()
        .map(|(lang, analysis)| SeedWorkspaceEpochs {
            lang,
            analysis,
            resolution: "seed-resolution".into(),
            semantic_ir: None,
        })
        .collect();
    (snapshots, epochs)
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16342: M4b review round 2: copied separately owned selections survived abandoned seed GC"
)]
fn workspace_seed_headless_pin_survives_forced_reclaim() {
    let temp = tempfile::tempdir().unwrap();
    let repository = git2::Repository::init(temp.path()).unwrap();
    let db = temp.path().join("cache.db");
    let store = AnalyzerStore::open_persistent(&db).unwrap();
    let (source, epochs) = populate(&store);
    {
        let rust = source["rust"].clone();
        store.conn.execute_fixture(move |conn| {
            assert_eq!(conn.execute("UPDATE dependency_evidence_sets SET ownership_kind='separately_owned' WHERE set_id=(SELECT set_id FROM dependency_evidence_selections WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4)", params![rust.workspace_id.as_str(), rust.lang, rust.generation.0, rust.revision])?, 1);
            Ok::<_, rusqlite::Error>(())
        }).unwrap();
    }
    let destination = WorkspaceId("b".repeat(64));
    let outcome = store
        .seed_workspace(&source, &destination, &epochs)
        .unwrap();
    let SeedWorkspaceOutcome::Seeded { pin, snapshots } = outcome else {
        panic!("seed refused: {outcome:?}");
    };
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        let rust = &snapshots["rust"];
        let ownership: String = conn.query_row("SELECT sets.ownership_kind FROM dependency_evidence_selections selection JOIN dependency_evidence_sets sets USING(set_id) WHERE selection.workspace_id=?1 AND selection.lang=?2 AND selection.generation=?3 AND selection.revision=?4", params![rust.workspace_id.as_str(), rust.lang, rust.generation.0, rust.revision], |row| row.get(0)).unwrap();
        assert_eq!(ownership, "selection_owned");
    }
    brokk_bifrost_core::cache_gc::force_gc(&db, &repository, temp.path()).unwrap();
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        let rows: Vec<i64> = conn
            .prepare("SELECT retiring FROM workspace_revisions WHERE workspace_id=?1 ORDER BY lang")
            .unwrap()
            .query_map([destination.as_str()], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(rows, [0, 0]);
    }
    drop(pin);
    brokk_bifrost_core::cache_gc::force_gc(&db, &repository, temp.path()).unwrap();
    let conn = rusqlite::Connection::open(&db).unwrap();
    assert_destination_drained(&conn, &destination, 2);
    let violations: i64 = conn
        .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(violations, 0);
}

#[test]
fn workspace_seed_populated_slices_and_teardown() {
    let (temp, store, source, epochs) = persistent_fixture();
    let db = temp.path().join("cache.db");
    let repository = git2::Repository::init(temp.path()).unwrap();
    let observer = rusqlite::Connection::open(&db).unwrap();
    let destination = WorkspaceId("b".repeat(64));
    let counts_before: (i64,i64) = observer.query_row("SELECT (SELECT count(*) FROM rust_frontier_reader_sets),(SELECT count(*) FROM rust_frontier_footprints_v3)", [], |r| Ok((r.get(0)?,r.get(1)?))).unwrap();
    let outcome = store
        .seed_workspace(&source, &destination, &epochs)
        .unwrap();
    let SeedWorkspaceOutcome::Seeded { snapshots, pin } = outcome else {
        panic!("seed refused: {outcome:?}")
    };
    assert!(matches!(
        store
            .seed_workspace(&source, &destination, &epochs)
            .unwrap(),
        SeedWorkspaceOutcome::Refused(SeedWorkspaceRefusal::DestinationNotEmpty { .. })
    ));
    let read = store.begin_update_projection_read().unwrap();
    for (lang, path) in [("rust", "src/lib.rs"), ("csharp", "App.cs")] {
        let paths = vec![path.to_owned()];
        assert!(read.selected_set_complete(&snapshots[lang]).unwrap());
        assert_eq!(
            read.selected_variants(&source[lang], &paths).unwrap(),
            read.selected_variants(&snapshots[lang], &paths).unwrap()
        );
        assert!(read.selected_variants(&snapshots[lang], &paths).unwrap()[0].is_some());
    }
    drop(read);
    {
        let counts_after: (i64,i64) = observer.query_row("SELECT (SELECT count(*) FROM rust_frontier_reader_sets),(SELECT count(*) FROM rust_frontier_footprints_v3)", [], |r| Ok((r.get(0)?,r.get(1)?))).unwrap();
        assert_eq!(counts_before, counts_after);
        let violations: i64 = observer
            .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(violations, 0);
    }
    drop(pin);
    assert_eq!(store.delete_workspace_projection(&destination).unwrap(), 2);
    // Teardown releases every projection row except the high-water marks
    // and the C# compilation and dependency evidence sets, which the bounded
    // selected-set collector (and, for the acquired Cargo configuration, the
    // acquired-input handoff) reclaims (#13570).
    assert_destination_teardown_drained(&observer, &destination, 2);
    // M4b review: teardown must not delete evidence a separate owner holds.
    let separately_owned: i64 = observer
        .query_row(
            "SELECT count(*) FROM dependency_evidence_sets
             WHERE workspace_id=?1 AND ownership_kind='separately_owned'",
            [destination.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(separately_owned, 1);
    brokk_bifrost_core::cache_gc::force_gc(&db, &repository, temp.path()).unwrap();
    assert_destination_drained(&observer, &destination, 2);
}

#[test]
#[expect(clippy::disallowed_methods, reason = "#12820: fixture seed inspection")]
fn workspace_seed_copies_roster_eligibility_and_discovery_completeness_verbatim() {
    let (store, source, epochs) = fixture();
    let rust = source["rust"].clone();
    let workspace = rust.workspace_id.clone();
    let key = [9_u8; 32];
    let source_workspace = workspace.clone();
    let generation = rust.generation.0;
    let revision = rust.revision;
    store
        .conn
        .execute_fixture(move |conn| {
            conn.execute(
                "INSERT INTO rust_unit_manifest_bindings
                   (workspace_id, lang, generation, unit_key, valid_from, valid_until,
                    manifest_file_version_id, eligible)
                 VALUES(?1, 'rust', ?2, ?3, 1, NULL, NULL, 0)",
                params![source_workspace.as_str(), generation, key],
            )?;
            conn.execute(
                "INSERT INTO rust_unit_manifest_binding_receipts
                   (workspace_id, lang, generation, revision, roster, derivation_identity,
                    discovery_complete)
                 VALUES(?1, 'rust', ?2, ?3, 'cargo', ?4, 0)",
                params![
                    source_workspace.as_str(),
                    generation,
                    revision,
                    [3_u8; 32].as_slice()
                ],
            )?;
            conn.execute(
                "INSERT INTO rust_unit_manifest_binding_receipt_failures(workspace_id,lang,generation,revision,roster,derivation_identity,scope_path,category)
                 VALUES(?1,'rust',?2,?3,'cargo',?4,'packages/broken','manifest')",
                params![source_workspace.as_str(), generation, revision, [3_u8; 32].as_slice()],
            )?;
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();

    let source_workspace = workspace.clone();
    store
        .conn
        .execute_fixture(move |conn| {
            conn.execute(
                "INSERT INTO rust_crate_reconciliations
                   (workspace_id, generation, revision, derivation_identity,
                    head_parsed_seq, summary_attempted_revision,
                    summary_attempted_derivation_identity, summary_attempted_seq)
                 VALUES(?1, ?2, ?3, ?4, 7, ?3, ?4, 7)
                 ON CONFLICT(workspace_id, generation) DO UPDATE SET
                   head_parsed_seq=7, summary_attempted_revision=?3,
                   summary_attempted_derivation_identity=?4, summary_attempted_seq=7",
                params![
                    source_workspace.as_str(),
                    generation,
                    revision,
                    [3_u8; 32].as_slice()
                ],
            )?;
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
    let seeded_attempt = |destination: &WorkspaceId| {
        store
            .read_conn()
            .unwrap()
            .query_row(
                "SELECT head_parsed_seq, summary_attempted_revision,
                        summary_attempted_derivation_identity, summary_attempted_seq
                 FROM rust_crate_reconciliations
                 WHERE workspace_id=?1 AND generation=?2",
                params![destination.as_str(), generation],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Option<i64>>(1)?,
                        row.get::<_, Option<Vec<u8>>>(2)?,
                        row.get::<_, Option<i64>>(3)?,
                    ))
                },
            )
            .unwrap()
    };

    let seeded = |destination: &WorkspaceId| {
        let outcome = store.seed_workspace(&source, destination, &epochs).unwrap();
        let SeedWorkspaceOutcome::Seeded { pin, .. } = outcome else {
            panic!("seed refused: {outcome:?}");
        };
        pin
    };
    let copy = |destination: &WorkspaceId| {
        let destination = destination.clone();
        store.conn.execute_fixture(move |conn| {
            conn.query_row(
                "SELECT binding.eligible, receipt.discovery_complete
                 FROM rust_unit_manifest_bindings binding
                 JOIN rust_unit_manifest_binding_receipts receipt
                   ON receipt.workspace_id=binding.workspace_id
                  AND receipt.lang=binding.lang
                  AND receipt.generation=binding.generation
                  AND receipt.roster='cargo'
                 WHERE binding.workspace_id=?1 AND binding.unit_key=?2",
                params![destination.as_str(), key],
                |row| {
                    Ok((
                        row.get::<_, Option<bool>>(0)?,
                        row.get::<_, Option<bool>>(1)?,
                    ))
                },
            )
            .unwrap()
        })
    };

    let incomplete = WorkspaceId("b".repeat(64));
    let pin = seeded(&incomplete);
    assert_eq!(
        copy(&incomplete),
        (Some(false), Some(false)),
        "an incomplete source keeps its unavailable and undiscovered roster"
    );
    let scopes: Vec<(String, String)> = store
        .read_conn()
        .unwrap()
        .prepare("SELECT scope_path,category FROM rust_unit_manifest_binding_receipt_failures WHERE workspace_id=?1 ORDER BY scope_path,category")
        .unwrap()
        .query_map([incomplete.as_str()], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(scopes, [("packages/broken".into(), "manifest".into())]);
    assert_eq!(
        seeded_attempt(&incomplete),
        (0, None, None, None),
        "a seeded destination retries the summary attempt once from defaults"
    );
    drop(pin);

    let source_workspace = workspace.clone();
    store
        .conn
        .execute_fixture(move |conn| {
            conn.execute(
                "UPDATE rust_unit_manifest_bindings SET eligible=1
                 WHERE workspace_id=?1 AND unit_key=?2",
                params![source_workspace.as_str(), key],
            )?;
            conn.execute(
                "DELETE FROM rust_unit_manifest_binding_receipt_failures WHERE workspace_id=?1 AND roster='cargo'",
                [source_workspace.as_str()],
            )?;
            conn.execute(
                "UPDATE rust_unit_manifest_binding_receipts SET discovery_complete=1
                 WHERE workspace_id=?1 AND roster='cargo'",
                [source_workspace.as_str()],
            )?;
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
    let healthy = WorkspaceId("c".repeat(64));
    let pin = seeded(&healthy);
    assert_eq!(
        copy(&healthy),
        (Some(true), Some(true)),
        "a healthy source keeps its eligible and completely discovered roster"
    );
    assert_eq!(
        seeded_attempt(&healthy),
        (0, None, None, None),
        "the attempt tuple is never copied, even from a healthy source"
    );
    drop(pin);
}

#[test]
fn workspace_seed_copies_only_active_root_route_intervals_and_remaps_certificate() {
    let (store, source, epochs) = fixture();
    let rust = source["rust"].clone();
    let ws = rust.workspace_id.clone();
    store.conn.execute_fixture(move |conn| {
        conn.execute("INSERT INTO blobs(blob_oid,lang) VALUES(printf('%040x',987655),'rust')", [])?;
        let blob = conn.last_insert_rowid();
        conn.execute("INSERT INTO resolution_unit_summaries(lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) VALUES('rust','rust_crate',zeroblob(32),zeroblob(32),'seed-route-test',zeroblob(32),1,zeroblob(32),'complete')", [])?;
        let summary = conn.last_insert_rowid();
        for path in ["src/lib.rs", "src/future.rs"] {
            conn.execute("INSERT INTO rust_placement_root_route_seals VALUES(?1,?2,?3,zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),1,0,0,0)", params![summary,path,blob])?;
        }
        conn.execute("INSERT INTO rust_placement_root_route_selections VALUES(?1,'rust',?2,zeroblob(32),'src/lib.rs',1,2,?3,?4,zeroblob(32))", params![ws.as_str(),rust.generation.0,summary,blob])?;
        conn.execute("INSERT INTO rust_placement_root_route_selections VALUES(?1,'rust',?2,zeroblob(32),'src/future.rs',2,NULL,?3,?4,zeroblob(32))", params![ws.as_str(),rust.generation.0,summary,blob])?;
        conn.execute("INSERT INTO rust_placement_root_route_publications SELECT ?1,'rust',?2,?3,incarnation,zeroblob(32),zeroblob(32),1 FROM workspace_revision_incarnations WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3", params![ws.as_str(),rust.generation.0,rust.revision])?;
        Ok::<_, rusqlite::Error>(())
    }).unwrap();

    let destination = WorkspaceId("d".repeat(64));
    let outcome = store
        .seed_workspace(&source, &destination, &epochs)
        .unwrap();
    let SeedWorkspaceOutcome::Seeded { snapshots, .. } = outcome else {
        panic!("seed refused: {outcome:?}");
    };
    let conn = store.conn.lock().unwrap();
    let selected: Vec<(String, i64, Option<i64>, i64, i64)> = conn.prepare("SELECT rel_path,valid_from,valid_until,summary_id,blob_id FROM rust_placement_root_route_selections WHERE workspace_id=?1 ORDER BY rel_path").unwrap().query_map([destination.as_str()], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
    let original: (i64, i64) = conn.query_row("SELECT summary_id,blob_id FROM rust_placement_root_route_selections WHERE workspace_id=?1 AND rel_path='src/lib.rs'", [source["rust"].workspace_id.as_str()], |r| Ok((r.get(0)?,r.get(1)?))).unwrap();
    assert_eq!(
        selected,
        vec![("src/lib.rs".to_owned(), 1, None, original.0, original.1)]
    );
    let certificate: (i64, i64, i64) = conn.query_row("SELECT p.revision,p.incarnation,i.incarnation FROM rust_placement_root_route_publications p JOIN workspace_revision_incarnations i USING(workspace_id,lang,generation,revision) WHERE p.workspace_id=?1", [destination.as_str()], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    assert_eq!(
        certificate,
        (snapshots["rust"].revision, certificate.2, certificate.2)
    );
    let source_incarnation: i64 = conn
        .query_row(
            "SELECT incarnation FROM rust_placement_root_route_publications WHERE workspace_id=?1",
            [source["rust"].workspace_id.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_ne!(source_incarnation, certificate.1);
    let violations: i64 = conn
        .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(violations, 0);
    drop(conn);

    let source_ws = source["rust"].workspace_id.clone();
    store.conn.execute_fixture(move |conn| {
        conn.execute("UPDATE rust_placement_root_route_publications SET incarnation=incarnation+1 WHERE workspace_id=?1", [source_ws.as_str()]).unwrap();
    });
    for (destination_byte, withdraw) in [('e', false), ('f', true)] {
        if withdraw {
            let source_ws = source["rust"].workspace_id.clone();
            store.conn.execute_fixture(move |conn| {
                conn.execute(
                    "DELETE FROM rust_placement_root_route_publications WHERE workspace_id=?1",
                    [source_ws.as_str()],
                )
                .unwrap();
            });
        }
        let destination = WorkspaceId(destination_byte.to_string().repeat(64));
        assert!(matches!(
            store
                .seed_workspace(&source, &destination, &epochs)
                .unwrap(),
            SeedWorkspaceOutcome::Seeded { .. }
        ));
        let conn = store.conn.lock().unwrap();
        let (selections, certificates): (i64, i64) = conn.query_row("SELECT (SELECT count(*) FROM rust_placement_root_route_selections WHERE workspace_id=?1), (SELECT count(*) FROM rust_placement_root_route_publications WHERE workspace_id=?1)", [destination.as_str()], |r| Ok((r.get(0)?,r.get(1)?))).unwrap();
        assert_eq!((selections, certificates), (0, 0));
    }
}

/// The C# compilation and dependency evidence set families that teardown
/// deliberately leaves for the bounded selected-set collector, because a set
/// can own a workspace-sized inventory (#13570).
pub(super) const COLLECTED_SET_FAMILIES: &[&str] = &[
    "csharp_compilation_sets",
    "csharp_compilations",
    "csharp_compilation_items",
    "csharp_compilation_symbols",
    "csharp_project_references",
    "dependency_evidence_sets",
    "dependency_file_evidence",
    "dependency_file_gaps",
];

pub(super) fn assert_destination_teardown_drained(
    conn: &rusqlite::Connection,
    destination: &WorkspaceId,
    high_water_rows: i64,
) {
    assert_destination_drained_where(conn, destination, high_water_rows, |table| {
        COLLECTED_SET_FAMILIES.contains(&table)
    });
}

pub(super) fn assert_destination_drained(
    conn: &rusqlite::Connection,
    destination: &WorkspaceId,
    high_water_rows: i64,
) {
    assert_destination_drained_where(conn, destination, high_water_rows, |_| false);
}

fn assert_destination_drained_where(
    conn: &rusqlite::Connection,
    destination: &WorkspaceId,
    high_water_rows: i64,
    allowed: impl Fn(&str) -> bool,
) {
    for (table, _) in super::census::WORKSPACE_TABLES {
        let mut stmt = conn
            .prepare("SELECT name FROM pragma_table_info(?1)")
            .unwrap();
        let columns = stmt
            .query_map([table], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        let workspace_columns: Vec<_> = columns
            .iter()
            .filter(|name| *name == "workspace_id" || name.ends_with("_workspace_id"))
            .collect();
        if workspace_columns.is_empty() {
            continue;
        }
        let filter = workspace_columns
            .iter()
            .map(|name| format!("\"{name}\"=?1"))
            .collect::<Vec<_>>()
            .join(" OR ");
        let count: i64 = conn
            .query_row(
                &format!("SELECT count(*) FROM \"{table}\" WHERE {filter}"),
                [destination.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        if allowed(table) {
            continue;
        }
        assert_eq!(
            count,
            if *table == "workspace_revision_high_water" {
                high_water_rows
            } else {
                0
            },
            "{table}"
        );
    }
    let bad: i64=conn.query_row("SELECT count(*) FROM workspace_revision_high_water WHERE workspace_id=?1 AND high_water<>1",[destination.as_str()],|r|r.get(0)).unwrap();
    assert_eq!(bad, 0);
}

#[test]
fn workspace_seed_refusals_are_atomic() {
    let (store, source, epochs) = fixture();
    let destination = WorkspaceId("b".repeat(64));
    let attempt = |snapshots: &WorkspaceSnapshots, epochs: &[SeedWorkspaceEpochs]| {
        store
            .seed_workspace(snapshots, &destination, epochs)
            .unwrap()
    };
    let mut missing = source.clone();
    missing.get_mut("rust").unwrap().revision += 100;
    assert!(matches!(
        attempt(&missing, &epochs),
        SeedWorkspaceOutcome::Refused(SeedWorkspaceRefusal::SourceMissingOrRetiring(_))
    ));
    assert!(matches!(
        store
            .seed_workspace(&source, &source["rust"].workspace_id, &epochs)
            .unwrap(),
        SeedWorkspaceOutcome::Refused(SeedWorkspaceRefusal::SameWorkspace)
    ));
    let mut stale = source.clone();
    stale.get_mut("rust").unwrap().generation.0 += 1;
    assert!(matches!(
        attempt(&stale, &epochs),
        SeedWorkspaceOutcome::Refused(SeedWorkspaceRefusal::StaleGeneration(_))
    ));
    let mut wrong = epochs.clone();
    wrong[0].analysis.push_str("-wrong");
    assert!(matches!(
        attempt(&source, &wrong),
        SeedWorkspaceOutcome::Refused(SeedWorkspaceRefusal::ProducerEpochMismatch { .. })
    ));
    let rust = source["rust"].clone();
    store.conn.lock().unwrap().execute("UPDATE workspace_revisions SET retiring=1 WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4",params![rust.workspace_id.as_str(),rust.lang,rust.generation.0,rust.revision]).unwrap();
    assert!(matches!(
        attempt(&source, &epochs),
        SeedWorkspaceOutcome::Refused(SeedWorkspaceRefusal::SourceMissingOrRetiring(_))
    ));
    store.conn.lock().unwrap().execute("UPDATE workspace_revisions SET retiring=0 WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4",params![rust.workspace_id.as_str(),rust.lang,rust.generation.0,rust.revision]).unwrap();
    store.conn.lock().unwrap().execute("DELETE FROM workspace_selected_set_completeness WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4",params![rust.workspace_id.as_str(),rust.lang,rust.generation.0,rust.revision]).unwrap();
    assert!(matches!(
        attempt(&source, &epochs),
        SeedWorkspaceOutcome::Refused(SeedWorkspaceRefusal::IncompleteSelection(_))
    ));
    store
        .conn
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO workspace_selected_set_completeness VALUES(?1,?2,?3,?4)",
            params![
                rust.workspace_id.as_str(),
                rust.lang,
                rust.generation.0,
                rust.revision
            ],
        )
        .unwrap();
    store.conn.lock().unwrap().execute("INSERT INTO pending_candidate_revisions(fence_id,workspace_id,lang,generation,min_candidate_revision,owner_lock_name) VALUES('test',?1,?2,?3,?4,'test')",params![rust.workspace_id.as_str(),rust.lang,rust.generation.0,rust.revision+1]).unwrap();
    assert!(matches!(
        attempt(&source, &epochs),
        SeedWorkspaceOutcome::Refused(SeedWorkspaceRefusal::PendingCandidate)
    ));
    store
        .conn
        .lock()
        .unwrap()
        .execute(
            "DELETE FROM pending_candidate_revisions WHERE workspace_id=?1",
            [rust.workspace_id.as_str()],
        )
        .unwrap();
    assert_destination_drained(&store.conn.lock().unwrap(), &destination, 0);
    store
        .conn
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO workspace_revision_high_water VALUES(?1,'rust',?2,1)",
            params![destination.as_str(), rust.generation.0],
        )
        .unwrap();
    assert!(matches!(
        attempt(&source, &epochs),
        SeedWorkspaceOutcome::Refused(SeedWorkspaceRefusal::DestinationNotEmpty { .. })
    ));
    let conn = store.conn.lock().unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT count(*) FROM workspace_revisions WHERE workspace_id=?1",
            [destination.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn workspace_seed_cancellation_rolls_back_and_can_retry() {
    let (temp, store, source, epochs) = persistent_fixture();
    let destination = WorkspaceId("c".repeat(64));
    let observer = rusqlite::Connection::open(temp.path().join("cache.db")).unwrap();
    let cancellation = CancellationToken::default();
    super::arm_cancel_after_common_copy_for_test(destination.clone());

    let error = store
        .seed_workspace_cancellable(&source, &destination, &epochs, &cancellation)
        .unwrap_err();
    assert!(cancellation.is_cancelled());
    assert_eq!(error.kind(), StoreErrorKind::Cancelled);
    assert_destination_drained(&observer, &destination, 0);

    assert!(matches!(
        store
            .seed_workspace_cancellable(
                &source,
                &destination,
                &epochs,
                &CancellationToken::default(),
            )
            .unwrap(),
        SeedWorkspaceOutcome::Seeded { .. }
    ));
}

#[test]
fn seed_accepts_complete_source_without_resolution_interior() {
    let (store, snapshots, epochs) = fixture();
    let snapshot = snapshots["csharp"].clone();
    let epoch = epochs
        .into_iter()
        .filter(|epoch| epoch.lang == "csharp")
        .collect::<Vec<_>>();
    let source = [("csharp".to_owned(), snapshot.clone())]
        .into_iter()
        .collect();
    store.conn.execute_fixture(move |conn| {
        conn.execute("INSERT INTO blobs(blob_oid,lang,generation,parse_variant) SELECT f.blob_oid,f.lang,f.generation,f.decision_digest FROM workspace_file_versions f WHERE f.workspace_id=?1 AND f.lang='csharp' AND f.rel_path='App.cs'", [snapshot.workspace_id.as_str()])?;
        conn.execute_batch("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete,source_facts_version) SELECT id,lang,0,'',0,0,0,0,0,0,0,0,1,1 FROM blobs WHERE lang='csharp';
            INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) SELECT id,1,0,0,0,0,0,0,0,1,0,'building' FROM blobs WHERE lang='csharp'; UPDATE source_fact_manifests SET publication_state='complete';")?;
        assert!(conn.query_row("SELECT available FROM source_fact_readiness", [], |r| r.get::<_, bool>(0))?);
        assert_eq!(conn.query_row("SELECT count(*) FROM resolution_fragment_interiors", [], |r| r.get::<_, i64>(0))?, 0);
        Ok::<_, rusqlite::Error>(())
    }).unwrap();
    let outcome = store
        .seed_workspace(&source, &WorkspaceId("c".repeat(64)), &epoch)
        .unwrap();
    assert!(
        matches!(outcome, SeedWorkspaceOutcome::Seeded { .. }),
        "{outcome:?}"
    );
    let files = vec![(source["csharp"].clone(), "App.cs".to_owned())];
    let names = vec!["target".to_owned()];
    let selected_snapshot = files[0].0.clone();
    store.conn.execute_fixture(move |conn| {
        let set_id: i64 = conn.query_row("INSERT INTO csharp_compilation_sets(workspace_id,lang,generation,derivation_identity,input_digest,output_digest,gaps) VALUES(?1,'csharp',?2,?3,zeroblob(32),zeroblob(32),jsonb('[]')) RETURNING set_id", params![selected_snapshot.workspace_id.as_str(), selected_snapshot.generation.0, super::super::csharp_compilation::derivation_identity().as_slice()], |row| row.get(0))?;
        conn.execute("INSERT OR REPLACE INTO csharp_compilation_selections(workspace_id,lang,generation,revision,set_id) VALUES(?1,'csharp',?2,?3,?4)", params![selected_snapshot.workspace_id.as_str(),selected_snapshot.generation.0,selected_snapshot.revision,set_id])?;
        Ok::<_, rusqlite::Error>(())
    }).unwrap();
    let membership = || {
        store
            .selected_csharp_compilations(&files[0].0)
            .unwrap()
            .unwrap()
            .compilations_of("App.cs")
            .unwrap()
    };
    assert!(membership().is_none());
    assert!(store.reference_names_in_files(&files, &names).is_err());
    store.conn.execute_fixture(|conn| {
        conn.execute("INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,logical_rows,payload_bytes,publication_state,expected_semantic_site_count) SELECT id,lang,'csharp','seed-resolution',zeroblob(32),1,0,'building',0 FROM blobs WHERE lang='csharp'", [])?;
        conn.execute("INSERT INTO resolution_identities(id,identity_digest,semantic_language,namespace,spelling) VALUES(1,zeroblob(32),0,0,'target')", [])?;
        conn.execute("INSERT INTO resolution_reference_lookup_identities SELECT id,0,1 FROM blobs WHERE lang='csharp'", [])?;
        conn.execute("INSERT INTO resolution_semantic_sites SELECT id,0,'value','reference',0 FROM blobs WHERE lang='csharp'", [])?;
        Ok::<_, rusqlite::Error>(())
    }).unwrap();
    assert!(store.reference_names_in_files(&files, &names).is_err());
    store
        .conn
        .execute_fixture(|conn| {
            conn.execute(
                "UPDATE resolution_fragment_interiors SET publication_state='complete'",
                [],
            )?;
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
    assert_eq!(
        store
            .reference_names_in_files(&files, &names)
            .unwrap()
            .get("target"),
        Some(&0)
    );
    assert!(membership().is_some());
    store.conn.execute_fixture(|conn| {
        conn.execute("UPDATE resolution_producer_epochs SET producer_epoch='rotated' WHERE lang='csharp'", [])?;
        Ok::<_, rusqlite::Error>(())
    }).unwrap();
    assert!(store.reference_names_in_files(&files, &names).is_err());
    assert!(membership().is_none());
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21881: a seeded workspace dropped the refused manifests recorded at its source revision"
)]
fn workspace_seed_copies_open_unavailable_configuration_rows() {
    use super::super::language_support::{StoreLanguageSupport, neutral_fixture};
    use brokk_bifrost_core::analyzer::Language;
    use brokk_bifrost_resolution::store_api::AnalyzerStoreApi;
    use brokk_bifrost_resolution::workspace_inputs::{
        UnavailableConfigurationCause, UnavailableConfigurationInput,
    };

    struct OptIn;
    impl StoreLanguageSupport for OptIn {
        fn captures_unavailable_configuration_inputs(&self) -> bool {
            true
        }
    }
    let _rules = neutral_fixture::demand_installer_fixture(Language::Python, &OptIn);
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let source = WorkspaceId("a".repeat(64));
    let epochs = vec![("python".to_owned(), "python-seed-fixture".to_owned())];
    let generations = store
        .initialize_candidate_build_epochs(&epochs, "seed-resolution", None)
        .unwrap();
    let file = WorkspaceFileRow {
        rel_path: "pkg/b.py".into(),
        blob_oid: Oid::hash_object(ObjectType::Blob, b"def b(): pass\n").unwrap(),
        decision: None,
    };
    let snapshot = store
        .sync_workspace_inputs_with_unavailable_configuration(
            &source,
            "python",
            generations["python"],
            &[file],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[UnavailableConfigurationInput {
                rel_path: "pkg/pyproject.toml".into(),
                cause: UnavailableConfigurationCause::Refused,
            }],
            &[],
            &[],
            &[],
            None,
        )
        .unwrap();
    let snapshots: WorkspaceSnapshots = [("python".to_owned(), snapshot)].into_iter().collect();
    let epochs = vec![SeedWorkspaceEpochs {
        lang: "python".into(),
        analysis: "python-seed-fixture".into(),
        resolution: "seed-resolution".into(),
        semantic_ir: None,
    }];
    let destination = WorkspaceId("b".repeat(64));
    let outcome = store.seed_workspace(&snapshots, &destination, &epochs);
    let SeedWorkspaceOutcome::Seeded {
        snapshots: seeded, ..
    } = outcome.unwrap()
    else {
        panic!("seed refused")
    };
    let copied = store
        .selected_unavailable_configuration_inputs(&seeded["python"], &CancellationToken::default())
        .unwrap();
    assert_eq!(
        copied,
        [UnavailableConfigurationInput {
            rel_path: "pkg/pyproject.toml".into(),
            cause: UnavailableConfigurationCause::Refused,
        }]
    );
}
