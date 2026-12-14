//! External-writer regressions for connection-local materialized selections.

fn binding_ready<T>(value: super::rust_unit_summaries::RustBindingRead<T>) -> T {
    match value {
        super::rust_unit_summaries::RustBindingRead::Ready(value) => value,
        super::rust_unit_summaries::RustBindingRead::NotPrepared => {
            panic!("expected published Rust roster")
        }
    }
}

use super::*;
use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
use brokk_bifrost_test_macros::hardwon;
use std::sync::{Arc, Mutex};

fn selected_rows(conn: &Connection) -> Vec<String> {
    let mut rows = Vec::new();
    for sql in [
        "SELECT json_array(hex(unit_key),valid_from,summary_id,manifest_file_version_id)
         FROM temp.selected_rust_unit_summaries ORDER BY workspace_id,unit_key,summary_id",
        "SELECT json_array(hex(root_unit_key),hex(unit_key),summary_id)
         FROM temp.selected_rust_unit_closure ORDER BY workspace_id,root_unit_key,unit_key,summary_id",
    ] {
        rows.extend(
            conn.prepare(sql)
                .unwrap()
                .query_map([], |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap(),
        );
    }
    rows
}

#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn check_fresh(store: &AnalyzerStore, snapshots: &WorkspaceSnapshots) -> Vec<String> {
    let reused = store.read_conn_for_workspace(snapshots).unwrap();
    let actual = selected_rows(&reused);
    let fresh =
        crate::cache_db::open_readonly_temp_connection(store.db_path.as_ref().unwrap()).unwrap();
    ensure_revisioned_workspace_views(&fresh).unwrap();
    for snapshot in snapshots.values() {
        fresh
            .execute(
                "INSERT INTO temp.selected_workspace_revisions VALUES(?1,?2,?3,?4)",
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.lang,
                    snapshot.generation.0,
                    snapshot.revision
                ],
            )
            .unwrap();
    }
    fill_selected_rust_units(&fresh).unwrap();
    assert_eq!(actual, selected_rows(&fresh));
    actual
}

fn selection_fixture() -> (tempfile::TempDir, AnalyzerStore, Connection, String, String) {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cache.db");
    let store = AnalyzerStore::open_persistent(&path).unwrap();
    // No AnalyzerStore writer helper or authorizer: this is an independent
    // older writer, whose raw SQL must be covered by the persisted schema.
    let writer = crate::cache_db::open_unified_connection(&path).unwrap();
    let workspace = "a".repeat(64);
    let other = "b".repeat(64);
    writer
        .execute(
            "INSERT INTO resolution_producer_epochs VALUES('rust','fixture')
                    ON CONFLICT(lang) DO UPDATE SET producer_epoch=excluded.producer_epoch",
            [],
        )
        .unwrap();
    for id in [&workspace, &other] {
        for revision in [1, 3] {
            writer
                .execute(
                    "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(?1,'rust',0,?2)",
                    params![id, revision],
                )
                .unwrap();
        }
    }
    for id in [1_i64, 2] {
        let digest = [id as u8; 32];
        writer.execute("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state)
            VALUES(?1,'rust','rust_crate',?2,?2,'fixture',?3,1,?2,'complete')", params![id,digest,rust_unit_summaries::rust_unit_summary_derivation_identity()]).unwrap();
        writer
            .execute(
                "INSERT INTO rust_summary_coordinate_families VALUES(?1,'placement_impl',?2)",
                params![id, surface_relations::surface_list_digest("rust")],
            )
            .unwrap();
        writer.execute("INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id)
            VALUES(?1,'rust',0,?2,1,?3)", params![workspace,digest,id]).unwrap();
        writer.execute("INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id)
            VALUES(?1,'rust',0,?2,1,?3)", params![workspace,digest,id]).unwrap();
        writer.execute("INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable)
            VALUES(?1,'lib','fixture','2021','std',jsonb('[]'),1,0)", [id]).unwrap();
    }
    (temp, store, writer, workspace, other)
}

#[test]
#[hardwon("c0380ce340cd: meaning-preserving manifest edits left stale Rust bindings")]
fn manifest_relink_preserves_historical_summary_binding() {
    let (_temp, store, writer, workspace, _other) = selection_fixture();
    writer.execute_batch(&format!(
        "INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,input_kind,valid_from,valid_until,file_present)
           VALUES(100,'{workspace}','rust',0,'Cargo.toml',printf('%040d',1),'configuration',1,3,1),
                 (101,'{workspace}','rust',0,'Cargo.toml',printf('%040d',2),'configuration',3,NULL,1);
         UPDATE rust_resolution_unit_summary_versions SET manifest_file_version_id=100 WHERE summary_id=1;"
    )).unwrap();
    let snapshot = WorkspaceSnapshotId {
        workspace_id: WorkspaceId(workspace.clone()),
        lang: "rust".into(),
        generation: GenerationId::BOOTSTRAP,
        revision: 3,
    };
    for state in brokk_bifrost_core::cache_gc::PlannerStatisticsState::BOTH {
        state.install(&writer);
        let plan = super::planner_statistics::pinned_plans::explain_pin(
            &writer,
            &super::planner_statistics::pinned_plans::pinned("rust_summary_relink_manifests"),
        );
        assert!(
            plan.iter()
                .any(|step| step.contains("resolution_unit_summary_versions_open")),
            "{state}: {plan:?}"
        );
        assert!(
            plan.iter()
                .any(|step| step.contains("idx_workspace_file_versions_snapshot_kind")),
            "{state}: {plan:?}"
        );
        assert!(
            !plan.iter().any(|step| step.contains("AUTOMATIC")),
            "{state}: {plan:?}"
        );
    }
    writer.execute_batch("BEGIN").unwrap();
    super::rust_crates::relink_summary_manifests(&writer, &snapshot).unwrap();
    writer.execute_batch("COMMIT").unwrap();
    let rows = writer.prepare_cached(
        "SELECT version.valid_from,version.valid_until,version.summary_id,attachment.manifest_file_version_id
         FROM resolution_unit_summary_versions version
         JOIN rust_resolution_unit_summary_versions attachment
           USING(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id)
         WHERE version.workspace_id=?1 AND version.summary_id=1 ORDER BY version.valid_from"
    ).unwrap().query_map([&workspace], |row| Ok((row.get::<_, i64>(0)?,row.get::<_, Option<i64>>(1)?,row.get::<_, i64>(2)?,row.get::<_, i64>(3)?)))
        .unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
    assert_eq!(rows, [(1, Some(3), 1, 100), (3, None, 1, 101)]);
    let historical = WorkspaceSnapshots::from_iter([(
        "rust".into(),
        WorkspaceSnapshotId {
            revision: 1,
            ..snapshot.clone()
        },
    )]);
    let current = WorkspaceSnapshots::from_iter([("rust".into(), snapshot)]);
    assert_eq!(check_fresh(&store, &historical).len(), 4);
    assert_eq!(check_fresh(&store, &current).len(), 4);
    assert_eq!(
        writer
            .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
        0
    );
}

#[test]
#[hardwon("c0380ce340cd: a reused summary must advance a changed manifest binding")]
fn reused_summary_relinks_manifest_when_published_in_full_pass() {
    let (_temp, _store, writer, workspace, _other) = selection_fixture();
    let unit = [1u8; 32];
    writer.execute_batch(&format!(
        "INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,input_kind,valid_from,valid_until,file_present)
           VALUES(100,'{workspace}','rust',0,'Cargo.toml',printf('%040d',1),'configuration',1,3,1),
                 (101,'{workspace}','rust',0,'Cargo.toml',printf('%040d',2),'configuration',3,NULL,1);
         UPDATE rust_resolution_unit_summary_versions SET manifest_file_version_id=100 WHERE summary_id=1;
         INSERT INTO rust_unit_manifest_bindings(workspace_id,lang,generation,unit_key,valid_from,manifest_file_version_id,eligible)
           VALUES('{workspace}','rust',0,unhex(replace(hex(zeroblob(32)),'00','01')),3,101,1);
         INSERT INTO resolution_unit_summary_reads VALUES(1,0,'context_publication',zeroblob(32),zeroblob(32));"
    )).unwrap();
    writer.execute(
        "INSERT INTO rust_unit_manifest_binding_receipts(workspace_id,lang,generation,revision,roster,derivation_identity,discovery_complete) VALUES(?1,'rust',0,3,'cargo',?2,1)",
        params![workspace, super::rust_crates::derivation_identity()],
    ).unwrap();
    super::rust_unit_summaries::prepare_feature_stage(&writer, None).unwrap();
    writer.execute(
        "INSERT INTO temp.rust_unit_summary_units(unit_id,selected_unit_id,crate_key,label,content_witness) VALUES(1,1,?1,'fixture',zeroblob(32))",
        [unit],
    ).unwrap();
    super::rust_unit_summaries::declared_inputs::stage(
        &writer,
        &unit,
        super::rust_unit_summaries::declared_inputs::WalkState {
            forced: false,
            unbounded: false,
            capped: false,
        },
        Default::default(),
    )
    .unwrap();
    let snapshot = WorkspaceSnapshotId {
        workspace_id: WorkspaceId(workspace.clone()),
        lang: "rust".into(),
        generation: GenerationId::BOOTSTRAP,
        revision: 3,
    };
    writer.execute_batch("BEGIN").unwrap();
    super::rust_unit_summaries::write_selected_version(&writer, &snapshot, &unit, "fixture", 1)
        .unwrap();
    writer.execute_batch("COMMIT").unwrap();
    let rows = writer.prepare_cached(
        "SELECT version.valid_from,version.valid_until,attachment.manifest_file_version_id FROM resolution_unit_summary_versions version
         JOIN rust_resolution_unit_summary_versions attachment USING(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id)
         WHERE version.workspace_id=?1 AND version.summary_id=1 ORDER BY version.valid_from"
    ).unwrap().query_map([workspace], |row| Ok((row.get::<_,i64>(0)?,row.get::<_,Option<i64>>(1)?,row.get::<_,i64>(2)?)))
        .unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
    assert_eq!(rows, [(1, Some(3), 100), (3, None, 101)]);
}

#[test]
#[hardwon(
    "#13416: unrelated commits rebuilt selections while external selection mutations needed freshness"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn workspace_selection_external_mutation_matrix() {
    let (_temp, store, writer, workspace, other) = selection_fixture();
    let snapshots = |revision| {
        WorkspaceSnapshots::from_iter([(
            "rust".into(),
            WorkspaceSnapshotId {
                workspace_id: WorkspaceId(workspace.clone()),
                lang: "rust".into(),
                generation: GenerationId::BOOTSTRAP,
                revision,
            },
        )])
    };
    let selection = snapshots(3);
    let initial = check_fresh(&store, &selection);
    assert_eq!(
        initial.len(),
        4,
        "two summary rows and their reflexive closure"
    );
    let mutate = |sql: &str, changes: bool| {
        let before = workspace_selection_stamp(&writer, &selection).unwrap();
        let counts = store.workspace_selection_counts_for_test();
        writer.execute_batch(sql).unwrap();
        let after = workspace_selection_stamp(&writer, &selection).unwrap();
        assert_eq!(before != after, changes, "{sql}");
        let result = check_fresh(&store, &selection);
        assert_eq!(
            store.workspace_selection_counts_for_test().1,
            counts.1 + usize::from(changes),
            "{sql}"
        );
        result
    };
    // All six input families change through independent raw SQL.
    mutate(
        "UPDATE resolution_unit_summaries SET producer_epoch='other' WHERE summary_id=1",
        true,
    );
    assert_eq!(
        mutate(
            "UPDATE resolution_unit_summaries SET producer_epoch='fixture' WHERE summary_id=1",
            true
        ),
        initial
    );
    let dependency = format!(
        "INSERT INTO resolution_unit_summary_dependencies VALUES(1,0,x'{}',zeroblob(32),'workspace',NULL)",
        "02".repeat(32)
    );
    assert_eq!(
        mutate(&dependency, true).len(),
        5,
        "the added edge must extend closure"
    );
    // Same-ID repair changes the dependency relation without changing versions.
    mutate(
        "UPDATE resolution_unit_summary_dependencies SET boundary='external' WHERE summary_id=1",
        true,
    );
    mutate(
        "UPDATE resolution_unit_summary_dependencies SET boundary='workspace' WHERE summary_id=1",
        true,
    );
    mutate(
        "DELETE FROM resolution_unit_summary_dependencies WHERE summary_id=1",
        true,
    );
    mutate(
        "DELETE FROM rust_resolution_unit_summary_contexts WHERE summary_id=1",
        true,
    );
    mutate(
        "INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable) VALUES(1,'lib','fixture','2021','std',jsonb('[]'),1,0)",
        true,
    );
    mutate(
        "PRAGMA foreign_keys=OFF; UPDATE rust_resolution_unit_summary_versions SET manifest_file_version_id=42 WHERE summary_id=1; PRAGMA foreign_keys=ON",
        true,
    );
    mutate(
        "UPDATE rust_resolution_unit_summary_versions SET manifest_file_version_id=NULL WHERE summary_id=1",
        true,
    );
    mutate(
        "UPDATE resolution_producer_epochs SET producer_epoch='other' WHERE lang='rust'",
        true,
    );
    mutate(
        "UPDATE resolution_producer_epochs SET producer_epoch='fixture' WHERE lang='rust'",
        true,
    );
    mutate(
        "UPDATE resolution_unit_summary_versions SET valid_until=2 WHERE summary_id=1",
        true,
    );
    // R=1 remains inside both intervals: closing at R=2 must not invalidate it.
    let old = snapshots(1);
    check_fresh(&store, &old);
    let old_stamp = workspace_selection_stamp(&writer, &old).unwrap();
    writer
        .execute(
            "UPDATE resolution_unit_summary_versions SET valid_until=NULL WHERE summary_id=1",
            [],
        )
        .unwrap();
    assert_eq!(old_stamp, workspace_selection_stamp(&writer, &old).unwrap());
    check_fresh(&store, &old);
    check_fresh(&store, &selection);
    mutate(
        "DELETE FROM resolution_unit_summary_versions WHERE summary_id=2",
        true,
    );
    assert_eq!(
        writer
            .query_row(
                "SELECT count(*) FROM rust_resolution_unit_summary_versions WHERE summary_id=2",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        0,
        "version removal cascades to Rust linkage"
    );
    mutate(
        "INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) SELECT workspace_id,lang,generation,x'0202020202020202020202020202020202020202020202020202020202020202',1,2 FROM workspace_revisions WHERE revision=1 AND workspace_id='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'",
        true,
    );
    mutate(
        "INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) SELECT workspace_id,lang,generation,unit_key,valid_from,summary_id FROM resolution_unit_summary_versions WHERE summary_id=2",
        true,
    );
    // Raw older writers need not enable recursive DELETE triggers. REPLACE
    // must still invalidate the OLD interval and producer epoch, not just NEW.
    writer
        .pragma_update(None, "recursive_triggers", false)
        .unwrap();
    mutate(
        "INSERT OR REPLACE INTO resolution_producer_epochs VALUES('rust','replacement')",
        true,
    );
    mutate(
        "INSERT OR REPLACE INTO resolution_producer_epochs VALUES('rust','fixture')",
        true,
    );
    mutate(
        "INSERT OR REPLACE INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,valid_until,summary_id) SELECT workspace_id,lang,generation,unit_key,valid_from,2,summary_id FROM resolution_unit_summary_versions WHERE summary_id=1 AND valid_from=1 AND workspace_id='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'",
        true,
    );
    mutate(
        "UPDATE resolution_unit_summary_versions SET valid_until=NULL WHERE summary_id=1 AND valid_from=1",
        true,
    );
    mutate(
        "INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) SELECT workspace_id,lang,generation,unit_key,valid_from,summary_id FROM resolution_unit_summary_versions WHERE summary_id=1 AND valid_from=1",
        true,
    );
    writer
        .pragma_update(None, "recursive_triggers", true)
        .unwrap();
    // A repair can replace children while retaining the header and version IDs.
    mutate(
        &format!(
            "BEGIN; UPDATE resolution_unit_summaries SET publication_state='building',output_digest=NULL WHERE summary_id=1; DELETE FROM resolution_unit_summary_dependencies WHERE summary_id=1; {dependency}; UPDATE resolution_unit_summaries SET publication_state='complete',output_digest=zeroblob(32) WHERE summary_id=1; COMMIT;"
        ),
        true,
    );
    mutate(
        "BEGIN; UPDATE resolution_unit_summaries SET producer_epoch='rolled-back' WHERE summary_id=1; ROLLBACK;",
        false,
    );
    mutate(
        "UPDATE resolution_unit_summaries SET producer_epoch=producer_epoch",
        false,
    );
    mutate(
        "UPDATE rust_resolution_unit_summary_contexts SET crate_name='live-attribute'",
        false,
    );
    mutate("CREATE TABLE unrelated(value INTEGER);", true); // A schema change still refreshes.
    mutate("INSERT INTO unrelated VALUES(1)", false);
    mutate(
        &format!(
            "INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES('{other}','rust',0,zeroblob(32),1,1)"
        ),
        false,
    );
    // More recent versions are irrelevant to both selected historical revisions.
    mutate(
        &format!(
            "INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES('{workspace}','rust',0,zeroblob(32),4,1)"
        ),
        false,
    );

    let mut reader = store.read_conn_for_workspace(&selection).unwrap();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let captured = Arc::clone(&seen);
    let _listener = attach_listener(
        &reader,
        Arc::new(move |event| {
            if let ListenerEvent::Statement { sql: Some(sql), .. } = event {
                captured.lock().unwrap().push(sql.to_owned());
            }
        }),
    );
    store
        .select_workspace_snapshots(&mut reader, &selection)
        .unwrap();
    assert_eq!(
        seen.lock().unwrap().len(),
        3,
        "stable checkout is one indexed epoch SELECT and two schema PRAGMAs"
    );
    let first = std::mem::take(&mut *seen.lock().unwrap());
    writer
        .execute("INSERT INTO unrelated VALUES(2)", [])
        .unwrap();
    store
        .select_workspace_snapshots(&mut reader, &selection)
        .unwrap();
    assert_eq!(
        *seen.lock().unwrap(),
        first,
        "an unrelated external commit preserves exact stable-checkout SQL work"
    );
}

#[test]
#[hardwon(
    "#13857: non-Rust reader checkouts did redundant Rust work and could retain untracked Rust selection rows"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn workspace_selection_without_rust_snapshot_does_no_rust_work() {
    let (_temp, store, writer, workspace, _other) = selection_fixture();
    // Revision pins (#13570) refuse a snapshot whose revision row is absent, and
    // the fixture registers only Rust revisions.
    writer
        .execute(
            "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(?1,'java',0,3)",
            params![workspace],
        )
        .unwrap();
    let snapshot = |lang: &str| {
        (
            lang.to_owned(),
            WorkspaceSnapshotId {
                workspace_id: WorkspaceId(workspace.clone()),
                lang: lang.into(),
                generation: GenerationId::BOOTSTRAP,
                revision: 3,
            },
        )
    };
    let empty = WorkspaceSnapshots::default();
    let java = WorkspaceSnapshots::from_iter([snapshot("java")]);
    let rust = WorkspaceSnapshots::from_iter([snapshot("rust")]);
    let mut reader = store.read_conn_for_workspace(&java).unwrap();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let captured = Arc::clone(&seen);
    let _listener = attach_listener(
        &reader,
        Arc::new(move |event| {
            if let ListenerEvent::Statement { sql: Some(sql), .. } = event {
                captured.lock().unwrap().push(sql.to_owned());
            }
        }),
    );
    let rust_work = |seen: &Mutex<Vec<String>>| {
        std::mem::take(&mut *seen.lock().unwrap())
            .into_iter()
            .filter(|sql| {
                sql.contains("workspace_selection_epochs")
                    || sql.contains("schema_version")
                    || sql.contains("selected_rust_unit")
            })
            .collect::<Vec<_>>()
    };
    // Warm up, then alternate: no Rust statement of any kind may run.
    store
        .select_workspace_snapshots(&mut reader, &empty)
        .unwrap();
    store
        .select_workspace_snapshots(&mut reader, &java)
        .unwrap();
    seen.lock().unwrap().clear();
    for _ in 0..3 {
        for selection in [&empty, &java, &java, &empty] {
            store
                .select_workspace_snapshots(&mut reader, selection)
                .unwrap();
        }
    }
    assert_eq!(rust_work(&seen), Vec::<String>::new());
    // A Rust selection materializes, and a later move of its epoch rebuilds it.
    store
        .select_workspace_snapshots(&mut reader, &rust)
        .unwrap();
    assert_eq!(selected_rows(&reader).len(), 4);
    seen.lock().unwrap().clear();
    writer
        .execute(
            "UPDATE resolution_unit_summaries SET producer_epoch='other' WHERE summary_id=1",
            [],
        )
        .unwrap();
    let writes = store.workspace_selection_counts_for_test().1;
    store
        .select_workspace_snapshots(&mut reader, &rust)
        .unwrap();
    assert_eq!(store.workspace_selection_counts_for_test().1, writes + 1);
    // Leaving Rust clears the Rust rows, not just the request.
    store
        .select_workspace_snapshots(&mut reader, &java)
        .unwrap();
    assert_eq!(selected_rows(&reader), Vec::<String>::new());
    drop(reader);

    // A resolution selection fills the Rust rows of a pooled reader whose memo
    // says "Java, no Rust". It must not leave that memo behind: the next
    // non-Rust selection has to clear the rows the memo knows nothing about.
    // A fresh store whose Rust producer epoch is the one a selection requires.
    let (_temp, mut store, writer, workspace, _other) = selection_fixture();
    // Force the general checkout to reuse the retained resolution reader.
    store.active_readers.capacity = 1;
    for revision in [1, 3] {
        writer
            .execute(
                "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(?1,'java',0,?2)",
                params![workspace, revision],
            )
            .unwrap();
    }
    let bundle_epoch = resolution::resolution_bundle_epoch(Language::Rust);
    writer
        .execute(
            "UPDATE resolution_producer_epochs SET producer_epoch=?1 WHERE lang='rust'",
            [bundle_epoch],
        )
        .unwrap();
    writer
        .execute(
            "UPDATE resolution_unit_summaries SET producer_epoch=?1",
            [bundle_epoch],
        )
        .unwrap();
    let snapshot = |lang: &str, revision: i64| {
        (
            lang.to_owned(),
            WorkspaceSnapshotId {
                workspace_id: WorkspaceId(workspace.clone()),
                lang: lang.into(),
                generation: GenerationId::BOOTSTRAP,
                revision,
            },
        )
    };
    let java = WorkspaceSnapshots::from_iter([snapshot("java", 3)]);
    let rust = WorkspaceSnapshots::from_iter([snapshot("rust", 3)]);
    let java_old = WorkspaceSnapshots::from_iter([snapshot("java", 1)]);
    let mut reader = store.active_read_conn().unwrap();
    store
        .select_workspace_snapshots(&mut reader, &java)
        .unwrap();
    let serial = reader.pooled_reader_serial_for_test();
    drop(reader);
    let cancellation = CancellationToken::new();
    let resolution_selection::SelectedResolutionMountInventoryOutcome::Ready(inventory) = store
        .open_selected_resolution_mount_inventory(
            &WorkspaceId(workspace.clone()),
            &rust,
            &[resolution_selection::SelectedResolutionLanguage::new(
                "rust",
                Language::Rust,
            )],
            &[],
            &cancellation,
        )
        .unwrap()
    else {
        panic!("the Rust fixture selection must open an inventory");
    };
    // Finishing a current selection authorizes retaining the reader with its
    // TEMP rows, as a resolution operation does.
    assert!(matches!(
        inventory.revalidate(&cancellation).unwrap(),
        resolution_selection::SelectedResolutionRevalidationOutcome::Current
    ));
    assert_eq!(
        selected_rows(inventory.connection()).len(),
        4,
        "the resolution inventory materialized its Rust rows"
    );
    drop(inventory);
    let mut reader = store.retained_resolution_read_conn().unwrap();
    assert_eq!(
        reader.pooled_reader_serial_for_test(),
        serial,
        "the resolution reader is the one that was pooled"
    );
    assert_eq!(
        selected_rows(&reader).len(),
        4,
        "its Rust rows were retained"
    );
    store
        .select_workspace_snapshots(&mut reader, &java_old)
        .unwrap();
    assert_eq!(selected_rows(&reader), Vec::<String>::new());
}

// Each case gets a new store so an earlier replacement cannot hide a missed
// invalidation. The raw writer deliberately keeps recursive DELETE triggers off.
fn check_replacement(sql: &str) {
    let (_temp, store, writer, workspace, _other) = selection_fixture();
    writer
        .pragma_update(None, "recursive_triggers", false)
        .unwrap();
    let selection = WorkspaceSnapshots::from_iter([(
        "rust".into(),
        WorkspaceSnapshotId {
            workspace_id: WorkspaceId(workspace),
            lang: "rust".into(),
            generation: GenerationId::BOOTSTRAP,
            revision: 3,
        },
    )]);
    // A real workspace edge makes loss of that edge observable in the closure.
    writer.execute("INSERT INTO resolution_unit_summary_dependencies VALUES(1,0,?1,zeroblob(32),'workspace',NULL)", [[2_u8;32]]).unwrap();
    assert_eq!(check_fresh(&store, &selection).len(), 5);
    let before = workspace_selection_stamp(&writer, &selection).unwrap();
    writer.execute_batch(sql).unwrap();
    let after = workspace_selection_stamp(&writer, &selection).unwrap();
    assert_ne!(
        before, after,
        "replacement must invalidate the displaced row: {sql}"
    );
    check_fresh(&store, &selection);
}

macro_rules! replacement_test {
    ($name:ident, $sql:expr) => {
        #[test]
        #[hardwon("#13416: REPLACE with recursive triggers off must invalidate every displaced selection input")]
        fn $name() { check_replacement($sql); }
    };
}

replacement_test!(
    workspace_selection_replace_dependency_primary_key,
    "INSERT OR REPLACE INTO resolution_unit_summary_dependencies VALUES(1,0,zeroblob(32),zeroblob(32),'external',NULL)"
);
replacement_test!(
    workspace_selection_replace_dependency_unique_key,
    "INSERT OR REPLACE INTO resolution_unit_summary_dependencies SELECT summary_id,1,dependency_unit_key,consumed_interface_digest,'standard',NULL FROM resolution_unit_summary_dependencies WHERE summary_id=1"
);
replacement_test!(
    workspace_selection_replace_rust_linkage,
    "INSERT OR REPLACE INTO rust_resolution_unit_summary_versions SELECT workspace_id,lang,generation,unit_key,profile_digest,valid_from,2,manifest_file_version_id FROM rust_resolution_unit_summary_versions WHERE summary_id=1"
);
replacement_test!(
    workspace_selection_replace_generic_version_primary_key,
    "INSERT OR REPLACE INTO resolution_unit_summary_versions SELECT workspace_id,lang,generation,unit_key,profile_digest,valid_from,2,summary_id FROM resolution_unit_summary_versions WHERE summary_id=1"
);
replacement_test!(
    workspace_selection_replace_generic_version_open_unique_key,
    "INSERT OR REPLACE INTO resolution_unit_summary_versions SELECT workspace_id,lang,generation,unit_key,profile_digest,4,NULL,summary_id FROM resolution_unit_summary_versions WHERE summary_id=1"
);
replacement_test!(
    workspace_selection_replace_producer,
    "INSERT OR REPLACE INTO resolution_producer_epochs VALUES('rust','replacement')"
);
replacement_test!(
    workspace_selection_replace_context,
    "INSERT OR REPLACE INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable) VALUES(1,'lib','replacement','2021','std',jsonb('[]'),1,0)"
);
replacement_test!(
    workspace_selection_replace_header_primary_key,
    "INSERT OR REPLACE INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) SELECT summary_id,'python',unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state FROM resolution_unit_summaries WHERE summary_id=1"
);
// Disable FK enforcement only for this legacy-writer case: otherwise changing
// the header ID would be rejected by the non-cascading generic-version FK.
replacement_test!(
    workspace_selection_replace_header_unique_key,
    "PRAGMA foreign_keys=OFF; INSERT OR REPLACE INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) SELECT 3,'python',unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state FROM resolution_unit_summaries WHERE summary_id=1"
);

replacement_test!(
    workspace_selection_update_replace_dependency_primary_key,
    "INSERT INTO resolution_unit_summary_dependencies VALUES(1,1,zeroblob(32),zeroblob(32),'external',NULL); UPDATE OR REPLACE resolution_unit_summary_dependencies SET dependency_ordinal=0 WHERE summary_id=1 AND dependency_ordinal=1"
);
replacement_test!(
    workspace_selection_update_replace_dependency_unique_key,
    "INSERT INTO resolution_unit_summary_dependencies VALUES(1,1,zeroblob(32),zeroblob(32),'external',NULL); UPDATE OR REPLACE resolution_unit_summary_dependencies SET dependency_unit_key=(SELECT dependency_unit_key FROM resolution_unit_summary_dependencies WHERE summary_id=1 AND dependency_ordinal=0) WHERE summary_id=1 AND dependency_ordinal=1"
);
replacement_test!(
    workspace_selection_update_replace_rust_linkage,
    "INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,valid_until,summary_id) SELECT workspace_id,lang,generation,unit_key,4,5,2 FROM resolution_unit_summary_versions WHERE summary_id=1; INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) SELECT workspace_id,lang,generation,unit_key,valid_from,summary_id FROM resolution_unit_summary_versions WHERE valid_from=4; UPDATE OR REPLACE rust_resolution_unit_summary_versions SET valid_from=1 WHERE valid_from=4"
);
// Disabling FKs isolates the generic input trigger from cascading Rust-linkage
// deletion, which can independently invalidate the same selected revision.
replacement_test!(
    workspace_selection_update_replace_generic_version_primary_key,
    "PRAGMA foreign_keys=OFF; INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,valid_until,summary_id) SELECT workspace_id,lang,generation,unit_key,4,5,summary_id FROM resolution_unit_summary_versions WHERE summary_id=1; UPDATE OR REPLACE resolution_unit_summary_versions SET valid_from=1,valid_until=2 WHERE valid_from=4"
);
replacement_test!(
    workspace_selection_update_replace_generic_version_open_unique_key,
    "PRAGMA foreign_keys=OFF; INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,valid_until,summary_id) SELECT workspace_id,lang,generation,unit_key,4,5,summary_id FROM resolution_unit_summary_versions WHERE summary_id=1; UPDATE OR REPLACE resolution_unit_summary_versions SET valid_until=NULL WHERE valid_from=4"
);
replacement_test!(
    workspace_selection_update_replace_producer,
    "INSERT INTO resolution_producer_epochs VALUES('python','unselected'); UPDATE OR REPLACE resolution_producer_epochs SET lang='rust' WHERE lang='python'"
);
replacement_test!(
    workspace_selection_update_replace_context,
    "INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) SELECT 3,lang,unit_kind,unit_key,zeroblob(32),producer_epoch,derivation_identity,complete,output_digest,publication_state FROM resolution_unit_summaries WHERE summary_id=1; INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable) VALUES(3,'lib','unselected','2021','std',jsonb('[]'),1,0); UPDATE OR REPLACE rust_resolution_unit_summary_contexts SET summary_id=1 WHERE summary_id=3"
);
// As in the INSERT case, the non-cascading generic-version FK would reject a
// header ID displacement unless this legacy writer disabled FK enforcement.
replacement_test!(
    workspace_selection_update_replace_header_primary_key,
    "PRAGMA foreign_keys=OFF; INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) SELECT 3,'python',unit_kind,unit_key,zeroblob(32),producer_epoch,derivation_identity,complete,output_digest,publication_state FROM resolution_unit_summaries WHERE summary_id=1; UPDATE OR REPLACE resolution_unit_summaries SET summary_id=1 WHERE summary_id=3"
);
replacement_test!(
    workspace_selection_update_replace_header_unique_key,
    "PRAGMA foreign_keys=OFF; INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) SELECT 3,'python',unit_kind,unit_key,zeroblob(32),producer_epoch,derivation_identity,complete,output_digest,publication_state FROM resolution_unit_summaries WHERE summary_id=1; UPDATE OR REPLACE resolution_unit_summaries SET summary_digest=(SELECT summary_digest FROM resolution_unit_summaries WHERE summary_id=1) WHERE summary_id=3"
);

#[test]
#[hardwon("#18626: a commit witness must observe commits while a local writer is active")]
fn publication_commit_witness_observes_commits_under_active_local_writer() {
    let (_directory, store, _, _, _) = selection_fixture();
    let store = Arc::new(store);
    let external = Connection::open(store.db_path().unwrap()).unwrap();
    external
        .execute_batch("CREATE TABLE witness_probe(value INTEGER)")
        .unwrap();
    let (command_tx, command_rx) = std::sync::mpsc::channel();
    let (event_tx, event_rx) = std::sync::mpsc::channel();
    let writer = Arc::clone(&store);
    let handle = std::thread::spawn(move || {
        writer.conn.execute(move |conn| {
            event_tx.send(()).unwrap();
            command_rx.recv().unwrap();
            conn.execute("INSERT INTO witness_probe VALUES(1)", [])
                .unwrap();
            event_tx.send(()).unwrap();
            command_rx.recv().unwrap();
        })
    });
    event_rx.recv().unwrap();
    assert!(store.publication_stamp().is_none());
    let first = store.publication_commit_witness().unwrap();
    assert_eq!(first.write_epoch % 2, 1);
    assert!(first.quiescent_stamp.is_none());
    command_tx.send(()).unwrap();
    event_rx.recv().unwrap();
    let local = store.publication_commit_witness().unwrap();
    assert_eq!(local.write_epoch, first.write_epoch);
    assert_ne!(local.data_version, first.data_version);
    external
        .execute("INSERT INTO witness_probe VALUES(2)", [])
        .unwrap();
    let other = store.publication_commit_witness().unwrap();
    assert_eq!(other.write_epoch, first.write_epoch);
    assert_ne!(other.data_version, local.data_version);
    command_tx.send(()).unwrap();
    handle.join().unwrap();
    let (start_tx, start_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let writer = Arc::clone(&store);
    let handle = std::thread::spawn(move || {
        writer.conn.execute(move |_| {
            start_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        })
    });
    start_rx.recv().unwrap();
    assert_eq!(
        store.publication_commit_witness().unwrap().write_epoch,
        first.write_epoch + 2
    );
    release_tx.send(()).unwrap();
    handle.join().unwrap();
    assert_eq!(
        store.publication_commit_witness().unwrap().quiescent_stamp,
        store.publication_stamp()
    );
}

#[test]
#[hardwon("#13871: Drop proof memo keys must refuse an in-flight store write")]
fn rust_drop_proof_publication_stamp_tracks_local_writer_lock() {
    let mut store = AnalyzerStore::open_ephemeral().unwrap();
    let (before, data_version) = store.rust_drop_proof_publication_stamp().unwrap();
    assert_eq!(data_version, 0);
    // A named database is still process-private if its temp directory is owned by the store.
    store.db_path = Some(store.readers.source.clone());
    assert_eq!(store.rust_drop_proof_publication_stamp(), Some((before, 0)));
    assert!(store.data_version_witness.lock().unwrap().is_none());
    {
        let _writer = store.conn.lock().unwrap();
        assert_eq!(store.rust_drop_proof_publication_stamp(), None);
    }
    let (after_lock, data_version) = store.rust_drop_proof_publication_stamp().unwrap();
    assert!(after_lock > before);
    assert_eq!(data_version, 0);

    store.conn.execute(|_| {});
    assert!(store.rust_drop_proof_publication_stamp().unwrap().0 > after_lock);
}

#[test]
#[hardwon("#13871: same-process persistent store handles must observe one Drop proof write epoch")]
fn rust_drop_proof_publication_stamp_is_shared_by_persistent_handles() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("cache.db");
    let writer = AnalyzerStore::open_persistent(&path).unwrap();
    let reader = Arc::new(AnalyzerStore::open_persistent(&path).unwrap());
    let before = reader.rust_drop_proof_publication_stamp().unwrap();
    assert_eq!(
        writer.rust_drop_proof_publication_stamp().unwrap().0,
        before.0
    );

    let peer = Arc::clone(&reader);
    writer.conn.execute(move |_| {
        assert_eq!(peer.rust_drop_proof_publication_stamp(), None);
    });
    let after = reader.rust_drop_proof_publication_stamp().unwrap();
    assert!(after.0 > before.0);
    // SQLite only guarantees comparison of data_version on the same connection.
    assert_eq!(
        writer.rust_drop_proof_publication_stamp().unwrap().0,
        after.0
    );
}

#[test]
#[hardwon("#13871: a writer outside the shared actor did not invalidate Drop proof stamps")]
fn rust_drop_proof_publication_stamp_observes_external_commit() {
    let (_directory, store, _, _, _) = selection_fixture();
    assert!(store.data_version_witness.lock().unwrap().is_none());
    let before = store.rust_drop_proof_publication_stamp().unwrap();

    let external = Connection::open(store.db_path().unwrap()).unwrap();
    external
        .execute_batch("CREATE TABLE external_drop_publication_probe (value INTEGER)")
        .unwrap();

    let after = store.rust_drop_proof_publication_stamp().unwrap();
    assert_eq!(after.0, before.0);
    assert_ne!(after.1, before.1);
    assert_eq!(store.rust_drop_proof_publication_stamp(), Some(after));
}

#[test]
#[hardwon("#13871: replacing a failed data-version witness could reuse its connection-local stamp")]
fn rust_drop_proof_publication_stamp_retires_failed_witness() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

    let (_directory, store, _, _, _) = selection_fixture();
    let before = store.rust_drop_proof_publication_stamp().unwrap();
    store
        .data_version_witness
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .authorizer(Some(|context: AuthContext<'_>| match context.action {
            AuthAction::Pragma {
                pragma_name: "data_version",
                ..
            } => Authorization::Deny,
            _ => Authorization::Allow,
        }))
        .unwrap();

    assert_eq!(store.rust_drop_proof_publication_stamp(), None);
    assert!(store.data_version_witness.lock().unwrap().is_none());
    let reopened = store.rust_drop_proof_publication_stamp().unwrap();
    assert!(reopened.0 > before.0);
}

fn roster_fixture() -> (
    tempfile::TempDir,
    AnalyzerStore,
    Connection,
    String,
    [u8; 32],
) {
    let (temp, store, writer, workspace, _other) = selection_fixture();
    let unit = [1_u8; 32];
    writer
        .execute(
            "INSERT INTO rust_unit_manifest_bindings(workspace_id,lang,generation,unit_key,valid_from,eligible)
             VALUES(?1,'rust',0,?2,1,1)",
            params![workspace, unit.as_slice()],
        )
        .unwrap();
    for roster in ["cargo", "detached"] {
        writer
            .execute(
                "INSERT INTO rust_unit_manifest_binding_receipts(workspace_id,lang,generation,revision,roster,derivation_identity,discovery_complete)
                 VALUES(?1,'rust',0,1,?2,?3,1)",
                params![
                    workspace,
                    roster,
                    rust_unit_summaries::rust_unit_summary_derivation_identity().as_slice()
                ],
            )
            .unwrap();
    }
    (temp, store, writer, workspace, unit)
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: fixture inspects cached selection state after external writer mutations"
)]
fn roster_certificate_live_steps_reject_active_attempt_and_incomplete_receipt() {
    let (_temp, store, writer, workspace, unit) = roster_fixture();
    let snapshot = WorkspaceSnapshotId {
        workspace_id: WorkspaceId(workspace.clone()),
        lang: "rust".into(),
        generation: GenerationId::BOOTSTRAP,
        revision: 1,
    };
    let snapshots = WorkspaceSnapshots::from_iter([("rust".into(), snapshot.clone())]);
    let guard = store.read_conn_for_workspace(&snapshots).unwrap();
    assert!(rust_roster_certified(&guard, &snapshot).unwrap());
    let omitted = [42u8; 32];
    assert!(
        rust_unit_summaries::rust_unit_availability(&guard, &snapshot, &omitted)
            .unwrap()
            .is_none(),
        "a certified roster proves an unknown key absent"
    );
    assert_eq!(
        guard
            .query_row(
                "SELECT eligible FROM temp.selected_rust_roster_bindings WHERE unit_key=?1",
                [unit.as_slice()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        1
    );

    // Step B: an attempt active at the same revision rejects immediately, with
    // no selection refill.
    let writes = store.workspace_selection_counts_for_test().1;
    writer
        .execute(
            "INSERT INTO rust_package_route_active_attempts(workspace_id,lang,generation,revision,incarnation,attempt_id)
             VALUES(?1,'rust',0,1,0,zeroblob(16))",
            [&workspace],
        )
        .unwrap();
    assert!(!rust_roster_certified(&guard, &snapshot).unwrap());
    assert!(matches!(
        rust_unit_summaries::rust_unit_availability(&guard, &snapshot, &omitted).unwrap(),
        Some(rust_unit_summaries::RustUnitAvailability::Stale)
    ));
    assert_eq!(store.workspace_selection_counts_for_test().1, writes);
    writer
        .execute("DELETE FROM rust_package_route_active_attempts", [])
        .unwrap();
    assert!(rust_roster_certified(&guard, &snapshot).unwrap());

    // Step A: a receipt that stops certifying discovery rejects immediately.
    writer
        .execute(
            "UPDATE rust_unit_manifest_binding_receipts SET discovery_complete=0 WHERE roster='cargo'",
            [],
        )
        .unwrap();
    assert!(!rust_roster_certified(&guard, &snapshot).unwrap());
    assert_eq!(
        rust_roster_state(&guard, &snapshot).unwrap(),
        RustRosterState::PublishedIncomplete
    );
    assert!(
        matches!(
            rust_unit_summaries::rust_unit_availability(&guard, &snapshot, &omitted).unwrap(),
            Some(rust_unit_summaries::RustUnitAvailability::Unknown)
        ),
        "a key omitted by incomplete discovery is unknown, not absent"
    );
    assert!(
        rust_roster_failure_affects_path(&guard, &snapshot, Some("other/file.rs")).unwrap(),
        "an old incomplete receipt with no scope is global"
    );
    writer.execute(
        "INSERT INTO rust_unit_manifest_binding_receipt_failures(workspace_id,lang,generation,revision,roster,derivation_identity,scope_path,category) VALUES(?1,'rust',0,1,'cargo',?2,'broken','manifest')",
        params![workspace, rust_unit_summaries::rust_unit_summary_derivation_identity()],
    ).unwrap();
    assert!(rust_roster_failure_affects_path(&guard, &snapshot, Some("broken/file.rs")).unwrap());
    assert!(!rust_roster_failure_affects_path(&guard, &snapshot, Some("other/file.rs")).unwrap());
    assert!(matches!(
        rust_unit_summaries::rust_unit_availability(&guard, &snapshot, &omitted).unwrap(),
        Some(rust_unit_summaries::RustUnitAvailability::Unknown)
    ));
    assert_eq!(store.workspace_selection_counts_for_test().1, writes);
    writer
        .execute(
            "DELETE FROM rust_unit_manifest_binding_receipt_failures",
            [],
        )
        .unwrap();
    writer
        .execute(
            "UPDATE rust_unit_manifest_binding_receipts SET discovery_complete=1 WHERE roster='cargo'",
            [],
        )
        .unwrap();
    assert!(rust_roster_certified(&guard, &snapshot).unwrap());
    assert!(
        rust_unit_summaries::rust_unit_availability(&guard, &snapshot, &omitted)
            .unwrap()
            .is_none(),
        "certification restores the absence proof"
    );

    // A cached verdict for another snapshot is never reused.
    let other_revision = WorkspaceSnapshotId {
        revision: 3,
        ..snapshot
    };
    assert!(!rust_roster_certified(&guard, &other_revision).unwrap());
}

#[test]
#[hardwon(
    "#20700: binding certificates and their surfaces must share one selected read transaction"
)]
fn rust_summary_certified_binding_surfaces_handle_mixed_and_conflicting_paths() {
    let (_temp, store, writer, workspace, _unit) = roster_fixture();
    let identity = rust_unit_summaries::rust_unit_summary_derivation_identity();
    let oid = "0123456789012345678901234567890123456789";
    writer
        .execute(
            "INSERT INTO blobs(id,blob_oid,lang) VALUES(101,?1,'rust')",
            [oid],
        )
        .unwrap();
    for (ordinal, path) in [(0, "src/shared.rs"), (1, "elsewhere/healthy.rs")] {
        writer.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,input_kind,projection_digest,valid_from) VALUES(?1,'rust',0,?2,?3,'source',?4,1)", params![workspace, path, oid, "0".repeat(64)]).unwrap();
        writer.execute("INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES(1,?1,101,?2,'root')", params![ordinal,path]).unwrap();
        writer.execute("INSERT INTO rust_resolution_unit_summary_file_naming(summary_id,member_ordinal,package_components,package_path,root_components) VALUES(1,?1,jsonb('[]'),'',jsonb('[]'))", [ordinal]).unwrap();
        writer.execute("INSERT INTO rust_resolution_unit_summary_binding_completeness VALUES(1,?1,1,'complete','')", [ordinal]).unwrap();
    }
    writer.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,input_kind,file_present,valid_from) VALUES(?1,'rust',0,'a/Cargo.toml','e69de29bb2d1d6434b8b29ae775ad8c2e48c5391','configuration',1,1)", [&workspace]).unwrap();
    let manifest_id = writer.last_insert_rowid();
    writer
        .execute(
            "UPDATE rust_unit_manifest_bindings SET manifest_file_version_id=?1 WHERE unit_key=?2",
            params![manifest_id, [1u8; 32].as_slice()],
        )
        .unwrap();
    writer.execute("UPDATE rust_resolution_unit_summary_versions SET manifest_file_version_id=?1 WHERE unit_key=?2", params![manifest_id, [1u8; 32].as_slice()]).unwrap();
    let snapshot = WorkspaceSnapshotId {
        workspace_id: WorkspaceId(workspace.clone()),
        lang: "rust".into(),
        generation: GenerationId::BOOTSTRAP,
        revision: 1,
    };
    let snapshots = WorkspaceSnapshots::from_iter([("rust".into(), snapshot)]);
    let paths = vec![
        "src/shared.rs".to_owned(),
        "elsewhere/healthy.rs".to_owned(),
    ];
    assert_eq!(
        binding_ready(
            store
                .rust_summary_binding_prefix_rows(&snapshots, &paths)
                .unwrap()
        )
        .0,
        2,
        "both live certificates must be exercised"
    );
    writer.execute("INSERT INTO rust_unit_manifest_bindings(workspace_id,lang,generation,unit_key,valid_from,eligible) VALUES(?1,'rust',0,?2,1,1)", params![workspace, [3u8; 32].as_slice()]).unwrap();
    assert!(matches!(
        store
            .rust_summary_binding_prefix_rows(&snapshots, &paths)
            .unwrap(),
        rust_unit_summaries::RustBindingRead::NotPrepared
    ));
    assert!(matches!(
        store
            .rust_summary_complete_binding_surfaces(&snapshots, &paths)
            .unwrap(),
        rust_unit_summaries::RustBindingRead::NotPrepared
    ));
    assert!(matches!(
        store
            .rust_summary_certified_binding_surfaces(&snapshots, &paths)
            .unwrap(),
        rust_unit_summaries::RustBindingRead::NotPrepared
    ));
    assert!(
        store
            .rust_summary_binding_completeness_rows(&snapshots, &paths)
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        store.rust_cargo_file_owner_rows(&snapshots).unwrap(),
        rust_unit_summaries::RustCargoFileOwners::Unpublished
    ));
    assert!(
        store
            .rust_summary_importing_file_paths(&snapshots, oid, &paths[0], &[])
            .is_err()
    );
    writer
        .execute(
            "DELETE FROM rust_unit_manifest_bindings WHERE unit_key=?1",
            [[3u8; 32].as_slice()],
        )
        .unwrap();
    writer.execute("UPDATE rust_unit_manifest_binding_receipts SET discovery_complete=0 WHERE roster='cargo'", []).unwrap();
    writer.execute("INSERT INTO rust_unit_manifest_binding_receipt_failures(workspace_id,lang,generation,revision,roster,derivation_identity,scope_path,category) VALUES(?1,'rust',0,1,'cargo',?2,'src','manifest')", params![workspace,identity]).unwrap();
    let rust_unit_summaries::RustCargoFileOwners::Partial(owners) =
        store.rust_cargo_file_owner_rows(&snapshots).unwrap()
    else {
        panic!("incomplete roster must carry partial owners")
    };
    assert!(
        owners
            .iter()
            .any(|row| row.rel_path == paths[0] && row.manifest_rel_path.is_none())
    );
    assert!(
        owners.iter().any(|row| row.rel_path == paths[1]
            && row.manifest_rel_path.as_deref() == Some("a/Cargo.toml"))
    );
    let rows = store
        .rust_summary_binding_completeness_rows(&snapshots, &paths)
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert!(
        !rows
            .iter()
            .find(|row| row.rel_path == paths[0])
            .unwrap()
            .complete
    );
    assert!(
        rows.iter()
            .find(|row| row.rel_path == paths[1])
            .unwrap()
            .complete
    );
    assert_eq!(
        binding_ready(
            store
                .rust_summary_binding_prefix_rows(&snapshots, &paths)
                .unwrap()
        )
        .0,
        0
    );
    assert_eq!(
        binding_ready(
            store
                .rust_summary_binding_prefix_rows(&snapshots, &paths[1..])
                .unwrap()
        )
        .0,
        1
    );
    let (certified, surfaces) = binding_ready(
        store
            .rust_summary_certified_binding_surfaces(&snapshots, &paths)
            .unwrap(),
    );
    assert_eq!(certified, vec![paths[1].clone()]);
    assert!(surfaces.is_empty());

    // A second placement of the same healthy path with different naming
    // conflicts even when both individual certificates say complete.
    writer.execute("INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES(1,2,101,?1,'root')", [&paths[1]]).unwrap();
    writer.execute("INSERT INTO rust_resolution_unit_summary_file_naming(summary_id,member_ordinal,package_components,package_path,root_components) VALUES(1,2,jsonb('[]'),'',jsonb('[\"other\"]'))", []).unwrap();
    writer.execute("INSERT INTO rust_resolution_unit_summary_binding_completeness VALUES(1,2,1,'complete','')", []).unwrap();
    let (certified, surfaces) = binding_ready(
        store
            .rust_summary_certified_binding_surfaces(&snapshots, &paths)
            .unwrap(),
    );
    assert!(
        certified.is_empty(),
        "conflicting placements cannot certify a path: {certified:?}"
    );
    assert!(surfaces.is_empty());
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: fixture inspects cached selection state after external writer mutations"
)]
fn missing_summary_scopes_placement_unknown_and_refreshes_after_republication() {
    let (_temp, store, writer, workspace, unit) = roster_fixture();
    writer
        .execute(
            "DELETE FROM rust_resolution_unit_summary_versions WHERE unit_key=?1",
            [unit.as_slice()],
        )
        .unwrap();
    writer.execute(
        "INSERT INTO rust_crate_reconciliations(workspace_id,generation,revision,derivation_identity)
         VALUES(?1,0,1,?2)",
        params![workspace, rust_unit_summaries::rust_unit_summary_derivation_identity()],
    ).unwrap();
    let snapshot = WorkspaceSnapshotId {
        workspace_id: WorkspaceId(workspace.clone()),
        lang: "rust".into(),
        generation: GenerationId::BOOTSTRAP,
        revision: 1,
    };
    let snapshots = WorkspaceSnapshots::from_iter([("rust".into(), snapshot.clone())]);
    let guard = store.read_conn_for_workspace(&snapshots).unwrap();
    assert!(
        !rust_placement_inputs_known(&guard, Some("elsewhere/a.rs")).unwrap(),
        "missing detached scope is global"
    );
    drop(guard);
    writer.execute(
        "INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,input_kind,file_present,valid_from)
         VALUES(?1,'rust',0,'app/Cargo.toml','e69de29bb2d1d6434b8b29ae775ad8c2e48c5391','configuration',1,1)",
        [&workspace],
    ).unwrap();
    let manifest = writer.last_insert_rowid();
    writer
        .execute(
            "UPDATE rust_unit_manifest_bindings SET manifest_file_version_id=?2 WHERE unit_key=?1",
            params![unit.as_slice(), manifest],
        )
        .unwrap();
    let guard = store.read_conn_for_workspace(&snapshots).unwrap();
    for path in ["app/src/a.rs", "elsewhere/a.rs"] {
        assert!(
            !rust_placement_inputs_known(&guard, Some(path)).unwrap(),
            "{path}"
        );
        assert!(!rust_placement_summaries_known(&guard).unwrap());
        assert!(
            super::rust_crates::declaration_placements::placements_for_file(
                &guard,
                Path::new(path)
            )
            .unwrap()
            .is_none(),
            "{path}"
        );
    }
    assert!(!rust_placement_inputs_known(&guard, None).unwrap());
    drop(guard);
    writer.execute(
        "INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id)
         VALUES(?1,'rust',0,?2,1,1)", params![workspace,unit.as_slice()],
    ).unwrap();
    let guard = store.read_conn_for_workspace(&snapshots).unwrap();
    assert!(rust_placement_summaries_known(&guard).unwrap());
    for path in ["app/src/a.rs", "elsewhere/a.rs"] {
        assert!(
            rust_placement_inputs_known(&guard, Some(path)).unwrap(),
            "{path}"
        );
        assert!(
            matches!(super::rust_crates::declaration_placements::placements_for_file(&guard, Path::new(path)).unwrap(), Some(super::rust_crates::declaration_placements::RustFilePlacementRead::Complete(ref rows)) if rows.is_empty()),
            "{path}"
        );
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: fixture inspects cached selection state after external writer mutations"
)]
fn roster_binding_rotation_invalidates_the_cached_selection() {
    let (_temp, store, writer, workspace, unit) = roster_fixture();
    let snapshot = WorkspaceSnapshotId {
        workspace_id: WorkspaceId(workspace.clone()),
        lang: "rust".into(),
        generation: GenerationId::BOOTSTRAP,
        revision: 1,
    };
    let snapshots = WorkspaceSnapshots::from_iter([("rust".into(), snapshot.clone())]);
    let guard = store.read_conn_for_workspace(&snapshots).unwrap();
    assert!(rust_roster_certified(&guard, &snapshot).unwrap());
    assert_eq!(
        guard
            .query_row(
                "SELECT manifest_file_version_id FROM temp.selected_rust_roster_bindings WHERE unit_key=?1",
                [unit.as_slice()],
                |row| row.get::<_, Option<i64>>(0),
            )
            .unwrap(),
        None
    );
    drop(guard);
    let before = store.workspace_selection_counts_for_test().1;
    writer
        .execute(
            "INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,input_kind,file_present,valid_from)
             VALUES(?1,'rust',0,'Cargo.toml','e69de29bb2d1d6434b8b29ae775ad8c2e48c5391','configuration',1,1)",
            [&workspace],
        )
        .unwrap();
    let manifest = writer.last_insert_rowid();
    writer
        .execute(
            "UPDATE rust_unit_manifest_bindings SET manifest_file_version_id=?2 WHERE unit_key=?1",
            params![unit.as_slice(), manifest],
        )
        .unwrap();
    let guard = store.read_conn_for_workspace(&snapshots).unwrap();
    assert_eq!(
        store.workspace_selection_counts_for_test().1,
        before + 1,
        "the binding epoch trigger refreshes the retained selection once"
    );
    assert_eq!(
        guard
            .query_row(
                "SELECT manifest_file_version_id FROM temp.selected_rust_roster_bindings WHERE unit_key=?1",
                [unit.as_slice()],
                |row| row.get::<_, Option<i64>>(0),
            )
            .unwrap(),
        Some(manifest)
    );
    assert!(
        rust_roster_certified(&guard, &snapshot).unwrap(),
        "a valid binding rotation is a certified roster"
    );
    drop(guard);
    writer
        .execute(
            "UPDATE rust_unit_manifest_bindings SET eligible=0 WHERE unit_key=?1",
            [unit.as_slice()],
        )
        .unwrap();
    let guard = store.read_conn_for_workspace(&snapshots).unwrap();
    assert!(rust_roster_certified(&guard, &snapshot).unwrap());
    assert!(
        matches!(
            rust_unit_summaries::rust_unit_availability(&guard, &snapshot, &unit).unwrap(),
            Some(rust_unit_summaries::RustUnitAvailability::Unpublished)
        ),
        "an ineligible target with no unavailable-target carrier is unknown"
    );
}

// Keep the workspace revision fixed: only the binding trigger can invalidate
// this cached roster. Each operation has its own regression so removing any
// one trigger loses a test independently of the other two.
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: fixture inspects cached selection state after external writer mutations"
)]
fn fixed_revision_binding_trigger(operation: &str) {
    let (_temp, store, writer, workspace, unit) = roster_fixture();
    let snapshot = WorkspaceSnapshotId {
        workspace_id: WorkspaceId(workspace.clone()),
        lang: "rust".into(),
        generation: GenerationId::BOOTSTRAP,
        revision: 1,
    };
    let snapshots = WorkspaceSnapshots::from_iter([("rust".into(), snapshot)]);
    let read = || {
        let guard = store.read_conn_for_workspace(&snapshots).unwrap();
        let mut statement = guard.prepare(
            "SELECT hex(unit_key),eligible FROM temp.selected_rust_roster_bindings ORDER BY unit_key"
        ).unwrap();
        statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    };
    let before_rows = read();
    assert_eq!(before_rows.len(), 1);
    let before = store.workspace_selection_counts_for_test().1;
    match operation {
        "insert" => {
            writer.execute(
                "INSERT INTO rust_unit_manifest_bindings(workspace_id,lang,generation,unit_key,valid_from,eligible) VALUES(?1,'rust',0,?2,1,1)",
                params![workspace,[2_u8;32].as_slice()],
            ).unwrap();
        }
        "delete" => {
            writer
                .execute(
                    "DELETE FROM rust_unit_manifest_bindings WHERE unit_key=?1",
                    [unit.as_slice()],
                )
                .unwrap();
        }
        "update" => {
            writer
                .execute(
                    "UPDATE rust_unit_manifest_bindings SET eligible=0 WHERE unit_key=?1",
                    [unit.as_slice()],
                )
                .unwrap();
        }
        _ => unreachable!(),
    }
    let after_rows = read();
    assert_eq!(
        store.workspace_selection_counts_for_test().1,
        before + 1,
        "{operation} must invalidate the retained selection at revision 1"
    );
    match operation {
        "insert" => assert_eq!(after_rows.len(), 2),
        "delete" => assert!(after_rows.is_empty()),
        "update" => {
            assert!(
                after_rows.is_empty(),
                "an ineligible detached binding invalidates the roster"
            );
            let guard = store.read_conn_for_workspace(&snapshots).unwrap();
            assert!(!rust_roster_certified(&guard, snapshots.get("rust").unwrap()).unwrap());
        }
        _ => unreachable!(),
    }
    assert_eq!(read(), after_rows);
    assert_eq!(
        store.workspace_selection_counts_for_test().1,
        before + 1,
        "{operation} refreshes once, then the unchanged revision reuses the selection"
    );
    if operation == "update" {
        let epoch = |revision: i64| {
            writer
                .query_row(
                    "SELECT COALESCE((SELECT epoch FROM workspace_selection_epochs
                 WHERE workspace_id=?1 AND lang='rust' AND generation=0 AND revision=?2),0)",
                    params![workspace, revision],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap()
        };
        let historical_before = epoch(1);
        let head_before = epoch(3);
        writer
            .execute(
                "UPDATE rust_unit_manifest_bindings SET valid_until=3 WHERE unit_key=?1",
                [unit.as_slice()],
            )
            .unwrap();
        assert_eq!(
            epoch(1),
            historical_before,
            "closing at head leaves earlier selections unchanged"
        );
        assert_eq!(
            epoch(3),
            head_before + 1,
            "the closed head selection changes"
        );
    }
}

#[test]
fn roster_binding_insert_invalidates_selection_at_fixed_revision() {
    fixed_revision_binding_trigger("insert");
}

#[test]
fn roster_binding_delete_invalidates_selection_at_fixed_revision() {
    fixed_revision_binding_trigger("delete");
}

#[test]
fn roster_binding_update_invalidates_selection_at_fixed_revision() {
    fixed_revision_binding_trigger("update");
}

#[test]
fn head_summary_repair_is_bounded_by_the_recorded_attempt_tuple() {
    let (_temp, store, writer, workspace, _other) = selection_fixture();
    let identity = rust_unit_summaries::rust_unit_summary_derivation_identity();
    let unit = [1_u8; 32];
    writer
        .execute(
            "INSERT INTO rust_unit_manifest_bindings(workspace_id,lang,generation,unit_key,valid_from,eligible)
             VALUES(?1,'rust',0,?2,1,1)",
            params![workspace, unit.as_slice()],
        )
        .unwrap();
    for roster in ["cargo", "detached"] {
        writer
            .execute(
                "INSERT INTO rust_unit_manifest_binding_receipts(workspace_id,lang,generation,revision,roster,derivation_identity,discovery_complete)
                 VALUES(?1,'rust',0,1,?2,?3,1)",
                params![workspace, roster, identity.as_slice()],
            )
            .unwrap();
    }
    writer
        .execute(
            "INSERT INTO rust_crate_reconciliations(workspace_id,generation,revision,derivation_identity)
             VALUES(?1,0,1,?2)",
            params![workspace, identity.as_slice()],
        )
        .unwrap();
    let snapshot = WorkspaceSnapshotId {
        workspace_id: WorkspaceId(workspace.clone()),
        lang: "rust".into(),
        generation: GenerationId::BOOTSTRAP,
        revision: 1,
    };
    let attempt_identity =
        super::resolution_publication::rust_summary_attempt_identity(&identity, "fixture");
    let attempt = |seq: Option<i64>, revision: Option<i64>| {
        writer
            .execute(
                "UPDATE rust_crate_reconciliations
                 SET summary_attempted_revision=?2,
                     summary_attempted_derivation_identity=CASE WHEN ?3 IS NULL THEN NULL ELSE ?4 END,
                     summary_attempted_seq=?3
                 WHERE workspace_id=?1 AND generation=0",
                params![workspace, revision, seq, attempt_identity.as_slice()],
            )
            .unwrap();
    };
    // The admitted summary means no pass is needed; the check records the
    // attempt so later content sequences start from one PK read.
    assert!(!store.rust_head_needs_summaries_for_test(&snapshot).unwrap());
    assert_eq!(
        writer
            .query_row(
                "SELECT summary_attempted_seq FROM rust_crate_reconciliations WHERE workspace_id=?1 AND generation=0",
                [&workspace],
                |row| row.get::<_, Option<i64>>(0),
            )
            .unwrap(),
        Some(0)
    );
    writer.execute_batch("CREATE TRIGGER no_redundant_summary_attempt BEFORE UPDATE ON rust_crate_reconciliations BEGIN SELECT RAISE(ABORT, 'unexpected head write'); END;").unwrap();
    assert!(!store.rust_head_needs_summaries_for_test(&snapshot).unwrap());
    writer
        .execute_batch("DROP TRIGGER no_redundant_summary_attempt")
        .unwrap();
    // A missing admitted summary with no covering attempt needs a pass.
    writer
        .execute(
            "DELETE FROM resolution_unit_summary_versions WHERE summary_id=1",
            [],
        )
        .unwrap();
    attempt(None, None);
    assert!(store.rust_head_needs_summaries_for_test(&snapshot).unwrap());
    // A recorded attempt for the same content sequence bounds the retry.
    attempt(Some(0), Some(1));
    assert!(!store.rust_head_needs_summaries_for_test(&snapshot).unwrap());
    // A producer rotation invalidates the recorded attempt at the same sequence.
    writer
        .execute(
            "UPDATE resolution_producer_epochs SET producer_epoch='rotated' WHERE lang='rust'",
            [],
        )
        .unwrap();
    assert!(store.rust_head_needs_summaries_for_test(&snapshot).unwrap());
    writer
        .execute(
            "UPDATE resolution_producer_epochs SET producer_epoch='fixture' WHERE lang='rust'",
            [],
        )
        .unwrap();
    // New parsed content moves the sequence, so the pass retries once.
    writer
        .execute(
            "UPDATE rust_crate_reconciliations SET head_parsed_seq=1 WHERE workspace_id=?1 AND generation=0",
            [&workspace],
        )
        .unwrap();
    assert!(store.rust_head_needs_summaries_for_test(&snapshot).unwrap());
    // A crash before recording leaves no attempt tuple and heals.
    attempt(None, None);
    assert!(store.rust_head_needs_summaries_for_test(&snapshot).unwrap());
    // Restoring the summary returns to the steady state and records.
    writer
        .execute(
            "INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id)
             VALUES(?1,'rust',0,?2,1,1)",
            params![workspace, unit.as_slice()],
        )
        .unwrap();
    writer
        .execute(
            "INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id)
             VALUES(?1,'rust',0,?2,1,1)",
            params![workspace, unit.as_slice()],
        )
        .unwrap();
    assert!(!store.rust_head_needs_summaries_for_test(&snapshot).unwrap());
    assert_eq!(
        writer
            .query_row(
                "SELECT summary_attempted_seq FROM rust_crate_reconciliations WHERE workspace_id=?1 AND generation=0",
                [&workspace],
                |row| row.get::<_, Option<i64>>(0),
            )
            .unwrap(),
        Some(1)
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: migration-upgrade fixture inspects the reopened schema; it produces no answers"
)]
fn populated_0596_upgrade_fails_closed_before_rust_reconcile() {
    use super::rust_unit_summaries::{
        RustSelectedUnitsPublication, RustUnitAvailability, rust_selected_units_known,
        rust_unit_availability, rust_unit_summary_derivation_identity_before_last_token,
        rust_units_read_paths,
    };
    use brokk_bifrost_core::cache_db::test_connection_through_migration;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("retirement.db");
    let old = test_connection_through_migration(596);
    let workspace = "a".repeat(64);
    let unit = [7u8; 32];
    let old_identity = rust_unit_summary_derivation_identity_before_last_token();
    assert_ne!(
        old_identity,
        super::rust_unit_summaries::rust_unit_summary_derivation_identity()
    );
    old.execute_batch(
        "INSERT INTO analysis_epochs(lang,epoch,generation) VALUES('rust','fixture',0);
         INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('rust','fixture');",
    )
    .unwrap();
    old.execute(
        "INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,'rust',0,1)",
        [&workspace],
    )
    .unwrap();
    old.execute(
        "INSERT INTO workspace_heads(workspace_id,lang,generation,revision) VALUES(?1,'rust',0,1)",
        [&workspace],
    )
    .unwrap();
    old.execute(
        "INSERT INTO rust_crate_topologies(topology_id,topology_digest,crate_key,producer_epoch,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,export_surface_digest,publication_state)
         VALUES(1,zeroblob(32),?1,'fixture','lib','fixture','2021','std',jsonb('[]'),1,zeroblob(32),'complete')",
        [unit.as_slice()],
    )
    .unwrap();
    old.execute(
        "INSERT INTO rust_crate_versions(workspace_id,lang,generation,crate_key,valid_from,topology_id) VALUES(?1,'rust',0,?2,1,1)",
        params![workspace, unit.as_slice()],
    )
    .unwrap();
    old.execute(
        "INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state)
         VALUES(1,'rust','rust_crate',?1,zeroblob(32),'fixture',?2,1,zeroblob(32),'complete')",
        params![unit.as_slice(), old_identity.as_slice()],
    )
    .unwrap();
    old.execute(
        "INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES(?1,'rust',0,?2,1,1)",
        params![workspace, unit.as_slice()],
    )
    .unwrap();
    old.execute(
        "INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id,topology_id) VALUES(?1,'rust',0,?2,1,1,1)",
        params![workspace, unit.as_slice()],
    )
    .unwrap();
    old.execute(
        "INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable,broad_complete)
         VALUES(1,'lib','fixture','2021','std',jsonb('[]'),1,0,1)",
        [],
    )
    .unwrap();
    old.execute(
        "INSERT INTO rust_unit_manifest_bindings(workspace_id,lang,generation,unit_key,valid_from,eligible) VALUES(?1,'rust',0,?2,1,1)",
        params![workspace, unit.as_slice()],
    )
    .unwrap();
    for roster in ["cargo", "detached"] {
        old.execute(
            "INSERT INTO rust_unit_manifest_binding_receipts(workspace_id,lang,generation,revision,roster,derivation_identity,discovery_complete) VALUES(?1,'rust',0,1,?2,?3,1)",
            params![workspace, roster, old_identity.as_slice()],
        )
        .unwrap();
    }
    old.execute(
        "INSERT INTO rust_crate_reconciliations(workspace_id,generation,revision,derivation_identity) VALUES(?1,0,1,?2)",
        params![workspace, old_identity.as_slice()],
    )
    .unwrap();
    old.execute(
        "INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,input_kind,valid_from,file_present) VALUES(1,?1,'rust',0,'Cargo.toml',printf('%040x',1),'configuration',1,1)",
        [&workspace],
    )
    .unwrap();
    old.execute(
        "INSERT INTO rust_package_route_versions(route_set_id,workspace_id,generation,manifest_path,manifest_file_version_id,valid_from,derivation_identity,input_digest,output_digest) VALUES(1,?1,0,'Cargo.toml',1,1,?2,zeroblob(32),zeroblob(32))",
        params![workspace, old_identity.as_slice()],
    )
    .unwrap();
    old.execute(
        "INSERT INTO rust_package_route_publications(workspace_id,lang,generation,revision,derivation_identity,complete) VALUES(?1,'rust',0,1,?2,1)",
        params![workspace, old_identity.as_slice()],
    )
    .unwrap();
    old.execute(
        "INSERT INTO rust_package_target_claims(route_set_id,unit_key,rel_path) VALUES(1,?1,'src/claim_only.rs')",
        [unit.as_slice()],
    )
    .unwrap();
    let pre_counts: (i64, i64, i64) = old.query_row(
        "SELECT (SELECT count(*) FROM rust_package_target_claims WHERE rel_path='src/claim_only.rs'),
                (SELECT count(*) FROM resolution_unit_summary_members WHERE rel_path='src/claim_only.rs'),
                (SELECT count(*) FROM resolution_unit_summary_input_files WHERE rel_path='src/claim_only.rs')",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    ).unwrap();
    assert_eq!(
        pre_counts,
        (1, 0, 0),
        "the route claim is the only path tie"
    );
    assert_eq!(
        old.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap(),
        0
    );
    old.execute("VACUUM INTO ?1", [path.to_str().unwrap()])
        .unwrap();
    drop(old);

    let store = AnalyzerStore::open_persistent(&path).unwrap();
    let snapshot = WorkspaceSnapshotId {
        workspace_id: WorkspaceId(workspace),
        lang: "rust".into(),
        generation: GenerationId::from_persisted(0),
        revision: 1,
    };
    let snapshots = WorkspaceSnapshots::from_iter([("rust".into(), snapshot.clone())]);
    let conn = store.read_conn_for_workspace(&snapshots).unwrap();
    assert_eq!(
        conn.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        brokk_bifrost_core::cache_db::cache_db_schema_version()
    );
    assert_eq!(
        conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap(),
        0
    );
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM rust_package_target_claims",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    assert_eq!(
        super::rust_roster_state(&conn, &snapshot).unwrap(),
        super::RustRosterState::Unpublished
    );
    assert!(matches!(
        rust_selected_units_known(&conn, &snapshot).unwrap(),
        RustSelectedUnitsPublication::Unpublished(_)
    ));
    assert!(matches!(
        rust_unit_availability(&conn, &snapshot, &unit).unwrap(),
        Some(RustUnitAvailability::Stale)
    ));
    assert!(
        rust_units_read_paths(&conn, &snapshot, &[unit], &["src/claim_only.rs".into()]).unwrap(),
        "the retired claim must conservatively invalidate before reconcile"
    );
    assert_eq!(
        conn.query_row(
            "SELECT revision FROM rust_crate_reconciliations WHERE workspace_id=?1",
            [snapshot.workspace_id.as_str()],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        1,
        "no reconcile ran"
    );
}

#[test]
#[hardwon("#21213: stale TEMP roster rows hid external seal and member changes")]
#[expect(
    clippy::disallowed_methods,
    reason = "test inspects the exact pooled reader before and after the proof"
)]
fn readiness_roster_refills_inside_snapshot_without_changing_pooled_reader() {
    for change in ["seal", "member"] {
        let (_temp, store, writer, workspace, _unit) = roster_fixture();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId(workspace),
            lang: "rust".into(),
            generation: GenerationId::BOOTSTRAP,
            revision: 1,
        };
        let snapshots = WorkspaceSnapshots::from_iter([("rust".into(), snapshot.clone())]);
        let ordinary = store.read_conn_for_workspace(&snapshots).unwrap();
        let before = selected_rows(&ordinary);
        let token = crate::CancellationToken::new();
        assert!(
            !store
                .with_rust_readiness_snapshot(&snapshot, &token, &mut |view| view
                    .roster_unpublished())
                .unwrap()
        );
        if change == "seal" {
            assert_eq!(writer.execute("DELETE FROM rust_summary_coordinate_families WHERE summary_id=1 AND family='placement_impl'", []).unwrap(), 1);
        } else {
            assert_eq!(writer.execute("INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,rel_path,source_role) VALUES(1,0,'src/missing.rs','source')", []).unwrap(), 1);
        }
        assert!(
            store
                .with_rust_readiness_snapshot(&snapshot, &token, &mut |view| view
                    .roster_unpublished())
                .unwrap(),
            "{change}"
        );
        assert_eq!(
            selected_rows(&ordinary),
            before,
            "dedicated proof must not rewrite pooled TEMP rows"
        );
    }
}

#[test]
#[hardwon("#21213: an unseeded current Rust head cannot certify a non-head receipt")]
fn readiness_non_head_refuses_unseeded_head() {
    let (_temp, store, writer, workspace, _unit) = roster_fixture();
    writer.execute("INSERT INTO workspace_heads(workspace_id,lang,generation,revision) VALUES(?1,'rust',0,1)", [&workspace]).unwrap();
    let snapshot = WorkspaceSnapshotId {
        workspace_id: WorkspaceId(workspace),
        lang: "rust".into(),
        generation: GenerationId::BOOTSTRAP,
        revision: 1,
    };
    let mut distinct = Some(true);
    store
        .with_rust_readiness_snapshot(&snapshot, &crate::CancellationToken::new(), &mut |view| {
            distinct = view.distinct_from_head()?;
            Ok(true)
        })
        .unwrap();
    assert_eq!(distinct, None);
}

#[test]
#[hardwon("#21213: summary damage must be read in the same snapshot as readiness")]
fn readiness_view_reports_selected_summary_damage() {
    let (_temp, store, writer, workspace, _unit) = roster_fixture();
    writer.execute_batch("UPDATE resolution_unit_summaries SET member_count=(SELECT count(*) FROM resolution_unit_summary_members WHERE summary_id=resolution_unit_summaries.summary_id), export_count=(SELECT count(*) FROM resolution_unit_summary_exports WHERE summary_id=resolution_unit_summaries.summary_id), import_count=(SELECT count(*) FROM resolution_unit_summary_imports WHERE summary_id=resolution_unit_summaries.summary_id), consumed_count=(SELECT count(*) FROM resolution_unit_summary_consumed_units WHERE summary_id=resolution_unit_summaries.summary_id); INSERT INTO rust_resolution_unit_summary_walk_state VALUES(1,0,0,0),(2,0,0,0);").unwrap();
    let snapshot = WorkspaceSnapshotId {
        workspace_id: WorkspaceId(workspace),
        lang: "rust".into(),
        generation: GenerationId::BOOTSTRAP,
        revision: 1,
    };
    let token = crate::CancellationToken::new();
    let before = store
        .with_rust_readiness_snapshot(&snapshot, &token, &mut |view| {
            let _roster = view.roster_unpublished()?;
            view.damaged()
        })
        .unwrap();
    assert!(!before);
    assert_eq!(writer.execute("UPDATE resolution_unit_summaries SET member_count=member_count+1 WHERE summary_id=1", []).unwrap(), 1);
    let after = store
        .with_rust_readiness_snapshot(&snapshot, &token, &mut |view| {
            let _roster = view.roster_unpublished()?;
            view.damaged()
        })
        .unwrap();
    assert!(after);
}

#[test]
#[hardwon("#21213: a saturated reader pool must respect the readiness deadline")]
fn readiness_view_cancels_while_reader_pool_is_saturated() {
    use std::time::{Duration, Instant};
    let (_temp, store, _writer, workspace, _unit) = roster_fixture();
    let pool = store.readers.clone();
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        let permits: Vec<_> = (0..pool.capacity)
            .map(|_| pool.acquire_concurrency_permit())
            .collect();
        held_tx.send(()).unwrap();
        release_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("release saturated pool");
        drop(permits);
    });
    held_rx.recv().unwrap();
    let snapshot = WorkspaceSnapshotId {
        workspace_id: WorkspaceId(workspace),
        lang: "rust".into(),
        generation: GenerationId::BOOTSTRAP,
        revision: 1,
    };
    let token = crate::CancellationToken::new().with_timeout(Duration::from_millis(30));
    let started = Instant::now();
    let result =
        store.with_rust_readiness_snapshot(&snapshot, &token, &mut |view| view.head_ready());
    let elapsed = started.elapsed();
    release_tx.send(()).expect("holder is waiting");
    holder.join().unwrap();
    assert!(result.unwrap_err().is_cancelled());
    assert!(
        elapsed < Duration::from_secs(2),
        "deadline took {elapsed:?}"
    );
}

#[test]
#[hardwon("#21231: external summary member mutations must invalidate pooled Rust selections")]
fn external_summary_member_mutations_refresh_selection() {
    let (_temp, store, writer, workspace, _) = selection_fixture();
    let snapshots = WorkspaceSnapshots::from_iter([(
        "rust".into(),
        WorkspaceSnapshotId {
            workspace_id: WorkspaceId(workspace),
            lang: "rust".into(),
            generation: GenerationId::BOOTSTRAP,
            revision: 1,
        },
    )]);
    writer
        .execute(
            "INSERT INTO blobs(id,blob_oid,lang) VALUES(100,printf('%040x',100),'rust')",
            [],
        )
        .unwrap();
    check_fresh(&store, &snapshots);
    for sql in [
        "INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES(1,0,100,'src/lib.rs','source')",
        "UPDATE resolution_unit_summary_members SET rel_path='src/renamed.rs' WHERE summary_id=1 AND member_ordinal=0",
        "DELETE FROM resolution_unit_summary_members WHERE summary_id=1 AND member_ordinal=0",
    ] {
        let before = store.workspace_selection_counts_for_test().1;
        writer.execute(sql, []).unwrap();
        check_fresh(&store, &snapshots);
        assert_eq!(
            store.workspace_selection_counts_for_test().1,
            before + 1,
            "{sql}"
        );
    }
}

#[test]
#[hardwon("#21231: closing a file version must preserve epochs of older observable revisions")]
fn file_version_close_only_invalidates_symmetric_difference() {
    let (_temp, _store, writer, workspace, _) = selection_fixture();
    writer.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,input_kind,rel_path,blob_oid,projection_digest,valid_from) VALUES(?1,'rust',0,'source','src/lib.rs',printf('%040x',1),printf('%064x',1),1)", [&workspace]).unwrap();
    writer
        .execute("DELETE FROM workspace_selection_epochs", [])
        .unwrap();
    writer.execute("UPDATE workspace_file_versions SET valid_until=3 WHERE workspace_id=?1 AND rel_path='src/lib.rs'", [&workspace]).unwrap();
    let revisions: Vec<i64> = writer.prepare("SELECT revision FROM workspace_selection_epochs WHERE workspace_id=?1 ORDER BY revision").unwrap()
        .query_map([&workspace], |row| row.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
    assert_eq!(revisions, [3]);
}

#[test]
#[hardwon("#21231: every persisted selection input must invalidate a retained Rust selection")]
fn rust_selection_inputs_have_column_level_epoch_guards() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    use std::collections::BTreeSet;

    let (_temp, store, conn, workspace, _unit) = roster_fixture();
    let epoch = resolution::resolution_bundle_epoch(Language::Rust);
    conn.execute(
        "UPDATE resolution_producer_epochs SET producer_epoch=?1 WHERE lang='rust'",
        [epoch],
    )
    .unwrap();
    conn.execute(
        "UPDATE resolution_unit_summaries SET producer_epoch=?1",
        [epoch],
    )
    .unwrap();
    let old_oid = rust_crates::tests::publish_member_with_source(
        &store,
        GenerationId::BOOTSTRAP,
        "// old comment\n",
    );
    let new_oid = rust_crates::tests::publish_member_with_source(
        &store,
        GenerationId::BOOTSTRAP,
        "// new comment\n",
    );
    let old_id: i64 = conn
        .query_row(
            "SELECT id FROM blobs WHERE blob_oid=?1 AND lang='rust'",
            [old_oid.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    let new_id: i64 = conn
        .query_row(
            "SELECT id FROM blobs WHERE blob_oid=?1 AND lang='rust'",
            [new_oid.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    let old_surface = store
        .conn
        .execute(move |writer| unit_summaries::member_surface_fingerprint(writer, "rust", old_id))
        .unwrap();
    let new_surface = store
        .conn
        .execute(move |writer| unit_summaries::member_surface_fingerprint(writer, "rust", new_id))
        .unwrap();
    assert!(old_surface.is_some());
    assert_eq!(old_surface, new_surface);
    conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,input_kind,rel_path,blob_oid,projection_digest,valid_from) VALUES(?1,'rust',0,'source','src/equivalent.rs',?2,printf('%064x',1),1)", params![workspace, new_oid.to_string()]).unwrap();
    conn.execute("INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role,member_surface_fingerprint) VALUES(1,1,?1,'src/equivalent.rs','source',?2)", params![old_id, old_surface.as_ref().map(|value| value.as_slice())]).unwrap();
    conn.execute("INSERT INTO resolution_unit_summary_dependencies VALUES(1,0,?1,zeroblob(32),'workspace',NULL)", [[2_u8; 32]]).unwrap();
    // One no-facts attachment is current; the other member is refused. A
    // third eligible roster binding has no summary, and the dependency above
    // reaches the second summary through the recursive closure.
    conn.execute_batch(&format!(
        "INSERT INTO blobs(id,blob_oid,lang) VALUES(101,printf('%040x',101),'rust'),(102,printf('%040x',102),'rust');
         INSERT INTO workspace_file_versions(workspace_id,lang,generation,input_kind,rel_path,blob_oid,projection_digest,valid_from)
         VALUES('{workspace}','rust',0,'source','src/ok.rs',printf('%040x',101),printf('%064x',1),1),
               ('{workspace}','rust',0,'source','src/refused.rs',printf('%040x',102),printf('%064x',1),1);
         INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,rel_path,source_role,member_no_facts_oid)
         VALUES(1,0,'src/ok.rs','source',printf('%040x',101)),(2,0,'src/refused.rs','source',printf('%040x',103));"
    )).unwrap();
    conn.execute("INSERT INTO rust_unit_manifest_bindings(workspace_id,lang,generation,unit_key,valid_from,eligible) VALUES(?1,'rust',0,?2,1,1)", params![workspace, [3_u8; 32]]).unwrap();
    ensure_revisioned_workspace_views(&conn).unwrap();
    conn.execute(
        "INSERT INTO temp.selected_workspace_revisions VALUES(?1,'rust',0,1)",
        [&workspace],
    )
    .unwrap();
    let reads = Arc::new(Mutex::new(BTreeSet::<(String, String)>::new()));
    let recorded = Arc::clone(&reads);
    conn.authorizer(Some(move |context: AuthContext<'_>| {
        if context.database_name == Some("main")
            && let AuthAction::Read {
                table_name,
                column_name,
            } = context.action
        {
            recorded
                .lock()
                .unwrap()
                .insert((table_name.to_owned(), column_name.to_owned()));
        }
        Authorization::Allow
    }))
    .unwrap();
    fill_selected_rust_units(&conn).unwrap();
    conn.authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
        .unwrap();
    let equivalent: i64 = conn.query_row("SELECT count(*) FROM temp.selected_unit_member_blobs WHERE summary_id=1 AND member_ordinal=1 AND blob_id=?1", [new_id], |row| row.get(0)).unwrap();
    assert_eq!(equivalent, 1, "surface-equivalent member must attach");
    assert_eq!(conn.query_row("SELECT count(*) FROM temp.selected_unit_member_blobs WHERE summary_id=1 AND member_ordinal=0", [], |row| row.get::<_, i64>(0)).unwrap(), 1, "no-facts member must attach");
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM temp.selected_rust_unverified_summaries WHERE summary_id=2",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
    assert!(
        conn.query_row(
            "SELECT count(*) FROM temp.selected_rust_missing_summaries",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap()
            > 0
    );
    assert!(conn.query_row("SELECT count(*) FROM temp.selected_rust_unit_closure WHERE root_unit_key=?1 AND unit_key=?2", params![[1_u8; 32], [2_u8; 32]], |row| row.get::<_, i64>(0)).unwrap() > 0);
    let reads = reads.lock().unwrap();
    assert!(!reads.is_empty());
    // This linkage key is fixed by the table's schema, not its update trigger.
    let constant_columns = [(
        "rust_resolution_unit_summary_versions",
        "profile_digest",
        "CHECK(typeof(profile_digest) = 'blob' AND profile_digest = zeroblob(32))",
    )];
    for (table, column) in reads.iter() {
        let table_sql: Option<String> = conn
            .query_row(
                "SELECT sql FROM main.sqlite_schema WHERE type='table' AND name=?1",
                [table],
                |row| row.get(0),
            )
            .optional()
            .unwrap();
        let Some(table_sql) = table_sql else { continue }; // SQLite also authorizes views.
        if column.is_empty() {
            continue;
        } // COUNT(*) has no column.
        let triggers: Vec<(String, String)> = conn.prepare(
            "SELECT name,sql FROM main.sqlite_schema WHERE type='trigger' AND tbl_name=?1 AND name GLOB 'workspace_selection_epochs_*'"
        ).unwrap().query_map([table], |row| Ok((row.get(0)?,row.get(1)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        for event in ["_insert", "_delete"] {
            assert!(
                triggers.iter().any(|(name, _)| name.ends_with(event)),
                "missing {event} epoch trigger for {table}.{column}"
            );
        }

        if table == "source_fact_manifests" && column == "blob_id" {
            let immutable: i64 = conn.query_row("SELECT count(*) FROM main.sqlite_schema WHERE type='trigger' AND name='source_fact_manifests_declared_fields_are_immutable'", [], |row| row.get(0)).unwrap();
            assert_eq!(immutable, 1);
            continue;
        }
        if let Some((_, _, check)) = constant_columns
            .iter()
            .find(|(t, c, _)| *t == table.as_str() && *c == column.as_str())
        {
            assert!(
                table_sql.contains(check),
                "constant check missing for {table}.{column}: {table_sql}"
            );
            continue;
        }
        let watched = triggers.iter().any(|(name, sql)| {
            name.ends_with("_update") && {
                let prefix = sql.split_once("BEGIN").unwrap().0;
                prefix.contains(&format!("OLD.{column}"))
                    || prefix.contains(&format!("UPDATE OF {column}"))
                    || prefix.contains(&format!(", {column}"))
            }
        });
        assert!(
            watched,
            "unwatched selection input {table}.{column}: {triggers:?}"
        );
    }
}

#[test]
#[hardwon("#21231: removing a placement seal must refresh ordinary and native Rust readers")]
#[expect(
    clippy::disallowed_methods,
    reason = "external mutation regression inspects selection state"
)]
fn placement_seal_delete_refreshes_both_reader_pools() {
    let (_temp, store, writer, workspace, _unit) = roster_fixture();
    let epoch = resolution::resolution_bundle_epoch(Language::Rust);
    writer
        .execute(
            "UPDATE resolution_producer_epochs SET producer_epoch=?1 WHERE lang='rust'",
            [epoch],
        )
        .unwrap();
    writer
        .execute(
            "UPDATE resolution_unit_summaries SET producer_epoch=?1",
            [epoch],
        )
        .unwrap();
    let snapshot = WorkspaceSnapshotId {
        workspace_id: WorkspaceId(workspace.clone()),
        lang: "rust".into(),
        generation: GenerationId::BOOTSTRAP,
        revision: 1,
    };
    let snapshots = WorkspaceSnapshots::from_iter([("rust".into(), snapshot.clone())]);
    {
        let reader = store.read_conn_for_workspace(&snapshots).unwrap();
        assert_ne!(
            rust_roster_state(&reader, &snapshot).unwrap(),
            RustRosterState::Unpublished
        );
    }
    let cancellation = CancellationToken::new();
    let open = || {
        store
            .open_selected_resolution_mount_inventory(
                &WorkspaceId(workspace.clone()),
                &snapshots,
                &[resolution_selection::SelectedResolutionLanguage::new(
                    "rust",
                    Language::Rust,
                )],
                &[],
                &cancellation,
            )
            .unwrap()
    };
    let resolution_selection::SelectedResolutionMountInventoryOutcome::Ready(inventory) = open()
    else {
        panic!("initial Rust inventory")
    };
    assert!(matches!(
        inventory.revalidate(&cancellation).unwrap(),
        resolution_selection::SelectedResolutionRevalidationOutcome::Current
    ));
    assert_ne!(
        rust_roster_state(inventory.connection(), &snapshot).unwrap(),
        RustRosterState::Unpublished
    );
    drop(inventory);
    writer.execute("DELETE FROM rust_summary_coordinate_families WHERE summary_id=1 AND family='placement_impl'", []).unwrap();
    {
        let reader = store.read_conn_for_workspace(&snapshots).unwrap();
        assert_eq!(
            rust_roster_state(&reader, &snapshot).unwrap(),
            RustRosterState::Unpublished
        );
    }
    let resolution_selection::SelectedResolutionMountInventoryOutcome::Ready(inventory) = open()
    else {
        panic!("refreshed Rust inventory")
    };
    assert_eq!(
        rust_roster_state(inventory.connection(), &snapshot).unwrap(),
        RustRosterState::Unpublished
    );
}

#[test]
#[hardwon("#21231: registering an already interned blob must not dirty selection epochs")]
fn warm_register_blobs_does_not_write_selection_epochs() {
    let (_temp, store, writer, workspace, _) = selection_fixture();
    let oid = git2::Oid::from_str("1111111111111111111111111111111111111111").unwrap();
    let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust");
    writer.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,input_kind,rel_path,blob_oid,projection_digest,valid_from) VALUES(?1,'rust',0,'source','src/lib.rs',?2,printf('%064x',1),1)", params![workspace, oid.to_string()]).unwrap();
    store
        .register_blobs(std::slice::from_ref(&key), GenerationId::BOOTSTRAP)
        .unwrap();
    writer
        .execute("DELETE FROM workspace_selection_epochs", [])
        .unwrap();
    for _ in 0..2 {
        store
            .register_blobs(std::slice::from_ref(&key), GenerationId::BOOTSTRAP)
            .unwrap();
    }
    assert_eq!(
        writer
            .query_row(
                "SELECT count(*) FROM workspace_selection_epochs",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
}

#[test]
#[hardwon("#21231: external surface and source-manifest writes invalidate Rust selections")]
fn surface_and_manifest_epoch_events() {
    let (_temp, _store, conn, workspace, _) = selection_fixture();
    conn.execute_batch(&format!(
        "INSERT INTO blobs(id,blob_oid,lang) VALUES(100,printf('%040x',100),'rust');
         INSERT INTO workspace_file_versions(workspace_id,lang,generation,input_kind,rel_path,blob_oid,projection_digest,valid_from)
           VALUES('{workspace}','rust',0,'source','src/lib.rs',printf('%040x',100),printf('%064x',1),1);
         INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete)
           VALUES(100,'rust',0,'',0,0,0,0,0,0,0,0,0);
         INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,producer_epoch,publication_witness,list_digest,fingerprint)
           VALUES(100,100,0,1,'fixture',1,zeroblob(32),zeroblob(32));"
    )).unwrap();
    for recursive in [false, true] {
        conn.pragma_update(None, "recursive_triggers", recursive)
            .unwrap();
        conn.execute("DELETE FROM workspace_selection_epochs", [])
            .unwrap();
        conn.execute(
            "UPDATE surface_sets SET admitted=admitted WHERE set_id=100",
            [],
        )
        .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM workspace_selection_epochs",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        conn.execute(
            "UPDATE surface_sets SET fingerprint=randomblob(32) WHERE set_id=100",
            [],
        )
        .unwrap();
        assert!(
            conn.query_row(
                "SELECT count(*) FROM workspace_selection_epochs",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap()
                > 0
        );
        conn.execute("DELETE FROM workspace_selection_epochs", [])
            .unwrap();
        conn.execute("INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(100,1,0,0,0,0,0,0,0,1,0,'building')", []).unwrap();
        assert!(
            conn.query_row(
                "SELECT count(*) FROM workspace_selection_epochs",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap()
                > 0
        );
        conn.execute("DELETE FROM workspace_selection_epochs", [])
            .unwrap();
        conn.execute("DELETE FROM blob_meta WHERE blob_id=100", [])
            .unwrap();
        assert!(
            conn.query_row(
                "SELECT count(*) FROM workspace_selection_epochs",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap()
                > 0
        );
        conn.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete) VALUES(100,'rust',0,'',0,0,0,0,0,0,0,0,0)", []).unwrap();
    }
}

#[test]
#[hardwon("#21231: unrelated language writes and revision deletion must not leave Rust epoch rows")]
fn non_rust_writes_and_revision_cascade_do_not_create_epochs() {
    let (_temp, _store, conn, workspace, _) = selection_fixture();
    conn.execute("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,'python',0,1)", [&workspace]).unwrap();
    conn.execute("DELETE FROM workspace_selection_epochs", [])
        .unwrap();
    conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,input_kind,rel_path,blob_oid,projection_digest,valid_from) VALUES(?1,'python',0,'source','main.py',printf('%040x',4),printf('%064x',4),1)", [&workspace]).unwrap();
    conn.execute(
        "INSERT INTO blobs(id,blob_oid,lang) VALUES(104,printf('%040x',4),'python')",
        [],
    )
    .unwrap();
    conn.execute("UPDATE blobs SET generation=1 WHERE id=104", [])
        .unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM workspace_selection_epochs",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    conn.execute(
        "DELETE FROM workspace_revisions WHERE workspace_id=?1 AND lang='rust' AND revision=1",
        [&workspace],
    )
    .unwrap();
    assert_eq!(conn.query_row("SELECT count(*) FROM workspace_selection_epochs WHERE workspace_id=?1 AND lang='rust' AND revision=1", [&workspace], |row| row.get::<_, i64>(0)).unwrap(), 0);
}

#[test]
#[hardwon("#21231: file version inserts, updates, deletes, and REPLACE refresh selected revisions")]
fn file_version_mutations_and_replace_invalidate() {
    let (_temp, store, writer, workspace, _) = selection_fixture();
    let snapshots = WorkspaceSnapshots::from_iter([(
        "rust".into(),
        WorkspaceSnapshotId {
            workspace_id: WorkspaceId(workspace.clone()),
            lang: "rust".into(),
            generation: GenerationId::BOOTSTRAP,
            revision: 1,
        },
    )]);
    writer.execute("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,'python',0,1)", [&workspace]).unwrap();
    check_fresh(&store, &snapshots);
    writer
        .pragma_update(None, "recursive_triggers", false)
        .unwrap();
    for sql in [
        "INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,input_kind,rel_path,blob_oid,projection_digest,valid_from) VALUES(100,?1,'rust',0,'source','src/lib.rs',printf('%040x',1),printf('%064x',1),1)",
        "UPDATE workspace_file_versions SET projection_digest=printf('%064x',2) WHERE workspace_id=?1 AND file_version_id=100",
        "INSERT OR REPLACE INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,input_kind,rel_path,blob_oid,projection_digest,valid_from) VALUES(100,?1,'python',0,'source','src/lib.rs',printf('%040x',1),printf('%064x',1),1)",
    ] {
        let before = store.workspace_selection_counts_for_test().1;
        writer.execute(sql, [&workspace]).unwrap();
        check_fresh(&store, &snapshots);
        assert_eq!(
            store.workspace_selection_counts_for_test().1,
            before + 1,
            "{sql}"
        );
    }
    writer
        .execute(
            "DELETE FROM workspace_file_versions WHERE file_version_id=100",
            [],
        )
        .unwrap();
    writer.execute("INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,input_kind,rel_path,blob_oid,projection_digest,valid_from) VALUES(100,?1,'rust',0,'source','src/lib.rs',printf('%040x',1),printf('%064x',1),1)", [&workspace]).unwrap();
    check_fresh(&store, &snapshots);
    let before = store.workspace_selection_counts_for_test().1;
    writer
        .execute(
            "DELETE FROM workspace_file_versions WHERE file_version_id=100",
            [],
        )
        .unwrap();
    check_fresh(&store, &snapshots);
    assert_eq!(store.workspace_selection_counts_for_test().1, before + 1);
}

#[test]
#[hardwon("#21231: an admission cascade that withdraws a surface refreshes Rust selections")]
fn surface_admission_cascade_bumps_selection_epoch() {
    let (_temp, store, writer, workspace, _) = selection_fixture();
    let epoch = resolution::resolution_bundle_epoch(Language::Rust);
    writer
        .execute(
            "UPDATE resolution_producer_epochs SET producer_epoch=?1 WHERE lang='rust'",
            [epoch],
        )
        .unwrap();
    let oid = rust_crates::tests::publish_member_with_source(
        &store,
        GenerationId::BOOTSTRAP,
        "// surface admission\n",
    );
    let blob_id: i64 = writer
        .query_row(
            "SELECT id FROM blobs WHERE blob_oid=?1 AND lang='rust'",
            [oid.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    let surface = store
        .conn
        .execute(move |conn| unit_summaries::member_surface_fingerprint(conn, "rust", blob_id))
        .unwrap();
    assert!(surface.is_some());
    writer.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,input_kind,rel_path,blob_oid,projection_digest,valid_from) VALUES(?1,'rust',0,'source','src/lib.rs',?2,printf('%064x',1),1)", params![workspace, oid.to_string()]).unwrap();
    assert_eq!(
        writer
            .query_row(
                "SELECT admitted FROM surface_sets WHERE blob_id=?1",
                [blob_id],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    writer
        .execute("DELETE FROM workspace_selection_epochs", [])
        .unwrap();
    writer
        .execute(
            "INSERT INTO analysis_epochs(lang,epoch,generation) VALUES('rust','next',1)
             ON CONFLICT(lang) DO UPDATE SET generation=1",
            [],
        )
        .unwrap();
    assert_eq!(
        writer
            .query_row(
                "SELECT admitted FROM surface_sets WHERE blob_id=?1",
                [blob_id],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    assert!(
        writer
            .query_row(
                "SELECT count(*) FROM workspace_selection_epochs WHERE workspace_id=?1",
                [&workspace],
                |row| row.get::<_, i64>(0)
            )
            .unwrap()
            > 0
    );
}

#[test]
fn summary_unit_key_change_refreshes_selection() {
    let (_temp, store, writer, workspace, _) = selection_fixture();
    let snapshots = WorkspaceSnapshots::from_iter([(
        "rust".into(),
        WorkspaceSnapshotId {
            workspace_id: WorkspaceId(workspace),
            lang: "rust".into(),
            generation: GenerationId::BOOTSTRAP,
            revision: 1,
        },
    )]);
    let before_rows = check_fresh(&store, &snapshots);
    assert_eq!(before_rows.len(), 4);
    let fills = store.workspace_selection_counts_for_test().1;
    writer
        .execute(
            "UPDATE resolution_unit_summaries SET unit_key=?1 WHERE summary_id=1",
            [[9_u8; 32]],
        )
        .unwrap();
    let after_rows = check_fresh(&store, &snapshots);
    assert_eq!(after_rows.len(), 2);
    assert_eq!(store.workspace_selection_counts_for_test().1, fills + 1);
}

fn generation_epoch_fixture() -> (tempfile::TempDir, AnalyzerStore, Connection, String, String) {
    let (temp, store, conn, workspace, other) = selection_fixture();
    for generation in 1..=2 {
        conn.execute(
            "INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,'rust',?2,1)",
            params![workspace, generation],
        ).unwrap();
    }
    for generation in 0..=2 {
        conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,input_kind,rel_path,blob_oid,projection_digest,valid_from) VALUES(?1,'rust',?2,'source','src/generation.rs',?3,printf('%064x',1),1)", params![workspace, generation, "1".repeat(40)]).unwrap();
    }
    conn.execute("INSERT INTO analysis_epochs(lang,epoch,generation) VALUES('rust','fixture',2) ON CONFLICT(lang) DO UPDATE SET generation=2", []).unwrap();
    conn.execute("DELETE FROM workspace_selection_epochs", [])
        .unwrap();
    (temp, store, conn, workspace, other)
}

fn changed_epoch_generations(conn: &Connection, workspace: &str) -> Vec<i64> {
    conn.prepare("SELECT DISTINCT generation FROM workspace_selection_epochs WHERE workspace_id=?1 AND lang='rust' ORDER BY generation").unwrap()
        .query_map([workspace], |row| row.get(0)).unwrap()
        .collect::<rusqlite::Result<Vec<_>>>().unwrap()
}

#[test]
#[hardwon("#21231: blob epoch invalidation must follow the source generation")]
fn blob_epoch_invalidation_is_generation_scoped() {
    for operation in ["insert", "register", "replace", "update"] {
        let (_temp, store, conn, workspace, _) = generation_epoch_fixture();
        let oid = "1".repeat(40);
        if operation != "insert" {
            conn.execute(
                "INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(100,?1,'rust',1)",
                [&oid],
            )
            .unwrap();
        }
        conn.execute("DELETE FROM workspace_selection_epochs", [])
            .unwrap();
        match operation {
            "insert" => {
                conn.execute(
                    "INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(101,?1,'rust',2)",
                    [&oid],
                )
                .unwrap();
            }
            "register" => {
                let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(
                    git2::Oid::from_str(&oid).unwrap(),
                    "rust",
                );
                store.register_blobs(&[key], GenerationId(2)).unwrap();
            }
            "replace" => {
                conn.execute("INSERT OR REPLACE INTO blobs(id,blob_oid,lang,generation) VALUES(101,?1,'rust',2)", [&oid]).unwrap();
            }
            "update" => {
                conn.execute("UPDATE blobs SET generation=2 WHERE id=100", [])
                    .unwrap();
            }
            _ => unreachable!(),
        }
        let expected: &[i64] = if operation == "insert" { &[2] } else { &[1, 2] };
        assert_eq!(
            changed_epoch_generations(&conn, &workspace),
            expected,
            "{operation}"
        );
    }
}

#[test]
#[hardwon("#21231: surface and manifest source invalidations must follow the blob generation")]
fn surface_manifest_epoch_invalidation_is_generation_scoped() {
    let (_temp, _store, conn, workspace, _) = generation_epoch_fixture();
    conn.execute(
        "INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(100,?1,'rust',2)",
        ["1".repeat(40)],
    )
    .unwrap();
    conn.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete) VALUES(100,'rust',0,'',0,0,0,0,0,0,0,0,0)", []).unwrap();
    for sql in [
        "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,producer_epoch,publication_witness,list_digest,fingerprint) VALUES(100,100,2,1,'fixture',1,zeroblob(32),zeroblob(32))",
        "UPDATE surface_sets SET fingerprint=randomblob(32) WHERE set_id=100",
        "DELETE FROM surface_sets WHERE set_id=100",
        "INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(100,1,0,0,0,0,0,0,0,1,0,'building')",
        "DELETE FROM blob_meta WHERE blob_id=100",
    ] {
        conn.execute("DELETE FROM workspace_selection_epochs", [])
            .unwrap();
        conn.execute(sql, []).unwrap();
        assert_eq!(changed_epoch_generations(&conn, &workspace), [2], "{sql}");
    }
}

#[test]
#[hardwon("#21231: prior summary members must invalidate even across blob generations")]
fn prior_summary_member_invalidates_across_generations() {
    let (_temp, _store, conn, workspace, _) = generation_epoch_fixture();
    conn.execute("DELETE FROM workspace_file_versions WHERE generation=1", [])
        .unwrap();
    conn.execute(
        "INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(100,?1,'rust',0)",
        ["1".repeat(40)],
    )
    .unwrap();
    conn.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete) VALUES(100,'rust',0,'',0,0,0,0,0,0,0,0,0)", []).unwrap();
    conn.execute("INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES(?1,'rust',1,?2,1,1)", params![workspace, [1_u8;32]]).unwrap();
    conn.execute("INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES(1,0,100,'src/generation.rs','source')", []).unwrap();
    for sql in [
        "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,producer_epoch,publication_witness,list_digest,fingerprint) VALUES(100,100,0,1,'fixture',1,zeroblob(32),zeroblob(32))",
        "UPDATE surface_sets SET fingerprint=randomblob(32) WHERE set_id=100",
        "DELETE FROM surface_sets WHERE set_id=100",
        "INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(100,1,0,0,0,0,0,0,0,1,0,'building')",
        "DELETE FROM blob_meta WHERE blob_id=100",
        "UPDATE blobs SET generation=2 WHERE id=100",
        "DELETE FROM blobs WHERE id=100",
    ] {
        conn.execute("DELETE FROM workspace_selection_epochs", [])
            .unwrap();
        conn.execute(sql, []).unwrap();
        assert!(
            changed_epoch_generations(&conn, &workspace).contains(&1),
            "{sql}"
        );
    }
}

#[test]
#[hardwon("#21231: interval-only file updates must seek the symmetric difference")]
fn file_version_interval_changes_bound_the_revision_walk() {
    fn run(
        h: i64,
        from: i64,
        until: Option<i64>,
        new_from: i64,
        new_until: Option<i64>,
        lang: &str,
    ) -> (i32, Vec<i64>) {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let workspace = "d".repeat(64);
        for revision in 1..=h {
            for language in ["rust", "python"] {
                conn.execute("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,?2,0,?3)", params![workspace, language, revision]).unwrap();
            }
        }
        conn.execute("INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,input_kind,rel_path,blob_oid,projection_digest,valid_from,valid_until) VALUES(1,?1,'rust',0,'source','src/lib.rs',printf('%040x',1),printf('%064x',1),?2,?3)", params![workspace,from,until]).unwrap();
        conn.execute("DELETE FROM workspace_selection_epochs", [])
            .unwrap();
        let steps = if from == 1
            && until.is_none()
            && new_from == 1
            && new_until.is_some()
            && lang == "rust"
        {
            let mut statement = conn.prepare("UPDATE workspace_file_versions SET valid_until=?1 WHERE file_version_id=1 AND valid_until IS NULL").unwrap();
            statement.execute([new_until]).unwrap();
            statement.get_status(rusqlite::StatementStatus::VmStep)
        } else {
            let mut statement = conn.prepare("UPDATE workspace_file_versions SET valid_from=?1,valid_until=?2,lang=?3 WHERE file_version_id=1").unwrap();
            statement
                .execute(params![new_from, new_until, lang])
                .unwrap();
            statement.get_status(rusqlite::StatementStatus::VmStep)
        };
        let revisions = conn.prepare("SELECT revision,epoch FROM workspace_selection_epochs WHERE workspace_id=?1 AND lang='rust' ORDER BY revision").unwrap().query_map([workspace], |row| Ok((row.get::<_,i64>(0)?,row.get::<_,i64>(1)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        assert!(revisions.iter().all(|(_, epoch)| *epoch == 1));
        let revisions = revisions
            .into_iter()
            .map(|(revision, _)| revision)
            .collect();
        (steps, revisions)
    }
    // Close with exactly one affected observable revision, regardless of
    // how many older observable revisions remain in the store.
    let (short, short_rows) = run(5, 1, None, 1, Some(5), "rust");
    let (long, long_rows) = run(50, 1, None, 1, Some(50), "rust");
    assert_eq!(short_rows, [5]);
    assert_eq!(long_rows, [50]);
    eprintln!("#21231 interval close VM steps: H=5 {short}, H=50 {long}");
    assert!(long <= short + 50, "H=5 {short}; H=50 {long}");
    assert_eq!(run(12, 1, None, 2, None, "rust").1, [1]);
    assert_eq!(
        run(12, 1, Some(10), 1, Some(5), "rust").1,
        (5..=9).collect::<Vec<_>>()
    );
    assert_eq!(
        run(12, 1, Some(5), 1, Some(10), "rust").1,
        (5..=9).collect::<Vec<_>>()
    );
    assert_eq!(
        run(12, 1, Some(5), 1, None, "rust").1,
        (5..=12).collect::<Vec<_>>()
    );
    assert_eq!(
        run(12, 1, None, 1, None, "python").1,
        (1..=12).collect::<Vec<_>>()
    );
}

#[test]
#[hardwon("#21231: reopening a file version must invalidate a displaced open interval")]
fn reopening_file_version_invalidates_displaced_open_path() {
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let conn = store.conn.lock().unwrap();
    conn.pragma_update(None, "foreign_keys", true).unwrap();
    conn.pragma_update(None, "recursive_triggers", false)
        .unwrap();
    let workspace = "d".repeat(64);
    for revision in 1..=10 {
        conn.execute("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,'rust',0,?2)", params![workspace, revision]).unwrap();
    }
    conn.execute("INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,input_kind,rel_path,blob_oid,projection_digest,valid_from,valid_until) VALUES(1,?1,'rust',0,'source','src/lib.rs',printf('%040x',1),printf('%064x',1),1,NULL),(2,?1,'rust',0,'source','src/lib.rs',printf('%040x',2),printf('%064x',2),3,5)", [&workspace]).unwrap();
    conn.execute("DELETE FROM workspace_selection_epochs", [])
        .unwrap();
    conn.execute(
        "UPDATE OR REPLACE workspace_file_versions SET valid_until=NULL WHERE file_version_id=2",
        [],
    )
    .unwrap();
    let rows = conn.prepare("SELECT revision FROM workspace_selection_epochs WHERE workspace_id=?1 ORDER BY revision").unwrap().query_map([workspace], |row| row.get::<_,i64>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
    assert_eq!(rows, (1..=10).collect::<Vec<_>>());
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM workspace_file_versions WHERE file_version_id=1",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
}

#[test]
#[hardwon("#21231: surface rowid replacement must invalidate the displaced selected member")]
#[expect(
    clippy::disallowed_methods,
    reason = "external mutation regression inspects selection state"
)]
fn surface_rowid_replacement_refreshes_selected_member() {
    let (_temp, store, writer, workspace, _) = roster_fixture();
    writer.pragma_update(None, "foreign_keys", true).unwrap();
    writer
        .pragma_update(None, "recursive_triggers", false)
        .unwrap();
    writer.execute_batch(&format!("INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(201,printf('%040x',201),'rust',0),(202,printf('%040x',202),'rust',0);
      INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete) VALUES(201,'rust',0,'',0,0,0,0,0,0,0,0,0),(202,'rust',0,'',0,0,0,0,0,0,0,0,0);
      INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,producer_epoch,publication_witness,list_digest,fingerprint) VALUES(201,201,0,1,'fixture',1,zeroblob(32),zeroblob(32)),(202,202,0,1,'fixture',1,zeroblob(32),zeroblob(32));
      INSERT INTO workspace_file_versions(workspace_id,lang,generation,input_kind,rel_path,blob_oid,projection_digest,valid_from) VALUES('{workspace}','rust',0,'source','src/b.rs',printf('%040x',202),printf('%064x',1),1);
      INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,rel_path,source_role,member_no_facts_oid) VALUES(1,0,'src/b.rs','source',printf('%040x',202));")).unwrap();
    let snapshot = WorkspaceSnapshotId {
        workspace_id: WorkspaceId(workspace.clone()),
        lang: "rust".into(),
        generation: GenerationId::BOOTSTRAP,
        revision: 1,
    };
    let snapshots = WorkspaceSnapshots::from_iter([("rust".into(), snapshot)]);
    check_fresh(&store, &snapshots);
    {
        let reader = store.read_conn_for_workspace(&snapshots).unwrap();
        assert_eq!(reader.query_row("SELECT count(*) FROM temp.selected_unit_member_blobs WHERE summary_id=1 AND member_ordinal=0 AND blob_id=202", [], |r| r.get::<_,i64>(0)).unwrap(), 1);
    }
    let epoch: i64 = writer.query_row("SELECT epoch FROM workspace_selection_epochs WHERE workspace_id=?1 AND lang='rust' AND generation=0 AND revision=1", [&workspace], |r| r.get(0)).unwrap();
    writer
        .execute(
            "UPDATE OR REPLACE surface_sets SET rowid=202 WHERE set_id=201",
            [],
        )
        .unwrap();
    let after: i64 = writer.query_row("SELECT epoch FROM workspace_selection_epochs WHERE workspace_id=?1 AND lang='rust' AND generation=0 AND revision=1", [&workspace], |r| r.get(0)).unwrap();
    assert!(after > epoch);
    check_fresh(&store, &snapshots);
    let retained = store.read_conn_for_workspace(&snapshots).unwrap();
    let fresh =
        crate::cache_db::open_readonly_temp_connection(store.db_path.as_ref().unwrap()).unwrap();
    ensure_revisioned_workspace_views(&fresh).unwrap();
    fresh
        .execute(
            "INSERT INTO temp.selected_workspace_revisions VALUES(?1,'rust',0,1)",
            [&workspace],
        )
        .unwrap();
    fill_selected_rust_units(&fresh).unwrap();
    let selected_members = |conn: &Connection| {
        conn.prepare("SELECT summary_id,member_ordinal,blob_id FROM temp.selected_unit_member_blobs ORDER BY summary_id,member_ordinal,blob_id")
            .unwrap()
            .query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    };
    assert_eq!(selected_members(&retained), selected_members(&fresh));
}
