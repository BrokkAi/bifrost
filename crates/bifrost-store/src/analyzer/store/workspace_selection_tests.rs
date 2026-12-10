//! External-writer regressions for connection-local materialized selections.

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
fn missing_eligible_summary_closes_binding_owner_and_importer_reads() {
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
        store
            .rust_summary_binding_prefix_rows(&snapshots, &paths)
            .unwrap()
            .0,
        2,
        "both live certificates must be exercised"
    );
    writer.execute("INSERT INTO rust_unit_manifest_bindings(workspace_id,lang,generation,unit_key,valid_from,eligible) VALUES(?1,'rust',0,?2,1,1)", params![workspace, [3u8; 32].as_slice()]).unwrap();
    let (prefix, rows) = store
        .rust_summary_binding_prefix_rows(&snapshots, &paths)
        .unwrap();
    assert_eq!(prefix, 0);
    assert!(rows.is_empty());
    assert!(
        store
            .rust_summary_complete_binding_surfaces(&snapshots, &paths)
            .unwrap()
            .is_none()
    );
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
        store
            .rust_summary_binding_prefix_rows(&snapshots, &paths)
            .unwrap()
            .0,
        0
    );
    assert_eq!(
        store
            .rust_summary_binding_prefix_rows(&snapshots, &paths[1..])
            .unwrap()
            .0,
        1
    );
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
            matches!(
                super::rust_crates::declaration_placements::placements_for_file(
                    &guard,
                    Path::new(path)
                )
                .unwrap(),
                Some(super::rust_crates::declaration_placements::RustFilePlacementRead::Gap)
            ),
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
    let attempt = |seq: Option<i64>, revision: Option<i64>| {
        writer
            .execute(
                "UPDATE rust_crate_reconciliations
                 SET summary_attempted_revision=?2,
                     summary_attempted_derivation_identity=CASE WHEN ?3 IS NULL THEN NULL ELSE ?4 END,
                     summary_attempted_seq=?3
                 WHERE workspace_id=?1 AND generation=0",
                params![workspace, revision, seq, identity.as_slice()],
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
        599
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
