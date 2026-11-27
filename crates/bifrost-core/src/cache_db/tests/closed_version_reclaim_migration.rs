//! The #13570 migration: rebuilt header tables, the retiring flag and the
//! fence that keeps older binaries off a store that has them.

use super::*;

const WS: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn reclaim_migration_version() -> i64 {
    POST_BASELINE_MIGRATIONS
        .iter()
        .find(|migration| migration.sql.contains("(#13570 slice b)"))
        .expect("the closed-version reclaim migration is registered")
        .version
}

fn previous_version() -> i64 {
    POST_BASELINE_MIGRATIONS
        .iter()
        .rev()
        .map(|migration| migration.version)
        .find(|version| *version < reclaim_migration_version())
        .unwrap()
}

#[test]
fn the_header_rebuild_keeps_rows_ids_children_and_triggers() {
    let mut conn = test_connection_through_migration(previous_version());
    conn.execute_batch(&format!(
        "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision)
           VALUES('{WS}', 'rust', 0, 1);
         INSERT INTO resolution_unit_summaries(summary_id, lang, unit_kind, unit_key,
             summary_digest, producer_epoch, derivation_identity, complete, output_digest,
             publication_state)
           VALUES(5, 'rust', 'rust_crate', unhex(printf('%064x', 1)), unhex(printf('%064x', 5)),
                  'epoch', unhex(printf('%064x', 2)), 1, unhex(printf('%064x', 6)), 'complete'),
                 (9, 'rust', 'rust_crate', unhex(printf('%064x', 3)), unhex(printf('%064x', 9)),
                  'epoch', unhex(printf('%064x', 2)), 1, unhex(printf('%064x', 7)), 'complete');
         INSERT INTO resolution_unit_summary_versions(workspace_id, lang, generation, unit_key,
             valid_from, summary_id)
           VALUES('{WS}', 'rust', 0, unhex(printf('%064x', 1)), 1, 5);
         INSERT INTO resolution_unit_summary_consumed_units(summary_id, consumed_unit_key,
             consumed_interface_digest, consumed_summary_id, read_endpoint, read_reexport_hop,
             read_module_hop, read_absence, read_closure_bindings, read_trait_endpoint)
           VALUES(5, unhex(printf('%064x', 3)), unhex(printf('%064x', 7)), 9, 1, 0, 0, 0, 0, 0);
         INSERT INTO rust_crate_topologies(topology_id, topology_digest, crate_key, producer_epoch,
             target_kind, crate_name, edition, prelude, cfg_atoms, inventory_complete,
             export_surface_digest, publication_state, broad_complete)
           VALUES(3, unhex(printf('%064x', 30)), unhex(printf('%064x', 31)), 'epoch', 'lib', 'k',
                  '2021', 'std', jsonb('[]'), 1, unhex(printf('%064x', 32)), 'complete', 1);
         INSERT INTO rust_crate_versions(workspace_id, lang, generation, crate_key, valid_from,
             topology_id)
           VALUES('{WS}', 'rust', 0, unhex(printf('%064x', 31)), 1, 3);
         UPDATE resolution_unit_summaries SET interface_digest = output_digest, consumed_count = 1 WHERE summary_id=5;
         UPDATE rust_crate_topologies SET extern_prelude_open=0, broad_partial_scope='manifest',
            workspace_root_dir='crates/example' WHERE topology_id=3;
         INSERT INTO rust_resolution_unit_summary_walk_state VALUES(5,1,0,1);"
    ))
    .unwrap();
    let triggers = |conn: &Connection| -> i64 {
        conn.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type = 'trigger'
               AND tbl_name IN ('resolution_unit_summaries', 'rust_crate_topologies')",
            [],
            |row| row.get(0),
        )
        .unwrap()
    };
    let triggers_before = triggers(&conn);
    assert_eq!(triggers_before, 5);

    migrate(&mut conn).unwrap();

    validate_foreign_keys(&conn).unwrap();
    let rows = |sql: &str| -> Vec<i64> {
        conn.prepare(sql)
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<std::result::Result<_, rusqlite::Error>>()
            .unwrap()
    };
    assert_eq!(
        rows("SELECT summary_id FROM resolution_unit_summaries ORDER BY 1"),
        [5, 9]
    );
    assert_eq!(rows("SELECT topology_id FROM rust_crate_topologies"), [3]);
    // The children were not cascaded away by the rebuild, and still point at
    // the rebuilt headers.
    assert_eq!(
        rows("SELECT consumed_summary_id FROM resolution_unit_summary_consumed_units"),
        [9]
    );
    assert_eq!(
        rows("SELECT summary_id FROM resolution_unit_summary_versions"),
        [5]
    );
    assert_eq!(rows("SELECT topology_id FROM rust_crate_versions"), [3]);
    assert_eq!(
        rows(
            "SELECT summary_id FROM resolution_unit_summaries WHERE interface_digest=output_digest AND consumed_count=1"
        ),
        [5],
    );
    assert_eq!(
        rows(
            "SELECT topology_id FROM rust_crate_topologies WHERE extern_prelude_open=0 AND broad_partial_scope='manifest' AND workspace_root_dir='crates/example'"
        ),
        [3],
    );
    assert_eq!(
        rows("SELECT summary_id FROM rust_resolution_unit_summary_walk_state"),
        [5]
    );
    assert_eq!(
        triggers(&conn),
        triggers_before,
        "the epoch triggers are recreated"
    );
    // AUTOINCREMENT continues past the largest id the table held.
    conn.execute(
        "INSERT INTO resolution_unit_summaries(lang, unit_kind, unit_key, summary_digest,
           producer_epoch, derivation_identity, complete, publication_state)
         VALUES('rust', 'rust_crate', zeroblob(32), unhex(printf('%064x', 99)), 'e', zeroblob(32), 0,
                'reclaiming')",
        [],
    )
    .expect("the reclaiming state is accepted");
    assert_eq!(conn.last_insert_rowid(), 10);
    // The flag defaults to 0 for a revision that existed before.
    assert_eq!(rows("SELECT retiring FROM workspace_revisions"), [0]);
    assert_eq!(
        rows(
            "SELECT count(*) FROM sqlite_schema WHERE name IN
               ('resolution_unit_summary_versions_closed', 'rust_crate_versions_closed')"
        ),
        [2]
    );
}

/// The migration is BREAKING. An older binary neither writes leases nor reads
/// `retiring`, and its CHECK constraints reject `reclaiming`. Nothing but the
/// version fence keeps it off the new store, so the fence is what this proves.
#[test]
fn an_older_binary_never_opens_the_upgraded_store() {
    let reclaim = reclaim_migration_version();
    let previous = previous_version();
    // 1. Stores are named by schema version, so the older build opens its own
    //    file and never this one.
    assert_ne!(
        cache_db_file_name_for_version(previous),
        cache_db_file_name_for_version(reclaim)
    );
    let temp = tempfile::tempdir().unwrap();
    let cache_dir = std::fs::canonicalize(temp.path()).unwrap();
    let old_store = cache_dir.join(cache_db_file_name_for_version(previous));
    {
        let source = test_connection_through_migration(previous);
        source
            .execute("VACUUM INTO ?1", [old_store.to_str().unwrap()])
            .unwrap();
    }
    let before = std::fs::read(&old_store).unwrap();

    // 2. The upgrade copies: it writes the new versioned file and leaves the
    //    older one exactly as the older binary left it.
    let new_store = cache_dir.join(cache_db_file_name());
    drop(open_unified_connection(&new_store).unwrap());
    assert_eq!(std::fs::read(&old_store).unwrap(), before);
    let upgraded = Connection::open(&new_store).unwrap();
    assert_eq!(
        cache_migration_version(&upgraded).unwrap(),
        CURRENT_MIGRATION_VERSION
    );
    assert!(
        upgraded
            .query_row(
                "SELECT count(*) FROM pragma_table_info('workspace_revisions') WHERE name = 'retiring'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap()
            == 1
    );

    // 3. A binary that does reach the new file reads user_version above its own
    //    and refuses it before it touches a row (the path of
    //    `newer_migration_version_is_refused_without_mutating_cache`).
    assert!(cache_migration_version(&upgraded).unwrap() > previous);
}

#[test]
fn selection_set_rebuild_preserves_ids_selections_and_payload() {
    let mut conn = test_connection_through_migration(previous_version());
    conn.execute("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,'rust',0,1),(?1,'csharp',0,1)",[WS]).unwrap();
    conn.execute(
        "INSERT INTO dependency_evidence_sets VALUES(17,?1,'rust',0,'disk')",
        [WS],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO dependency_evidence_selections VALUES(?1,'rust',0,1,17)",
        [WS],
    )
    .unwrap();
    conn.execute_batch(
        "INSERT INTO dependency_file_gaps VALUES(17,1,'missing','Cargo.toml',0,0,'retain');",
    )
    .unwrap();
    conn.execute("INSERT INTO csharp_compilation_sets VALUES(23,?1,'csharp',0,zeroblob(32),zeroblob(32),zeroblob(32),jsonb('[]'))",[WS]).unwrap();
    conn.execute(
        "INSERT INTO csharp_compilation_selections VALUES(?1,'csharp',0,1,23)",
        [WS],
    )
    .unwrap();
    conn.execute_batch("INSERT INTO csharp_compilations(compilation_id,set_id,references_complete,transitive_flow,global_usings_complete,internals_visible_to_complete,global_usings,internals_visible_to) VALUES(29,23,1,0,1,1,jsonb('[]'),jsonb('[]'));
        INSERT INTO csharp_compilation_symbols VALUES(29,'RETAIN','sdk');").unwrap();
    migrate(&mut conn).unwrap();
    validate_foreign_keys(&conn).unwrap();
    for (table, id) in [
        ("csharp_compilation_sets", 23),
        ("dependency_evidence_sets", 17),
    ] {
        assert_eq!(
            conn.query_row(
                &format!("SELECT reclaiming FROM {table} WHERE set_id=?1"),
                [id],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
    }
    assert_eq!(conn.query_row("SELECT message FROM dependency_file_gaps WHERE set_id=(SELECT set_id FROM dependency_evidence_selections WHERE revision=1)",[],|row|row.get::<_,String>(0)).unwrap(),"retain");
    assert_eq!(conn.query_row("SELECT symbol FROM csharp_compilation_symbols WHERE compilation_id IN (SELECT compilation_id FROM csharp_compilations WHERE set_id=(SELECT set_id FROM csharp_compilation_selections WHERE revision=1))",[],|row|row.get::<_,String>(0)).unwrap(),"RETAIN");
    assert_eq!(conn.query_row("SELECT count(*) FROM sqlite_schema WHERE type='trigger' AND name GLOB '*selection*gc*'",[],|row|row.get::<_,i64>(0)).unwrap(),0);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: unknown scoped dependency evidence was not distinguishable from unselected disk evidence"
)]
fn dependency_ownership_upgrade_and_default_are_conservative() {
    let conn = test_connection_through_migration(previous_version());
    conn.execute_batch("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','rust',0,1);
        INSERT INTO dependency_evidence_sets(set_id,workspace_id,lang,generation,input_digest)
        VALUES(1,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','rust',0,'bifrost.cargo-config-bound.v1:selected:acquired'),
              (2,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','rust',0,'bifrost.cargo-config-bound.v1:scoped:acquired'),
              (3,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','rust',0,'unknown-future-namespace');
        INSERT INTO dependency_evidence_selections VALUES('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','rust',0,1,1);").unwrap();
    conn.pragma_update(None, "foreign_keys", false).unwrap();
    test_apply_migration(&conn, reclaim_migration_version());
    conn.pragma_update(None, "foreign_keys", true).unwrap();
    conn.execute("INSERT INTO dependency_evidence_sets(set_id,workspace_id,lang,generation,input_digest) VALUES(4,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','rust',0,'unknown-new-publisher')",[]).unwrap();
    let rows: Vec<(i64, String)> = conn
        .prepare("SELECT set_id,ownership_kind FROM dependency_evidence_sets ORDER BY set_id")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(
        rows,
        vec![
            (1, "selection_owned".into()),
            (2, "separately_owned".into()),
            (3, "separately_owned".into()),
            (4, "separately_owned".into())
        ]
    );
    assert!(
        !conn
            .prepare("PRAGMA foreign_key_check")
            .unwrap()
            .exists([])
            .unwrap()
    );
}
