use super::*;
use brokk_bifrost_test_macros::hardwon;

#[test]
#[hardwon(
    "#2622: Rust glob-route migration round trip; #4488: later migrations moved the fixture floor"
)]
fn crate_rows_migrate_and_round_trip_glob_routes() {
    // Migration 155 derives member rows from the legacy source rows. Keep this
    // fixture before that migration when later schema versions are added.
    const PRE_MEMBER_SCHEMA_VERSION: i64 = 154;
    let mut conn = create_current_baseline_without_migration();
    for migration in POST_BASELINE_MIGRATIONS
        .iter()
        .filter(|migration| migration.version <= PRE_MEMBER_SCHEMA_VERSION)
    {
        conn.execute_batch(migration.sql).unwrap();
    }
    conn.pragma_update(None, "user_version", PRE_MEMBER_SCHEMA_VERSION)
        .unwrap();
    conn.execute(
        "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'rust', 0)",
        ["a".repeat(40)],
    )
    .unwrap();
    conn.execute_batch(
        "INSERT INTO rust_crate_topologies(topology_digest, crate_key, producer_epoch,
             target_kind, crate_name, edition, prelude, cfg_atoms, inventory_complete, publication_state)
         VALUES(zeroblob(32), zeroblob(32), 'crate-rows-test', 'lib', 'sample', '2021', 'std',
                jsonb('[\"test\"]'), 1, 'building');
         INSERT INTO rust_crate_containers VALUES(1, 'crate', 'module', 'root');
         INSERT INTO rust_crate_container_sources
         SELECT 1, 'crate', id, 0, 'src/lib.rs', 'declared', NULL, NULL FROM blobs;",
    )
    .unwrap();
    test_apply_migration(&conn, 155);
    conn.pragma_update(None, "user_version", 155).unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM rust_crate_container_sources",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap(),
        1,
        "migration 155 preserves the existing source path",
    );
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM rust_crate_container_members",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap(),
        1,
        "migration 155 creates the source's semantic member identity",
    );
    conn.execute_batch(
        "INSERT INTO rust_crate_container_sources SELECT 1, 'crate', id, 0, 'src/alias.rs', 'include', NULL, NULL FROM blobs;
         INSERT INTO rust_crate_glob_reexport_routes
         VALUES(1, 'crate', zeroblob(32), 'crate::a', 'public', NULL);
         INSERT INTO rust_crate_reexport_routes
         VALUES(1, 'crate', 'Y', zeroblob(32), 'crate::a', 'X', 'public', NULL);
         INSERT INTO rust_crate_gaps VALUES(1, 'unresolved_import', 'crate::missing',
                                          jsonb('{\"reason\":\"missing\"}'));
         UPDATE rust_crate_topologies SET export_surface_digest = zeroblob(32),
                publication_state = 'complete' WHERE topology_id = 1;",
    )
    .unwrap();
    assert!(
        conn.execute(
            "INSERT INTO rust_crate_glob_reexport_routes
         VALUES(1, 'crate', zeroblob(32), 'crate::a', 'public', NULL)",
            [],
        )
        .is_err(),
        "duplicate glob routes must be rejected"
    );
    assert!(
        conn.execute(
            "INSERT INTO rust_crate_reexport_routes
         VALUES(1, 'crate', 'Y', zeroblob(32), 'crate::a', 'X', 'public', NULL)",
            [],
        )
        .is_err(),
        "duplicate named routes must be rejected"
    );
    assert!(
        conn.execute(
            "UPDATE rust_crate_topologies SET export_surface_digest = NULL",
            [],
        )
        .is_err(),
        "complete topology requires a surface digest"
    );
    assert_eq!(
        conn.query_row(
            "SELECT json(cfg_atoms) FROM rust_crate_topologies",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap(),
        "[\"test\"]"
    );
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM rust_crate_container_sources",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap(),
        2,
        "one member can retain two source paths",
    );
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM rust_crate_container_members",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap(),
        1,
        "the two paths share one semantic member identity",
    );
    assert_eq!(
        conn.query_row(
            "SELECT (SELECT count(*) FROM rust_crate_reexport_routes) + (SELECT count(*) FROM rust_crate_glob_reexport_routes)",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap(),
        2
    );
    assert_eq!(
        conn.query_row("SELECT count(*) FROM blobs", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
    migrate(&mut conn).unwrap();
    assert_eq!(
        conn.query_row("SELECT count(*) FROM rust_crate_topologies", [], |row| row
            .get::<_, i64>(
            0
        ))
        .unwrap(),
        0,
        "the symbolic-reference migration withdraws old derived topologies"
    );
    assert!(current_schema_is_valid(&conn).unwrap());
    validate_foreign_keys(&conn).unwrap();
}

#[test]
fn rust_impl_scope_and_include_invocation_migration_preserves_unknowns() {
    let scope_migration = POST_BASELINE_MIGRATIONS
        .iter()
        .find(|migration| migration.version == 500)
        .expect("impl scope migration is registered");
    let mut conn = create_current_baseline_without_migration();
    conn.pragma_update(None, "foreign_keys", false).unwrap();
    for migration in POST_BASELINE_MIGRATIONS
        .iter()
        .filter(|migration| migration.version < scope_migration.version)
    {
        conn.execute_batch(migration.sql).unwrap();
    }
    conn.execute(
        "INSERT INTO blobs(blob_oid,lang,generation) VALUES(?1,'rust',0)",
        ["1".repeat(40)],
    )
    .unwrap();
    let blob = conn.last_insert_rowid();
    conn.execute("INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state) VALUES(?1,'rust','rust','test',zeroblob(32),0,1,0,'building')", [blob]).unwrap();
    conn.execute("INSERT INTO rust_include_edges(blob_id,lang,ordinal,relative_path,file_name,include_start) VALUES(?1,'rust',0,'part.rs','part.rs',0)", [blob]).unwrap();
    conn.execute_batch(scope_migration.sql).unwrap();
    conn.pragma_update(None, "foreign_keys", true).unwrap();
    conn.execute("INSERT INTO resolution_rust_impl_declarations(blob_id,declaration,enclosing_scope) VALUES(?1,1,NULL),(?1,2,0)", [blob]).unwrap();
    let scopes = conn
        .prepare(
            "SELECT enclosing_scope FROM resolution_rust_impl_declarations ORDER BY declaration",
        )
        .unwrap()
        .query_map([], |row| row.get::<_, Option<u32>>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(scopes, [None, Some(0)]);
    let invocation: Option<u32> = conn
        .query_row(
            "SELECT invocation_occurrence_id FROM rust_include_edges",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        invocation, None,
        "old include rows retain unknown invocation identity"
    );
    validate_foreign_keys(&conn).unwrap();
    conn.execute(
        "DELETE FROM resolution_fragment_interiors WHERE blob_id=?1",
        [blob],
    )
    .unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM resolution_rust_impl_declarations",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );

    // Assert migration 500's data effects above, then check the whole chain.
    conn.pragma_update(None, "user_version", scope_migration.version)
        .unwrap();
    migrate(&mut conn).unwrap();
    assert_eq!(
        schema_object_definitions_sha256(&conn).unwrap(),
        CURRENT_SCHEMA_OBJECTS_SHA256
    );
}

#[test]
#[hardwon(
    "#11173: migration 0540 deleted Rust reconciliations with foreign keys off and left feature-discovery rows dangling, so real stores fell back to a fresh cache"
)]
fn populated_rust_feature_projections_do_not_prevent_cache_upgrade() {
    let temp = tempfile::tempdir().unwrap();
    let source_path = temp.path().join(cache_db_file_name_for_version(500));
    let mut source = Connection::open(&source_path).unwrap();
    configure_connection(&mut source).unwrap();
    source.pragma_update(None, "foreign_keys", false).unwrap();
    source.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
    for migration in POST_BASELINE_MIGRATIONS
        .iter()
        .filter(|migration| migration.version <= 500)
    {
        source.execute_batch(migration.sql).unwrap();
    }
    source.pragma_update(None, "user_version", 500).unwrap();
    source.pragma_update(None, "foreign_keys", true).unwrap();
    source
        .execute_batch(
            "INSERT INTO rust_crate_reconciliations
               VALUES(lower(hex(zeroblob(32))), 0, 1, zeroblob(32));
             INSERT INTO rust_feature_discoveries
               SELECT workspace_id, generation, zeroblob(32), revision
               FROM rust_crate_reconciliations;
             INSERT INTO rust_feature_projections
               SELECT workspace_id, generation, input_digest, zeroblob(32), zeroblob(32),
                      1, NULL, 'Cargo.toml', '.'
               FROM rust_feature_discoveries;
             INSERT INTO rust_feature_projection_packages
               SELECT workspace_id, generation, input_digest, unit_key, manifest_path,
                      jsonb('[]'), 1
               FROM rust_feature_projections;
             INSERT INTO resolution_unit_summaries(
                summary_id, lang, unit_kind, unit_key, summary_digest, producer_epoch,
                derivation_identity, complete, output_digest, publication_state
             ) VALUES(71, 'go', 'go_package', zeroblob(32), zeroblob(32), 'keep',
                      zeroblob(32), 1, zeroblob(32), 'complete');",
        )
        .unwrap();
    validate_foreign_keys(&source).unwrap();
    publication_lineage::require_publication_nonce(&source).unwrap();

    source.pragma_update(None, "foreign_keys", false).unwrap();
    // Exercise each migration's FK-off behavior on the same fixture before
    // rolling it back and opening the original store through the production path.
    let tx = source.transaction().unwrap();
    for migration in POST_BASELINE_MIGRATIONS
        .iter()
        .filter(|migration| migration.version > 500)
    {
        tx.execute_batch(migration.sql).unwrap();
        validate_foreign_keys(&tx)
            .unwrap_or_else(|error| panic!("after migration {}: {error}", migration.version));
    }
    tx.rollback().unwrap();
    drop(source);

    let conn =
        open_unified_connection_with_template_dir(&temp.path().join(cache_db_file_name()), None)
            .unwrap();
    assert_eq!(
        cache_migration_version(&conn).unwrap(),
        CURRENT_MIGRATION_VERSION
    );
    validate_foreign_keys(&conn).unwrap();
    for table in [
        "rust_crate_reconciliations",
        "rust_feature_discoveries",
        "rust_feature_projections",
        "rust_feature_projection_packages",
    ] {
        assert_eq!(
            conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
            0,
            "{table} must be withdrawn"
        );
    }
    assert_eq!(
        conn.query_row(
            "SELECT producer_epoch FROM resolution_unit_summaries WHERE summary_id=71 AND lang='go'",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap(),
        "keep",
        "the production opener must import the Go summary, not fall back to a fresh store"
    );
}

#[test]
#[hardwon(
    "#14219: once M5's topology migration ran after 0531, it deleted Rust topologies under package-route rows that name them, so populated stores failed the foreign-key check"
)]
fn populated_package_routes_are_withdrawn_before_rust_topologies() {
    // The store is at master's schema: the migration before M5's first one,
    // which adds declaration_kind to Rust summary exports.
    let first_m5 = POST_BASELINE_MIGRATIONS
        .iter()
        .position(|migration| migration.sql.contains("ADD COLUMN declaration_kind"))
        .expect("registered M5 symbolic-facts migration");
    assert!(
        POST_BASELINE_MIGRATIONS[..first_m5]
            .iter()
            .any(|migration| migration
                .sql
                .contains("CREATE TABLE rust_package_route_unit_inputs(")),
        "package-route inputs must exist before M5's migrations"
    );
    let previous = POST_BASELINE_MIGRATIONS[first_m5 - 1].version;
    let temp = tempfile::tempdir().unwrap();
    let source_path = temp.path().join(cache_db_file_name_for_version(previous));
    let mut source = Connection::open(&source_path).unwrap();
    configure_connection(&mut source).unwrap();
    source.pragma_update(None, "foreign_keys", false).unwrap();
    source.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
    for migration in POST_BASELINE_MIGRATIONS
        .iter()
        .filter(|migration| migration.version <= previous)
    {
        source.execute_batch(migration.sql).unwrap();
    }
    source
        .pragma_update(None, "user_version", previous)
        .unwrap();
    source.pragma_update(None, "foreign_keys", true).unwrap();
    let workspace = "0".repeat(64);
    let source_oid = "a".repeat(40);
    source
        .execute_batch(&format!(
            "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision)
               VALUES('{workspace}', 'rust', 0, 1);
             INSERT INTO workspace_file_versions(
                file_version_id, workspace_id, lang, generation, input_kind, rel_path,
                blob_oid, projection_digest, valid_from, file_present
             ) VALUES(10, '{workspace}', 'rust', 0, 'source', 'src/lib.rs',
                      '{source_oid}', '{digest}', 1, NULL),
                     (11, '{workspace}', 'rust', 0, 'configuration', 'Cargo.toml',
                      '{manifest_oid}', NULL, 1, 1);
             INSERT INTO blobs(id, blob_oid, lang) VALUES(20, '{source_oid}', 'rust');
             INSERT INTO rust_crate_topologies(
                topology_id, topology_digest, crate_key, producer_epoch, target_kind,
                crate_name, edition, prelude, cfg_atoms, inventory_complete, publication_state
             ) VALUES(30, zeroblob(32), zeroblob(32), 'route-upgrade-test', 'lib', 'sample',
                      '2021', 'std', jsonb('[]'), 1, 'building');
             INSERT INTO rust_crate_versions(
                workspace_id, lang, generation, crate_key, valid_from, valid_until,
                manifest_file_version_id, topology_id
             ) VALUES('{workspace}', 'rust', 0, zeroblob(32), 1, NULL, 11, 30);
             INSERT INTO rust_package_route_versions(
                route_set_id, workspace_id, generation, manifest_path, manifest_file_version_id,
                valid_from, valid_until, derivation_identity, input_digest, output_digest
             ) VALUES(40, '{workspace}', 0, 'Cargo.toml', 11, 1, NULL,
                      zeroblob(32), zeroblob(32), zeroblob(32));
             INSERT INTO rust_package_route_unit_inputs(
                unit_input_id, route_set_id, workspace_id, generation, unit_key,
                configuration_digest, topology_id, walk_input_digest, input_kind
             ) VALUES(50, 40, '{workspace}', 0, zeroblob(32), zeroblob(32), 30, NULL, 'healthy');
             INSERT INTO rust_package_route_input_reads(
                unit_input_id, workspace_id, generation, rel_path, read_kind, probe_key,
                selected_path, content_oid, present
             ) VALUES(50, '{workspace}', 0, 'src/lib.rs', 'source', 'src/lib.rs',
                      'src/lib.rs', '{source_oid}', 1);
             INSERT INTO rust_package_route_source_inputs(
                route_set_id, rel_path, content_oid, input_kind, owner_manifest
             ) VALUES(40, 'src/lib.rs', '{source_oid}', 'source', 'Cargo.toml');
             INSERT INTO rust_package_target_claims(route_set_id, unit_key, rel_path)
               VALUES(40, zeroblob(32), 'src/lib.rs');
             INSERT INTO rust_package_unavailable_targets(
                route_set_id, unit_key, target_kind, target_name, declared_root,
                normalized_workspace_root, configuration_digest, reason
             ) VALUES(40, randomblob(32), 'bin', 'tool', '../tool.rs', NULL, zeroblob(32),
                      'outside_workspace');
             INSERT INTO rust_workspace_claimed_paths(
                workspace_id, generation, unit_key, rel_path, derivation_identity,
                valid_from, valid_until
             ) VALUES('{workspace}', 0, zeroblob(32), 'src/lib.rs', zeroblob(32), 1, NULL);
             INSERT INTO resolution_unit_summaries(
                summary_id, lang, unit_kind, unit_key, summary_digest, producer_epoch,
                derivation_identity, complete, output_digest, publication_state
             ) VALUES(71, 'go', 'go_package', zeroblob(32), zeroblob(32), 'keep',
                      zeroblob(32), 1, zeroblob(32), 'complete');",
            digest = "b".repeat(64),
            manifest_oid = "c".repeat(40),
        ))
        .unwrap();
    validate_foreign_keys(&source).unwrap();
    publication_lineage::require_publication_nonce(&source).unwrap();

    // Name the first migration that leaves an orphan, then roll back and open
    // the original store through the production path.
    source.pragma_update(None, "foreign_keys", false).unwrap();
    let tx = source.transaction().unwrap();
    for migration in POST_BASELINE_MIGRATIONS
        .iter()
        .filter(|migration| migration.version > previous)
    {
        tx.execute_batch(migration.sql).unwrap();
        validate_foreign_keys(&tx)
            .unwrap_or_else(|error| panic!("after migration {}: {error}", migration.version));
    }
    tx.rollback().unwrap();
    drop(source);

    let conn =
        open_unified_connection_with_template_dir(&temp.path().join(cache_db_file_name()), None)
            .unwrap();
    assert_eq!(
        cache_migration_version(&conn).unwrap(),
        CURRENT_MIGRATION_VERSION
    );
    let violations: i64 = conn
        .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(violations, 0, "foreign_key_check must be clean");
    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |row| row.get(0)).unwrap() };
    for table in [
        "rust_package_route_input_reads",
        "rust_package_route_source_inputs",
        "rust_package_route_unit_inputs",
        "rust_package_target_claims",
        "rust_package_unavailable_targets",
        "rust_package_route_versions",
        "rust_workspace_claimed_paths",
        "rust_crate_versions",
        "rust_crate_topologies",
    ] {
        assert_eq!(
            count(&format!("SELECT count(*) FROM {table}")),
            0,
            "{table} must be withdrawn"
        );
    }
    // Source facts and the Go summary survive, so the store was upgraded in
    // place rather than replaced by a fresh one.
    assert_eq!(count("SELECT count(*) FROM workspace_revisions"), 1);
    assert_eq!(
        count(
            "SELECT count(*) FROM workspace_file_versions
             WHERE file_version_id IN (10, 11) AND lang = 'rust'"
        ),
        2
    );
    assert_eq!(
        count("SELECT count(*) FROM blobs WHERE id = 20 AND lang = 'rust'"),
        1
    );
    assert_eq!(
        conn.query_row(
            "SELECT producer_epoch FROM resolution_unit_summaries WHERE summary_id=71 AND lang='go'",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap(),
        "keep",
        "the production opener must import the Go summary, not fall back to a fresh store"
    );
}
