//! Resolution schema, migration, sealing, and indexed-query laws.

use super::*;
use brokk_bifrost_test_macros::hardwon;
use rusqlite::params;

#[path = "native_fk_probes.rs"]
mod native_fk_probes;

#[test]
fn directional_channel_component_migration_preserves_legacy_and_checks_new_codes() {
    let conn = create_current_baseline_without_migration();
    for migration in POST_BASELINE_MIGRATIONS
        .iter()
        .filter(|migration| migration.version < 256)
    {
        conn.execute_batch(migration.sql).unwrap();
    }
    conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
    conn.execute(
        "INSERT INTO resolution_type_components
         (blob_id,container_slot,constructor,kind,component_slot) VALUES(1,1,2,0,2)",
        [],
    )
    .unwrap();
    conn.execute_batch(include_str!(
        "../../../migrations/cache/0256-directional-channel-components.sql"
    ))
    .unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT constructor FROM resolution_type_components WHERE container_slot=1",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap(),
        2,
        "legacy direction-unknown rows survive the table rebuild"
    );
    for (slot, code) in [(3, 5), (4, 6), (5, 7)] {
        conn.execute(
            "INSERT INTO resolution_type_components
             (blob_id,container_slot,constructor,kind,component_slot) VALUES(1,?1,?2,0,2)",
            params![slot, code],
        )
        .unwrap();
    }
    for (code, kind) in [(8, 0), (5, 1), (6, 2), (7, 1)] {
        assert!(
            conn.execute(
                "INSERT INTO resolution_type_components
                 (blob_id,container_slot,constructor,kind,component_slot)
                 VALUES(1,9,?1,?2,2)",
                params![code, kind],
            )
            .is_err(),
            "invalid constructor/kind combination {code}/{kind}"
        );
    }
    conn.execute("DELETE FROM resolution_type_components", [])
        .unwrap();
    // Later migrations complete the chain before comparing with the current schema.
    for migration in POST_BASELINE_MIGRATIONS
        .iter()
        .filter(|migration| migration.version > 256)
    {
        conn.execute_batch(migration.sql).unwrap();
    }
    conn.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    validate_foreign_keys(&conn).unwrap();
    assert_eq!(
        schema_object_definitions_sha256(&conn).unwrap(),
        CURRENT_SCHEMA_OBJECTS_SHA256
    );
}

fn seed_complete_blob_meta(conn: &Connection, blob_id: i64, lang: &str) {
    conn.execute(
        "INSERT INTO blob_meta(
               blob_id, lang, contains_tests, content_package,
               stored_unit_count, range_count, signature_count,
               signature_metadata_count, supertype_count, child_count,
               import_statement_count, type_identifier_count, is_complete
             ) VALUES(?1, ?2, 0, 'base', 0, 0, 0, 0, 0, 0, 0, 0, 1)",
        rusqlite::params![blob_id, lang],
    )
    .unwrap();
}

fn insert_resolution_test_blob(conn: &Connection, label: &str, lang: &str) -> i64 {
    let oid = seeded_oid(label);
    conn.execute(
        "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, ?2, 0)",
        rusqlite::params![oid, lang],
    )
    .unwrap();
    let blob_id = conn.last_insert_rowid();
    seed_complete_blob_meta(conn, blob_id, lang);
    blob_id
}

fn insert_reference_enumeration_impact_interior(
    conn: &Connection,
    label: &str,
    storage_language: &str,
    semantic_language: &str,
    expected_impact_count: i64,
) -> i64 {
    assert_eq!(expected_impact_count, 0);
    let blob_id = insert_resolution_test_blob(conn, label, storage_language);
    conn.execute(
        "INSERT INTO resolution_fragment_interiors(
               blob_id, lang, semantic_language, producer_epoch, interior_digest, expected_semantic_site_count, logical_rows, payload_bytes, publication_state
             ) VALUES(?1, ?2, ?3, 'resolution-v1', zeroblob(32), 0, 1, 0, 'building')",
        rusqlite::params![blob_id, storage_language, semantic_language],
    )
    .unwrap();
    blob_id
}

fn resolution_table_columns(conn: &Connection, table: &str) -> Vec<String> {
    conn.prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")
        .unwrap()
        .query_map([table], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<std::result::Result<Vec<_>, _>>()
        .unwrap()
}

fn assert_resolution_canonical_schema_names(conn: &Connection) {
    for removed in [
        "structural_fact_manifests",
        "structural_fact_nodes",
        "structural_fact_roles",
        "structural_fact_occurrence_roles",
        "legacy_rust_module_manifests",
        "legacy_rust_modules",
        "legacy_rust_module_scopes",
        "legacy_rust_module_routes",
        "import_path_segments",
        "import_lexical_scopes",
        "import_lexical_prefixes",
        "rust_import_module_segments",
        "unit_visibility_containers",
        "unit_cpp_template_metadata",
        "resolution_reference_enumeration_impacts",
        "resolution_fragment_interiors_validate_child_manifests",
        "resolution_fragment_interiors_validate_top_level_manifest",
        "resolution_fragment_interiors_validate_type_transfer_rule_children",
        "resolution_fragment_interiors_validate_typed_children",
        // The rows-era tables, their indexes and the validators that mixed
        // them with tier 1. Milestone 6 is writing tier 2 as rows again, so
        // this list is not "tier 2 must not exist": it is the old design's
        // object names, which no writer produces. Two names left it when
        // milestone 6 port block 4 (lane TF) gave the milestone 5 draft's
        // tables the names the draft gives them,
        // `resolution_type_frontiers` and `resolution_binding_projections`;
        // those two are live tables with the draft's columns and keys, not
        // survivors of the old schema.
        "resolution_nodes",
        "resolution_partial_paths",
        "resolution_reference_sites",
        "resolution_lookup_semantic_recipes",
        "resolution_root_path_demands",
        "resolution_root_path_segments",
        "resolution_type_transfer_rules",
        "resolution_qualified_seeded_routes",
        "resolution_declared_type_relations",
        "resolution_relation_members",
        "source_reference_sites",
        "resolution_root_path_segment_inputs",
        "resolution_fragment_interiors_validate_callable_receiver_origins",
        "resolution_fragment_interiors_validate_semantic_sites",
        "resolution_type_identity_observations_validate",
    ] {
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM sqlite_schema WHERE name = ?1",
                [removed],
                |row| row.get::<_, usize>(0),
            )
            .unwrap(),
            0,
            "obsolete cache schema object {removed} survived baseline 117"
        );
    }
    for retained in [
        "legacy_resolution_declaration_visibility_properties",
        "resolution_fragment_interiors_validate_source_native_declaration_bridges",
    ] {
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM sqlite_schema WHERE name = ?1",
                [retained],
                |row| row.get::<_, usize>(0),
            )
            .unwrap(),
            1,
            "live cache schema object {retained} was removed from baseline 117"
        );
    }

    for (table, expected) in [
        (
            "resolution_compilation_imports",
            &["blob_id", "import_site"][..],
        ),
        (
            "resolution_semantic_sites",
            &[
                "blob_id",
                "source_site",
                "namespace",
                "semantic_role",
                "semantic_key",
            ][..],
        ),
        (
            "resolution_additional_definition_namespaces",
            &[
                "blob_id",
                "definition_semantic_key",
                "namespace",
                "hoisting",
            ][..],
        ),
        (
            "resolution_root_route_segments",
            &[
                "blob_id",
                "path_key",
                "position",
                "segment",
                "terminal_spelling",
                "reference_source_site",
                "reference_start_byte",
                "reference_end_byte",
            ][..],
        ),
        (
            "resolution_reference_lookup_identities",
            &["blob_id", "semantic_key", "identity_id"][..],
        ),
        (
            "resolution_reference_package_contexts",
            &["blob_id", "reference_site", "prefixes"][..],
        ),
        (
            "resolution_typed_fact_lookups",
            &["blob_id", "relation", "identity_id"][..],
        ),
        (
            "resolution_trait_implementations",
            &[
                "blob_id",
                "relation_key",
                "side",
                "position",
                "segment",
                "terminal_spelling",
                "impl_site",
                "impl_start_byte",
                "impl_end_byte",
            ][..],
        ),
    ] {
        let expected = expected
            .iter()
            .map(|column| (*column).to_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            resolution_table_columns(conn, table),
            expected,
            "resolution table {table} carries a noncanonical column name"
        );
    }

    let lookup_index_columns = conn
        .prepare(
            "SELECT name FROM pragma_index_info('resolution_reference_lookup_identities_identity')
                 ORDER BY seqno",
        )
        .unwrap()
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<std::result::Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(
        lookup_index_columns,
        ["identity_id", "blob_id", "semantic_key"]
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>(),
        "the cross-blob discovery index must retain its covering order"
    );

    // The route family is a two-shape relation: a segment row spells one
    // position of the module path, and the terminal row closes the route with
    // the name it demands and the reference site that demands it.
    let route_sql = conn
        .query_row(
            "SELECT sql FROM sqlite_schema
                 WHERE type = 'table' AND name = 'resolution_root_route_segments'",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap();
    for required in [
        "FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE",
        "CHECK((segment IS NULL) = (terminal_spelling IS NOT NULL))",
        "CHECK((terminal_spelling IS NULL) = (reference_source_site IS NULL))",
    ] {
        assert!(
            route_sql.contains(required),
            "root-route family omits required relational shape {required:?}: {route_sql}"
        );
    }

    // The trait-implementation family is the same two-shape relation, once per
    // half of `impl Trait for Type`: a segment row spells one position of that
    // half's module path and the row after them closes it with the head
    // nominal name. The impl's site and span ride every row, so a derivation
    // that reaches any row can place the impl in its module.
    let implementation_sql = conn
        .query_row(
            "SELECT sql FROM sqlite_schema
                 WHERE type = 'table' AND name = 'resolution_trait_implementations'",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap();
    for required in [
        "FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE",
        "CHECK((segment IS NULL) = (terminal_spelling IS NOT NULL))",
        "side TEXT NOT NULL CHECK(side IN ('subject', 'trait'))",
        "PRIMARY KEY(blob_id, relation_key, side, position)",
    ] {
        assert!(
            implementation_sql.contains(required),
            "trait-implementation family omits required relational shape {required:?}: \
             {implementation_sql}"
        );
    }
}

fn insert_empty_resolution_interior(conn: &Connection, label: &str) -> i64 {
    insert_reference_enumeration_impact_interior(conn, label, "rust", "rust", 0)
}

#[test]
fn resolution_inline_closed_domain_rejects_unknown_label() {
    let mut conn = Connection::open_in_memory().unwrap();
    configure_connection(&mut conn).unwrap();
    migrate(&mut conn).unwrap();
    let blob_id = insert_empty_resolution_interior(&conn, "closed-resolution-domain");

    let error = conn
        .execute(
            "INSERT INTO resolution_semantic_sites(
                   blob_id, source_site, namespace, semantic_role, semantic_key
                 ) VALUES(?1, 0, 'value', 'future_role', 0)",
            [blob_id],
        )
        .unwrap_err();
    assert!(
        error.to_string().contains("CHECK constraint failed"),
        "a closed engine domain accepted an unknown label: {error}"
    );
}

#[test]
fn definition_namespace_authority_requires_declared_hoisting() {
    let mut conn = Connection::open_in_memory().unwrap();
    configure_connection(&mut conn).unwrap();
    migrate(&mut conn).unwrap();
    let blob_id = insert_empty_resolution_interior(&conn, "definition-namespace-hoisting");

    let error = conn
        .execute(
            "INSERT INTO resolution_additional_definition_namespaces(
                   blob_id, definition_semantic_key, namespace, hoisting
                 ) VALUES(?1, 0, 'value', 'future_hoisting')",
            [blob_id],
        )
        .unwrap_err();
    assert!(
        error.to_string().contains("CHECK constraint failed"),
        "definition namespace authority accepted unknown hoisting: {error}"
    );
}

#[test]
fn member_type_coverage_count_checks_and_scope_fk_survive_migration() {
    let mut conn = Connection::open_in_memory().unwrap();
    configure_connection(&mut conn).unwrap();
    migrate(&mut conn).unwrap();
    // Only the JVM producers publish claims, so another language's interior
    // cannot declare any.
    let rust =
        insert_reference_enumeration_impact_interior(&conn, "coverage-rust", "rust", "rust", 0);
    assert!(conn.execute(
        "UPDATE resolution_fragment_interiors SET expected_member_type_coverage_count=1 WHERE blob_id=?1",
        [rust],
    ).is_err());

    let java =
        insert_reference_enumeration_impact_interior(&conn, "coverage-java", "java", "java", 0);
    conn.execute_batch(&format!(
        "INSERT INTO resolution_member_scope_properties(
               blob_id, definition_semantic_key, scope_head_node_key, scope_kind
             ) VALUES
               ({java}, 1, 10, 'type_body'),
               ({java}, 2, 20, 'type_body'),
               ({java}, 3, 30, 'type_body');"
    ))
    .unwrap();
    let insert = |definition: i64, head: i64, coverage: &str, reason: Option<&str>| {
        conn.execute(
            "INSERT INTO resolution_member_type_coverage(
                   blob_id, definition_semantic_key, scope_head_node_key, coverage, open_reason
                 ) VALUES(?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![java, definition, head, coverage, reason],
        )
    };
    insert(1, 10, "complete", None).unwrap();
    insert(2, 20, "open", Some("export_clause")).unwrap();
    // A reason belongs to an open claim only, every open claim names one, and
    // the reason vocabulary is closed.
    for (coverage, reason) in [
        ("complete", Some("malformed")),
        ("open", None),
        ("open", Some("future_reason")),
        ("unknown", None),
    ] {
        let error = insert(3, 30, coverage, reason).unwrap_err();
        assert!(
            error.to_string().contains("CHECK constraint failed"),
            "{coverage:?} {reason:?}: {error}"
        );
    }
    conn.execute(
        "UPDATE resolution_fragment_interiors SET expected_member_type_coverage_count=2 WHERE blob_id=?1",
        [java],
    )
    .unwrap();
    // The claim names its own type-body row; a claim for a scope that was
    // never published fails the key check when its statement commits.
    let error = insert(4, 40, "complete", None).unwrap_err();
    assert!(
        error.to_string().contains("FOREIGN KEY constraint failed"),
        "{error}"
    );
    let plan = conn
        .prepare(
            "EXPLAIN QUERY PLAN SELECT coverage.coverage, coverage.open_reason
             FROM resolution_member_scope_properties AS scope
             LEFT JOIN resolution_member_type_coverage AS coverage
               ON coverage.blob_id = scope.blob_id AND coverage.definition_semantic_key = scope.definition_semantic_key
             WHERE scope.scope_kind='type_body' AND scope.blob_id = ?1 AND scope.definition_semantic_key = ?2",
        )
        .unwrap()
        .query_map(rusqlite::params![java, 1], |row| row.get::<_, String>(3))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert!(
        plan.iter()
            .any(|detail| detail.contains("coverage USING PRIMARY KEY")),
        "{plan:?}"
    );
    // Deleting the scope row deletes its claim.
    conn.execute(
        "DELETE FROM resolution_member_scope_properties WHERE blob_id=?1 AND definition_semantic_key=1",
        [java],
    )
    .unwrap();
    let remaining: Vec<i64> = conn
        .prepare("SELECT definition_semantic_key FROM resolution_member_type_coverage WHERE blob_id=?1 ORDER BY 1")
        .unwrap()
        .query_map([java], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(remaining, vec![2]);
}

#[test]
fn reference_package_context_count_and_site_fk_survive_migration() {
    let mut conn = Connection::open_in_memory().unwrap();
    configure_connection(&mut conn).unwrap();
    migrate(&mut conn).unwrap();
    let rust = insert_reference_enumeration_impact_interior(
        &conn,
        "reference-context-rust",
        "rust",
        "rust",
        0,
    );
    assert_eq!(
        conn.query_row(
            "SELECT expected_reference_package_context_count FROM resolution_fragment_interiors WHERE blob_id=?1",
            [rust], |row| row.get::<_, i64>(0),
        ).unwrap(),
        0,
    );
    assert!(conn.execute(
        "UPDATE resolution_fragment_interiors SET expected_reference_package_context_count=1 WHERE blob_id=?1",
        [rust],
    ).is_err());

    let scala = insert_reference_enumeration_impact_interior(
        &conn,
        "reference-context-scala",
        "scala",
        "scala",
        0,
    );
    conn.execute(
        "INSERT INTO resolution_sites(blob_id,site,role,namespace,site_kind,start_byte,end_byte,unqualified)
         VALUES(?1,7,0,0,0,10,15,1)",
        [scala],
    ).unwrap();
    conn.execute(
        "INSERT INTO resolution_reference_package_contexts(blob_id,reference_site,prefixes)
         VALUES(?1,7,jsonb('[\"a.b\",\"a\"]'))",
        [scala],
    )
    .unwrap();
    conn.execute(
        "UPDATE resolution_fragment_interiors SET expected_reference_package_context_count=1 WHERE blob_id=?1",
        [scala],
    ).unwrap();
    let stored: String = conn.query_row(
        "SELECT json(prefixes) FROM resolution_reference_package_contexts WHERE blob_id=?1 AND reference_site=7",
        [scala], |row| row.get(0),
    ).unwrap();
    assert_eq!(stored, "[\"a.b\",\"a\"]");
    let plan = conn
        .prepare(
            "EXPLAIN QUERY PLAN SELECT json(context.prefixes)
         FROM resolution_reference_package_contexts AS context
         JOIN resolution_sites AS site
           ON site.blob_id=context.blob_id AND site.site=context.reference_site
         WHERE context.blob_id=?1 AND context.reference_site=?2 AND site.role=0",
        )
        .unwrap()
        .query_map(rusqlite::params![scala, 7], |row| row.get::<_, String>(3))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert!(
        plan.iter()
            .any(|detail| detail.contains("context USING PRIMARY KEY")),
        "{plan:?}"
    );
    let foreign_keys: i64 = conn
        .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(foreign_keys, 0);
    conn.execute(
        "DELETE FROM resolution_sites WHERE blob_id=?1 AND site=7",
        [scala],
    )
    .unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT COUNT(*) FROM resolution_reference_package_contexts WHERE blob_id=?1",
            [scala],
            |row| row.get::<_, i64>(0),
        )
        .unwrap(),
        0
    );
}

const MUTABLE_RESOLUTION_INTERIOR_TABLES: [&str; 10] = [
    "resolution_semantic_sites",
    "resolution_additional_definition_namespaces",
    "resolution_definition_unit_crosswalks",
    "resolution_declaration_visibility_properties",
    "resolution_member_scope_properties",
    "resolution_member_owner_properties",
    "resolution_reference_lookup_identities",
    "resolution_root_route_segments",
    "resolution_trait_implementations",
    "resolution_typed_fact_lookups",
];

fn seal_resolution_interior(conn: &Connection, blob_id: i64) -> rusqlite::Result<usize> {
    conn.execute(
        "UPDATE resolution_fragment_interiors
             SET publication_state = 'complete' WHERE blob_id = ?1",
        [blob_id],
    )
}

fn insert_json_evidence_interior(conn: &Connection, label: &str, count: i64) -> i64 {
    let blob_id = insert_resolution_test_blob(conn, label, "rust");
    conn.execute(
        "INSERT INTO resolution_fragment_interiors(
           blob_id, lang, semantic_language, producer_epoch, interior_digest,
           expected_reference_lookup_identity_count, expected_root_route_segment_count,
           expected_semantic_site_count, logical_rows, payload_bytes, publication_state
         ) VALUES(?1, 'rust', 'rust', 'resolution-v1', zeroblob(32),
                  ?2, ?2, ?2, 1 + 3 * ?2, 0, 'building')",
        params![blob_id, count],
    )
    .unwrap();
    for index in 0..count {
        // The lookup rows name the workspace-wide intern table, so the digest
        // has to be interned before the row that points at it exists. Several
        // fixture blobs share the same identity ids, as real blobs do.
        let mut digest = [0u8; 32];
        digest[..8].copy_from_slice(&(index as u64).to_le_bytes());
        conn.execute(
            "INSERT OR IGNORE INTO resolution_identities(id, identity_digest) VALUES(?1, ?2)",
            params![index + 1, digest],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_reference_lookup_identities
               (blob_id, semantic_key, identity_id)
             VALUES(?1, ?2, ?2 + 1)",
            params![blob_id, index],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_semantic_sites
               (blob_id, source_site, namespace, semantic_role, semantic_key)
             VALUES(?1, ?2, 'value', 'reference', ?2)",
            params![blob_id, index],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_root_route_segments(
               blob_id, path_key, position, segment, terminal_spelling,
               reference_source_site, reference_start_byte, reference_end_byte
             ) VALUES(?1, ?2, 0, NULL, ?3, ?2, 0, 1)",
            params![blob_id, index, format!("target_{index}")],
        )
        .unwrap();
    }
    blob_id
}

fn query_plan(conn: &Connection, sql: &str) -> Vec<String> {
    conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
        .unwrap()
        .query_map([], |row| row.get::<_, String>(3))
        .unwrap()
        .collect::<std::result::Result<Vec<_>, _>>()
        .unwrap()
}

fn assert_same_version_resolution_schema_drift_rebuilds(
    conn: &mut Connection,
    stale_rows_message: &str,
) {
    migrate(conn).unwrap();

    assert!(current_schema_is_valid(conn).unwrap());
    assert_eq!(
        conn.query_row(
            "SELECT COUNT(*) FROM resolution_producer_epochs",
            [],
            |row| { row.get::<_, i64>(0) }
        )
        .unwrap(),
        0,
        "{stale_rows_message}"
    );
    assert_resolution_canonical_schema_names(conn);
}

#[test]
fn current_resolution_schema_ddl_drift_rebuilds_at_the_same_user_version() {
    let mut conn = open_in_memory_cache();
    conn.execute(
        "INSERT INTO resolution_producer_epochs(lang, producer_epoch)
             VALUES('rust', 'must-be-rebuilt')",
        [],
    )
    .unwrap();
    conn.execute_batch(
        "DROP INDEX resolution_reference_lookup_identities_identity;
             DROP TRIGGER resolution_fragment_interiors_validate_source_native_declaration_bridges;
             CREATE TRIGGER resolution_fragment_interiors_validate_source_native_declaration_bridges
             BEFORE UPDATE ON resolution_fragment_interiors
             BEGIN
               SELECT RAISE(ABORT, 'drifted resolution manifest guard');
             END;",
    )
    .unwrap();
    assert_eq!(
        cache_migration_version(&conn).unwrap(),
        CURRENT_MIGRATION_VERSION
    );
    assert!(!current_schema_is_valid(&conn).unwrap());

    assert_same_version_resolution_schema_drift_rebuilds(
        &mut conn,
        "same-version DDL drift must rebuild rather than retain stale resolution rows",
    );
}

#[test]
fn current_resolution_schema_missing_root_index_rebuilds_at_the_same_version() {
    let mut conn = open_in_memory_cache();
    conn.execute(
        "INSERT INTO resolution_producer_epochs(lang, producer_epoch)
             VALUES('rust', 'missing-root-index-must-rebuild')",
        [],
    )
    .unwrap();
    conn.execute_batch("DROP INDEX resolution_reference_lookup_identities_identity;")
        .unwrap();
    assert_eq!(
        cache_migration_version(&conn).unwrap(),
        CURRENT_MIGRATION_VERSION
    );
    assert!(!current_schema_is_valid(&conn).unwrap());

    assert_same_version_resolution_schema_drift_rebuilds(
        &mut conn,
        "index-only same-version drift must rebuild rather than retain stale resolution rows",
    );
}

#[test]
fn resolution_interior_manifest_accepts_writer_asserted_parent_state() {
    let mut conn = Connection::open_in_memory().unwrap();
    configure_connection(&mut conn).unwrap();
    migrate(&mut conn).unwrap();
    let first_oid = seeded_oid("empty-resolution-interior");
    conn.execute(
        "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'java', 0)",
        [&first_oid],
    )
    .unwrap();
    let first_blob = conn.last_insert_rowid();
    seed_complete_blob_meta(&conn, first_blob, "java");
    let insert_empty = "INSERT INTO resolution_fragment_interiors(
               blob_id, lang, semantic_language, producer_epoch, interior_digest, expected_semantic_site_count, logical_rows, payload_bytes, publication_state
             ) VALUES(?1, 'java', 'java', 'resolution-v1', zeroblob(32), ?2, ?3, 0, 'building')";
    conn.execute(insert_empty, rusqlite::params![first_blob, 0, 1])
        .unwrap();
    conn.execute(
        "UPDATE resolution_fragment_interiors
             SET publication_state = 'complete' WHERE blob_id = ?1",
        [first_blob],
    )
    .unwrap();
}

#[test]
fn resolution_children_omit_seal_guards_but_parent_cascade_remains_legal() {
    let mut conn = Connection::open_in_memory().unwrap();
    configure_connection(&mut conn).unwrap();
    migrate(&mut conn).unwrap();
    let oid = seeded_oid("immutable-resolution-interior");
    conn.execute(
        "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'java', 0)",
        [&oid],
    )
    .unwrap();
    let blob_id = conn.last_insert_rowid();
    seed_complete_blob_meta(&conn, blob_id, "java");
    conn.execute(
        "INSERT INTO resolution_fragment_interiors(
               blob_id, lang, semantic_language, producer_epoch, interior_digest, expected_semantic_site_count, logical_rows, payload_bytes, publication_state
             ) VALUES(?1, 'java', 'java', 'resolution-v1', zeroblob(32), 0, 2, 32, 'building')",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "UPDATE resolution_fragment_interiors
             SET publication_state = 'complete' WHERE blob_id = ?1",
        [blob_id],
    )
    .unwrap();

    for table in MUTABLE_RESOLUTION_INTERIOR_TABLES {
        for event in ["insert", "update", "delete"] {
            let trigger = format!("{table}_no_{event}_after_seal");
            assert_eq!(
                conn.query_row(
                    "SELECT COUNT(*) FROM sqlite_schema
                         WHERE type = 'trigger' AND name = ?1",
                    [trigger],
                    |row| row.get::<_, usize>(0),
                )
                .unwrap(),
                0,
                "obsolete durable guard remains for {table} {event}"
            );
        }
    }

    conn.execute("DELETE FROM blobs WHERE id = ?1", [blob_id])
        .unwrap();
    for table in [
        "resolution_fragment_interiors",
        "resolution_reference_lookup_identities",
    ] {
        assert_eq!(
            conn.query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE blob_id = ?1"),
                [blob_id],
                |row| row.get::<_, usize>(0),
            )
            .unwrap(),
            0,
            "blob deletion must cascade through {table}"
        );
    }
    validate_foreign_keys(&conn).unwrap();
}

#[test]
fn semantic_language_is_stored_in_the_writer_owned_header() {
    let mut conn = Connection::open_in_memory().unwrap();
    configure_connection(&mut conn).unwrap();
    migrate(&mut conn).unwrap();

    let mut sealed = Vec::new();
    for (label, storage_language, semantic_language) in [
        ("semantic-tsx", "typescript:tsx", "typescript"),
        ("semantic-c", "cpp:c", "cpp"),
    ] {
        let blob_id = insert_reference_enumeration_impact_interior(
            &conn,
            label,
            storage_language,
            semantic_language,
            0,
        );
        seal_resolution_interior(&conn, blob_id).unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT lang, semantic_language
                     FROM resolution_fragment_interiors WHERE blob_id = ?1",
                [blob_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .unwrap(),
            (storage_language.to_string(), semantic_language.to_string())
        );
        sealed.push(blob_id);
    }

    assert_eq!(
        conn.query_row(
            "SELECT COUNT(*) FROM sqlite_schema
             WHERE type = 'trigger'
               AND name IN (
                 'resolution_fragment_interiors_declared_manifest_is_immutable',
                 'resolution_fragment_interiors_must_start_building',
                 'resolution_fragment_interiors_no_reopen',
                 'resolution_fragment_interiors_require_complete_parent'
               )",
            [],
            |row| row.get::<_, usize>(0),
        )
        .unwrap(),
        0
    );
    conn.execute(
        "DELETE FROM resolution_fragment_interiors WHERE blob_id = ?1",
        [sealed[1]],
    )
    .unwrap();
}

#[test]
fn member_definitions_cannot_publish_two_structural_owners() {
    let mut conn = Connection::open_in_memory().unwrap();
    configure_connection(&mut conn).unwrap();
    migrate(&mut conn).unwrap();
    let oid = seeded_oid("duplicate-member-owner");
    conn.execute(
        "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'rust', 0)",
        [&oid],
    )
    .unwrap();
    let blob_id = conn.last_insert_rowid();
    seed_complete_blob_meta(&conn, blob_id, "rust");
    conn.execute(
        "INSERT INTO resolution_fragment_interiors(
               blob_id, lang, semantic_language, producer_epoch, interior_digest, expected_semantic_site_count, logical_rows, payload_bytes, publication_state
             ) VALUES(?1, 'rust', 'rust', 'resolution-v1', zeroblob(32), 0, 1, 0, 'building')",
        [blob_id],
    )
    .unwrap();
    conn.execute_batch(&format!(
        "INSERT INTO resolution_member_scope_properties(
               blob_id, definition_semantic_key, scope_head_node_key, scope_kind
             ) VALUES
               ({blob_id}, 1, 0, 'type_body'),
               ({blob_id}, 2, 1, 'type_body');
             INSERT INTO resolution_member_owner_properties(
               blob_id, definition_semantic_key, owner_definition_semantic_key,
               owner_scope_head_node_key, member_kind, member_access,
               qualifier_compatibility
             ) VALUES(
               {blob_id}, 0, 1, 0, 'field', 'instance', 'runtime_only'
             );"
    ))
    .unwrap();

    let error = conn
        .execute(
            "INSERT INTO resolution_member_owner_properties(
                   blob_id, definition_semantic_key, owner_definition_semantic_key,
                   owner_scope_head_node_key, member_kind, member_access,
                   qualifier_compatibility
                 ) VALUES(?1, 0, 2, 1, 'field', 'instance', 'runtime_only')",
            [blob_id],
        )
        .unwrap_err();
    assert!(
        error.to_string().contains("UNIQUE constraint failed"),
        "unexpected duplicate member-owner result: {error}"
    );
}

#[test]
fn canonical_source_facts_seal_counts_bounds_and_cascade() {
    let mut conn = Connection::open_in_memory().unwrap();
    configure_connection(&mut conn).unwrap();
    migrate(&mut conn).unwrap();

    let blob_id = insert_resolution_test_blob(&conn, "canonical-source-valid", "rust");
    conn.execute(
        "INSERT INTO code_units(
               blob_id, lang, unit_key, kind, short_name, identifier,
               content_qualifier, synthetic, is_type_alias,
               in_declarations, in_definition_lookup
             ) VALUES(?1, 'rust', 0, 0, 'function', 'function',
                      'base', 0, 0, 1, 1)",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_fact_manifests(
               blob_id, facts_version, source_bytes,
               occurrence_count, declaration_count, declaration_unit_count,
               node_count, role_count, occurrence_role_count,
               rust_declaration_property_count,
               logical_rows, payload_bytes, publication_state
             ) VALUES(?1, 12, 20, 4, 1, 1, 2, 1, 1, 1, 9, 13, 'building')",
        [blob_id],
    )
    .unwrap();
    // The arena, in occurrence-id order: [start, end, start_line, end_line,
    // provenance code] with 0 primary_node, 1 explicit_subspan, 2 embedded.
    conn.execute(
        "INSERT INTO source_occurrence_arenas(blob_id, spans)
             VALUES(?1, jsonb('[[0,10,1,1,0],[1,2,1,1,1],[4,8,1,1,2],[5,6,1,1,0]]'))",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_declarations(
               blob_id, declaration_id, occurrence_id, name_occurrence_id,
               start_byte, end_byte, start_line, end_line,
               name_start_byte, name_end_byte, name_start_line, name_end_line,
               provenance)
             SELECT ?1, 0, 0, 1, json_extract(arena.spans, '$[0][0]'), json_extract(arena.spans, '$[0][1]'), json_extract(arena.spans, '$[0][2]'), json_extract(arena.spans, '$[0][3]'), json_extract(arena.spans, '$[1][0]'), json_extract(arena.spans, '$[1][1]'), json_extract(arena.spans, '$[1][2]'), json_extract(arena.spans, '$[1][3]'), json_extract(arena.spans, '$[0][4]') FROM source_occurrence_arenas AS arena WHERE arena.blob_id = ?1",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_declaration_units(blob_id, declaration_id, unit_key)
             VALUES(?1, 0, 0)",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_rust_declaration_properties(
               blob_id, declaration_id, visibility, cfg_condition,
               constructor_non_exhaustive, declaration_kind, macro_exported, trait_impl_member,
               has_impl_or_trait_ancestor, nearest_declaration_boundary
         ) VALUES(?1, 0, 'private', 'always', NULL, 6, 0, 0, 0, 0)",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        // Codes are NormalizedKind declaration ordinals: 0 declaration,
        // 10 call. Spans are inline: the old occurrence 0 is [0,10), 1 is
        // [1,2) and 2 is [4,8). Role code 0 is Role::Callee (the span is the
        // target node's own) and occurrence role code 0 is
        // OccurrenceRole::DeclarationName.
        "INSERT INTO source_structural_facts(blob_id, nodes, roles, occurrence_roles)
         VALUES(?1,
                jsonb('[[0,null,null,0,10,1,2,null,2,null,null,null],
                        [10,null,null,4,8,null,null,0,2,null,null,null]]'),
                jsonb('[[0,0,0,1,4,8,null,null,null,null]]'),
                jsonb('[[0,0]]'))",
        [blob_id],
    )
    .unwrap();

    conn.execute(
        "UPDATE source_fact_manifests
             SET publication_state = 'complete' WHERE blob_id = ?1",
        [blob_id],
    )
    .unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT facts_version, source_bytes, logical_rows, payload_bytes,
                    publication_state
             FROM source_fact_manifests WHERE blob_id = ?1",
            [blob_id],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                ))
            },
        )
        .unwrap(),
        (12, 20, 9, 13, "complete".to_owned())
    );
    assert_eq!(
        conn.query_row(
            "SELECT facts_version, source_bytes, node_count,
                    role_count, occurrence_role_count
             FROM structural_source_manifests WHERE blob_id = ?1",
            [blob_id],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            },
        )
        .unwrap(),
        (12, 20, 2, 1, 1)
    );
    assert_eq!(
        conn.query_row(
            "SELECT nodes, roles, occurrence_roles
             FROM structural_source_facts WHERE blob_id = ?1",
            [blob_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .unwrap(),
        (
            "[[0,null,null,0,10,1,2,null,2,null,null,null],\
             [10,null,null,4,8,null,null,0,2,null,null,null]]"
                .to_owned(),
            "[[0,0,0,1,4,8,null,null,null,null]]".to_owned(),
            "[[0,0]]".to_owned(),
        )
    );

    for sql in [
        "INSERT INTO source_occurrence_arenas(blob_id, spans)
             VALUES(?1, jsonb('[[0,1,1,1,0]]'))",
        "UPDATE source_occurrence_arenas SET spans = jsonb('[[0,9,1,1,0]]') WHERE blob_id = ?1",
        "DELETE FROM source_occurrence_arenas WHERE blob_id = ?1",
        "UPDATE source_fact_manifests SET source_bytes = 21 WHERE blob_id = ?1",
        "UPDATE source_fact_manifests SET publication_state = 'building' WHERE blob_id = ?1",
        "DELETE FROM source_fact_manifests WHERE blob_id = ?1",
    ] {
        let error = conn.execute(sql, [blob_id]).unwrap_err();
        assert!(
            error.to_string().contains("sealed source facts")
                || error
                    .to_string()
                    .contains("source fact manifest is immutable")
                || error
                    .to_string()
                    .contains("source facts can only seal once")
                || error
                    .to_string()
                    .contains("source facts are deleted through"),
            "unexpected sealed source-facts mutation result: {error}"
        );
    }

    conn.execute("DELETE FROM blobs WHERE id = ?1", [blob_id])
        .unwrap();
    for table in [
        "source_fact_manifests",
        "source_occurrences",
        "source_declarations",
        "source_declaration_units",
        "source_structural_facts",
    ] {
        assert_eq!(
            conn.query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE blob_id = ?1"),
                [blob_id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            0,
            "blob cascade must remove {table}"
        );
    }
}

fn insert_shared_import_fixture(
    conn: &Connection,
    label: &str,
    module_path: &str,
    exported_name: &str,
) -> i64 {
    let blob_id = insert_resolution_test_blob(conn, label, "rust");
    conn.execute(
        "INSERT INTO source_fact_manifests(
               blob_id, facts_version, source_bytes,
               occurrence_count, declaration_count, declaration_unit_count,
               node_count, role_count, occurrence_role_count,
               import_count, import_segment_count, import_scope_count,
               import_prefix_count, logical_rows, payload_bytes, publication_state
         ) VALUES(?1, 12, 20, 2, 0, 0, 0, 0, 0, 1, 2, 0, 0, 6, 41, 'building')",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_occurrence_arenas(blob_id, spans)
             VALUES(?1, jsonb('[[0,17,1,1,0],[11,16,1,1,1]]'))",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_imports(
               blob_id, import_id, statement, is_wildcard, is_global,
               identifier, alias, path_kind, declaration_occurrence_id,
               target_occurrence_id, alias_occurrence_id,
               declaration_start_byte, declaration_end_byte,
               target_start_byte, target_end_byte,
               alias_start_byte, alias_end_byte)
             SELECT ?1, 0, 'use crate::Thing;', 0, 0, 'Thing', NULL, 'namespace', 0, 1, NULL, json_extract(arena.spans, '$[0][0]'), json_extract(arena.spans, '$[0][1]'), json_extract(arena.spans, '$[1][0]'), json_extract(arena.spans, '$[1][1]'), NULL, NULL FROM source_occurrence_arenas AS arena WHERE arena.blob_id = ?1",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_import_segments(
               blob_id, import_id, ordinal, segment
         ) VALUES(?1, 0, 0, 'crate'), (?1, 0, 1, 'Thing')",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO import_statements(blob_id, lang, ordinal, source_import_id, statement, is_wildcard, is_global, identifier, alias, path_kind, declaration_start_byte, binder_start, binder_end, declaration_occurrence_id, binder_occurrence_id, occurrence_declaration_start_byte, occurrence_declaration_end_byte, occurrence_binder_start_byte, occurrence_binder_end_byte)  VALUES(?1, 'rust', 0, 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL)",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO rust_import_targets(blob_id, lang, ordinal, source_import_id, module_path, bound_name, imported_name, is_glob, visibility, owner_module, owner_start, owner_end, local_start, local_end, cfg_condition, is_extern_crate, leading_absolute, declaration_occurrence_id, target_occurrence_id, alias_occurrence_id, is_macro_use, declaration_start_byte, declaration_end_byte, target_start_byte, target_end_byte, alias_start_byte, alias_end_byte)  VALUES(?1, 'rust', 0, 0, ?2, 'Thing', NULL, NULL, 'private', 'crate', 0, 17, NULL, NULL, 'always', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL)",
        params![blob_id, module_path],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO rust_exports(
               blob_id, lang, ordinal, source_import_id,
               exported_name, source_path, imported_name, is_glob
         ) VALUES(?1, 'rust', 0, 0, ?2, NULL, NULL, NULL)",
        params![blob_id, exported_name],
    )
    .unwrap();
    blob_id
}

#[test]
#[hardwon("#3737: canonical shared import headers must reject inconsistent projections")]
fn canonical_shared_import_properties_reject_bad_headers() {
    let conn = open_in_memory_cache();
    for (label, module_path, exported_name, expected) in [
        (
            "shared-import-bad-module",
            "wrong",
            "Thing",
            "shared canonical import projections are inconsistent",
        ),
        (
            "shared-import-bad-export",
            "crate",
            "Wrong",
            "shared canonical import projections are inconsistent",
        ),
    ] {
        let blob_id = insert_shared_import_fixture(&conn, label, module_path, exported_name);
        let error = conn
            .execute(
                "UPDATE source_fact_manifests SET publication_state = 'complete'
                 WHERE blob_id = ?1",
                [blob_id],
            )
            .unwrap_err();
        assert!(
            error.to_string().contains(expected),
            "unexpected error: {error}"
        );
    }
}

#[test]
fn canonical_shared_import_properties_reject_invalid_source_shapes() {
    let conn = open_in_memory_cache();
    let blob_id = insert_shared_import_fixture(&conn, "import-shape-law", "crate", "Thing");
    for mutation in [
        "UPDATE source_imports SET target_occurrence_id = NULL,
                target_start_byte = NULL, target_end_byte = NULL WHERE blob_id = ?1",
        "UPDATE source_imports SET is_wildcard = 1 WHERE blob_id = ?1",
        "UPDATE source_imports SET alias_occurrence_id = 1,
                alias_start_byte = 1, alias_end_byte = 2 WHERE blob_id = ?1",
        "UPDATE import_statements SET ordinal = 2 WHERE blob_id = ?1",
    ] {
        conn.execute_batch("SAVEPOINT malformed_import").unwrap();
        conn.execute(mutation, [blob_id]).unwrap();
        let error = conn.execute(
            "UPDATE source_fact_manifests SET publication_state = 'complete' WHERE blob_id = ?1",
            [blob_id],
        ).unwrap_err();
        assert!(
            error.to_string().contains("inconsistent"),
            "{mutation}: {error}"
        );
        conn.execute_batch("ROLLBACK TO malformed_import; RELEASE malformed_import")
            .unwrap();
    }
    conn.execute(
        "UPDATE source_fact_manifests SET publication_state = 'complete' WHERE blob_id = ?1",
        [blob_id],
    )
    .unwrap();
}

#[test]
fn canonical_shared_import_properties_publish_through_all_projection_views() {
    let conn = open_in_memory_cache();
    let blob_id = insert_resolution_test_blob(&conn, "shared-import-properties", "rust");
    conn.execute(
        "INSERT INTO source_fact_manifests(
               blob_id, facts_version, source_bytes,
               occurrence_count, declaration_count, declaration_unit_count,
               node_count, role_count, occurrence_role_count,
               import_count, import_segment_count, import_scope_count,
               import_prefix_count, logical_rows, payload_bytes, publication_state
         ) VALUES(?1, 12, 20, 2, 0, 0, 0, 0, 0, 1, 2, 0, 0, 6, 41, 'building')",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_occurrence_arenas(blob_id, spans)\n             VALUES(?1, jsonb('[[0,17,1,1,0],[11,16,1,1,1]]'))",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_imports(
               blob_id, import_id, statement, is_wildcard, is_global,
               identifier, alias, path_kind, declaration_occurrence_id,
               target_occurrence_id, alias_occurrence_id,
               declaration_start_byte, declaration_end_byte,
               target_start_byte, target_end_byte,
               alias_start_byte, alias_end_byte)
             SELECT ?1, 0, 'use crate::Thing;', 0, 0, 'Thing', NULL, 'namespace', 0, 1, NULL, json_extract(arena.spans, '$[0][0]'), json_extract(arena.spans, '$[0][1]'), json_extract(arena.spans, '$[1][0]'), json_extract(arena.spans, '$[1][1]'), NULL, NULL FROM source_occurrence_arenas AS arena WHERE arena.blob_id = ?1",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_import_segments(
               blob_id, import_id, ordinal, segment
         ) VALUES(?1, 0, 0, 'crate'), (?1, 0, 1, 'Thing')",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO import_statements(blob_id, lang, ordinal, source_import_id, statement, is_wildcard, is_global, identifier, alias, path_kind, declaration_start_byte, binder_start, binder_end, declaration_occurrence_id, binder_occurrence_id, occurrence_declaration_start_byte, occurrence_declaration_end_byte, occurrence_binder_start_byte, occurrence_binder_end_byte)  VALUES(?1, 'rust', 0, 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL)",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO rust_import_targets(blob_id, lang, ordinal, source_import_id, module_path, bound_name, imported_name, is_glob, visibility, owner_module, owner_start, owner_end, local_start, local_end, cfg_condition, is_extern_crate, leading_absolute, declaration_occurrence_id, target_occurrence_id, alias_occurrence_id, is_macro_use, declaration_start_byte, declaration_end_byte, target_start_byte, target_end_byte, alias_start_byte, alias_end_byte)  VALUES(?1, 'rust', 0, 0, 'crate', 'Thing', NULL, NULL, 'private', 'crate', 0, 17, NULL, NULL, 'always', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL)",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO rust_exports(
               blob_id, lang, ordinal, source_import_id,
               exported_name, source_path, imported_name, is_glob
         ) VALUES(?1, 'rust', 0, 0, 'Thing', NULL, NULL, NULL)",
        [blob_id],
    )
    .unwrap();

    conn.execute(
        "UPDATE source_fact_manifests SET publication_state = 'complete'
         WHERE blob_id = ?1",
        [blob_id],
    )
    .unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT statement, identifier, declaration_start_byte,
                    binder_start, binder_end
             FROM source_import_statements WHERE blob_id = ?1",
            [blob_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            },
        )
        .unwrap(),
        (
            "use crate::Thing;".to_owned(),
            "Thing".to_owned(),
            0,
            11,
            16
        )
    );
    assert_eq!(
        conn.query_row(
            "SELECT module_path, bound_name, imported_name, is_glob,
                    leading_absolute, source_import_id
             FROM source_rust_import_targets WHERE blob_id = ?1",
            [blob_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            },
        )
        .unwrap(),
        (
            "crate".to_owned(),
            "Thing".to_owned(),
            "Thing".to_owned(),
            0,
            0,
            0,
        )
    );
    assert_eq!(
        conn.query_row(
            "SELECT exported_name, source_path, imported_name, is_glob,
                    source_import_id
             FROM source_rust_exports WHERE blob_id = ?1",
            [blob_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            },
        )
        .unwrap(),
        (
            "Thing".to_owned(),
            "crate".to_owned(),
            "Thing".to_owned(),
            0,
            0,
        )
    );
    assert_eq!(
        conn.query_row(
            "SELECT GROUP_CONCAT(segment, '::' ORDER BY seg_ordinal)
             FROM source_import_path_segments WHERE blob_id = ?1",
            [blob_id],
            |row| row.get::<_, String>(0),
        )
        .unwrap(),
        "crate::Thing"
    );

    let error = conn
        .execute(
            "UPDATE source_imports SET alias = 'Other'
             WHERE blob_id = ?1 AND import_id = 0",
            [blob_id],
        )
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("sealed source facts are immutable")
    );
    conn.execute("DELETE FROM blobs WHERE id = ?1", [blob_id])
        .unwrap();
    for table in [
        "source_imports",
        "source_import_segments",
        "import_statements",
        "rust_import_targets",
        "rust_exports",
    ] {
        assert_eq!(
            conn.query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE blob_id = ?1"),
                [blob_id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            0,
            "blob cascade must remove {table}"
        );
    }
}

fn insert_rust_declaration_property_fixture(
    conn: &Connection,
    label: &str,
    properties: &[(i64, &str, &str, Option<i64>)],
    fields: &[(i64, i64, &str)],
) -> i64 {
    let blob_id = insert_resolution_test_blob(conn, label, "rust");
    for unit_key in [0_i64, 1] {
        conn.execute(
            "INSERT INTO code_units(
                   blob_id, lang, unit_key, kind, short_name, identifier,
                   content_qualifier, synthetic, is_type_alias,
                   in_declarations, in_definition_lookup
             ) VALUES(?1, 'rust', ?2, 0, ?3, ?3,
                      'base', 0, 0, 1, 1)",
            params![blob_id, unit_key, format!("unit_{unit_key}")],
        )
        .unwrap();
    }

    let property_count = properties.len() as i64;
    let field_count = fields.len() as i64;
    let logical_rows = 1 + 4 + 2 + 3 + property_count + field_count;
    // The arena holds a one-byte provenance code, so no occurrence text counts.
    let payload_bytes = properties
        .iter()
        .map(|(_, visibility, cfg_condition, _)| (visibility.len() + cfg_condition.len()) as i64)
        .sum::<i64>()
        + fields
            .iter()
            .map(|(_, _, visibility)| visibility.len() as i64)
            .sum::<i64>();
    conn.execute(
        "INSERT INTO source_fact_manifests(
               blob_id, facts_version, source_bytes,
               occurrence_count, declaration_count, declaration_unit_count,
               node_count, role_count, occurrence_role_count,
               rust_declaration_property_count, rust_constructor_field_count,
               logical_rows, payload_bytes, publication_state
         ) VALUES(?1, 12, 20, 4, 2, 3, 0, 0, 0, ?2, ?3, ?4, ?5, 'building')",
        params![
            blob_id,
            property_count,
            field_count,
            logical_rows,
            payload_bytes,
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_occurrence_arenas(blob_id, spans)\n             VALUES(?1, jsonb('[[0,10,1,1,0],[1,2,1,1,0],[10,20,1,1,0],[11,13,1,1,0]]'))",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_declarations(
               blob_id, declaration_id, occurrence_id, name_occurrence_id,
               start_byte, end_byte, start_line, end_line,
               name_start_byte, name_end_byte, name_start_line, name_end_line,
               provenance)
             SELECT ?1, 0, 0, 1, json_extract(arena.spans, '$[0][0]'), json_extract(arena.spans, '$[0][1]'), json_extract(arena.spans, '$[0][2]'), json_extract(arena.spans, '$[0][3]'), json_extract(arena.spans, '$[1][0]'), json_extract(arena.spans, '$[1][1]'), json_extract(arena.spans, '$[1][2]'), json_extract(arena.spans, '$[1][3]'), json_extract(arena.spans, '$[0][4]') FROM source_occurrence_arenas AS arena WHERE arena.blob_id = ?1
             UNION ALL SELECT ?1, 1, 2, 3, json_extract(arena.spans, '$[2][0]'), json_extract(arena.spans, '$[2][1]'), json_extract(arena.spans, '$[2][2]'), json_extract(arena.spans, '$[2][3]'), json_extract(arena.spans, '$[3][0]'), json_extract(arena.spans, '$[3][1]'), json_extract(arena.spans, '$[3][2]'), json_extract(arena.spans, '$[3][3]'), json_extract(arena.spans, '$[2][4]') FROM source_occurrence_arenas AS arena WHERE arena.blob_id = ?1",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_declaration_units(blob_id, declaration_id, unit_key)
         VALUES(?1, 0, 0), (?1, 1, 0), (?1, 1, 1)",
        [blob_id],
    )
    .unwrap();
    for &(declaration_id, visibility, cfg_condition, constructor_non_exhaustive) in properties {
        conn.execute(
            "INSERT INTO source_rust_declaration_properties(
                   blob_id, declaration_id, visibility, cfg_condition,
                   constructor_non_exhaustive, declaration_kind, macro_exported, trait_impl_member,
                   has_impl_or_trait_ancestor, nearest_declaration_boundary
             ) VALUES(?1, ?2, ?3, ?4, ?5, 0, 0, 0, 0, 0)",
            params![
                blob_id,
                declaration_id,
                visibility,
                cfg_condition,
                constructor_non_exhaustive,
            ],
        )
        .unwrap();
    }
    for &(declaration_id, ordinal, visibility) in fields {
        conn.execute(
            "INSERT INTO source_rust_constructor_fields(
                   blob_id, declaration_id, ordinal, visibility
             ) VALUES(?1, ?2, ?3, ?4)",
            params![blob_id, declaration_id, ordinal, visibility],
        )
        .unwrap();
    }
    blob_id
}

fn valid_rust_declaration_properties() -> [(i64, &'static str, &'static str, Option<i64>); 2] {
    [
        (0, "private", "always", None),
        (1, "pub", "cfg(test)", Some(1)),
    ]
}

fn valid_rust_constructor_fields() -> [(i64, i64, &'static str); 2] {
    [(1, 0, "pub"), (1, 1, "private")]
}

#[test]
fn rust_declaration_boundaries_require_complete_consistent_ancestry() {
    let conn = open_in_memory_cache();
    for (index, corruption) in [
        "has_impl_or_trait_ancestor = NULL",
        "nearest_declaration_boundary = NULL",
        "nearest_declaration_boundary = 2",
        "nearest_declaration_boundary = 3",
        "trait_impl_member = 1",
    ]
    .into_iter()
    .enumerate()
    {
        let blob_id = insert_rust_declaration_property_fixture(
            &conn,
            &format!("boundary-invalid-{index}"),
            &valid_rust_declaration_properties(),
            &valid_rust_constructor_fields(),
        );
        conn.execute(
            &format!("UPDATE source_rust_declaration_properties SET {corruption} WHERE blob_id = ?1 AND declaration_id = 0"),
            [blob_id],
        ).unwrap();
        let error = conn.execute(
            "UPDATE source_fact_manifests SET publication_state = 'complete' WHERE blob_id = ?1",
            [blob_id],
        ).unwrap_err();
        assert!(
            error.to_string().contains("Rust declaration boundaries"),
            "{corruption}: {error}"
        );
    }
    for boundary in 0..=3 {
        let blob_id = insert_rust_declaration_property_fixture(
            &conn,
            &format!("boundary-valid-{boundary}"),
            &valid_rust_declaration_properties(),
            &valid_rust_constructor_fields(),
        );
        // A trait impl can remain an ancestor beyond a nearer block or module.
        conn.execute(
            "UPDATE source_rust_declaration_properties
             SET has_impl_or_trait_ancestor = 1, nearest_declaration_boundary = ?2,
                 trait_impl_member = 1 WHERE blob_id = ?1",
            params![blob_id, boundary],
        )
        .unwrap();
        conn.execute(
            "UPDATE source_fact_manifests SET publication_state = 'complete' WHERE blob_id = ?1",
            [blob_id],
        )
        .unwrap();
        let error = conn.execute(
            "UPDATE source_rust_declaration_properties SET nearest_declaration_boundary = 0 WHERE blob_id = ?1",
            [blob_id],
        ).unwrap_err();
        assert!(error.to_string().contains("immutable"), "{error}");
    }
}

#[test]
fn rust_classification_and_macro_links_are_validated_at_sealing() {
    for mutation in [
        "UPDATE source_rust_declaration_properties SET declaration_kind = NULL WHERE declaration_id = 0",
        "UPDATE source_rust_declaration_properties SET macro_exported = NULL WHERE declaration_id = 0",
        "UPDATE source_rust_declaration_properties SET trait_impl_member = NULL WHERE declaration_id = 0",
        "UPDATE source_rust_declaration_properties SET macro_exported = 1 WHERE declaration_id = 0",
        "UPDATE source_rust_declaration_properties SET declaration_kind = 6 WHERE declaration_id = 1",
        "INSERT INTO source_rust_item_macros(
            blob_id, lang, ordinal, macro_name, passthrough, arguments_only, decoration_cfg, declaration_id
         ) VALUES(1, 'rust', 0, 'm', 0, 0, NULL, NULL)",
        "INSERT INTO source_rust_item_macros(
            blob_id, lang, ordinal, macro_name, passthrough, arguments_only, decoration_cfg, declaration_id
         ) VALUES(1, 'rust', 0, 'm', 0, 0, NULL, 0)",
    ] {
        let mut conn = Connection::open_in_memory().unwrap();
        configure_connection(&mut conn).unwrap();
        migrate(&mut conn).unwrap();
        let blob_id = insert_rust_declaration_property_fixture(
            &conn,
            "classification-invalid",
            &valid_rust_declaration_properties(),
            &valid_rust_constructor_fields(),
        );
        assert_eq!(blob_id, 1);
        conn.execute(mutation, []).unwrap();
        let error = conn.execute(
            "UPDATE source_fact_manifests SET publication_state = 'complete' WHERE blob_id = ?1",
            [blob_id],
        ).unwrap_err();
        assert!(
            error.to_string().contains("classification is inconsistent"),
            "{mutation}: {error}"
        );
    }
}

#[test]
fn rust_macro_projection_uses_sealed_same_blob_declaration_authority() {
    let mut conn = Connection::open_in_memory().unwrap();
    configure_connection(&mut conn).unwrap();
    migrate(&mut conn).unwrap();
    let blob_id = insert_rust_declaration_property_fixture(
        &conn,
        "classification-valid",
        &valid_rust_declaration_properties(),
        &valid_rust_constructor_fields(),
    );
    conn.execute(
        "UPDATE source_rust_declaration_properties SET declaration_kind = 12, macro_exported = 1
         WHERE blob_id = ?1 AND declaration_id = 0",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_rust_item_macros(
            blob_id, lang, ordinal, macro_name, passthrough, arguments_only, decoration_cfg, declaration_id
         ) VALUES(?1, 'rust', 0, 'm', 0, 0, NULL, 0)",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "UPDATE source_fact_manifests SET publication_state = 'complete' WHERE blob_id = ?1",
        [blob_id],
    )
    .unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT declaration_id, exported FROM rust_item_macros WHERE blob_id = ?1",
            [blob_id],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?)),
        )
        .unwrap(),
        (0, true)
    );
    for mutation in [
        "UPDATE source_rust_item_macros SET declaration_id = 1 WHERE blob_id = ?1",
        "DELETE FROM source_rust_item_macros WHERE blob_id = ?1",
        "INSERT INTO source_rust_item_macros(
            blob_id, lang, ordinal, macro_name, passthrough, arguments_only, decoration_cfg, declaration_id
         ) VALUES(?1, 'rust', 1, 'm', 0, 0, NULL, 0)",
        "UPDATE source_rust_declaration_properties SET macro_exported = 0 WHERE blob_id = ?1",
    ] {
        let error = conn.execute(mutation, [blob_id]).unwrap_err();
        assert!(
            error.to_string().contains("sealed source facts"),
            "{mutation}: {error}"
        );
    }
    let other = insert_resolution_test_blob(&conn, "classification-other", "rust");
    assert!(
        conn.execute(
            "INSERT INTO source_rust_item_macros(
                blob_id, lang, ordinal, macro_name, passthrough, arguments_only, decoration_cfg, declaration_id
             ) VALUES(?1, 'rust', 0, 'm', 0, 0, NULL, 0)",
            [other],
        )
        .unwrap_err()
        .to_string()
        .contains("FOREIGN KEY")
    );
    conn.execute("DELETE FROM blobs WHERE id = ?1", [blob_id])
        .unwrap();
    assert_eq!(
        conn.query_row("SELECT COUNT(*) FROM source_rust_item_macros", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap(),
        0
    );
}

#[test]
fn rust_declaration_properties_require_same_blob_named_declarations() {
    let conn = open_in_memory_cache();
    let foreign = insert_rust_declaration_property_fixture(
        &conn,
        "prop-foreign",
        &valid_rust_declaration_properties(),
        &valid_rust_constructor_fields(),
    );
    let target = insert_resolution_test_blob(&conn, "prop-target", "rust");
    conn.execute(
        "INSERT INTO source_fact_manifests(
               blob_id, facts_version, source_bytes,
               occurrence_count, declaration_count, declaration_unit_count,
               node_count, role_count, occurrence_role_count,
               logical_rows, payload_bytes, publication_state
         ) VALUES(?1, 12, 0, 0, 0, 0, 0, 0, 0, 1, 0, 'building')",
        [target],
    )
    .unwrap();
    let error = conn
        .execute(
            "INSERT INTO source_rust_declaration_properties(
                   blob_id, declaration_id, visibility, cfg_condition,
                   constructor_non_exhaustive
             ) VALUES(?1, 0, 'private', 'always', NULL)",
            [target],
        )
        .unwrap_err();
    assert!(
        error.to_string().contains("FOREIGN KEY constraint failed"),
        "property row borrowed a declaration from another blob ({foreign}): {error}"
    );

    let unnamed = insert_rust_declaration_property_fixture(
        &conn,
        "prop-unnamed",
        &valid_rust_declaration_properties(),
        &valid_rust_constructor_fields(),
    );
    conn.execute(
        "UPDATE source_declarations SET name_occurrence_id = NULL,
                name_start_byte = NULL, name_end_byte = NULL,
                name_start_line = NULL, name_end_line = NULL
         WHERE blob_id = ?1 AND declaration_id = 0",
        [unnamed],
    )
    .unwrap();
    let error = conn
        .execute(
            "UPDATE source_fact_manifests SET publication_state = 'complete'
             WHERE blob_id = ?1",
            [unnamed],
        )
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("canonical Rust declaration properties are inconsistent"),
        "unnamed declaration reached canonical property publication: {error}"
    );
}

#[test]
fn rust_declaration_properties_cover_units_and_require_dense_constructor_fields() {
    let conn = open_in_memory_cache();
    let missing = insert_rust_declaration_property_fixture(
        &conn,
        "prop-missing-unit",
        &[(0, "private", "always", None)],
        &[],
    );
    let error = conn
        .execute(
            "UPDATE source_fact_manifests SET publication_state = 'complete'
             WHERE blob_id = ?1",
            [missing],
        )
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("canonical Rust declaration properties are inconsistent"),
        "a Rust declaration unit without a property reached publication: {error}"
    );

    let no_constructor = insert_rust_declaration_property_fixture(
        &conn,
        "prop-no-constructor",
        &[
            (0, "private", "always", None),
            (1, "pub", "cfg(test)", None),
        ],
        &valid_rust_constructor_fields(),
    );
    let error = conn
        .execute(
            "UPDATE source_fact_manifests SET publication_state = 'complete'
             WHERE blob_id = ?1",
            [no_constructor],
        )
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("canonical Rust declaration properties are inconsistent"),
        "constructor fields without a constructor reached publication: {error}"
    );

    let sparse = insert_rust_declaration_property_fixture(
        &conn,
        "prop-sparse-fields",
        &valid_rust_declaration_properties(),
        &[(1, 0, "pub"), (1, 2, "private")],
    );
    let error = conn
        .execute(
            "UPDATE source_fact_manifests SET publication_state = 'complete'
             WHERE blob_id = ?1",
            [sparse],
        )
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("canonical Rust declaration properties are inconsistent"),
        "sparse constructor field ordinals reached publication: {error}"
    );
}

#[test]
#[hardwon("#3737: sealed Rust declaration properties must remain immutable and cascade")]
fn rust_declaration_properties_are_immutable_after_seal_and_cascade() {
    let conn = open_in_memory_cache();
    let blob_id = insert_rust_declaration_property_fixture(
        &conn,
        "prop-sealed",
        &valid_rust_declaration_properties(),
        &valid_rust_constructor_fields(),
    );
    conn.execute(
        "UPDATE source_fact_manifests SET publication_state = 'complete'
         WHERE blob_id = ?1",
        [blob_id],
    )
    .unwrap();
    for sql in [
        "INSERT INTO source_rust_declaration_properties(
             blob_id, declaration_id, visibility, cfg_condition,
             constructor_non_exhaustive
           ) VALUES(?1, 0, 'private', 'always', NULL)",
        "UPDATE source_rust_declaration_properties SET visibility = 'pub'
         WHERE blob_id = ?1 AND declaration_id = 0",
        "DELETE FROM source_rust_declaration_properties
         WHERE blob_id = ?1 AND declaration_id = 0",
        "INSERT INTO source_rust_constructor_fields(
             blob_id, declaration_id, ordinal, visibility
           ) VALUES(?1, 1, 0, 'pub')",
        "UPDATE source_rust_constructor_fields SET visibility = 'private'
         WHERE blob_id = ?1 AND declaration_id = 1 AND ordinal = 0",
        "DELETE FROM source_rust_constructor_fields
         WHERE blob_id = ?1 AND declaration_id = 1 AND ordinal = 0",
        "UPDATE source_fact_manifests
         SET rust_declaration_property_count = 1 WHERE blob_id = ?1",
        "UPDATE source_fact_manifests SET payload_bytes = 85 WHERE blob_id = ?1",
    ] {
        let error = conn.execute(sql, [blob_id]).unwrap_err();
        assert!(
            error.to_string().contains("sealed source facts")
                || error
                    .to_string()
                    .contains("source fact manifest is immutable"),
            "sealed declaration-property mutation was accepted: {sql}: {error}"
        );
    }

    conn.execute("DELETE FROM blobs WHERE id = ?1", [blob_id])
        .unwrap();
    for table in [
        "source_rust_declaration_properties",
        "source_rust_constructor_fields",
    ] {
        assert_eq!(
            conn.query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE blob_id = ?1"),
                [blob_id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            0,
            "blob deletion must cascade {table}"
        );
    }
}

fn insert_rust_import_context_fixture(
    conn: &Connection,
    label: &str,
    owner_scope: (i64, i64),
    local_scope: (i64, i64),
) -> i64 {
    let blob_id = insert_resolution_test_blob(conn, label, "rust");
    conn.execute(
        "INSERT INTO source_fact_manifests(
               blob_id, facts_version, source_bytes,
               occurrence_count, declaration_count, declaration_unit_count,
               node_count, role_count, occurrence_role_count,
               import_count, import_segment_count, import_scope_count,
               import_prefix_count, rust_import_context_count,
               logical_rows, payload_bytes, publication_state
         ) VALUES(?1, 12, 40, 4, 0, 0, 0, 0, 0, 1, 2, 0, 0, 1, 9, 58, 'building')",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_occurrence_arenas(blob_id, spans)\n             VALUES(?1, jsonb('[' || '[10,20,1,1,0],[15,18,1,1,0],[' || ?2 || ',' || ?3 || ',1,1,0],[' || ?4 || ',' || ?5 || ',1,1,0]' || ']'))",
        params![
            blob_id,
            owner_scope.0,
            owner_scope.1,
            local_scope.0,
            local_scope.1
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_imports(
               blob_id, import_id, statement, is_wildcard, is_global,
               identifier, alias, path_kind, declaration_occurrence_id,
               target_occurrence_id, alias_occurrence_id,
               declaration_start_byte, declaration_end_byte,
               target_start_byte, target_end_byte,
               alias_start_byte, alias_end_byte)
             SELECT ?1, 0, 'use crate::Thing;', 0, 0, 'Thing', NULL, 'namespace', 0, 1, NULL, json_extract(arena.spans, '$[0][0]'), json_extract(arena.spans, '$[0][1]'), json_extract(arena.spans, '$[1][0]'), json_extract(arena.spans, '$[1][1]'), NULL, NULL FROM source_occurrence_arenas AS arena WHERE arena.blob_id = ?1",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_import_segments(blob_id, import_id, ordinal, segment)
         VALUES(?1, 0, 0, 'crate'), (?1, 0, 1, 'Thing')",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_rust_import_contexts(
               blob_id, declaration_occurrence_id, owner_module,
               owner_scope_occurrence_id, local_scope_occurrence_id,
               visibility, cfg_condition,
               owner_scope_start_byte, owner_scope_end_byte,
               local_scope_start_byte, local_scope_end_byte, declaration_start_byte, declaration_end_byte)
             SELECT ?1, 0, 'crate::m', 2, 3, 'pub', 'always', json_extract(arena.spans, '$[2][0]'), json_extract(arena.spans, '$[2][1]'), json_extract(arena.spans, '$[3][0]'), json_extract(arena.spans, '$[3][1]'), json_extract(arena.spans, '$[0][0]'), json_extract(arena.spans, '$[0][1]') FROM source_occurrence_arenas AS arena WHERE arena.blob_id = ?1",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO rust_import_targets(blob_id, lang, ordinal, source_import_id, source_context_occurrence_id, module_path, bound_name, imported_name, is_glob, visibility, owner_module, owner_start, owner_end, local_start, local_end, cfg_condition, is_extern_crate, leading_absolute, is_macro_use)  VALUES(?1, 'rust', 0, 0, 0, 'crate', 'Thing', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL)",
        [blob_id],
    )
    .unwrap();
    blob_id
}

#[test]
fn rust_import_contexts_publish_owner_ranges_and_seal() {
    let conn = open_in_memory_cache();
    let blob_id =
        insert_rust_import_context_fixture(&conn, "rust-context-publish", (0, 30), (0, 40));
    let declaration_join_plan = query_plan(
        &conn,
        &format!(
            "SELECT context.declaration_occurrence_id
             FROM source_rust_import_contexts AS context
             LEFT JOIN source_imports AS source
               ON source.blob_id = context.blob_id
              AND source.declaration_occurrence_id = context.declaration_occurrence_id
             WHERE context.blob_id = {blob_id}"
        ),
    );
    assert!(
        declaration_join_plan
            .iter()
            .any(|detail| detail.contains("idx_source_imports_declaration")),
        "context declaration joins must use the declaration index: {declaration_join_plan:?}"
    );
    conn.execute(
        "UPDATE source_fact_manifests SET publication_state = 'complete'
         WHERE blob_id = ?1",
        [blob_id],
    )
    .unwrap();

    assert_eq!(
        conn.query_row(
            "SELECT owner_module, owner_start, owner_end, local_start,
                    local_end, visibility, cfg_condition
             FROM source_rust_import_targets WHERE blob_id = ?1",
            [blob_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                ))
            },
        )
        .unwrap(),
        (
            "crate::m".to_owned(),
            0,
            30,
            0,
            40,
            "pub".to_owned(),
            "always".to_owned(),
        )
    );

    let error = conn
        .execute(
            "UPDATE source_rust_import_contexts SET visibility = 'private'
             WHERE blob_id = ?1 AND declaration_occurrence_id = 0",
            [blob_id],
        )
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("sealed source facts are immutable")
    );

    conn.execute("DELETE FROM blobs WHERE id = ?1", [blob_id])
        .unwrap();
    for table in ["source_rust_import_contexts", "rust_import_targets"] {
        assert_eq!(
            conn.query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE blob_id = ?1"),
                [blob_id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            0,
            "blob cascade must remove {table}"
        );
    }
}

#[test]
fn rust_import_contexts_reject_target_link_to_different_declaration() {
    let conn = open_in_memory_cache();
    let blob_id = insert_resolution_test_blob(&conn, "rust-context-link-mismatch", "rust");
    conn.execute(
        "INSERT INTO source_fact_manifests(
               blob_id, facts_version, source_bytes,
               occurrence_count, declaration_count, declaration_unit_count,
               node_count, role_count, occurrence_role_count,
               import_count, import_segment_count, import_scope_count,
               import_prefix_count, rust_import_context_count,
               logical_rows, payload_bytes, publication_state
         ) VALUES(?1, 12, 40, 5, 0, 0, 0, 0, 0, 2, 4, 0, 0, 1, 13, 87, 'building')",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_occurrence_arenas(blob_id, spans)\n             VALUES(?1, jsonb('[[10,20,1,1,0],[10,20,1,1,0],[15,18,1,1,0],[0,30,1,1,0],[0,40,1,1,0]]'))",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_imports(
               blob_id, import_id, statement, is_wildcard, is_global,
               identifier, alias, path_kind, declaration_occurrence_id,
               target_occurrence_id, alias_occurrence_id,
               declaration_start_byte, declaration_end_byte,
               target_start_byte, target_end_byte,
               alias_start_byte, alias_end_byte)
             SELECT ?1, 0, 'use crate::Thing;', 0, 0, 'Thing', NULL, 'namespace', 0, 2, NULL, json_extract(arena.spans, '$[0][0]'), json_extract(arena.spans, '$[0][1]'), json_extract(arena.spans, '$[2][0]'), json_extract(arena.spans, '$[2][1]'), NULL, NULL FROM source_occurrence_arenas AS arena WHERE arena.blob_id = ?1
             UNION ALL SELECT ?1, 1, 'use crate::Other;', 0, 0, 'Other', NULL, 'namespace', 1, 2, NULL, json_extract(arena.spans, '$[1][0]'), json_extract(arena.spans, '$[1][1]'), json_extract(arena.spans, '$[2][0]'), json_extract(arena.spans, '$[2][1]'), NULL, NULL FROM source_occurrence_arenas AS arena WHERE arena.blob_id = ?1",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_import_segments(blob_id, import_id, ordinal, segment)
         VALUES(?1, 0, 0, 'crate'), (?1, 0, 1, 'Thing'),
                (?1, 1, 0, 'crate'), (?1, 1, 1, 'Other')",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_rust_import_contexts(
               blob_id, declaration_occurrence_id, owner_module,
               owner_scope_occurrence_id, local_scope_occurrence_id,
               visibility, cfg_condition,
               owner_scope_start_byte, owner_scope_end_byte,
               local_scope_start_byte, local_scope_end_byte, declaration_start_byte, declaration_end_byte)
             SELECT ?1, 1, 'crate::m', 3, 4, 'pub', 'always', json_extract(arena.spans, '$[3][0]'), json_extract(arena.spans, '$[3][1]'), json_extract(arena.spans, '$[4][0]'), json_extract(arena.spans, '$[4][1]'), json_extract(arena.spans, '$[0][0]'), json_extract(arena.spans, '$[0][1]') FROM source_occurrence_arenas AS arena WHERE arena.blob_id = ?1",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO rust_import_targets(blob_id, lang, ordinal, source_import_id, source_context_occurrence_id, module_path, bound_name, imported_name, is_glob, visibility, owner_module, owner_start, owner_end, local_start, local_end, cfg_condition, is_extern_crate, leading_absolute, is_macro_use)  VALUES(?1, 'rust', 0, 0, 1, 'crate', 'Thing', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL)",
        [blob_id],
    )
    .unwrap();

    let error = conn
        .execute(
            "UPDATE source_fact_manifests SET publication_state = 'complete'
             WHERE blob_id = ?1",
            [blob_id],
        )
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Rust import contexts are inconsistent"),
        "mismatched source/context declaration reached publication: {error}"
    );
}

#[test]
fn rust_import_contexts_reject_crossing_scopes_at_seal() {
    let conn = open_in_memory_cache();
    let blob_id =
        insert_rust_import_context_fixture(&conn, "rust-context-crossing", (0, 25), (5, 40));
    let error = conn
        .execute(
            "UPDATE source_fact_manifests SET publication_state = 'complete'
             WHERE blob_id = ?1",
            [blob_id],
        )
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Rust import contexts are inconsistent")
    );
}

#[test]
fn rust_import_contexts_accept_nested_scopes_in_either_direction() {
    let conn = open_in_memory_cache();
    for (label, owner_scope, local_scope, expected_ranges) in [
        ("rust-context-owner-outer", (0, 40), (0, 30), (0, 40, 0, 30)),
        ("rust-context-local-outer", (0, 30), (0, 40), (0, 30, 0, 40)),
    ] {
        let blob_id = insert_rust_import_context_fixture(&conn, label, owner_scope, local_scope);
        conn.execute(
            "UPDATE source_fact_manifests SET publication_state = 'complete'
             WHERE blob_id = ?1",
            [blob_id],
        )
        .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT owner_start, owner_end, local_start, local_end
                 FROM source_rust_import_targets WHERE blob_id = ?1",
                [blob_id],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .unwrap(),
            expected_ranges
        );
    }
}

#[test]
fn root_prefix_seal_rejects_preseal_corruption_with_bounded_vm_growth() {
    for state in crate::cache_gc::PlannerStatisticsState::BOTH {
        let conn = open_in_memory_cache();
        let mut work = Vec::new();
        for length in [16, 64, 256, 1024, 4096] {
            let blob = insert_reference_enumeration_impact_interior(
                &conn,
                &format!("root-prefix-{length}"),
                "rust",
                "rust",
                0,
            );
            let symbols = (0..length).collect::<Vec<_>>();
            let body = serde_json::json!([[], null, [], null, symbols, null, [], null, [], [], []])
                .to_string();
            let key = serde_json::Value::Array(
                (0..length)
                    .map(|id| serde_json::json!([id, null, 0]))
                    .collect(),
            )
            .to_string();
            let insert = "INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_scoped,end_node,end_lead_scoped,body,end_fixed_key,end_open_tail) VALUES(?1,0,-1,0,-1,0,jsonb(?2),?3,0)";
            conn.execute(insert, params![blob, body, key]).unwrap();
            state.install(&conn);
            // A same-length, validly shaped replacement must not evade the seal.
            conn.execute("UPDATE resolution_paths SET end_fixed_key = json_set(end_fixed_key, '$[0][0]', 9000) WHERE blob_id=?1", [blob]).unwrap();
            let error = seal_resolution_interior(&conn, blob).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("resolution root prefix key is inconsistent"),
                "{error}"
            );
            conn.execute(
                "UPDATE resolution_paths SET end_fixed_key=?2 WHERE blob_id=?1",
                params![blob, key],
            )
            .unwrap();
            let mut seal = conn.prepare("UPDATE resolution_fragment_interiors SET publication_state='complete' WHERE blob_id=?1").unwrap();
            seal.execute([blob]).unwrap();
            let steps = seal.get_status(rusqlite::StatementStatus::VmStep);
            work.push((length, steps));
            assert!(
                steps < length * 200 + 10000,
                "{state}: seal VM growth must be bounded: {work:?}"
            );
        }
        eprintln!("root prefix bundled SQLite {state} seal VM work: {work:?}");
    }
}

#[test]
fn root_prefix_seal_accepts_nested_scoped_shared_and_empty_open_endpoints() {
    for state in crate::cache_gc::PlannerStatisticsState::BOTH {
        let conn = open_in_memory_cache();
        for (index, (symbols, tail, key, open)) in [
            ("[]", "null", "[]", 0),
            ("[]", "7", "[]", 1),
            (
                "[3,-2000000000]",
                "null",
                "[[3,null,0],[null,2000000000,0]]",
                0,
            ),
            (
                "[[3,[4,5],null],[-2000000000,[],8]]",
                "9",
                "[[3,null,1],[null,2000000000,1]]",
                1,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let blob = insert_reference_enumeration_impact_interior(
                &conn,
                &format!("{index}-root-prefix-positive"),
                "rust",
                "rust",
                0,
            );
            let body = format!("[[],null,[],null,{symbols},{tail},[],null,[],[],[]]");
            conn.execute(
                "INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_scoped,
                end_node,end_lead_scoped,body,end_fixed_key,end_open_tail)
                VALUES(?1,0,-1,0,-1,0,jsonb(?2),?3,?4)",
                params![blob, body, key, open],
            )
            .unwrap();
            state.install(&conn);
            seal_resolution_interior(&conn, blob).unwrap();
            assert_eq!(
                conn.query_row(
                    "SELECT publication_state FROM resolution_fragment_interiors WHERE blob_id=?1",
                    [blob],
                    |row| row.get::<_, String>(0)
                )
                .unwrap(),
                "complete",
                "state={state}, body={body}, key={key}, open={open}"
            );
        }
    }
}

#[test]
fn root_prefix_columns_enforce_root_shape_tail_and_identity_spaces() {
    for state in crate::cache_gc::PlannerStatisticsState::BOTH {
        let conn = open_in_memory_cache();
        let blob = insert_reference_enumeration_impact_interior(
            &conn,
            "root-prefix-shape",
            "rust",
            "rust",
            0,
        );
        let empty_body = "[[],null,[],null,[],null,[],null,[],[],[]]";
        let insert = "INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_scoped,end_node,end_lead_scoped,body,end_fixed_key,end_open_tail) VALUES(?1,0,-1,0,?2,0,jsonb(?3),?4,?5)";
        for (node, key, tail, body) in [
            (-1, None, None, empty_body),
            (0, Some("[]"), Some(0), empty_body),
            (-1, Some("{}"), Some(0), empty_body),
            (-1, Some("[]"), None, empty_body),
            (-1, Some("[]"), Some(2), empty_body),
            (-1, Some("[[]]"), Some(0), empty_body),
            (-1, Some("[]"), Some(0), "[]"),
            (-1, Some("[]"), Some(1), empty_body),
        ] {
            assert!(
                conn.execute(insert, params![blob, node, body, key, tail])
                    .is_err(),
                "accepted node={node}, key={key:?}, tail={tail:?}, body={body}"
            );
        }
        conn.execute(
            insert,
            params![
                blob,
                0,
                empty_body,
                Option::<String>::None,
                Option::<i64>::None
            ],
        )
        .unwrap();
        for (index, (key, symbol)) in [
            ("[[1.5,null,0]]", "1.5"),
            ("[[1,null,0]]", "true"),
            ("[[0,null,0]]", "false"),
            ("[[1,null,1]]", "[true,[],null]"),
            ("[[0,null,1]]", "[false,[],null]"),
            ("[[1,null,0]]", "1.0"),
            ("[[1,null,1]]", "[1.0,[],null]"),
            ("[[1,1,0]]", "1"),
            ("[[null,-1,0]]", "1"),
            ("[[1,null,2]]", "1"),
            ("[[1,null]]", "1"),
            ("[[null,1,0]]", "1"),
            ("[[1,null,0]]", "-1"),
            ("[[1,null,0]]", "[1,[],null]"),
        ]
        .into_iter()
        .enumerate()
        {
            let blob = insert_reference_enumeration_impact_interior(
                &conn,
                &format!("{index}-root-prefix-invalid-cell"),
                "rust",
                "rust",
                0,
            );
            let body = format!("[[],null,[],null,[{symbol}],null,[],null,[],[],[]]");
            conn.execute(insert, params![blob, -1, body, key, 0])
                .unwrap();
            state.install(&conn);
            let error = seal_resolution_interior(&conn, blob).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("resolution root prefix key is inconsistent"),
                "key={key}, symbol={symbol}: {error}"
            );
        }
    }
}

/// Every view in the schema answers on a store built at the current DDL, and
/// the `source_occurrences` view reports an arena row for row.
///
/// Lane ST stage B folded `source_occurrences` from 1.24 million rows into one
/// JSONB arena row a blob and left a view of the same shape in its place.
#[test]
#[hardwon("#3737: populated schema views and the occurrence arena must agree")]
fn every_view_answers_and_the_occurrence_view_reads_the_arena() {
    let conn = open_in_memory_cache();

    let views: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'view' ORDER BY name")
        .unwrap()
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert!(
        views.len() > 30,
        "expected the full view set, got {}",
        views.len()
    );
    for view in &views {
        conn.prepare(&format!("SELECT * FROM \"{view}\" LIMIT 1"))
            .unwrap_or_else(|error| panic!("view {view} does not compile: {error}"))
            .query_map([], |_| Ok(()))
            .unwrap_or_else(|error| panic!("view {view} does not answer: {error}"))
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap_or_else(|error| panic!("view {view} fails mid-scan: {error}"));
    }

    let blob_id = insert_resolution_test_blob(&conn, "arena-view", "rust");
    conn.execute(
        "INSERT INTO source_fact_manifests(
               blob_id, facts_version, source_bytes, occurrence_count,
               declaration_count, declaration_unit_count, node_count, role_count,
               occurrence_role_count, logical_rows, payload_bytes, publication_state
             ) VALUES(?1, 12, 4, 1, 0, 0, 0, 0, 0, 2, 0, 'building')",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO source_occurrence_arenas(blob_id, spans)
             VALUES(?1, jsonb('[[0,4,1,1,0]]'))",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "UPDATE source_fact_manifests SET publication_state = 'complete' WHERE blob_id = ?1",
        [blob_id],
    )
    .unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT occurrence_id, start_byte, end_byte, start_line, end_line, provenance
                 FROM source_occurrences WHERE blob_id = ?1",
            [blob_id],
            |row| Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
            )),
        )
        .unwrap(),
        (0, 0, 4, 1, 1, "primary_node".to_owned())
    );
}

#[test]
#[hardwon("#3737: occurrence arena storage must remain a SQL-readable JSON array")]
fn occurrence_arena_column_holds_only_a_json_array() {
    let conn = open_in_memory_cache();
    let blob_id = insert_resolution_test_blob(&conn, "arena-shape", "rust");
    conn.execute(
        "INSERT INTO source_fact_manifests(
           blob_id, facts_version, source_bytes, occurrence_count,
           declaration_count, declaration_unit_count, node_count, role_count,
           occurrence_role_count, logical_rows, payload_bytes, publication_state
         ) VALUES(?1, 23, 100, 1, 0, 0, 0, 0, 0, 2, 0, 'building')",
        [blob_id],
    )
    .unwrap();
    let error = conn
        .execute(
            "INSERT INTO source_occurrence_arenas VALUES(?1, jsonb('{}'))",
            [blob_id],
        )
        .unwrap_err();
    assert!(
        error.to_string().contains("CHECK constraint failed"),
        "{error}"
    );
}

#[test]
fn occurrence_seal_joins_decode_one_blob_and_scale_with_rows() {
    use crate::cache_gc::PlannerStatisticsState;
    for statistics in PlannerStatisticsState::BOTH {
        let mut measured = Vec::new();
        let mut body_measured = Vec::new();
        for count in [128, 512] {
            let mut conn = Connection::open_in_memory().unwrap();
            configure_connection(&mut conn).unwrap();
            migrate(&mut conn).unwrap();
            let blob_id = insert_resolution_test_blob(&conn, "arena-join-work", "rust");
            conn.execute(
                "INSERT INTO source_fact_manifests(
                   blob_id, facts_version, source_bytes, occurrence_count,
                   declaration_count, declaration_unit_count, node_count, role_count,
                   occurrence_role_count, logical_rows, payload_bytes, publication_state
                 ) VALUES(?1, 23, 100, ?2, 0, 0, 0, 0, 0, 1+?2, 0, 'building')",
                params![blob_id, count * 2],
            )
            .unwrap();
            let spans = format!(
                "[{}]",
                vec!["[0,8,1,1,0],[2,4,1,1,0]"; count as usize].join(",")
            );
            conn.execute(
                "INSERT INTO source_occurrence_arenas VALUES(?1,jsonb(?2))",
                params![blob_id, spans],
            )
            .unwrap();
            for ordinal in 0..count {
                conn.execute(
                    "INSERT INTO import_statements(blob_id, lang, ordinal, statement, declaration_occurrence_id, binder_occurrence_id, occurrence_declaration_start_byte, occurrence_declaration_end_byte, occurrence_binder_start_byte, occurrence_binder_end_byte)
                     VALUES(?1, 'rust', ?2, 'use x', ?3, ?4, (SELECT json_extract(spans, '$[' || (?3) || '][0]') FROM source_occurrence_arenas WHERE blob_id=?1), (SELECT json_extract(spans, '$[' || (?3) || '][1]') FROM source_occurrence_arenas WHERE blob_id=?1), (SELECT json_extract(spans, '$[' || (?4) || '][0]') FROM source_occurrence_arenas WHERE blob_id=?1), (SELECT json_extract(spans, '$[' || (?4) || '][1]') FROM source_occurrence_arenas WHERE blob_id=?1))",
                    params![blob_id, ordinal, ordinal*2, ordinal*2+1],
                ).unwrap();
            }
            for ordinal in 0..count {
                conn.execute(
                    "INSERT INTO source_declarations(
                       blob_id,declaration_id,occurrence_id,name_occurrence_id,
                       start_byte,end_byte,start_line,end_line,
                       name_start_byte,name_end_byte,name_start_line,name_end_line,provenance)
                     VALUES(?1,?2,?3,?3,2,4,1,1,2,4,1,1,0)",
                    params![blob_id, ordinal, ordinal * 2 + 1],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO source_java_local_types (blob_id, declaration_id, lexical_scope_occurrence_id, lexical_scope_start_byte, lexical_scope_end_byte) VALUES(?1, ?2, ?3, (SELECT json_extract(spans, '$[' || (?3) || '][0]') FROM source_occurrence_arenas WHERE blob_id=?1), (SELECT json_extract(spans, '$[' || (?3) || '][1]') FROM source_occurrence_arenas WHERE blob_id=?1))",
                    params![blob_id, ordinal, ordinal * 2],
                )
                .unwrap();
            }
            statistics.install(&conn);
            // Execute the real schema predicate, not a separately maintained
            // imitation of its keyed joins. This is a scalar WHEN expression.
            let trigger: String = conn.query_row(
                "SELECT sql FROM sqlite_master WHERE name='source_fact_manifests_validate_import_occurrences'", [], |row| row.get(0)
            ).unwrap();
            let condition = trigger
                .split_once("\nWHEN ")
                .unwrap()
                .1
                .split_once("\nBEGIN")
                .unwrap()
                .0;
            let sql = format!(
                "SELECT {}",
                condition
                    .replace("OLD.publication_state", "'building'")
                    .replace("NEW.publication_state", "'complete'")
                    .replace("NEW.blob_id", "?1")
                    .replace("NEW.occurrence_count", &(count * 2).to_string())
            );
            let plan: Vec<String> = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map([blob_id], |row| row.get(3))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            assert!(
                plan.iter()
                    .all(|line| !line.contains("VIRTUAL TABLE") && !line.contains("AUTOMATIC")),
                "{statistics:?}: {plan:?}"
            );
            assert!(
                plan.iter()
                    .any(|line| line.contains("SEARCH import USING PRIMARY KEY (blob_id=?)")),
                "{statistics:?}: {plan:?}"
            );
            let mut statement = conn.prepare(&sql).unwrap();
            assert!(
                !statement
                    .query_row([blob_id], |row| row.get::<_, bool>(0))
                    .unwrap()
            );
            measured.push(statement.get_status(rusqlite::StatementStatus::VmStep));
            drop(statement);
            // Exercise the actual BEGIN-body validation as well as WHEN.
            // Both now consume indexed owning facts, without arena joins.
            let body_trigger: String = conn.query_row(
                "SELECT sql FROM sqlite_master WHERE name='source_java_declaration_manifests_validate'", [], |row| row.get(0)
            ).unwrap();
            // Git may check this migration out with CRLF on Windows. Normalize
            // line endings before extracting the trigger body so this test
            // exercises the same SQL on either checkout style.
            let body_trigger = body_trigger.replace("\r\n", "\n");
            let body = body_trigger
                .split_once("  SELECT CASE WHEN (\n")
                .unwrap()
                .1
                .split_once(" THEN RAISE")
                .unwrap()
                .0;
            let body_sql = format!("SELECT ({body}")
                .replace("SELECT CASE WHEN", "SELECT")
                .replace("NEW.blob_id", "?1");
            let body_plan: Vec<String> = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {body_sql}"))
                .unwrap()
                .query_map([blob_id], |row| row.get(3))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            assert!(
                body_plan
                    .iter()
                    .all(|line| !line.contains("VIRTUAL TABLE") && !line.contains("AUTOMATIC")),
                "{statistics:?}: {body_plan:?}"
            );
            assert!(
                body_plan.iter().any(|line| line
                    .contains("SEARCH local USING PRIMARY KEY (blob_id=? AND declaration_id=?)")),
                "{statistics:?}: {body_plan:?}"
            );
            let mut body_statement = conn.prepare(&body_sql).unwrap();
            assert!(
                !body_statement
                    .query_row([blob_id], |row| row.get::<_, bool>(0))
                    .unwrap()
            );
            body_measured.push(body_statement.get_status(rusqlite::StatementStatus::VmStep));
            drop(body_statement);
            conn.execute("UPDATE source_occurrence_arenas SET spans=jsonb_set(spans,'$[1][0]',9,'$[1][1]',10) WHERE blob_id=?1", [blob_id]).unwrap();
            conn.execute("UPDATE import_statements SET occurrence_binder_start_byte=9, occurrence_binder_end_byte=10 WHERE blob_id=?1 AND ordinal=0", [blob_id]).unwrap();
            conn.execute("UPDATE source_declarations SET start_byte=9,end_byte=10,name_start_byte=9,name_end_byte=10 WHERE blob_id=?1 AND declaration_id=0", [blob_id]).unwrap();
            assert!(
                conn.query_row(&sql, [blob_id], |row| row.get::<_, bool>(0))
                    .unwrap(),
                "a binder outside its declaration must fail"
            );
            assert!(
                conn.query_row(&body_sql, [blob_id], |row| row.get::<_, bool>(0))
                    .unwrap(),
                "a local declaration outside its lexical scope must fail"
            );
        }
        assert!(
            body_measured[1] < body_measured[0] * 6,
            "body joins must not do quadratic work: {statistics:?}, {body_measured:?}"
        );
        assert!(
            measured[1] < measured[0] * 6,
            "four times the rows must not do quadratic join work: {statistics:?}, {measured:?}"
        );
    }
}

#[test]
fn optional_inline_ends_and_lines_have_the_occurrence_id_nullability() {
    let mut conn = Connection::open_in_memory().unwrap();
    configure_connection(&mut conn).unwrap();
    migrate(&mut conn).unwrap();
    // Isolate construction CHECKs from publication and deferred parent facts.
    conn.execute_batch("PRAGMA foreign_keys=OFF;
        INSERT INTO source_imports(blob_id,import_id,statement,is_wildcard,is_global,
          identifier,alias,path_kind,declaration_occurrence_id,target_occurrence_id,alias_occurrence_id,
          declaration_start_byte,declaration_end_byte,target_start_byte,target_end_byte,alias_start_byte,alias_end_byte)
        VALUES(1,0,'use X as Y;',0,0,'X','Y','namespace',0,1,2,0,10,2,3,4,5);
        INSERT INTO source_rust_import_contexts(blob_id,declaration_occurrence_id,owner_module,
          owner_scope_occurrence_id,local_scope_occurrence_id,visibility,cfg_condition,
          declaration_start_byte,declaration_end_byte,owner_scope_start_byte,owner_scope_end_byte,
          local_scope_start_byte,local_scope_end_byte)
        VALUES(1,0,'module',1,2,'private','always',3,4,0,10,2,8);
        INSERT INTO source_declarations(blob_id,declaration_id,occurrence_id,name_occurrence_id,
          start_byte,end_byte,start_line,end_line,name_start_byte,name_end_byte,name_start_line,name_end_line,provenance)
        VALUES(1,0,0,1,0,10,1,1,2,4,1,1,0);").unwrap();
    for (table, assignments, field) in [
        (
            "source_imports",
            "target_occurrence_id=NULL,target_start_byte=NULL",
            "target_end_byte",
        ),
        ("source_imports", "target_end_byte=NULL", "target_end_byte"),
        (
            "source_imports",
            "alias_occurrence_id=NULL,alias_start_byte=NULL",
            "alias_end_byte",
        ),
        ("source_imports", "alias_end_byte=NULL", "alias_end_byte"),
        (
            "source_rust_import_contexts",
            "owner_scope_occurrence_id=NULL,owner_scope_start_byte=NULL,owner_module=''",
            "owner_scope_end_byte",
        ),
        (
            "source_rust_import_contexts",
            "owner_scope_end_byte=NULL",
            "owner_scope_end_byte",
        ),
        (
            "source_rust_import_contexts",
            "local_scope_occurrence_id=NULL,local_scope_start_byte=NULL",
            "local_scope_end_byte",
        ),
        (
            "source_rust_import_contexts",
            "local_scope_end_byte=NULL",
            "local_scope_end_byte",
        ),
        (
            "source_declarations",
            "name_occurrence_id=NULL,name_start_byte=NULL,name_end_byte=NULL,name_end_line=NULL",
            "name_start_line",
        ),
        (
            "source_declarations",
            "name_start_line=NULL",
            "name_start_line",
        ),
        (
            "source_declarations",
            "name_occurrence_id=NULL,name_start_byte=NULL,name_end_byte=NULL,name_start_line=NULL",
            "name_end_line",
        ),
        ("source_declarations", "name_end_line=NULL", "name_end_line"),
    ] {
        let error = conn
            .execute(&format!("UPDATE {table} SET {assignments}"), [])
            .unwrap_err();
        assert!(
            error.to_string().contains("CHECK constraint failed")
                && error.to_string().contains(field),
            "{table}: {assignments}: {error}"
        );
    }
}

#[test]
#[hardwon("#5147: shared summary validity keys and Rust foreign keys omitted the context profile")]
fn unit_summary_profile_migration_preserves_rust_and_rebinds_go() {
    let mut upgraded = create_current_baseline_without_migration();
    for migration in POST_BASELINE_MIGRATIONS
        .iter()
        .filter(|migration| migration.version <= 181)
    {
        upgraded.execute_batch(migration.sql).unwrap();
    }
    upgraded.pragma_update(None, "user_version", 181).unwrap();
    upgraded.execute_batch(
        "INSERT INTO resolution_unit_summaries(
           summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,
           derivation_version,complete,output_digest,publication_state)
         VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',1,1,zeroblob(32),'complete'),
               (2,'go','go_package',zeroblob(32),randomblob(32),'test',1,1,zeroblob(32),'complete');
         INSERT INTO resolution_unit_summary_versions
         VALUES(printf('%064d',1),'rust',0,zeroblob(32),1,NULL,1),
               (printf('%064d',1),'go',0,zeroblob(32),1,NULL,2);
         INSERT INTO rust_crate_topologies(topology_digest,crate_key,producer_epoch,
           target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,publication_state)
         VALUES(zeroblob(32),zeroblob(32),'test','lib','sample','2021','std',jsonb('[]'),1,'building');
         INSERT INTO rust_resolution_unit_summary_versions
         VALUES(printf('%064d',1),'rust',0,zeroblob(32),1,1,NULL,1);"
    ).unwrap();
    // Migration 190 deliberately retires Rust summaries so they re-derive
    // with shared placements. Stop before it to keep this test pinned to the
    // #5147 profile invariant: later migrations that retire a language are
    // tested by their own migration test.
    for migration in POST_BASELINE_MIGRATIONS
        .iter()
        .filter(|migration| migration.version > 181 && migration.version < 190)
    {
        upgraded.execute_batch(migration.sql).unwrap();
        upgraded
            .pragma_update(None, "user_version", migration.version)
            .unwrap();
    }
    assert_eq!(upgraded.query_row(
        "SELECT count(*) FROM resolution_unit_summary_versions WHERE lang='rust' AND profile_digest=zeroblob(32)",
        [], |row| row.get::<_, i64>(0),
    ).unwrap(), 1);
    assert_eq!(upgraded.query_row(
        "SELECT summary_id FROM rust_resolution_unit_summary_versions WHERE profile_digest=zeroblob(32)",
        [], |row| row.get::<_, i64>(0),
    ).unwrap(), 1);
    assert_eq!(
        upgraded
            .query_row(
                "SELECT count(*) FROM resolution_unit_summary_versions WHERE lang='go'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        0,
        "legacy Go intervals are re-established by context reconciliation"
    );
    assert_eq!(
        upgraded
            .query_row(
                "SELECT count(*) FROM resolution_unit_summaries",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        2,
        "content-addressed headers remain reusable"
    );
    assert!(
        upgraded
            .execute(
                "UPDATE rust_resolution_unit_summary_versions SET profile_digest=randomblob(32)",
                [],
            )
            .is_err(),
        "Rust must remain in its singleton profile"
    );
    upgraded
        .execute(
            "DELETE FROM resolution_unit_summary_versions WHERE lang='rust'",
            [],
        )
        .unwrap();
    assert_eq!(
        upgraded
            .query_row(
                "SELECT count(*) FROM rust_resolution_unit_summary_versions",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        0,
        "the extended Rust foreign key must still cascade"
    );
    // Finish the chain so the schema-identity assertion below covers the
    // current shape; 190 retires the Rust header this test no longer needs.
    migrate(&mut upgraded).unwrap();

    for conn in [upgraded, open_in_memory_cache()] {
        conn.execute(
            "INSERT INTO resolution_unit_summaries(lang,unit_kind,unit_key,summary_digest,producer_epoch,
               derivation_identity,complete,output_digest,publication_state)
             VALUES('go','go_package',zeroblob(32),randomblob(32),'test',zeroblob(32),1,zeroblob(32),'complete')", [],
        ).unwrap();
        let summary = conn.last_insert_rowid();
        for profile in [[1_u8; 32], [2; 32]] {
            conn.execute(
                "INSERT INTO resolution_unit_summary_versions(
                   workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id)
                 VALUES(printf('%064d',1),'go',0,zeroblob(32),?1,1,?2)",
                params![profile.as_slice(), summary],
            )
            .unwrap();
        }
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_unit_summary_versions WHERE lang='go'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            2,
            "both profiles bind the same unit at the same revision"
        );
        assert!(
            conn.execute(
                "INSERT INTO resolution_unit_summary_versions(
               workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id)
             VALUES(printf('%064d',1),'go',0,zeroblob(32),?1,1,?2)",
                params![[1_u8; 32].as_slice(), summary],
            )
            .is_err(),
            "a duplicate version within one profile is rejected"
        );
        assert!(
            conn.execute(
                "UPDATE resolution_unit_summary_versions SET profile_digest=x'01'
                 WHERE lang='go' AND profile_digest=?1",
                [[1_u8; 32].as_slice()],
            )
            .is_err(),
            "profile digests are fixed-width scalar keys"
        );
        assert!(
            !conn
                .prepare("PRAGMA foreign_key_check")
                .unwrap()
                .exists([])
                .unwrap()
        );
        assert_eq!(
            schema_object_definitions_sha256(&conn).unwrap(),
            CURRENT_SCHEMA_OBJECTS_SHA256
        );
    }
}

/// A source-owned operation survives upgrade and has only SQL-readable children.
#[test]
fn python_member_operations_migration_enforces_rows_and_cascade() {
    for migrated in [false, true] {
        let conn = if migrated {
            let conn = create_current_baseline_without_migration();
            for migration in POST_BASELINE_MIGRATIONS
                .iter()
                .filter(|migration| migration.version < 209)
            {
                conn.execute_batch(migration.sql).unwrap();
            }
            conn
        } else {
            open_in_memory_cache()
        };
        let blob = insert_resolution_test_blob(&conn, "member-operations", "python");
        conn.execute(
            if migrated {
                "INSERT INTO python_binding_source VALUES(?1,7)"
            } else {
                "INSERT INTO python_binding_source VALUES(?1,7,0,0)"
            },
            [blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_binding_scopes VALUES(?1,0,NULL)",
            [blob],
        )
        .unwrap();
        for site in 0..3 {
            conn.execute(
                "INSERT INTO python_member_sites VALUES(?1,?2,0,0,1)",
                params![blob, site],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO python_member_type_slots VALUES(?1,0,2)",
            [blob],
        )
        .unwrap();
        conn.execute("INSERT INTO python_member_operations(blob_id,site,name_site,form,effect,name_kind,receiver_slot) VALUES(?1,0,1,4,1,0,0)", [blob]).unwrap();
        let operation = conn.last_insert_rowid();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM python_member_operation_names WHERE operation=?1",
                [operation],
                |r| r.get::<_, usize>(0)
            )
            .unwrap(),
            0,
            "exact-empty needs no sentinel name"
        );
        conn.execute(
            "INSERT INTO python_member_operation_names VALUES(?1,0,'known')",
            [operation],
        )
        .unwrap();
        for sql in [
            "INSERT INTO python_member_operation_names VALUES(?1,-1,'bad')",
            "INSERT INTO python_member_operation_names VALUES(?1,1,'known')",
            "INSERT INTO python_member_operation_names VALUES(?1+1000000,0,'orphan')",
        ] {
            assert!(conn.execute(sql, [operation]).is_err(), "accepted {sql}");
        }
        for (column, value) in [
            ("site", 99),
            ("name_site", 99),
            ("receiver_slot", 99),
            ("callee_reference", 99),
            ("receiver_reference", 99),
            ("form", 7),
            ("effect", 3),
            ("effect", 0),
            ("name_kind", 3),
        ] {
            assert!(
                conn.execute(
                    &format!("UPDATE python_member_operations SET {column}=?1 WHERE id=?2"),
                    params![value, operation]
                )
                .is_err(),
                "accepted invalid {column}"
            );
        }
        validate_foreign_keys(&conn).unwrap();
        if migrated {
            // Persist selections and derived environment output independently of
            // the source FK, then prove 0209 removes both validity families.
            conn.execute("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_version,complete,publication_state) VALUES(1,'python','python_environment',zeroblob(32),zeroblob(32),'native',1,0,'building')", []).unwrap();
            conn.execute("INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES(?1,'python',0,zeroblob(32),1,1)", ["e".repeat(64)]).unwrap();
            conn.execute("INSERT INTO python_unit_summary_roots VALUES(1,0,'','workspace',0,'runtime',zeroblob(32))", []).unwrap();
            conn.execute(
                "INSERT INTO resolution_unit_summary_members VALUES(1,0,?1,'module.py','source')",
                [blob],
            )
            .unwrap();
            conn.execute_batch("INSERT INTO resolution_unit_summary_containers VALUES(1,'',NULL);
                INSERT INTO python_unit_summary_providers VALUES(1,'','module','',0,'module','selected','module.py',0,zeroblob(32));
                INSERT INTO python_unit_summary_surfaces VALUES(1,'','module','slots');
                INSERT INTO python_unit_summary_export_names(summary_id,container_path,surface,name,slot_site) VALUES(1,'','module','known',NULL);
                INSERT INTO python_unit_summary_imports(summary_id,member_ordinal,import_site,importer_container,target_container,module_name,relative_level,requested_name,bound_name,form,state) VALUES(1,0,0,'','','module',0,'known','known','from','activation_open');").unwrap();
            conn.execute_batch(include_str!(
                "../../../migrations/cache/0209-python-environment-source-inputs.sql"
            ))
            .unwrap();
            for table in [
                "python_binding_source",
                "resolution_unit_summaries",
                "resolution_unit_summary_versions",
                "python_unit_summary_roots",
                "python_unit_summary_providers",
                "python_unit_summary_surfaces",
                "python_unit_summary_export_names",
                "python_unit_summary_imports",
            ] {
                assert_eq!(
                    conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                        .get::<_, usize>(0))
                        .unwrap(),
                    0,
                    "migration left {table}"
                );
            }
            assert_eq!(
                conn.query_row(
                    "SELECT count(*) FROM resolution_binding_scopes WHERE blob_id=?1",
                    [blob],
                    |row| row.get::<_, usize>(0)
                )
                .unwrap(),
                1,
                "shared source facts survive"
            );
            for migration in POST_BASELINE_MIGRATIONS
                .iter()
                .filter(|migration| migration.version > 209)
            {
                conn.execute_batch(migration.sql).unwrap();
            }
            assert!(current_schema_is_valid(&conn).unwrap());
        } else {
            conn.execute("DELETE FROM python_binding_source WHERE blob_id=?1", [blob])
                .unwrap();
        }
        for table in ["python_member_operations", "python_member_operation_names"] {
            assert_eq!(
                conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                    .get::<_, usize>(0))
                    .unwrap(),
                0,
                "withdrawal left {table}"
            );
        }
        validate_foreign_keys(&conn).unwrap();
    }
}

/// Module-token provenance is independent of member and wildcard demand keys.
#[test]
fn python_import_module_operands_migrate_and_cascade() {
    for migrated in [false, true] {
        let conn = if migrated {
            let conn = create_current_baseline_without_migration();
            for migration in POST_BASELINE_MIGRATIONS {
                conn.execute_batch(migration.sql).unwrap();
            }
            conn
        } else {
            open_in_memory_cache()
        };
        let blob = insert_resolution_test_blob(&conn, "module-operands", "python");
        for (reference, prefix) in [(10, 1), (11, 2), (12, 1)] {
            conn.execute(
                "INSERT INTO python_import_module_operands VALUES(?1,?2,20,?3)",
                params![blob, reference, prefix],
            )
            .unwrap();
        }
        assert!(
            conn.execute(
                "INSERT INTO python_import_module_operands VALUES(?1,10,21,1)",
                [blob]
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "INSERT INTO python_import_module_operands VALUES(?1,13,20,0)",
                [blob]
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "INSERT INTO python_import_module_operands VALUES(?1+1000000,13,20,1)",
                [blob]
            )
            .is_err()
        );
        assert_eq!(conn.query_row("SELECT import_site,prefix_len FROM python_import_module_operands WHERE blob_id=?1 AND reference_site=11", [blob], |row| Ok((row.get::<_,u32>(0)?,row.get::<_,u32>(1)?))).unwrap(), (20,2));
        validate_foreign_keys(&conn).unwrap();
        assert_eq!(
            schema_object_definitions_sha256(&conn).unwrap(),
            CURRENT_SCHEMA_OBJECTS_SHA256
        );
        conn.execute("DELETE FROM blobs WHERE id=?1", [blob])
            .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM python_import_module_operands",
                [],
                |row| row.get::<_, usize>(0)
            )
            .unwrap(),
            0
        );
        validate_foreign_keys(&conn).unwrap();
    }
}

/// Python module registry writes remain source-owned across upgrades.
#[test]
fn python_module_registry_writes_migrate_and_cascade() {
    for migrated in [false, true] {
        let conn = if migrated {
            let conn = create_current_baseline_without_migration();
            for migration in POST_BASELINE_MIGRATIONS {
                conn.execute_batch(migration.sql).unwrap();
            }
            conn
        } else {
            open_in_memory_cache()
        };
        let blob = insert_resolution_test_blob(&conn, "module-registry-writes", "python");
        conn.execute("INSERT INTO python_binding_source VALUES(?1,7,0,0)", [blob])
            .unwrap();
        conn.execute(
            "INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state) VALUES(?1,'python','python','test',zeroblob(32),4,1,0,'building')",
            [blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_sites(blob_id,site,role,namespace) VALUES(?1,3,0,0),(?1,4,0,0),(?1,5,0,0),(?1,6,0,0)",
            [blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO python_module_registry_writes VALUES(?1,3,4,5,1)",
            [blob],
        )
        .unwrap();
        assert!(
            conn.execute(
                "INSERT INTO python_module_registry_writes VALUES(?1,3,4,5,0)",
                [blob]
            )
            .is_err(),
            "registry reference primary key accepted duplicate"
        );
        assert!(
            conn.execute(
                "INSERT INTO python_module_registry_writes VALUES(?1,6,4,5,2)",
                [blob]
            )
            .is_err(),
            "top_level CHECK accepted an invalid value"
        );
        assert!(
            conn.execute(
                "INSERT INTO python_module_registry_writes VALUES(?1,6,4,99,0)",
                [blob]
            )
            .is_err(),
            "registry write foreign key accepted missing site"
        );
        conn.execute(
            "INSERT INTO python_module_registry_writes VALUES(?1,6,4,NULL,1)",
            [blob],
        )
        .unwrap();
        validate_foreign_keys(&conn).unwrap();
        assert_eq!(
            schema_object_definitions_sha256(&conn).unwrap(),
            CURRENT_SCHEMA_OBJECTS_SHA256
        );
        conn.execute("DELETE FROM blobs WHERE id=?1", [blob])
            .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM python_module_registry_writes",
                [],
                |row| row.get::<_, usize>(0)
            )
            .unwrap(),
            0,
            "blob deletion did not cascade into module registry writes"
        );
        validate_foreign_keys(&conn).unwrap();
    }
}

/// Lookup aliases survive upgrades without acquiring a second module identity.
#[test]
fn python_source_root_spellings_migrate_and_cascade() {
    for migrated in [false, true] {
        let conn = if migrated {
            let conn = create_current_baseline_without_migration();
            for migration in POST_BASELINE_MIGRATIONS {
                conn.execute_batch(migration.sql).unwrap();
            }
            conn
        } else {
            open_in_memory_cache()
        };
        let blob = insert_resolution_test_blob(&conn, "source-root", "python");
        conn.execute(
            "INSERT INTO python_package_path_extensions VALUES(?1,0,'nested')",
            [blob],
        )
        .unwrap();
        conn.execute_batch("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,publication_state) VALUES(1,'python','python_environment',zeroblob(32),zeroblob(32),'native',zeroblob(32),0,'building');
            INSERT INTO python_unit_summary_roots VALUES(1,0,'','workspace',0,'runtime',zeroblob(32));
            INSERT INTO resolution_unit_summary_containers VALUES(1,'',NULL);
            INSERT INTO resolution_unit_summary_containers VALUES(1,'provider','');
            INSERT INTO python_unit_summary_providers VALUES(1,'provider','outer.pkg.mod','outer.pkg',0,'module','selected','outer/pkg/mod.py',NULL,zeroblob(32));
            INSERT INTO python_unit_summary_spellings VALUES(1,'pkg.mod','outer','provider',1);
            INSERT INTO python_unit_summary_spellings VALUES(1,'mod','outer/pkg','provider',0);").unwrap();
        assert!(
            conn.execute(
                "INSERT INTO python_unit_summary_spellings VALUES(1,'bad','outer','provider',2)",
                []
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "INSERT INTO python_unit_summary_spellings VALUES(1,'missing','outer','missing',1)",
                []
            )
            .is_err()
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM python_unit_summary_providers",
                [],
                |row| row.get::<_, usize>(0)
            )
            .unwrap(),
            1
        );
        validate_foreign_keys(&conn).unwrap();
        assert_eq!(
            schema_object_definitions_sha256(&conn).unwrap(),
            CURRENT_SCHEMA_OBJECTS_SHA256
        );
        conn.execute(
            "DELETE FROM python_unit_summary_providers WHERE summary_id=1",
            [],
        )
        .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM python_unit_summary_spellings",
                [],
                |row| row.get::<_, usize>(0)
            )
            .unwrap(),
            0
        );
        conn.execute("DELETE FROM blobs WHERE id=?1", [blob])
            .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM python_package_path_extensions",
                [],
                |row| row.get::<_, usize>(0)
            )
            .unwrap(),
            0
        );
        validate_foreign_keys(&conn).unwrap();
    }
}

#[test]
fn recipe_generation_tracks_only_first_fill_and_guards_immutable_recipes() {
    let conn = create_current_baseline_without_migration();
    for migration in POST_BASELINE_MIGRATIONS {
        conn.execute_batch(migration.sql).unwrap();
    }
    let generation = || -> i64 {
        conn.query_row(
            "SELECT generation FROM resolution_identity_recipe_generation WHERE id=1",
            [],
            |row| row.get(0),
        )
        .unwrap()
    };
    assert_eq!(generation(), 0);
    let digest = vec![1_u8; 32];
    conn.execute(
        "INSERT INTO resolution_identities(identity_digest) VALUES(?1)",
        [&digest],
    )
    .unwrap();
    assert_eq!(generation(), 1);
    conn.execute("UPDATE resolution_identities SET semantic_language=1, namespace=1, spelling='x' WHERE identity_digest=?1", [&digest]).unwrap();
    assert_eq!(generation(), 2);
    conn.execute("UPDATE resolution_identities SET semantic_language=1, namespace=1, spelling='x' WHERE identity_digest=?1", [&digest]).unwrap();
    assert_eq!(generation(), 2);
    conn.execute(
        "INSERT INTO resolution_identities(identity_digest, semantic_language, namespace, spelling)
         VALUES(?1,1,1,'x') ON CONFLICT(identity_digest) DO UPDATE SET
         semantic_language=excluded.semantic_language, namespace=excluded.namespace,
         spelling=excluded.spelling WHERE resolution_identities.semantic_language IS NULL",
        [&digest],
    )
    .unwrap();
    assert_eq!(generation(), 2);
    assert!(
        conn.execute(
            "UPDATE resolution_identities SET spelling='y' WHERE identity_digest=?1",
            [&digest]
        )
        .is_err()
    );
    assert!(conn.execute("UPDATE resolution_identities SET identity_digest=zeroblob(32) WHERE identity_digest=?1", [&digest]).is_err());
    assert!(
        conn.execute(
            "UPDATE resolution_identities SET id=99 WHERE identity_digest=?1",
            [&digest]
        )
        .is_err()
    );
    assert!(
        conn.execute(
            "DELETE FROM resolution_identities WHERE identity_digest=?1",
            [&digest]
        )
        .is_err()
    );
    assert!(
        conn.execute(
            "INSERT OR REPLACE INTO resolution_identities(identity_digest) VALUES(?1)",
            [&digest]
        )
        .is_err()
    );
    assert_eq!(generation(), 2);
    let other = vec![2_u8; 32];
    conn.execute("INSERT INTO resolution_identities(identity_digest, semantic_language, namespace, spelling) VALUES(?1,1,1,'z')", [&other]).unwrap();
    assert_eq!(generation(), 3);
    conn.execute(
        "UPDATE resolution_identity_recipe_generation SET generation=9223372036854775807",
        [],
    )
    .unwrap();
    let third = vec![3_u8; 32];
    assert!(conn.execute("INSERT INTO resolution_identities(identity_digest, semantic_language, namespace, spelling) VALUES(?1,1,1,'q')", [&third]).is_err());
    assert_eq!(generation(), i64::MAX);
}

#[test]
fn recipe_generation_counts_replace_without_recursive_triggers() {
    let conn = create_current_baseline_without_migration();
    for migration in POST_BASELINE_MIGRATIONS {
        conn.execute_batch(migration.sql).unwrap();
    }
    conn.pragma_update(None, "recursive_triggers", "OFF")
        .unwrap();
    let digest = vec![4_u8; 32];
    conn.execute("INSERT INTO resolution_identities(identity_digest, semantic_language, namespace, spelling) VALUES(?1,1,1,'x')", [&digest]).unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT generation FROM resolution_identity_recipe_generation WHERE id=1",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
    conn.execute(
        "INSERT OR REPLACE INTO resolution_identities(identity_digest) VALUES(?1)",
        [&digest],
    )
    .unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT generation FROM resolution_identity_recipe_generation WHERE id=1",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        2
    );
}

#[test]
fn rust_route_question_lookup_migration_backfills_and_seeks() {
    let mut conn = create_current_baseline_without_migration();
    let previous = POST_BASELINE_MIGRATIONS
        .iter()
        .filter(|m| m.version < 281)
        .inspect(|migration| conn.execute_batch(migration.sql).unwrap())
        .map(|migration| migration.version)
        .max()
        .expect("a migration precedes 281");
    conn.pragma_update(None, "user_version", previous).unwrap();
    let blob = insert_visibility_blob_fixture(&conn, "rust-route-question", None, 1);
    conn.execute("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_version,complete,publication_state) VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'route-test',1,0,'building')", []).unwrap();
    for (ordinal, path, components) in [
        (0, "src/lib.rs", r#"["one","two"]"#),
        (1, "src/shared.rs", r#"["one.two"]"#),
        (2, "src/empty.rs", "[]"),
    ] {
        conn.execute("INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES(1,?1,?2,?3,'source')", params![ordinal, blob, path]).unwrap();
        conn.execute("INSERT INTO rust_resolution_unit_summary_file_naming(summary_id,member_ordinal,package_components,root_components) VALUES(1,?1,jsonb(?2),jsonb('[]'))", params![ordinal, components]).unwrap();
    }
    conn.execute("INSERT INTO resolution_unit_summary_dependency_names(summary_id,role,name) VALUES(1,'workspace','alias')", []).unwrap();
    conn.execute("INSERT INTO rust_crate_topologies(topology_id,topology_digest,crate_key,producer_epoch,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,export_surface_digest,publication_state) VALUES(1,zeroblob(32),zeroblob(32),'route-test','lib','demo','2021','std',jsonb('[]'),1,zeroblob(32),'complete')", []).unwrap();
    // Check the 0281 backfill while the rows it rewrites still exist. Migration
    // 0334 later withdraws every unit summary for re-derivation.
    let route_lookups = POST_BASELINE_MIGRATIONS
        .iter()
        .find(|migration| migration.version == 281)
        .expect("migration 281 exists");
    conn.pragma_update(None, "foreign_keys", "OFF").unwrap();
    conn.execute_batch(route_lookups.sql).unwrap();
    conn.pragma_update(None, "foreign_keys", "ON").unwrap();
    conn.pragma_update(None, "user_version", 281).unwrap();
    let mismatches: i64 = conn.query_row("SELECT count(*) FROM rust_resolution_unit_summary_file_naming AS naming WHERE package_path <> COALESCE((SELECT group_concat(value, '.') FROM (SELECT value FROM json_each(naming.package_components) ORDER BY CAST(key AS INTEGER))), '')", [], |r| r.get(0)).unwrap();
    assert_eq!(mismatches, 0);
    let mut stmt = conn.prepare("SELECT member_ordinal, package_path FROM rust_resolution_unit_summary_file_naming ORDER BY member_ordinal").unwrap();
    let rows: Vec<(i64, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(|row| row.unwrap())
        .collect();
    assert_eq!(
        rows,
        [
            (0, "one.two".to_owned()),
            (1, "one.two".to_owned()),
            (2, String::new())
        ]
    );
    drop(stmt);
    migrate(&mut conn).unwrap();
    assert!(current_schema_is_valid(&conn).unwrap());
    validate_foreign_keys(&conn).unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM rust_resolution_unit_summary_file_naming",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0,
        "migration 0334 withdraws every unit summary"
    );
    // Re-seed the summary family under the current schema so the write, reopen
    // and lookup checks below run on a valid store.
    conn.execute("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,publication_state) VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'route-test',zeroblob(32),0,'building')", []).unwrap();
    conn.execute("INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES(1,3,?1,'src/new.rs','source')", [blob]).unwrap();
    conn.execute("INSERT INTO rust_resolution_unit_summary_file_naming(summary_id,member_ordinal,package_components,package_path,root_components) VALUES(1,3,jsonb('[\"new\",\"pkg\"]'),'new.pkg',jsonb('[]'))", []).unwrap();
    conn.execute("INSERT INTO resolution_unit_summary_dependency_names(summary_id,role,name) VALUES(1,'workspace','alias')", []).unwrap();
    assert_eq!(conn.query_row("SELECT package_path FROM rust_resolution_unit_summary_file_naming WHERE summary_id=1 AND member_ordinal=3", [], |r| r.get::<_, String>(0)).unwrap(), "new.pkg");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("route-cache.db");
    conn.execute("VACUUM INTO ?1", [path.to_str().unwrap()])
        .unwrap();
    let reopened = Connection::open(&path).unwrap();
    assert!(current_schema_is_valid(&reopened).unwrap());
    validate_foreign_keys(&reopened).unwrap();
    for (sql, params, index) in [
        (
            "SELECT summary_id FROM resolution_unit_summary_members WHERE rel_path=?1",
            "src/shared.rs",
            "resolution_unit_summary_members_path",
        ),
        (
            "SELECT summary_id FROM rust_resolution_unit_summary_file_naming WHERE package_path=?1",
            "one.two",
            "rust_resolution_unit_summary_file_naming_package",
        ),
        (
            "SELECT topology_id FROM rust_crate_topologies WHERE crate_name=?1 AND target_kind='lib'",
            "demo",
            "rust_crate_topologies_name_kind",
        ),
        (
            "SELECT summary_id FROM resolution_unit_summary_dependency_names WHERE name=?1",
            "alias",
            "resolution_unit_summary_dependency_names_name",
        ),
    ] {
        let detail: Vec<String> = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap()
            .query_map([params], |r| r.get(3))
            .unwrap()
            .map(|row| row.unwrap())
            .collect();
        assert!(
            detail.iter().any(|line| line.contains(index)),
            "{sql}: {detail:?}"
        );
    }
}

#[test]
fn implicit_root_candidate_and_declaration_modifier_schema_boundary() {
    let mut conn = Connection::open_in_memory().unwrap();
    configure_connection(&mut conn).unwrap();
    migrate(&mut conn).unwrap();
    let blob = insert_empty_resolution_interior(&conn, "root-candidate-schema");
    conn.execute(
        "INSERT INTO resolution_implicit_root_candidates VALUES(?1,1,2,3)",
        [blob],
    )
    .unwrap();
    for (definition, reference, frontier) in [(1, 4, 5), (6, 2, 7), (8, 9, 3), (-1, 10, 11)] {
        assert!(
            conn.execute(
                "INSERT INTO resolution_implicit_root_candidates VALUES(?1,?2,?3,?4)",
                params![blob, definition, reference, frontier]
            )
            .is_err()
        );
    }
    conn.execute(
        "INSERT INTO resolution_declaration_modifiers VALUES(?1,1,0)",
        [blob],
    )
    .unwrap();
    assert!(
        conn.execute(
            "INSERT INTO resolution_declaration_modifiers VALUES(?1,2,2)",
            [blob]
        )
        .is_err()
    );
    assert!(!conn.query_row("SELECT partial FROM resolution_declaration_modifiers WHERE blob_id=?1 AND definition=1",[blob],|row|row.get::<_,bool>(0)).unwrap());
    conn.execute(
        "DELETE FROM resolution_fragment_interiors WHERE blob_id=?1",
        [blob],
    )
    .unwrap();
    for table in [
        "resolution_implicit_root_candidates",
        "resolution_declaration_modifiers",
    ] {
        assert_eq!(
            conn.query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE blob_id=?1"),
                [blob],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
    }
}

#[test]
#[hardwon(
    "#12897: a later migration's table rebuild reinstated a predicate that #10934's 0468 had relaxed"
)]
fn selected_receiver_proof_upgrade_preserves_receipts_and_reopens() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("receiver-proof.sqlite3");
    let conn = test_connection_through_migration(468);
    seed_classset_and_policy_receipts(&conn);
    // 0468 admits this name-only lookup; later ledger rebuilds must preserve it.
    conn.execute_batch("INSERT INTO class_set_summary_reads(summary_id,read_ordinal,key_digest,kind,family,name,digest) VALUES(44,4,randomblob(32),'lookup','derivation:jvm_external_provider_inventory:v1','provider',zeroblob(32))").unwrap();
    let provider_row = |conn: &Connection| {
        conn.query_row(
            "SELECT summary_id,read_ordinal,key_digest,kind,family,name,digest FROM class_set_summary_reads WHERE summary_id=44 AND read_ordinal=4",
            [],
            |row| (0..7).map(|index| row.get::<_, rusqlite::types::Value>(index)).collect::<rusqlite::Result<Vec<_>>>()
        ).unwrap()
    };
    let original_provider_row = provider_row(&conn);
    // Replay every intervening migration, including 0469's bounded listing.
    for migration in POST_BASELINE_MIGRATIONS
        .iter()
        .filter(|migration| migration.version > 468 && migration.version <= 490)
    {
        conn.execute_batch(migration.sql).unwrap();
        conn.pragma_update(None, "user_version", migration.version)
            .unwrap();
    }
    for table in ["policy_read_keys", "class_set_summary_reads"] {
        let (ids, values) = if table == "policy_read_keys" {
            ("read_id", "56")
        } else {
            ("summary_id,read_ordinal", "44,1")
        };
        for (ordinal, family) in ["rust_drop_subject", "rust_drop_inventory"]
            .into_iter()
            .enumerate()
        {
            let (ids, values) = if ordinal == 0 {
                (ids.to_owned(), values.to_owned())
            } else if table == "policy_read_keys" {
                ("read_id".into(), "57".into())
            } else {
                ("summary_id,read_ordinal".into(), "44,2".into())
            };
            let typed = if ordinal == 0 {
                "NULL,NULL,NULL,NULL,NULL"
            } else {
                "zeroblob(32),'module',zeroblob(32),zeroblob(32),1"
            };
            conn.execute_batch(&format!("INSERT INTO {table}({ids},key_digest,kind,family,rel_path,blob_oid,start_byte,end_byte,digest,drop_owning_unit,drop_module_path,drop_identity_digest,drop_config_digest,drop_proof_version) VALUES({values},randomblob(32),'lookup','{family}','lib.rs','1111111111111111111111111111111111111111',4,8,zeroblob(32),{typed});")).unwrap();
        }
    }
    let drop_rows = |conn: &Connection| {
        ["policy_read_keys", "class_set_summary_reads"].map(|table| {
            conn.prepare(&format!("SELECT family,hex(key_digest),rel_path,blob_oid,start_byte,end_byte,hex(digest),hex(drop_owning_unit),drop_module_path,hex(drop_identity_digest),hex(drop_config_digest),drop_proof_version FROM {table} WHERE family IN ('rust_drop_subject','rust_drop_inventory') ORDER BY family"))
                .unwrap().query_map([], |row| (0..12).map(|i| row.get::<_,rusqlite::types::Value>(i)).collect::<rusqlite::Result<Vec<_>>>()).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
        })
    };
    let original_drop_rows = drop_rows(&conn);
    validate_foreign_keys(&conn).unwrap();
    let unaffected = raw_schema_object_definitions(&conn)
        .unwrap()
        .into_iter()
        .filter(|(kind, name, _)| {
            !(kind == "table"
                && ["policy_read_keys", "class_set_summary_reads"].contains(&name.as_str()))
        })
        .collect::<Vec<_>>();
    let before = conn.query_row("SELECT hex(key_digest),kind,languages,rel_path,blob_oid FROM policy_read_keys WHERE read_id=55", [], |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?))).unwrap();
    conn.execute("VACUUM INTO ?1", [path.to_str().unwrap()])
        .unwrap();
    drop(conn);
    let mut conn = Connection::open(&path).unwrap();
    configure_connection(&mut conn).unwrap();
    conn.execute_batch("PRAGMA foreign_keys=OFF; BEGIN")
        .unwrap();
    conn.execute_batch(include_str!(
        "../../../migrations/cache/0491-selected-receiver-proof-reads.sql"
    ))
    .unwrap();
    assert_eq!(conn.query_row("SELECT COUNT(*) FROM pragma_table_info('policy_read_keys') WHERE name='selected_application_digest'", [], |r| r.get::<_,i64>(0)).unwrap(), 1);
    conn.execute_batch("ROLLBACK; PRAGMA foreign_keys=ON")
        .unwrap();
    assert_eq!(conn.query_row("SELECT COUNT(*) FROM pragma_table_info('policy_read_keys') WHERE name='selected_application_digest'", [], |r| r.get::<_,i64>(0)).unwrap(), 0);
    conn.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
    conn.execute_batch(include_str!(
        "../../../migrations/cache/0491-selected-receiver-proof-reads.sql"
    ))
    .unwrap();
    conn.pragma_update(None, "user_version", 491).unwrap();
    // Compare right after 0491, before migrate() applies anything later:
    // every later migration may change other tables, and this check is only
    // about what 0491 itself rewrites.
    let actual = raw_schema_object_definitions(&conn)
        .unwrap()
        .into_iter()
        .filter(|(kind, name, _)| {
            !(kind == "table"
                && ["policy_read_keys", "class_set_summary_reads"].contains(&name.as_str()))
        })
        .collect::<Vec<_>>();
    assert_eq!(
        unaffected, actual,
        "only the two general ledger table definitions change"
    );
    for table in ["policy_read_keys", "class_set_summary_reads"] {
        let (ids, values) = if table == "policy_read_keys" {
            ("read_id", "58")
        } else {
            ("summary_id,read_ordinal", "44,3")
        };
        conn.execute_batch(&format!("INSERT INTO {table}({ids},key_digest,kind,family,languages,rel_path,blob_oid,digest,parse_variant_kind,selected_receiver_question,selected_resolution_epoch,selected_application_digest) VALUES({values},randomblob(32),'lookup','selected_receiver_proof','csharp','C.cs','1111111111111111111111111111111111111111',zeroblob(32),'empty','owner_application','epoch',zeroblob(32));")).unwrap();
    }
    conn.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
    migrate(&mut conn).unwrap();
    assert_eq!(
        cache_migration_version(&conn).unwrap(),
        CURRENT_MIGRATION_VERSION
    );
    let after = conn.query_row("SELECT hex(key_digest),kind,languages,rel_path,blob_oid FROM policy_read_keys WHERE read_id=55", [], |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?))).unwrap();
    assert_eq!(before, after);
    assert_eq!(
        conn.query_row(
            "SELECT COUNT(*) FROM policy_unit_reads WHERE unit_id=66 AND read_id=55",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
    assert_eq!(conn.query_row("SELECT COUNT(*) FROM class_set_summary_reads WHERE summary_id=44 AND read_ordinal=0 AND kind='file'", [], |r| r.get::<_,i64>(0)).unwrap(),1);
    validate_foreign_keys(&conn).unwrap();
    assert!(current_schema_shape_is_valid(&conn).unwrap());
    drop(conn);
    let mut reopened = Connection::open(&path).unwrap();
    configure_connection(&mut reopened).unwrap();
    migrate(&mut reopened).unwrap();
    validate_foreign_keys(&reopened).unwrap();
    assert_eq!(drop_rows(&reopened), original_drop_rows);
    assert_eq!(provider_row(&reopened), original_provider_row);
    verify_upgraded_store(&reopened, &path).unwrap();
    for table in ["policy_read_keys", "class_set_summary_reads"] {
        assert_eq!(reopened.query_row(&format!("SELECT selected_receiver_question,selected_resolution_epoch,selected_application_digest FROM {table} WHERE family='selected_receiver_proof'"), [], |row| Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?,row.get::<_,Vec<u8>>(2)?))).unwrap(), ("owner_application".into(),"epoch".into(),vec![0;32]));
    }

    assert_eq!(
        reopened
            .query_row(
                "SELECT COUNT(*) FROM policy_unit_reads WHERE unit_id=66 AND read_id=55",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
}

#[test]
fn selected_receiver_proof_schema_checks_both_general_carriers() {
    let conn = test_connection_through_490();
    conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
    conn.execute_batch(include_str!(
        "../../../migrations/cache/0491-selected-receiver-proof-reads.sql"
    ))
    .unwrap();
    for table in ["policy_read_keys", "class_set_summary_reads"] {
        for tag in [
            "owner_application",
            "current_instance_transfer",
            "base_receiver_context",
        ] {
            let prefix = if table == "class_set_summary_reads" {
                "summary_id,read_ordinal,"
            } else {
                ""
            };
            let ids = if table == "class_set_summary_reads" {
                "44,0,"
            } else {
                ""
            };
            let extra = if tag == "current_instance_transfer" {
                "zeroblob(32),zeroblob(32)"
            } else {
                "NULL,NULL"
            };
            let application = if tag == "base_receiver_context" {
                "NULL"
            } else {
                "zeroblob(32)"
            };
            let reference = if tag == "base_receiver_context" {
                "zeroblob(32)"
            } else {
                "NULL"
            };
            let insert = format!(
                "INSERT INTO {table}({prefix}key_digest,kind,family,languages,rel_path,blob_oid,digest,parse_variant_kind,selected_receiver_question,selected_resolution_epoch,selected_application_digest,selected_receiver_digest,selected_transfer_rule_digest,selected_reference_digest) VALUES({ids}randomblob(32),'lookup','selected_receiver_proof','csharp','C.cs','1111111111111111111111111111111111111111',zeroblob(32),'empty','{tag}','epoch',{application},{extra},{reference})"
            );
            conn.execute_batch("SAVEPOINT shape").unwrap();
            conn.execute_batch(&insert).unwrap();
            for change in [
                "selected_receiver_question=NULL",
                "selected_receiver_question='other'",
                "selected_resolution_epoch=NULL",
                "selected_resolution_epoch=''",
                "selected_application_digest=zeroblob(31)",
                "blob_oid=NULL",
                "rel_path=''",
                "languages=''",
                "languages='csharp,rust'",
                "parse_variant_kind=NULL",
                "parse_variant_digest=zeroblob(32)",
                "name='payload'",
                "subject=zeroblob(32)",
                "index_key=x'00'",
                "start_byte=0,end_byte=0",
            ] {
                assert!(
                    conn.execute_batch(&format!(
                        "UPDATE {table} SET {change} WHERE family='selected_receiver_proof'"
                    ))
                    .is_err(),
                    "{table}/{tag}: {change}"
                );
            }
            for change in if tag == "base_receiver_context" {
                [
                    "selected_reference_digest=NULL",
                    "selected_reference_digest=zeroblob(31)",
                    "selected_application_digest=zeroblob(32)",
                ]
            } else {
                [
                    "selected_application_digest=NULL",
                    "selected_application_digest=zeroblob(31)",
                    "selected_reference_digest=zeroblob(32)",
                ]
            } {
                assert!(
                    conn.execute_batch(&format!(
                        "UPDATE {table} SET {change} WHERE family='selected_receiver_proof'"
                    ))
                    .is_err(),
                    "{table}/{tag}: {change}"
                );
            }
            let change = if tag == "owner_application" || tag == "base_receiver_context" {
                "selected_receiver_digest=zeroblob(32)"
            } else {
                "selected_transfer_rule_digest=NULL"
            };
            assert!(
                conn.execute_batch(&format!(
                    "UPDATE {table} SET {change} WHERE family='selected_receiver_proof'"
                ))
                .is_err()
            );
            conn.execute_batch("ROLLBACK TO shape; RELEASE shape")
                .unwrap();
        }
    }
    assert!(conn.execute_batch("INSERT INTO class_set_procedure_surface_reads(surface_id,read_ordinal,key_digest,kind,family,rel_path,subject,start_byte,end_byte,digest,site_ordinal) VALUES(1,0,zeroblob(32),'lookup','selected_receiver_proof','C.cs',zeroblob(32),0,1,zeroblob(32),0)").is_err(), "dispatch-only table must remain narrow");
}

#[test]
fn selected_set_completeness_populated_upgrade_and_old_writer_paths() {
    // This is a populated upgrade: the migration never backfills certificates.
    let conn = test_connection_through_migration(447);
    let workspace = "a".repeat(64);
    conn.execute(
        "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(?1,'csharp',0,1)",
        [&workspace],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO workspace_heads VALUES(?1,'csharp',0,1)",
        [&workspace],
    )
    .unwrap();
    conn.execute("INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from) VALUES(1,?1,'csharp',0,'App.cs',?2,?3,1)",params![workspace,"1".repeat(40),"0".repeat(64)]).unwrap();
    conn.execute(
        "INSERT INTO csharp_file_version_decisions VALUES(1,zeroblob(32),zeroblob(32))",
        [],
    )
    .unwrap();
    conn.execute_batch(include_str!(
        "../../../migrations/cache/0466-selected-set-completeness.sql"
    ))
    .unwrap();
    validate_foreign_keys(&conn).unwrap();
    let count = || {
        conn.query_row(
            "SELECT count(*) FROM workspace_selected_set_completeness",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap()
    };
    let certify = || {
        conn.execute(
            "INSERT OR IGNORE INTO workspace_selected_set_completeness VALUES(?1,'csharp',0,1)",
            [&workspace],
        )
        .unwrap();
    };
    assert_eq!(count(), 0);
    for recursive in [false, true] {
        conn.pragma_update(None, "recursive_triggers", recursive)
            .unwrap();
        for statement in [
            "INSERT OR REPLACE INTO csharp_file_version_decisions VALUES(1,zeroblob(32),zeroblob(32))",
            "INSERT INTO csharp_file_version_decisions VALUES(1,zeroblob(32),zeroblob(32)) ON CONFLICT(file_version_id) DO UPDATE SET assignment_digest=excluded.assignment_digest",
            "UPDATE csharp_file_version_decisions SET decision_digest=zeroblob(32) WHERE file_version_id=1",
            "DELETE FROM csharp_file_version_decisions WHERE file_version_id=1",
        ] {
            conn.execute("INSERT OR IGNORE INTO csharp_file_version_decisions VALUES(1,zeroblob(32),zeroblob(32))",[]).unwrap();
            certify();
            conn.execute_batch(statement).unwrap();
            assert_eq!(count(), 0, "{statement}; recursive={recursive}");
        }
        certify();
        conn.execute(
            "UPDATE workspace_file_versions SET projection_digest=?1 WHERE file_version_id=1",
            ["2".repeat(64)],
        )
        .unwrap();
        assert_eq!(count(), 0);
        certify();
        conn.execute("INSERT INTO workspace_heads VALUES(?1,'csharp',0,1) ON CONFLICT(workspace_id,lang,generation) DO UPDATE SET revision=excluded.revision",[&workspace]).unwrap();
        assert_eq!(count(), 0);
        certify();
        conn.execute(
            "UPDATE workspace_revisions SET revision=revision WHERE workspace_id=?1",
            [&workspace],
        )
        .unwrap();
        assert_eq!(count(), 0);
        // Replacement of a source version cascades decision deletion even if
        // SQLite's implicit REPLACE delete triggers are disabled.
        certify();
        conn.execute("INSERT OR REPLACE INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from) VALUES(1,?1,'csharp',0,'App.cs',?2,?3,1)",params![workspace,"1".repeat(40),"0".repeat(64)]).unwrap();
        assert_eq!(count(), 0);
        validate_foreign_keys(&conn).unwrap();
    }
    conn.execute("INSERT INTO csharp_compilation_sets(set_id,workspace_id,lang,generation,derivation_identity,input_digest,output_digest,gaps) VALUES(1,?1,'csharp',0,zeroblob(32),zeroblob(32),zeroblob(32),jsonb('[]'))",[&workspace]).unwrap();
    // A second selection pins the set while REPLACE deletes/reinserts the
    // first one. The existing owner GC deletes an unselected set immediately.
    conn.execute(
        "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(?1,'csharp',0,2)",
        [&workspace],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO csharp_compilation_selections VALUES(?1,'csharp',0,2,1)",
        [&workspace],
    )
    .unwrap();
    for statement in [
        "INSERT OR REPLACE INTO csharp_compilation_selections VALUES(?1,'csharp',0,1,1)",
        "INSERT INTO csharp_compilation_selections VALUES(?1,'csharp',0,1,1) ON CONFLICT(workspace_id,lang,generation,revision) DO UPDATE SET set_id=excluded.set_id",
        "UPDATE csharp_compilation_selections SET set_id=set_id WHERE workspace_id=?1 AND revision=1",
        "DELETE FROM csharp_compilation_selections WHERE workspace_id=?1 AND revision=1",
    ] {
        conn.execute(
            "INSERT OR IGNORE INTO csharp_compilation_selections VALUES(?1,'csharp',0,1,1)",
            [&workspace],
        )
        .unwrap();
        certify();
        conn.execute(statement, [&workspace]).unwrap();
        assert_eq!(count(), 0, "{statement}");
    }
    for statement in [
        "INSERT OR REPLACE INTO workspace_source_refusals VALUES(?1,'csharp',0,'Refused.cs','1111111111111111111111111111111111111111',jsonb('{}'),1,NULL)",
        "UPDATE workspace_source_refusals SET reason=jsonb(json_object('changed',1)) WHERE workspace_id=?1",
        "DELETE FROM workspace_source_refusals WHERE workspace_id=?1",
    ] {
        conn.execute("INSERT OR IGNORE INTO workspace_source_refusals VALUES(?1,'csharp',0,'Refused.cs','1111111111111111111111111111111111111111',jsonb('{}'),1,NULL)",[&workspace]).unwrap();
        certify();
        conn.execute(statement, [&workspace]).unwrap();
        assert_eq!(count(), 0, "{statement}");
    }
    conn.execute(
        "INSERT INTO csharp_compilation_selections VALUES(?1,'csharp',0,1,1)",
        [&workspace],
    )
    .unwrap();
    certify();
    conn.execute("DELETE FROM csharp_compilation_sets WHERE set_id=1", [])
        .unwrap();
    assert_eq!(
        count(),
        0,
        "FK cascade deletes invalidate selection certificates"
    );
    conn.pragma_update(None, "recursive_triggers", true)
        .unwrap();
    certify();
    conn.execute(
        "INSERT OR IGNORE INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(?1,'csharp',0,2)",
        [&workspace],
    )
    .unwrap();
    conn.execute(
        "UPDATE workspace_file_versions SET valid_until=2 WHERE file_version_id=1",
        [],
    )
    .unwrap();
    conn.execute(
        "UPDATE workspace_heads SET revision=2 WHERE workspace_id=?1",
        [&workspace],
    )
    .unwrap();
    assert_eq!(
        count(),
        1,
        "closing a version at NEW does not alter frozen OLD"
    );
    conn.execute(
        "DELETE FROM workspace_file_versions WHERE file_version_id=1",
        [],
    )
    .unwrap();
    assert_eq!(
        count(),
        0,
        "retraction invalidates the frozen selection too"
    );
    validate_foreign_keys(&conn).unwrap();
    for revision in 3..103 {
        conn.execute(
            "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(?1,'csharp',0,?2)",
            params![workspace, revision],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO workspace_selected_set_completeness VALUES(?1,'csharp',0,?2)",
            params![workspace, revision],
        )
        .unwrap();
    }
    validate_foreign_keys(&conn).unwrap();
    let trigger_sql = conn
        .prepare("SELECT name,sql FROM sqlite_master WHERE type='trigger' AND name LIKE 'selected_set_completeness_%' ORDER BY name")
        .unwrap().query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))
        .unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
    for state in crate::cache_gc::PlannerStatisticsState::BOTH {
        state.install(&conn);
        for (name, sql) in &trigger_sql {
            // Plan the actual migration statements, substituting a concrete
            // trigger row only for SQLite's OLD/NEW pseudo tables.
            let body = sql
                .split_once("BEGIN")
                .unwrap()
                .1
                .rsplit_once("END")
                .unwrap()
                .0;
            for statement in body
                .split(';')
                .filter(|statement| !statement.trim().is_empty())
            {
                let mut statement = statement.to_owned();
                for owner in ["OLD", "NEW"] {
                    for (column, value) in [
                        ("file_version_id", "1"),
                        ("workspace_id", "?1"),
                        ("projection_digest", "'digest'"),
                        ("generation", "0"),
                        ("valid_until", "NULL"),
                        ("valid_from", "1"),
                        ("file_present", "1"),
                        ("input_kind", "'source'"),
                        ("rel_path", "'App.cs'"),
                        ("blob_oid", "'oid'"),
                        ("revision", "1"),
                        ("reason", "'{}'"),
                        ("lang", "'csharp'"),
                    ] {
                        statement = statement.replace(&format!("{owner}.{column}"), value);
                    }
                }
                let mut query = conn
                    .prepare(&format!("EXPLAIN QUERY PLAN {statement}"))
                    .unwrap();
                let parameters = (query.parameter_count() != 0).then_some(&workspace);
                let plan = query
                    .query_map(rusqlite::params_from_iter(parameters), |row| {
                        row.get::<_, String>(3)
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                assert!(
                    plan.iter().any(|line| line
                        .contains("SEARCH workspace_selected_set_completeness USING PRIMARY KEY")),
                    "{state:?} {name}: {plan:?}"
                );
                assert!(
                    !plan.iter().any(|line| line
                        .contains("SCAN workspace_selected_set_completeness")
                        || line.contains("AUTOMATIC")),
                    "{state:?} {name}: {plan:?}"
                );
            }
        }
    }
}

#[test]
fn selected_set_completeness_classifies_every_enumerating_trigger_column() {
    let conn = test_connection_through_migration(CURRENT_MIGRATION_VERSION);
    // Publication-only inventory refill; no ChangedFacts/census dependency.
    let exemptions = std::collections::BTreeMap::from([(
        "workspace_file_versions",
        std::collections::BTreeSet::from(["definition_inventory_state".to_owned()]),
    )]);
    let triggers = conn
        .prepare(
            "SELECT tbl_name, sql FROM sqlite_master WHERE type='trigger' \
             AND name LIKE 'selected_set_completeness_%_update' ORDER BY name",
        )
        .unwrap()
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    let mut enumerating = std::collections::BTreeSet::new();
    for (table, sql) in triggers {
        // Triggers that invalidate on every update enumerate nothing and cannot
        // silently exempt a new column.
        if !sql.contains("IS NEW.") {
            continue;
        }
        enumerating.insert(table.clone());
        // Derive identity columns from the actual installed trigger, so deleting
        // an identity comparison also requires an explicit exemption decision.
        let tokens = sql
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .filter(|token| !token.is_empty())
            .collect::<Vec<_>>();
        let identity = tokens
            .windows(2)
            .filter(|pair| pair[0] == "OLD" || pair[0] == "NEW")
            .map(|pair| pair[1].to_owned())
            .collect::<std::collections::BTreeSet<_>>();
        let exempt = exemptions.get(table.as_str()).cloned().unwrap_or_default();
        assert!(identity.is_disjoint(&exempt), "{table}");
        let classified = identity
            .union(&exempt)
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        let columns = conn
            .prepare(&format!("PRAGMA table_info({table})"))
            .unwrap()
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .collect::<rusqlite::Result<std::collections::BTreeSet<_>>>()
            .unwrap();
        assert_eq!(
            columns, classified,
            "{table}: classify every new column as trigger identity or an explicit exemption"
        );
    }
    assert_eq!(
        enumerating,
        std::collections::BTreeSet::from([
            "workspace_file_versions".to_owned(),
            "workspace_source_refusals".to_owned()
        ]),
        "a new column-enumerating trigger needs its table classified here"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13416: upgraded stores need seeded per-revision selection epochs without losing input rows"
)]
fn workspace_selection_epoch_migration_seeds_existing_revisions() {
    let migration_index = POST_BASELINE_MIGRATIONS
        .iter()
        .position(|migration| migration.version == 480)
        .unwrap();
    let conn =
        test_connection_through_migration(POST_BASELINE_MIGRATIONS[migration_index - 1].version);
    let workspace = "a".repeat(64);
    conn.execute(
        "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(?1,'rust',0,1), (?1,'java',0,2)",
        [&workspace],
    )
    .unwrap();
    conn.execute_batch(POST_BASELINE_MIGRATIONS[migration_index].sql)
        .unwrap();
    let seeded: Vec<(String, i64, i64)> = conn
        .prepare("SELECT lang,revision,epoch FROM workspace_selection_epochs ORDER BY lang")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(seeded, [("java".into(), 2, 1), ("rust".into(), 1, 1)]);
    assert_eq!(
        conn.query_row("SELECT count(*) FROM workspace_revisions", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        2
    );
    let tables: Vec<String> = conn
        .prepare("SELECT DISTINCT tbl_name FROM sqlite_schema WHERE type='trigger' AND name GLOB 'workspace_selection_epochs_*' ORDER BY tbl_name")
        .unwrap().query_map([], |row| row.get(0)).unwrap()
        .collect::<rusqlite::Result<_>>().unwrap();
    assert_eq!(
        tables,
        [
            "resolution_producer_epochs",
            "resolution_unit_summaries",
            "resolution_unit_summary_dependencies",
            "resolution_unit_summary_versions",
            "rust_resolution_unit_summary_contexts",
            "rust_resolution_unit_summary_versions"
        ]
    );
    // Later migrations may land while this compatible addition is queued.
    // Check this migration's data effect above, then compare the whole schema.
    for migration in &POST_BASELINE_MIGRATIONS[migration_index + 1..] {
        conn.execute_batch(migration.sql).unwrap();
    }
    validate_foreign_keys(&conn).unwrap();
    assert_eq!(
        schema_object_definitions_sha256(&conn).unwrap(),
        CURRENT_SCHEMA_OBJECTS_SHA256
    );
}
