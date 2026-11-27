use super::{
    migrate, open_in_memory_cache, test_connection_through_migration, verify_upgraded_store,
};
use crate::cache_gc::{refresh_planner_statistics, with_representative_statistics};
use brokk_bifrost_test_macros::hardwon;
use rusqlite::{Connection, config::DbConfig, params_from_iter};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const EXISTING_SCANS: &[&str] = &[
    // Pre-existing child scans, tracked in #14659.
    "csharp_compilations <- csharp_project_references(target_compilation_id)",
    "resolution_identities <- resolution_deferred_member_owners(lookup)",
    "resolution_identities <- resolution_intrinsic_seed_identities(identity_id)",
    "resolution_identities <- resolution_node_catalog(semantic_shared_identity)",
    "resolution_identities <- resolution_path_endpoint_headers(identity_id)",
    "resolution_identities <- resolution_path_terminal_headers(identity_id)",
    "resolution_identities <- resolution_paths(end_lead_identity)",
    "resolution_identities <- resolution_paths(root_terminal)",
    "resolution_identities <- resolution_paths(start_lead_identity)",
    "resolution_identities <- resolution_qualified_routes(lookup)",
    "resolution_identities <- resolution_qualified_routes(source_lookup)",
    "resolution_identities <- resolution_typed_fact_lookups(identity_id)",
    "resolution_identities <- resolution_unit_summary_exports(alias_identity_id)",
    "resolution_identities <- resolution_unit_summary_exports(identity_id)",
    "resolution_identities <- rust_resolution_unit_summary_effective_bindings(target_identity_id)",
    "resolution_identities <- rust_resolution_unit_summary_exports(alias_identity_id)",
    "resolution_identities <- rust_resolution_unit_summary_exports(identity_id)",
    "resolution_identities <- rust_resolution_unit_summary_import_route_provenance(target_identity_id)",
    "resolution_identities <- rust_resolution_unit_summary_trait_endpoints(target_identity_id)",
    "resolution_unit_summaries <- resolution_unit_summary_consumed_units(consumed_summary_id)",
    "resolution_unit_summaries <- rust_resolution_unit_summary_versions(summary_id)",
    "rust_crate_binding_owners <- rust_crate_binding_owners(parent_owner_id)",
    "workspace_file_versions <- jvm_context_gaps(input_file_version_id)",
    "workspace_file_versions <- jvm_projects(pom_file_version_id)",
    "workspace_file_versions <- jvm_source_root_files(source_file_version_id)",
    "workspace_file_versions <- rust_crate_versions(manifest_file_version_id)",
    "workspace_file_versions <- rust_resolution_unit_summary_versions(manifest_file_version_id)",
];

const WHOLE_BLOB_PROBES: &[(&str, &str, &str)] = &[
    (
        "policy_units",
        "policy_units_seed_blob",
        "seed_blob_id=? AND lang=?",
    ),
    (
        "rust_crate_binding_alternatives",
        "rust_crate_binding_alternatives_declaration_blob",
        "declaration_blob_id=?",
    ),
    (
        "rust_crate_binding_owners",
        "rust_crate_binding_owners_blob",
        "blob_id=?",
    ),
    (
        "rust_crate_binding_provenance",
        "rust_crate_binding_provenance_blob",
        "blob_id=?",
    ),
    (
        "rust_crate_container_members",
        "rust_crate_container_members_blob",
        "blob_id=?",
    ),
    (
        "rust_crate_glob_imports",
        "rust_crate_glob_imports_blob",
        "blob_id=?",
    ),
    ("rust_crate_imports", "rust_crate_imports_blob", "blob_id=?"),
    (
        "rust_crate_inactive_placements",
        "rust_crate_inactive_placements_blob",
        "blob_id=?",
    ),
];

const FRAGMENT_PROBES: &[(&str, &str, &str)] = &[
    (
        "resolution_path_endpoint_headers",
        "resolution_path_endpoint_headers_blob",
        "blob_id=?",
    ),
    (
        "rust_crate_root_references",
        "rust_crate_root_references_blob",
        "blob_id=?",
    ),
    (
        "rust_crate_unresolved_trait_impls",
        "rust_crate_unresolved_trait_impls_impl",
        "impl_blob_id=?",
    ),
];

/// Indexes 0532 creates on tables that the later Rust topology migration drops
/// and recreates (it recreates the indexes too, but not their statistics).
const REBUILT_BY_TOPOLOGY_MIGRATION: &[&str] = &[
    "rust_crate_binding_alternatives_declaration_blob",
    "rust_crate_unresolved_trait_impls_impl",
];

#[test]
fn foreign_key_child_lookups_use_indexed_searches() {
    let fresh = open_in_memory_cache();
    let mut migrated = test_connection_through_migration(516);
    migrate(&mut migrated).unwrap();

    for (origin, conn) in [("fresh", fresh), ("migrated", migrated)] {
        assert!(
            conn.pragma_query_value(None, "foreign_keys", |row| row.get::<_, bool>(0))
                .unwrap()
        );

        let mut statement = conn
            .prepare(
                "SELECT child.name, fk.id, fk.\"table\", fk.\"from\"
                 FROM sqlite_schema AS child
                 JOIN pragma_foreign_key_list(child.name) AS fk
                 WHERE child.type = 'table'
                 ORDER BY child.name, fk.id, fk.seq",
            )
            .unwrap();
        let entries = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })
            .unwrap();
        let mut keys = BTreeMap::<_, Vec<_>>::new();
        for entry in entries {
            let (child, id, parent, column) = entry.unwrap();
            keys.entry((child, id, parent)).or_default().push(column);
        }

        let mut scans = BTreeMap::new();
        for ((child, _, parent), columns) in keys {
            let conditions = columns
                .iter()
                .map(|column| format!("{} = ?", quote_identifier(column)))
                .collect::<Vec<_>>()
                .join(" AND ");
            let sql = format!(
                "EXPLAIN QUERY PLAN SELECT 1 FROM {} WHERE {conditions}",
                quote_identifier(&child)
            );
            let plan = explain(&conn, &sql, columns.len());
            if plan.iter().any(|detail| detail.starts_with("SCAN ")) {
                scans.insert(format!("{parent} <- {child}({})", columns.join(",")), plan);
            }
        }
        let actual: BTreeSet<_> = scans.keys().map(String::as_str).collect();
        let expected: BTreeSet<_> = EXISTING_SCANS.iter().copied().collect();
        let added: Vec<_> = actual
            .difference(&expected)
            .map(|key| (key, &scans[*key]))
            .collect();
        let removed: Vec<_> = expected.difference(&actual).collect();
        assert!(
            added.is_empty() && removed.is_empty(),
            "{origin} foreign-key lookups. New scans: {added:?}. Remove these indexed lookups from the allowlist: {removed:?}"
        );
    }
}

#[test]
#[hardwon("#11173: placement route products must follow both content owners and revision coverage")]
fn rust_placement_root_route_cascades() {
    for (delete, expected) in [
        ("DELETE FROM blobs WHERE id=1", (0, 1, 0, 0, 1)),
        (
            "DELETE FROM resolution_unit_summaries WHERE summary_id=1",
            (1, 0, 0, 0, 1),
        ),
        ("DELETE FROM workspace_revisions", (1, 1, 1, 1, 0)),
    ] {
        let conn = open_in_memory_cache();
        conn.execute_batch(
            "INSERT INTO blobs(id,blob_oid,lang) VALUES(1,printf('%040x',1),'rust');
             INSERT INTO resolution_unit_summaries(
                  summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,
                  derivation_identity,complete,output_digest,publication_state
             ) VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',
                      zeroblob(32),1,zeroblob(32),'complete');
             INSERT INTO workspace_revisions(workspace_id,lang,generation,revision)
             VALUES(printf('%064x',1),'rust',0,1);
             INSERT INTO rust_placement_root_route_publications
             VALUES(printf('%064x',1),'rust',0,1,0,zeroblob(32),zeroblob(32),1);
             INSERT INTO rust_placement_root_route_seals
             VALUES(1,'src/lib.rs',1,zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),
                    1,1,1,226);
             INSERT INTO rust_placement_root_routes
             VALUES(1,'src/lib.rs',1,zeroblob(32),0,'crate',0,0,zeroblob(32),'crate','item');",
        )
        .unwrap();
        let rows = crate::cache_blob_cost::rust_placement_root_route_cascade_rows_sql("1");
        let bytes =
            crate::cache_blob_cost::rust_placement_root_route_cascade_payload_bytes_sql("1");
        let cost = conn
            .query_row(&format!("SELECT {rows}, {bytes}"), [], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
            })
            .unwrap();
        assert_eq!(cost, (2, 226));

        conn.execute_batch(
            "INSERT INTO rust_placement_root_route_seals
             SELECT summary_id,rel_path,blob_id,CAST(printf('%032d',1) AS BLOB),derivation_identity,
                    interior_digest,placement_digest,placement_count,source_route_count,
                    route_count,payload_bytes
             FROM rust_placement_root_route_seals;
             INSERT INTO rust_placement_root_routes
             SELECT summary_id,rel_path,blob_id,CAST(printf('%032d',1) AS BLOB),member_ordinal,
                    module_path,route_key,reference_source_site,target_unit_key,target_module_path,target_name
             FROM rust_placement_root_routes;",
        ).unwrap();
        assert_eq!(
            crate::cache_gc::prune_dead_rust_root_authorities(&conn).unwrap(),
            1
        );
        let digests: (Vec<u8>, Vec<u8>) = conn
            .query_row(
                "SELECT (SELECT authority_digest FROM rust_placement_root_route_seals),
                    (SELECT authority_digest FROM rust_placement_root_routes)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(digests, (vec![0; 32], vec![0; 32]));

        conn.execute(delete, []).unwrap();
        let counts: (i64, i64, i64, i64, i64) = conn
            .query_row(
                "SELECT (SELECT count(*) FROM blobs),
                        (SELECT count(*) FROM resolution_unit_summaries),
                        (SELECT count(*) FROM rust_placement_root_route_seals),
                        (SELECT count(*) FROM rust_placement_root_routes),
                        (SELECT count(*) FROM rust_placement_root_route_publications)",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(counts, expected, "{delete}");
    }
}

#[test]
#[hardwon("#14654: resolution fragment replacement scanned three entire foreign-key child tables")]
fn cascade_indexes_apply_idempotently_and_avoid_blob_delete_scans() {
    let fresh = open_in_memory_cache();
    let migrated = test_connection_through_migration(516);
    let indexed = test_connection_through_migration(518);
    // The provisional schema supplied only the three resolution indexes.
    // Replaying 532 must keep them and apply the eight whole-blob indexes.
    indexed
        .execute_batch(
            "CREATE INDEX resolution_path_endpoint_headers_blob
               ON resolution_path_endpoint_headers(blob_id);
             CREATE INDEX rust_crate_root_references_blob
               ON rust_crate_root_references(blob_id);
             CREATE INDEX rust_crate_unresolved_trait_impls_impl
               ON rust_crate_unresolved_trait_impls(impl_blob_id);",
        )
        .unwrap();
    // Use a revision below 532 so the migrator reencounters the index DDL.
    indexed.pragma_update(None, "user_version", 519).unwrap();

    for (origin, mut conn) in [
        ("fresh", fresh),
        ("migrated", migrated),
        ("three pre-existing indexes", indexed),
    ] {
        conn.execute_batch(
            "WITH RECURSIVE ids(id) AS (VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < 64)
             INSERT INTO blobs(id, blob_oid, lang) SELECT id, printf('%040x', id), 'rust' FROM ids;
             INSERT INTO resolution_fragment_interiors(
                 blob_id, lang, semantic_language, producer_epoch, interior_digest,
                 expected_semantic_site_count, logical_rows, payload_bytes, publication_state
             )
             SELECT id, lang, lang, 'cascade-test', zeroblob(32), 0, 1, 0, 'building' FROM blobs;
             INSERT INTO resolution_path_endpoint_headers(
                 blob_id, direction, identity_id, symbol_fixed_count, open_tail
             )
             SELECT id, 'forward', NULL, 0, 0 FROM blobs;",
        )
        .unwrap();
        populate_policy_units(&conn);
        seed_rust_topology_rows(&conn);
        if origin == "three pre-existing indexes" {
            // Upgrade a populated store that already has statistics for the
            // competing indexes. In particular, the old 13-row placement
            // estimate can make the planner scan instead of seeking.
            install_blob_probe_statistics(&conn);
            conn.pragma_update(None, "analysis_limit", 17).unwrap();
        }
        // Both historical stores upgrade in place. This test's hard-won
        // invariant (#14654) is that the cascade indexes apply idempotently
        // and avoid blob-delete scans; every plan check below keeps it. It
        // does not require Rust topology rows to survive: M5's topology
        // migration withdraws them on purpose. The non-Rust fragment rows
        // survive, and the historical stores are seeded again in the current
        // shape before the plan checks.
        migrate(&mut conn).unwrap();
        verify_upgraded_store(&conn, Path::new(origin)).unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_fragment_interiors
                 JOIN resolution_path_endpoint_headers USING (blob_id)
                 JOIN policy_units ON seed_blob_id = blob_id",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            64,
            "{origin} lost populated non-Rust fragment rows on upgrade"
        );
        if origin != "fresh" {
            for (table, _, _) in WHOLE_BLOB_PROBES.iter().chain(FRAGMENT_PROBES) {
                if table.starts_with("rust_crate_") {
                    assert_eq!(
                        conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                            .get::<_, i64>(0))
                            .unwrap(),
                        0,
                        "{origin}: the Rust topology migration withdraws {table}"
                    );
                }
            }
            seed_rust_topology_rows(&conn);
        }
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_fragment_interiors
                 JOIN resolution_path_endpoint_headers USING (blob_id)
                 JOIN rust_crate_root_references USING (blob_id)
                 JOIN rust_crate_unresolved_trait_impls ON impl_blob_id = blob_id",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            64,
            "{origin} lacks the populated fragment rows the probes need"
        );
        assert!(
            conn.pragma_query_value(None, "foreign_keys", |row| row.get::<_, bool>(0))
                .unwrap()
        );

        // Include the ON DELETE CASCADE programs as well as the parent FK checks.
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRIGGER_EQP, true)
            .unwrap();
        if origin == "three pre-existing indexes" {
            assert_whole_blob_probes(&conn, origin, "immediately after migration");
            let stat: String = conn
                .query_row(
                    "SELECT stat FROM sqlite_stat1 WHERE idx = 'rust_crate_inactive_placements'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(stat, "13 3 1 1 1 1 1 1");
            assert_eq!(
                conn.pragma_query_value(None, "analysis_limit", |row| row.get::<_, i64>(0))
                    .unwrap(),
                17
            );
            conn.execute_batch(
                "DELETE FROM sqlite_stat1; DELETE FROM sqlite_stat4; ANALYZE sqlite_schema",
            )
            .unwrap();
        }

        assert_eq!(
            crate::cache_gc::planner_statistics_row_count(&conn).unwrap(),
            0,
            "{origin} partial statistics would suppress full repair on writer open"
        );
        for stats in ["without statistics", "after refresh", "representative"] {
            match stats {
                "after refresh" => {
                    assert!(refresh_planner_statistics(&conn).unwrap().stat1_rows > 0);
                }
                "representative" => install_blob_probe_statistics(&conn),
                _ => {}
            }
            assert_whole_blob_probes(&conn, origin, stats);
            let plan = explain(
                &conn,
                "EXPLAIN QUERY PLAN DELETE FROM resolution_fragment_interiors WHERE blob_id = ?1",
                1,
            );
            assert!(
                plan.iter().all(|detail| !detail.starts_with("SCAN ")),
                "{origin} fragment deletion {stats} scans a table: {plan:?}"
            );
            for (table, index, predicate) in FRAGMENT_PROBES {
                let prefix = format!("SEARCH {table} ");
                let seek = format!(" INDEX {index} ({predicate})");
                assert!(
                    plan.iter()
                        .filter(|detail| detail.starts_with(&prefix) && detail.ends_with(&seek))
                        .count()
                        >= 2,
                    "{origin} fragment deletion {stats} does not seek {index} in both the FK check and cascade: {plan:?}"
                );
            }
        }
    }
}

fn assert_whole_blob_probes(conn: &Connection, origin: &str, stats: &str) {
    let blob_plan = explain(
        conn,
        "EXPLAIN QUERY PLAN DELETE FROM blobs WHERE id = ?1",
        1,
    );
    let scans = blob_plan
        .iter()
        .filter(|detail| detail.starts_with("SCAN "))
        .collect::<Vec<_>>();
    assert!(
        scans.is_empty(),
        "{origin} whole blob deletion {stats} scans tables: {scans:?}"
    );
    for (table, index, predicate) in WHOLE_BLOB_PROBES.iter().chain(FRAGMENT_PROBES) {
        let has_representative_stats = WHOLE_BLOB_PROBES.iter().any(|(_, name, _)| name == index);
        if stats == "immediately after migration" && REBUILT_BY_TOPOLOGY_MIGRATION.contains(index) {
            // The table was dropped and recreated empty after 0532 sampled it,
            // so it has no statistics until a build populates and analyzes it.
            // The seek below must not depend on them.
            assert!(
                !conn
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM sqlite_stat1 WHERE idx = ?1)",
                        [index],
                        |row| row.get::<_, bool>(0),
                    )
                    .unwrap(),
                "{origin} {stats}: the rebuilt table of {index} cannot keep statistics"
            );
        } else if stats != "without statistics"
            && (stats != "representative" || has_representative_stats)
        {
            assert!(
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_stat1 WHERE idx = ?1)",
                    [index],
                    |row| row.get::<_, bool>(0),
                )
                .unwrap(),
                "{origin} {stats} planner statistics missing {index}"
            );
        }
        let prefix = format!("SEARCH {table} ");
        let seek = format!(" INDEX {index} ({predicate})");
        let searches = blob_plan
            .iter()
            .filter(|detail| detail.starts_with(&prefix))
            .collect::<Vec<_>>();
        assert!(
            searches.iter().any(|detail| detail.ends_with(&seek))
                && searches.iter().all(|detail| !detail.contains("ANY(")),
            "{origin} whole blob deletion {stats} does not seek directly on {index}: {searches:?}"
        );
    }
}

fn populate_policy_units(conn: &Connection) {
    conn.execute_batch(
        "INSERT INTO policy_units(
            policy_semantic_hash, family, partition_kind, seed_rel_path, seed_blob_oid,
            seed_blob_id, lang, configuration_fingerprint, active_model_set_hash, engine_epoch,
            completion, budget_mode, product_kind, read_set_digest, published_at
         ) SELECT printf('%064x', id), 'match', 'seed', printf('src/%d.rs', id), blob_oid,
                  id, lang, printf('%064x', 1), printf('%064x', 1), printf('%064x', 1),
                  'complete', 'exhaustive', 'rows', zeroblob(32), 0 FROM blobs;",
    )
    .unwrap();
}

/// Seed one Rust topology whose rows reference every blob. The topology
/// migration rebuilds two of these tables with an owner crate key, so the
/// rows follow the shape the store has.
fn seed_rust_topology_rows(conn: &Connection) {
    let current_shape: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('rust_crate_unresolved_trait_impls')
                           WHERE name = 'owner_crate_key')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let (owner_column, owner_value, form_column, form_value) = if current_shape {
        (
            ", owner_crate_key",
            ", zeroblob(32)",
            ", target_form",
            ", 'local_site'",
        )
    } else {
        ("", "", "", "")
    };
    conn.execute_batch(&format!(
        "INSERT INTO rust_crate_topologies(
             topology_id, topology_digest, crate_key, producer_epoch, target_kind,
             crate_name, edition, prelude, cfg_atoms, inventory_complete, publication_state
         )
         VALUES(1, zeroblob(32), zeroblob(32), 'cascade-test', 'lib', 'demo',
                '2021', 'std', jsonb('[]'), 0, 'building');
         INSERT INTO rust_crate_containers(topology_id, container_path, kind, placement)
         VALUES(1, 'crate', 'module', 'root');
         INSERT INTO rust_crate_container_members(topology_id, container_path, blob_id)
         SELECT 1, 'crate', id FROM blobs;
         INSERT INTO rust_crate_root_references(
             topology_id, module_path, blob_id, path_key, reference_source_site,
             target_crate_key, target_module_path, target_name
         )
         SELECT 1, 'crate', id, 0, 0, zeroblob(32), 'crate', 'demo' FROM blobs;
         INSERT INTO rust_crate_unresolved_trait_impls(
             topology_id, owner_module_path, side, spelling, impl_blob_id,
             impl_site, impl_rel_path, reason{owner_column}
         )
         SELECT 1, 'crate', 'trait', 'Display', id, 0, 'src/lib.rs', 'unbound_external'{owner_value}
         FROM blobs;
         INSERT INTO rust_crate_binding_owners(
            owner_id, topology_id, module_path, kind, rel_path, scope_identity,
            blob_id, native_scope, closed
         ) SELECT id, 1, 'crate', 'local', printf('src/%d.rs', id), zeroblob(32), id, 0, 1
           FROM blobs;
         INSERT INTO rust_crate_binding_names(owner_id, namespace, name, complete)
         SELECT id, 'value', 'probe', 1 FROM blobs;
         INSERT INTO rust_crate_binding_alternatives(
            owner_id, namespace, name, target_crate_key, target_module_path, target_name,
            origin, declaration_blob_id, declaration_site, visibility{owner_column}{form_column}
         ) SELECT id, 'value', 'probe', zeroblob(32), 'crate', 'probe',
                  'declaration', id, 0, 'public'{owner_value}{form_value} FROM blobs;
         INSERT INTO rust_crate_binding_provenance(
            topology_id, module_path, blob_id, binder_scope, namespace, bound_name,
            import_ordinal, provider_crate_key, provider_module_path, provider_blob_id,
            provider_binder_scope, provider_name, target_crate_key, target_module_path, target_name
         ) SELECT 1, 'crate', id, 0, 'value', 'probe',
                  0, zeroblob(32), 'crate', id, 0, 'source', zeroblob(32), 'crate', 'probe'
           FROM blobs;
         INSERT INTO rust_crate_glob_imports(
            topology_id, module_path, blob_id, import_ordinal, binder_scope,
            target_crate_key, target_module_path
         ) SELECT 1, 'crate', id, 0, 0, zeroblob(32), 'crate' FROM blobs;
         INSERT INTO rust_crate_imports(
            topology_id, module_path, namespace, bound_name, blob_id, import_ordinal,
            binder_scope, target_crate_key, target_module_path, target_name
         ) SELECT 1, 'crate', 'value', 'probe', id, 0, 0, zeroblob(32), 'crate', 'probe'
           FROM blobs;
         INSERT INTO rust_crate_inactive_placements(
            topology_id, module_path, rel_path, placement, mount_blob_id,
            mount_start_byte, scope_ordinal, blob_id, activation
         ) SELECT 1, 'crate', printf('src/%d.rs', id), 'declared', id, 0, 0, id, 0 FROM blobs;"
    ))
    .unwrap();
}

fn install_blob_probe_statistics(conn: &Connection) {
    with_representative_statistics(conn);
    for (table, _, _) in WHOLE_BLOB_PROBES {
        conn.execute("DELETE FROM sqlite_stat1 WHERE tbl = ?1", [table])
            .unwrap();
    }
    let mut insert = conn
        .prepare(
            "INSERT INTO sqlite_stat1(tbl, idx, stat)
             SELECT ?1, ?2, ?3 WHERE EXISTS (SELECT 1 FROM sqlite_schema WHERE name = ?2)",
        )
        .unwrap();
    for line in include_str!("../../testdata/blob_fk_sqlite_stat1.tsv").lines() {
        if line.starts_with('#') {
            continue;
        }
        let mut fields = line.splitn(3, '\t');
        let (Some(table), Some(index), Some(stat)) = (fields.next(), fields.next(), fields.next())
        else {
            panic!("invalid captured planner statistics: {line}");
        };
        insert.execute((table, index, stat)).unwrap();
    }
    conn.execute_batch("DELETE FROM sqlite_stat4; ANALYZE sqlite_schema")
        .unwrap();
}

fn explain(conn: &Connection, sql: &str, params: usize) -> Vec<String> {
    conn.prepare(sql)
        .unwrap()
        .query_map(
            params_from_iter(std::iter::repeat_n(1_i64, params)),
            |row| row.get::<_, Option<String>>(3),
        )
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
        .into_iter()
        .flatten()
        .collect()
}

fn quote_identifier(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}
