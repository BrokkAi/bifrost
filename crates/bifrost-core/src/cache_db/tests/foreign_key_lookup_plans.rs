use super::open_in_memory_cache;
use brokk_bifrost_test_macros::hardwon;
use rusqlite::{Connection, params_from_iter};
use std::collections::{BTreeMap, BTreeSet};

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
    "workspace_file_versions <- jvm_context_gaps(input_file_version_id)",
    "workspace_file_versions <- jvm_projects(pom_file_version_id)",
    "workspace_file_versions <- jvm_source_root_files(source_file_version_id)",
    "workspace_file_versions <- rust_resolution_unit_summary_versions(manifest_file_version_id)",
];

#[test]
fn foreign_key_child_lookups_use_indexed_searches() {
    let conn = open_in_memory_cache();
    let origin = "fresh";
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

#[test]
#[hardwon("#11173: placement route products must follow both content owners and revision coverage")]
fn rust_placement_root_route_cascades() {
    for (delete, expected) in [
        ("DELETE FROM blobs WHERE id=1", (0, 1, 0, 0, 0)),
        (
            "DELETE FROM resolution_unit_summaries WHERE summary_id=1",
            (1, 0, 0, 0, 0),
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
             SELECT workspace_id,lang,generation,revision,incarnation,zeroblob(32),zeroblob(32),1
             FROM workspace_revision_incarnations WHERE workspace_id=printf('%064x',1);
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
            "INSERT INTO rust_placement_root_route_selections
                (workspace_id,lang,generation,unit_key,rel_path,valid_from,summary_id,blob_id,product_digest)
             VALUES(printf('%064x',1),'rust',0,zeroblob(32),'src/lib.rs',1,1,1,zeroblob(32));
             INSERT INTO rust_placement_root_route_witnesses
                (summary_id,rel_path,blob_id,product_digest,consulted_unit_key,state)
             VALUES(1,'src/lib.rs',1,zeroblob(32),zeroblob(32),'absent');
             INSERT INTO rust_placement_root_route_seals
             SELECT summary_id,rel_path,blob_id,CAST(printf('%032d',1) AS BLOB),derivation_identity,
                    interior_digest,placement_digest,placement_count,source_route_count,
                    route_count,payload_bytes
             FROM rust_placement_root_route_seals;
             INSERT INTO rust_placement_root_routes
             SELECT summary_id,rel_path,blob_id,CAST(printf('%032d',1) AS BLOB),member_ordinal,
                    module_path,route_key,reference_source_site,target_unit_key,target_module_path,target_name
             FROM rust_placement_root_routes;",
        ).unwrap();
        let cost = conn
            .query_row(&format!("SELECT {rows}, {bytes}"), [], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
            })
            .unwrap();
        // Two seals and two routes, plus one interval, witness and revoked
        // certificate. The latter three contribute 142 + 80 + 132 bytes.
        assert_eq!(cost, (7, 806));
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
