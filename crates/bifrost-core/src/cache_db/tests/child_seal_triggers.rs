//! The per-child-table seal immutability triggers are gone (#15587); the
//! header-table seals and the Python summary seals stay.

use super::*;

/// Tables whose seal triggers the migration keeps: the three header tables,
/// and the declaration-visibility and Python summary families.
fn keeps_seal_triggers(table: &str) -> bool {
    matches!(
        table,
        "blob_meta"
            | "blob_optional_fact_manifest"
            | "jvm_external_provider_publications"
            | "source_declaration_visibility_manifests"
            | "python_unit_summary_providers"
    ) || table.starts_with("rust_")
}

#[test]
fn the_migration_chain_keeps_only_header_and_excluded_family_seal_triggers() {
    let conn = create_current_baseline_without_migration();
    for migration in POST_BASELINE_MIGRATIONS {
        conn.execute_batch(migration.sql).unwrap();
    }
    let seals: Vec<(String, String)> = conn
        .prepare(
            "SELECT name, tbl_name FROM sqlite_schema
             WHERE type = 'trigger'
               AND (name LIKE '%\\_no\\_insert\\_after\\_%' ESCAPE '\\'
                 OR name LIKE '%\\_no\\_update\\_after\\_%' ESCAPE '\\'
                 OR name LIKE '%\\_no\\_delete\\_after\\_%' ESCAPE '\\')
             ORDER BY name",
        )
        .unwrap()
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    let stray: Vec<_> = seals
        .iter()
        .filter(|(_, table)| !keeps_seal_triggers(table))
        .collect();
    assert!(stray.is_empty(), "child seal triggers remain: {stray:?}");
    let header = seals
        .iter()
        .filter(|(_, table)| {
            matches!(
                table.as_str(),
                "blob_meta" | "blob_optional_fact_manifest" | "jvm_external_provider_publications"
            )
        })
        .count();
    assert_eq!(header, 16, "header seal triggers: {seals:?}");
    assert!(
        seals
            .iter()
            .all(|(_, table)| !table.starts_with("source_rust_")),
        "Rust source seals moved to the authorizer: {seals:?}"
    );
}
