use super::*;

// Workspace-fact families are an extensible TEXT vocabulary; SQL validates the
// question shape. An older Rust decoder can refuse an unknown label without a
// schema upgrade. Check the existing ledger schema without a vocabulary migration.
#[test]
fn workspace_fact_family_text_roundtrips_without_a_schema_migration() {
    let conn = test_connection_through_migration(CURRENT_MIGRATION_VERSION);
    conn.pragma_update(None, "foreign_keys", false).unwrap();
    for table in ["policy_read_keys", "class_set_summary_reads"] {
        for (ordinal, family) in [
            "selected_source_membership",
            "future_family_unknown_to_this_binary",
        ]
        .iter()
        .enumerate()
        {
            let identity = if table == "policy_read_keys" {
                "read_id"
            } else {
                "summary_id,read_ordinal"
            };
            let identity_values = if table == "policy_read_keys" {
                "?1"
            } else {
                "1,?1"
            };
            conn.execute(&format!("INSERT INTO {table}({identity},key_digest,kind,family,languages,rel_path,workspace_fact_family,digest) VALUES({identity_values},randomblob(32),'lookup','workspace_fact','rust','src/lib.rs',?2,zeroblob(32))"), rusqlite::params![ordinal as i64 + 1, family]).unwrap();
        }
        let families = conn
            .prepare(&format!(
                "SELECT workspace_fact_family FROM {table} ORDER BY workspace_fact_family"
            ))
            .unwrap()
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            families,
            [
                "future_family_unknown_to_this_binary",
                "selected_source_membership"
            ]
        );
    }
}
