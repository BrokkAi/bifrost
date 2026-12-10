//! Seal and cascade laws for the per-blob C++ class-template arena.
//!
//! `unit_cpp_class_template_arenas(blob_id, payload_jsonb)` replaced five
//! relational families (`unit_cpp_class_templates` and its parameter,
//! alias-component, expression and term tables). A blob has one arena row only
//! when it has a class template. The blob's optional-fact manifest row with
//! `fact_kind = 1` seals it, and the two manifest guards below keep that row
//! immutable. The arena's own shape (units, ordinals, term trees) is enforced
//! by the Rust reader in `store/cpp_template.rs`, which fails closed.

use super::*;
use rusqlite::params;

const MANIFEST_SEAL_MESSAGE: &str = "sealed C++ class-template manifest is immutable";

/// One template header, no parameters and no alias, as the store writes it.
const ARENA_JSON: &str = r#"[[[1,"Bundle","demo.Bundle",[],null]],[],[]]"#;

/// One C++ blob with a single class unit.
fn insert_cpp_template_blob(conn: &Connection, seed: &str, is_complete: i64) -> i64 {
    conn.execute(
        "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'cpp', 0)",
        [seeded_oid(seed)],
    )
    .unwrap();
    let blob_id = conn.last_insert_rowid();
    conn.execute(
        "INSERT INTO blob_meta(
           blob_id, lang, contains_tests, content_package,
           stored_unit_count, range_count, signature_count,
           signature_metadata_count, supertype_count, child_count,
           import_statement_count, type_identifier_count, is_complete
         ) VALUES(?1, 'cpp', 0, '', 1, 0, 0, 0, 0, 0, 0, 0, ?2)",
        params![blob_id, is_complete],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO code_units(
           blob_id, lang, unit_key, kind, short_name, identifier,
           content_qualifier, synthetic, is_type_alias,
           in_declarations, in_definition_lookup
         ) VALUES(?1, 'cpp', 1, 3, 'Bundle', 'Bundle', '', 0, 0, 1, 1)",
        [blob_id],
    )
    .unwrap();
    blob_id
}

fn seal(conn: &Connection, blob_id: i64, row_count: i64) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO blob_optional_fact_manifest(blob_id, fact_kind, row_count)
         VALUES(?1, 1, ?2)",
        params![blob_id, row_count],
    )
}

/// Write the arena row, then seal it, as the publication writer does.
fn publish_arena(conn: &Connection, blob_id: i64) {
    conn.execute(
        "INSERT INTO unit_cpp_class_template_arenas(blob_id, payload_jsonb)
         VALUES(?1, jsonb(?2))",
        params![blob_id, ARENA_JSON],
    )
    .unwrap();
    seal(conn, blob_id, 1).unwrap();
}

fn count(conn: &Connection, sql: &str, blob_id: i64) -> i64 {
    conn.query_row(sql, [blob_id], |row| row.get(0)).unwrap()
}

fn schema_object_count(conn: &Connection, pattern: &str) -> i64 {
    conn.query_row(
        "SELECT COUNT(*) FROM sqlite_schema WHERE name LIKE ?1 ESCAPE '\\'",
        [pattern],
        |row| row.get(0),
    )
    .unwrap()
}

#[test]
fn the_sealed_cpp_class_template_manifest_rejects_mutation() {
    let conn = open_in_memory_cache();
    let blob_id = insert_cpp_template_blob(&conn, "cpp-tpl-seal", 1);
    publish_arena(&conn, blob_id);

    for sql in [
        "UPDATE blob_optional_fact_manifest SET row_count = 2
           WHERE blob_id = ?1 AND fact_kind = 1",
        "UPDATE blob_optional_fact_manifest SET fact_kind = 2
           WHERE blob_id = ?1 AND fact_kind = 1",
        "DELETE FROM blob_optional_fact_manifest WHERE blob_id = ?1 AND fact_kind = 1",
    ] {
        let error = conn.execute(sql, [blob_id]).unwrap_err();
        assert!(
            error.to_string().contains(MANIFEST_SEAL_MESSAGE),
            "unexpected failure for `{sql}`: {error}"
        );
    }
    for event in ["delete", "update"] {
        assert_eq!(
            schema_object_count(
                &conn,
                &format!("blob_optional_fact_manifest_cpp_class_templates_no_{event}_after_seal")
            ),
            1,
            "missing durable manifest guard for {event}"
        );
    }
    assert_eq!(
        count(
            &conn,
            "SELECT COUNT(*) FROM unit_cpp_class_template_arenas WHERE blob_id = ?1",
            blob_id
        ),
        1
    );
    validate_foreign_keys(&conn).unwrap();
}

#[test]
fn the_arena_holds_one_jsonb_row_per_existing_blob() {
    let conn = open_in_memory_cache();
    let blob_id = insert_cpp_template_blob(&conn, "cpp-tpl-shape", 1);
    let insert = |blob_id: i64, value: &str| {
        conn.execute(
            &format!(
                "INSERT INTO unit_cpp_class_template_arenas(blob_id, payload_jsonb)
                 VALUES(?1, {value})"
            ),
            [blob_id],
        )
    };
    // Text, an empty blob, a reserved JSONB type and a truncated array are not JSONB.
    for value in ["'[]'", "X''", "X'FF'", "CAST('[]' AS BLOB)", "NULL"] {
        insert(blob_id, value).expect_err(value);
    }
    insert(blob_id + 1, "jsonb('[]')").expect_err("the owning blob must exist");
    insert(blob_id, "jsonb('[]')").unwrap();
    insert(blob_id, "jsonb('[]')").expect_err("one arena per blob");
    validate_foreign_keys(&conn).unwrap();
}

#[test]
fn deleting_the_blob_cascades_the_arena_and_its_manifest() {
    let conn = open_in_memory_cache();
    let blob_id = insert_cpp_template_blob(&conn, "cpp-tpl-cascade", 1);
    publish_arena(&conn, blob_id);

    conn.execute("DELETE FROM blobs WHERE id = ?1", [blob_id])
        .unwrap();

    for table in [
        "unit_cpp_class_template_arenas",
        "blob_optional_fact_manifest",
        "code_units",
    ] {
        assert_eq!(
            count(
                &conn,
                &format!("SELECT COUNT(*) FROM {table} WHERE blob_id = ?1"),
                blob_id
            ),
            0,
            "blob deletion must cascade {table}"
        );
    }
    validate_foreign_keys(&conn).unwrap();
}
