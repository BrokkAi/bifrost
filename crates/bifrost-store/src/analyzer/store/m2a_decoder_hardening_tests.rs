//! #15587 M2a: persisted tags and shapes that the SQL CHECK constraints admit
//! no value for must fail closed as a corrupt-store error at their read
//! boundary, never panic and never decode to a valid default. Each test writes
//! the corrupt row with `PRAGMA ignore_check_constraints = ON` (restoring `OFF`
//! at once) while the CHECK is still part of the schema, then reads it through
//! the production decoder.

use super::*;
use crate::analyzer::ParseCompleteness;
use crate::analyzer::store::test_adapters::insert_complete_python_blob;
use brokk_bifrost_test_macros::hardwon;

struct PythonAdapter;
impl StoreLanguageAdapter for PythonAdapter {
    fn language(&self) -> Language {
        Language::Python
    }
}

/// Run `sql` with CHECK constraints ignored, restoring them straight away.
fn write_ignoring_checks(conn: &Connection, sql: &str) {
    conn.execute_batch("PRAGMA ignore_check_constraints=ON")
        .unwrap();
    let written = conn.execute_batch(sql);
    conn.execute_batch("PRAGMA ignore_check_constraints=OFF")
        .unwrap();
    written.unwrap();
}

#[test]
#[hardwon("#15587: an unrecognized persisted parse completeness panicked blob hydration")]
fn corrupt_parse_completeness_fails_closed_on_single_and_bulk_hydration() {
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let oid = test_blob_oid(b"m2a-parse-completeness");
    insert_complete_python_blob(&store, &oid.to_string(), 0);
    let key = BlobKey::unvaried(oid, "python");
    let root = tempfile::tempdir().unwrap();
    let file = ProjectFile::new(root.path().to_path_buf(), "a.py");
    let read_single = |conn: &Connection| {
        read_blob_meta(
            &store.counted_connection(conn),
            &key,
            &PythonAdapter,
            &file,
            "",
        )
    };
    let read_bulk = |conn: &Connection| read_blob_meta_bulk(conn, &key, &[oid.to_string()]);
    let hydrate_single =
        || store.hydrate_file_state_with_source(&key, GenerationId(0), &PythonAdapter, &file, "");
    let hydrate_bulk = || {
        store.hydrate_file_states(
            &[(file.clone(), oid)],
            &key,
            &PythonAdapter,
            &HashMap::default(),
        )
    };
    {
        let conn = store.conn.lock().unwrap();
        let meta = read_single(&conn).unwrap().expect("a complete blob reads");
        assert_eq!(meta.completeness, ParseCompleteness::Complete);
        assert_eq!(
            read_bulk(&conn).unwrap()[&oid.to_string()].completeness,
            ParseCompleteness::Complete
        );
    }
    hydrate_single().unwrap().expect("a complete blob hydrates");
    assert_eq!(hydrate_bulk().unwrap().len(), 1);
    {
        let conn = store.conn.lock().unwrap();
        write_ignoring_checks(
            &conn,
            "UPDATE blob_meta SET parse_completeness='corrupt_completeness'",
        );
        // The CHECK is still in the schema: a normal write cannot produce the tag.
        assert!(
            conn.execute("UPDATE blob_meta SET parse_completeness='corrupt'", [])
                .is_err()
        );
        let single = read_single(&conn).unwrap_err();
        let bulk = read_bulk(&conn).expect_err("bulk read fails closed");
        for error in [&single, &bulk] {
            assert!(error.is_corrupt(), "{error:?}");
            assert!(
                error.to_string().contains("corrupt_completeness"),
                "{error}"
            );
        }
    }
    let single = hydrate_single().unwrap_err();
    let bulk = hydrate_bulk().unwrap_err();
    for error in [&single, &bulk] {
        assert!(error.is_corrupt(), "{error:?}");
    }
}

#[test]
#[hardwon(
    "#15587: an unrecognized rust source listing role was silently dropped from the bounded record"
)]
fn corrupt_rust_listing_role_fails_closed() {
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let workspace = "a".repeat(64);
    let snapshot = WorkspaceSnapshotId {
        workspace_id: WorkspaceId(workspace.clone()),
        lang: "rust".to_owned(),
        generation: GenerationId(0),
        revision: 1,
    };
    let identity = [7_u8; 32];
    let conn = store.conn.lock().unwrap();
    conn.execute(
        "INSERT OR IGNORE INTO analysis_epochs(lang,generation) VALUES('rust',0)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO workspace_revisions VALUES(?1,'rust',0,1,0)",
        [&workspace],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO rust_source_listing_certificates(workspace_id,lang,generation,revision,derivation_identity,complete,bounded_tree_oid,materialized_digest)
         VALUES(?1,'rust',0,1,?2,0,?3,?4)",
        params![
            workspace,
            identity.as_slice(),
            [1_u8; 20].as_slice(),
            [2_u8; 32].as_slice()
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO rust_source_listing_materialized(workspace_id,lang,generation,revision,role,path)
         VALUES(?1,'rust',0,1,'materialized','src/a.rs')",
        [&workspace],
    )
    .unwrap();
    let record =
        AnalyzerStore::rust_source_listing_bounded_record_on_connection(&conn, &snapshot, identity)
            .unwrap()
            .expect("a recorded listing reads");
    assert_eq!(record.materialized, ["src/a.rs"]);
    write_ignoring_checks(
        &conn,
        "UPDATE rust_source_listing_materialized SET role='bogus_role'",
    );
    let error =
        AnalyzerStore::rust_source_listing_bounded_record_on_connection(&conn, &snapshot, identity)
            .expect_err("a corrupt role fails closed");
    assert!(error.is_corrupt(), "{error:?}");
    assert!(error.to_string().contains("bogus_role"), "{error}");
}

#[test]
#[hardwon("#15587: a Rust macro argument key of kind unparsed with a name was read as unparsed")]
fn corrupt_macro_argument_key_shape_fails_closed() {
    let mut conn = Connection::open_in_memory().unwrap();
    brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
    conn.pragma_update(None, "foreign_keys", false).unwrap();
    conn.execute_batch(
        "INSERT INTO source_rust_macro_attributes(id, blob_id, boundary_ordinal, ordinal, from_cfg_attr) VALUES(1, 1, 0, 0, 0);
         INSERT INTO source_rust_macro_argument_keys(attribute_id, ordinal, kind, name) VALUES(1, 0, 0, 'flag');
         INSERT INTO source_rust_macro_argument_keys(attribute_id, ordinal, kind, name) VALUES(1, 1, 1, NULL);",
    )
    .unwrap();
    let read = |conn: &Connection| {
        source_facts::rust_items::read_rust_macro_argument_attributes(conn, 1, 0..=0, &|| true)
    };
    let attributes = read(&conn).unwrap().expect("not cancelled");
    assert_eq!(attributes[0].keys.len(), 2);
    // The compound CHECK refuses an unparsed key that carries a name.
    assert!(
        conn.execute(
            "INSERT INTO source_rust_macro_argument_keys(attribute_id, ordinal, kind, name) VALUES(1, 2, 1, 'named')",
            [],
        )
        .is_err()
    );
    write_ignoring_checks(
        &conn,
        "INSERT INTO source_rust_macro_argument_keys(attribute_id, ordinal, kind, name) VALUES(1, 2, 1, 'named')",
    );
    let error = read(&conn).unwrap_err();
    assert!(error.is_corrupt(), "{error:?}");
    assert!(error.to_string().contains("unparsed macro key"), "{error}");
}

#[test]
#[hardwon(
    "#15587: an unrecognized persisted Rust summary dependency boundary classified an unseeded reference as unclassified"
)]
fn corrupt_summary_dependency_boundary_fails_closed_for_unseeded_references() {
    use crate::analyzer::resolution::model::RustUnseededReferenceClassification as Class;
    use selected_read::rust_unseeded_classification_for_boundary as classify;
    let mut conn = Connection::open_in_memory().unwrap();
    brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
    conn.pragma_update(None, "foreign_keys", false).unwrap();
    for (ordinal, boundary) in ["workspace", "external", "standard"]
        .into_iter()
        .enumerate()
    {
        conn.execute(
            "INSERT INTO resolution_unit_summary_dependencies(summary_id, dependency_ordinal, dependency_unit_key, consumed_interface_digest, boundary)
             VALUES(1, ?1, ?3, zeroblob(32), ?2)",
            params![ordinal as i64, boundary, [ordinal as u8 + 1; 32].as_slice()],
        )
        .unwrap();
    }
    write_ignoring_checks(
        &conn,
        "INSERT INTO resolution_unit_summary_dependencies(summary_id, dependency_ordinal, dependency_unit_key, consumed_interface_digest, boundary)
         VALUES(1, 3, x'0404040404040404040404040404040404040404040404040404040404040404', zeroblob(32), 'corrupt_boundary')",
    );
    let decoded = conn
        .prepare(
            "SELECT boundary FROM resolution_unit_summary_dependencies ORDER BY dependency_ordinal",
        )
        .unwrap()
        .query_map([], |row| Ok(classify(&row.get::<_, String>(0)?)))
        .unwrap()
        .collect::<std::result::Result<Vec<_>, _>>()
        .unwrap();
    assert!(matches!(decoded[0], Ok(Class::LocalItem)));
    assert!(matches!(decoded[1], Ok(Class::ExternDependencyOrSysroot)));
    assert!(matches!(decoded[2], Ok(Class::ExternDependencyOrSysroot)));
    let error = decoded[3]
        .as_ref()
        .expect_err("corrupt boundary fails closed");
    assert!(error.is_corrupt(), "{error:?}");
    assert!(error.to_string().contains("corrupt_boundary"), "{error}");
    // The synthesized tag is not persisted but is a valid classification input.
    assert!(matches!(
        classify("dropped_dev_cycle"),
        Ok(Class::Unclassified)
    ));
}

/// A SQL function that rejects a persisted argument must surface as a corrupt
/// store error through SQLite, not a generic one: rusqlite resets the result
/// code to SQLITE_ERROR when the function also supplies a message.
#[test]
fn corrupt_rust_cfg_udf_inputs_report_store_corruption() {
    let conn = Connection::open_in_memory().unwrap();
    rust_crates::register_functions(&conn).unwrap();
    let valid: i64 = conn
        .query_row("SELECT cr_authority_cfg('[\"always\"]','[]')", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(valid, 1);
    for sql in [
        "SELECT cr_authority_cfg('[\"bogus\"]','[]')",
        "SELECT cr_authority_cfg('[\"expression\",[]]','[]')",
        "SELECT cr_authority_cfg('[\"expression\",[\"Not\"]]','[]')",
        "SELECT cr_cfg('bogus cfg','[]')",
        "SELECT cr_cfg('expression [{\"All\":2}]','[]')",
        "SELECT cr_authority_namespace(999)",
    ] {
        let error = conn
            .query_row(sql, [], |row| row.get::<_, i64>(0))
            .unwrap_err();
        let error = StoreError::from(error);
        assert!(error.is_corrupt(), "{sql}: {error:?}");
    }
}
