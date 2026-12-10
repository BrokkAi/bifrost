use super::*;

#[test]
fn corrupt_rust_inventory_gap_fails_reason_read() {
    let mut conn = rusqlite::Connection::open_in_memory().unwrap();
    brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
    conn.pragma_update(None, "foreign_keys", false).unwrap();
    conn.execute("INSERT INTO rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail) VALUES(1,'open_export_inventory','item',jsonb('{\"evidence\":42}'))", []).unwrap();
    let detail: String = conn
        .query_row(
            "SELECT json(detail) FROM rust_resolution_unit_summary_gaps WHERE summary_id=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let identities = SelectedContextIdentities::new();
    let error =
        rust_crate_context::inventory_reason(&conn, &Default::default(), &identities, &detail)
            .unwrap_err();
    assert!(error.is_corrupt(), "{error:?}");
}

#[test]
fn corrupt_builtin_derive_names_fail_closed() {
    assert_eq!(
        rust_crate_rows::decode_builtin_derives(r#"["Clone"]"#).unwrap()[0].name,
        "Clone"
    );
    for encoded in [r#"["NotADerive"]"#, "[1]", "{}"] {
        let Err(error) = rust_crate_rows::decode_builtin_derives(encoded) else {
            panic!("invalid derive fails: {encoded}");
        };
        assert!(error.is_corrupt(), "{encoded}: {error:?}");
    }
}

#[test]
fn corrupt_macro_transcriber_identifiers_fail_closed() {
    let mut conn = rusqlite::Connection::open_in_memory().unwrap();
    brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
    conn.pragma_update(None, "foreign_keys", false).unwrap();
    conn.execute("INSERT INTO source_rust_macro_arms(blob_id,declaration_id,ordinal,occurrence_id,start_byte,end_byte,provenance,transcriber_identifiers) VALUES(1,1,0,1,0,1,0,'[1]')", []).unwrap();
    let encoded: String = conn
        .query_row(
            "SELECT transcriber_identifiers FROM source_rust_macro_arms WHERE blob_id=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let error = rust_reverse_rows::decode_macro_transcriber_identifiers(&encoded).unwrap_err();
    assert!(error.is_corrupt(), "{error:?}");
}
