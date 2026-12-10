//! Targeted reader regression: authentic schema, shifted blob allocation, and
//! production inventory/cycle/macro-route decoders. No product pack inputs.
use super::*;

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15816: shifted store-local blob IDs flipped rendered public evidence array order and completion-reason identities across warm and fresh stores"
)]
fn rust_reason_identities_survive_shifted_blob_allocations() {
    fn store(warm: bool) -> (rusqlite::Connection, i64) {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        if warm {
            for index in 1..=8 {
                let oid = format!("{index:040x}");
                conn.execute("INSERT INTO blobs(blob_oid,lang) VALUES(?1,'rust')", [oid])
                    .unwrap();
            }
        }
        let oids = [
            "2222222222222222222222222222222222222222",
            "3333333333333333333333333333333333333333",
        ];
        for oid in if warm { [oids[1], oids[0]] } else { oids } {
            conn.execute("INSERT INTO blobs(blob_oid,lang) VALUES(?1,'rust')", [oid])
                .unwrap();
        }
        let blob: i64 = conn
            .query_row("SELECT id FROM blobs WHERE blob_oid=?1", [oids[0]], |row| {
                row.get(0)
            })
            .unwrap();
        let other_blob: i64 = conn
            .query_row("SELECT id FROM blobs WHERE blob_oid=?1", [oids[1]], |row| {
                row.get(0)
            })
            .unwrap();
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        conn.execute("INSERT INTO source_declarations(blob_id,declaration_id,occurrence_id,start_byte,end_byte,start_line,end_line,provenance) VALUES(?1,1,1,0,1,1,1,0)",[blob]).unwrap();
        conn.execute("INSERT INTO source_rust_declaration_properties(blob_id,declaration_id,visibility,cfg_condition,nearest_declaration_boundary,generated_surface) VALUES(?1,1,'public','',0,1)",[blob]).unwrap();
        conn.execute(
            "INSERT INTO source_declaration_units(blob_id,declaration_id,unit_key) VALUES(?1,1,1)",
            [blob],
        )
        .unwrap();
        conn.execute("INSERT INTO code_units(blob_id,lang,unit_key,kind,short_name,identifier,content_qualifier,synthetic,is_type_alias,in_declarations,in_definition_lookup) VALUES(?1,'rust',1,0,'bridge','bridge','',0,0,1,1)",[blob]).unwrap();
        conn.execute_batch("CREATE TEMP TABLE selected_resolution_mounts(mount_ordinal INTEGER, storage_language TEXT, persisted_relative_path TEXT, blob_id INTEGER)").unwrap();
        conn.execute(
            "INSERT INTO selected_resolution_mounts VALUES(1,'rust','src/lib.rs',?1)",
            [blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO selected_resolution_mounts VALUES(2,'rust','src/other.rs',?1)",
            [other_blob],
        )
        .unwrap();
        (conn, blob)
    }
    let (fresh, fresh_blob) = store(false);
    let (warm, warm_blob) = store(true);
    assert_ne!(
        fresh_blob, warm_blob,
        "the target blob allocation must actually shift"
    );
    // One arena makes digest equality observable as identity equality; separate
    // arenas can assign the same sequential number to different digests.
    let identities = SelectedContextIdentities::new();
    let mut mismatches = Vec::new();
    // Use the publication's exact aggregate ordering expression, then the
    // production public path transform. The same two contents are allocated
    // in opposite orders in the fresh and warm stores.
    let ordered_evidence = |conn: &rusqlite::Connection, blob| {
        let other_blob: i64 = conn
            .query_row(
                "SELECT blob_id FROM selected_resolution_mounts WHERE mount_ordinal=2",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(blob < other_blob, blob == fresh_blob);
        let target = |blob| {
            serde_json::json!({
                "crate": "fixture", "module": "crate", "name": "Item",
                "binding": {"origin": "declaration", "visibility": "public",
                    "restriction": null, "blob": blob, "site": 1}
            })
        };
        let input = serde_json::json!([
            {"member_blob": blob, "reason": "OpenBoundary"},
            {"member_blob": other_blob, "reason": "OpenBoundary"},
            {"reason": "InconsistentPrecedence", "targets": [target(blob), target(other_blob)]}
        ])
        .to_string();
        let text: String = conn.query_row(
            "SELECT json_object('evidence',json_group_array(json(evidence.value) ORDER BY evidence.value)) FROM json_each(?1) evidence",
            [input], |row| row.get(0)
        ).unwrap();
        let mut value = serde_json::from_str(&text).unwrap();
        super::super::rewrite_rust_member_paths(&mut value, conn).unwrap();
        super::super::rust_reason_identity::sort_evidence_arrays_by_content(&mut value);
        assert!(
            !value.to_string().contains("\"blob\":"),
            "public evidence must not contain a store-local blob key: {value}"
        );
        value
    };
    let fresh_evidence = ordered_evidence(&fresh, fresh_blob);
    let warm_evidence = ordered_evidence(&warm, warm_blob);
    if fresh_evidence != warm_evidence {
        mismatches.push(format!(
            "rendered evidence order: fresh={fresh_evidence}, warm={warm_evidence}"
        ));
    }
    let generated = |conn: &rusqlite::Connection| {
        super::super::rust_crate_context::generated_surface_prefix_boundary(
            conn,
            &Default::default(),
            &identities,
            &[],
            Some(1),
            Some("bridge"),
            &[],
        )
        .unwrap()
    };
    let fresh_generated = generated(&fresh);
    let warm_generated = generated(&warm);
    if fresh_generated != warm_generated {
        mismatches.push(format!(
            "generated-surface-prefix: fresh={fresh_generated:?}, warm={warm_generated:?}"
        ));
    }
    for family in [
        "UnsupportedMacroGeneratedModule",
        "CyclicExpansion",
        "macro-gated-route",
    ] {
        let run = |conn: &rusqlite::Connection, blob| {
            let detail = serde_json::json!({"evidence":[{
                "reason": if family == "macro-gated-route" { "UnsupportedMacroGeneratedModule" } else { family },
                "member_blob": blob, "invocation_occurrence": 1,
                "boundary": "workspace_local"
            }]}).to_string();
            let completion = if family == "macro-gated-route" {
                super::super::rust_crate_context::macro_gated_route_boundary(
                    conn,
                    &Default::default(),
                    &identities,
                    std::slice::from_ref(&detail),
                )
                .unwrap()
            } else {
                decode_inventory_completion(
                    conn,
                    &Default::default(),
                    &identities,
                    vec![detail.clone()],
                )
                .unwrap()
            };
            let rendered =
                super::super::native_units::public_completion_details(&completion, |_| {
                    "semantic".to_owned()
                });
            let mut evidence = serde_json::from_str(&detail).unwrap();
            super::super::rewrite_rust_member_paths(&mut evidence, conn).unwrap();
            (completion, rendered, evidence)
        };
        let left = run(&fresh, fresh_blob);
        let right = run(&warm, warm_blob);
        assert_eq!(left.1, right.1, "{family}: rendered completion");
        assert_eq!(left.2, right.2, "{family}: public member-path evidence");
        if left.0 != right.0 {
            mismatches.push(format!("{family}: fresh={:?}, warm={:?}", left.0, right.0));
        }
    }
    assert!(
        mismatches.is_empty(),
        "fresh-vs-warm reason identity mismatch (blob IDs {fresh_blob}/{warm_blob}):\n{}",
        mismatches.join("\n")
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16325: blob-ID normalization re-read blob, mount paths and sqlite_temp_master for every reason"
)]
fn reason_coordinates_share_reads_and_preserve_identity_bytes() {
    use super::super::rust_reason_identity::{
        normalize_blob_for_identity, normalize_reason_detail_for_identity,
    };
    use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
    use std::sync::{Arc, Mutex};

    let mut conn = rusqlite::Connection::open_in_memory().unwrap();
    brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
    conn.execute_batch("INSERT INTO blobs(id,blob_oid,lang,parse_variant) VALUES
        (1,'1111111111111111111111111111111111111111','rust',x'0102010201020102010201020102010201020102010201020102010201020102'),
        (2,'2222222222222222222222222222222222222222','rust',x'');
        CREATE TEMP TABLE selected_resolution_mounts(blob_id INTEGER, persisted_relative_path TEXT);
        INSERT INTO selected_resolution_mounts VALUES(1,'src/z.rs'),(1,'src/a.rs');")
        .unwrap();
    brokk_bifrost_core::cache_db::sql_profile::install_catalog_session(&conn);
    let counts = Arc::new(Mutex::new([0usize; 3]));
    let observed = Arc::clone(&counts);
    let _listener = attach_listener(
        &conn,
        Arc::new(move |event| {
            if let ListenerEvent::Statement { sql: Some(sql), .. } = event {
                let index = if sql
                    .starts_with("SELECT blob_oid, lang, parse_variant FROM main.blobs")
                {
                    Some(0)
                } else if sql.starts_with(
                    "SELECT DISTINCT persisted_relative_path FROM temp.selected_resolution_mounts",
                ) {
                    Some(1)
                } else if sql.starts_with("SELECT 1 FROM sqlite_temp_master") {
                    Some(2)
                } else {
                    None
                };
                if let Some(index) = index {
                    observed.lock().unwrap()[index] += 1;
                }
            }
        }),
    );
    let reasons: Vec<_> = (0..100)
        .map(|i| {
            serde_json::json!({
                "evidence": [{"member_blob": 1, "site": i}, {"blob": 2}, {"blob": 99}],
                "targets": [{"blob": 1}, {"blob": 2}]
            })
            .to_string()
        })
        .collect();
    let baseline: Vec<_> = reasons
        .iter()
        .map(|reason| {
            normalize_reason_detail_for_identity(&conn, &Default::default(), reason).unwrap()
        })
        .collect();
    assert_eq!(*counts.lock().unwrap(), [300, 300, 100]);
    *counts.lock().unwrap() = [0; 3];
    let memo = Default::default();
    // Explicit paths must not consult or poison the selected-path cache.
    let explicit = normalize_blob_for_identity(&conn, &memo, 1, Some("overlay.rs"))
        .unwrap()
        .to_json();
    assert_eq!(explicit["paths"], serde_json::json!(["overlay.rs"]));
    assert_eq!(*counts.lock().unwrap(), [1, 0, 0]);
    let actual: Vec<_> = reasons
        .iter()
        .map(|reason| normalize_reason_detail_for_identity(&conn, &memo, reason).unwrap())
        .collect();
    assert_eq!(actual, baseline);
    assert_eq!(*counts.lock().unwrap(), [3, 3, 1]);
    let parsed: serde_json::Value = serde_json::from_str(&actual[0]).unwrap();
    assert!(parsed.to_string().contains("src/a.rs"));
    assert!(parsed.to_string().contains("unavailable_blob"));
    assert!(parsed.to_string().contains("0102"));
    assert_eq!(
        normalize_blob_for_identity(&conn, &memo, 1, Some("other.rs"))
            .unwrap()
            .to_json()["paths"],
        serde_json::json!(["other.rs"])
    );
    assert_eq!(*counts.lock().unwrap(), [3, 3, 1]);
    assert_eq!(
        normalize_blob_for_identity(&conn, &Default::default(), 1, Some("overlay.rs"))
            .unwrap()
            .to_json(),
        explicit
    );
    assert_eq!(
        normalize_blob_for_identity(&conn, &memo, 1, None)
            .unwrap()
            .to_json(),
        normalize_blob_for_identity(&conn, &Default::default(), 1, None)
            .unwrap()
            .to_json()
    );
    conn.execute_batch("DROP TABLE temp.selected_resolution_mounts")
        .unwrap();
    *counts.lock().unwrap() = [0; 3];
    let absent_baseline: Vec<_> = reasons
        .iter()
        .map(|reason| {
            normalize_reason_detail_for_identity(&conn, &Default::default(), reason).unwrap()
        })
        .collect();
    assert_eq!(*counts.lock().unwrap(), [300, 0, 100]);
    *counts.lock().unwrap() = [0; 3];
    let absent_memo = Default::default();
    let absent_explicit = normalize_blob_for_identity(&conn, &absent_memo, 1, Some("overlay.rs"))
        .unwrap()
        .to_json();
    assert_eq!(absent_explicit, explicit);
    let absent_actual: Vec<_> = reasons
        .iter()
        .map(|reason| normalize_reason_detail_for_identity(&conn, &absent_memo, reason).unwrap())
        .collect();
    assert_eq!(absent_actual, absent_baseline);
    assert_eq!(*counts.lock().unwrap(), [3, 0, 1]);
    assert_eq!(
        normalize_blob_for_identity(&conn, &absent_memo, 1, None)
            .unwrap()
            .to_json()["paths"],
        serde_json::json!([])
    );
}
