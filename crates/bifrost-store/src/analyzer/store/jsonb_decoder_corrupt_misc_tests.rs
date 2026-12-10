use super::*;

#[test]
fn corrupt_misc_jsonb_shapes_fail_closed() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("CREATE TABLE input(body BLOB NOT NULL)")
        .unwrap();
    type Decode = fn(&str) -> Result<()>;
    let cases: &[(&str, Decode)] = &[
        (r#"{"code":"invalid"}"#, |s| {
            workspace_inputs::decode_refusal_reason(s).map(drop)
        }),
        (
            r#"{"code":"budget","dimension":"other","limit":1,"observed":2}"#,
            |s| workspace_inputs::decode_refusal_reason(s).map(drop),
        ),
        (
            r#"{"code":"structural_line","limit":-1,"observed":2}"#,
            |s| workspace_inputs::decode_refusal_reason(s).map(drop),
        ),
        (
            r#"{"code":"structural_line","limit":18446744073709551616,"observed":2}"#,
            |s| workspace_inputs::decode_refusal_reason(s).map(drop),
        ),
        (r#"[{"kind":"source_enumeration"}]"#, |s| {
            csharp_compilation::extent::decode_coverage_paths(s).map(drop)
        }),
        (r#"[{"kind":"source_enumeration","paths":[1]}]"#, |s| {
            csharp_compilation::extent::decode_coverage_paths(s).map(drop)
        }),
        (
            r#"[{"kind":"source_enumeration","paths":["a.cs"]},{"kind":"source_enumeration","paths":[]}]"#,
            |s| csharp_compilation::extent::decode_coverage_paths(s).map(drop),
        ),
        (
            r#"[{"kind":"source_enumeration","paths":["b.cs","a.cs"]}]"#,
            |s| csharp_compilation::extent::decode_coverage_paths(s).map(drop),
        ),
        (
            r#"[{"kind":"source_enumeration","paths":["a.cs","a.cs"]}]"#,
            |s| csharp_compilation::extent::decode_coverage_paths(s).map(drop),
        ),
        (r#"[{"kind":"unknown"}]"#, |s| {
            csharp_compilation::extent::decode_coverage_paths(s).map(drop)
        }),
        (r#"{}"#, |s| {
            go_unit_summaries::go_provider_gap_detail(s).map(drop)
        }),
        (r#"[{"code":1,"evidence":{}}]"#, |s| {
            go_unit_summaries::go_provider_gap_detail(s).map(drop)
        }),
    ];
    for (body, decode) in cases {
        conn.execute("DELETE FROM input", []).unwrap();
        conn.execute("INSERT INTO input VALUES(jsonb(?1))", [body])
            .unwrap();
        let stored: String = conn
            .query_row("SELECT json(body) FROM input", [], |row| row.get(0))
            .unwrap();
        let error = decode(&stored).expect_err("invalid persisted shape must fail");
        assert!(error.is_corrupt(), "{body}: {error:?}");
    }
}

#[test]
fn corrupt_workspace_refusal_fails_publication_read() {
    use crate::analyzer::semantic::source_admission::SourceAdmissionRefusal;
    let mut conn = Connection::open_in_memory().unwrap();
    brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
    conn.pragma_update(None, "foreign_keys", false).unwrap();
    let oid = test_blob_oid(b"corrupt-refusal");
    let workspace = WorkspaceId("a".repeat(64));
    conn.execute("INSERT INTO workspace_source_refusals(workspace_id,lang,generation,rel_path,blob_oid,reason,valid_from) VALUES(?1,'python',0,'a.py',?2,jsonb('{\"code\":\"invalid\"}'),1)", params![workspace.as_str(), oid.to_string()]).unwrap();
    let tx = conn.transaction().unwrap();
    let refusal = workspace_inputs::WorkspaceSourceRefusalRow {
        rel_path: "a.py".to_owned(),
        blob_oid: oid,
        reason: SourceAdmissionRefusal::Binary,
    };
    let result = workspace_inputs::WorkspaceRefusalChanges::replacing_path(
        &tx,
        &workspace,
        "python",
        GenerationId(0),
        "a.py",
        Some(&refusal),
    );
    match result {
        Err(error) => assert!(error.is_corrupt(), "{error:?}"),
        Ok(_) => panic!("corrupt refusal accepted"),
    }
}

#[test]
fn corrupt_csharp_coverage_fails_certificate_update() {
    let mut conn = Connection::open_in_memory().unwrap();
    brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
    conn.pragma_update(None, "foreign_keys", false).unwrap();
    conn.execute_batch(r#"
        INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(1,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','csharp',0);
        INSERT INTO csharp_compilation_sets(set_id,workspace_id,lang,generation,derivation_identity,input_digest,output_digest,gaps) VALUES(1,'ws','csharp',0,zeroblob(32),zeroblob(32),zeroblob(32),jsonb('[]'));
        INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from) VALUES(1,'ws','csharp',0,'a.cs','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',1);
        INSERT INTO csharp_compilation_members(workspace_id,lang,generation,compilation_id,rel_path,file_version_id,valid_from) VALUES('ws','csharp',0,1,'a.cs',1,1);
        INSERT INTO csharp_compilation_using_coverage(workspace_id,lang,generation,compilation_id,valid_from,membership_complete,publications_expected,publications_installed,metadata_complete,reasons) VALUES('ws','csharp',0,1,1,1,1,0,1,jsonb('[{"kind":"source_enumeration","paths":[1]}]'));
    "#).unwrap();
    let tx = conn.transaction().unwrap();
    let error = csharp_compilation::extent::adjust_certificates(&tx, 1, 1).unwrap_err();
    assert!(error.is_corrupt(), "{error:?}");
}
