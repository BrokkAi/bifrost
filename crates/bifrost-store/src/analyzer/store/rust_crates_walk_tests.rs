//! Regression tests for the decision input to the real recursive module walk.
use super::*;

fn fixture() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    register_functions(&conn).unwrap();
    conn.execute_batch(
        "CREATE TABLE blobs(id,blob_oid,lang,generation,parse_variant BLOB NOT NULL DEFAULT x'');
         INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(1,'root','rust',0),(2,'child','rust',0);
         CREATE TABLE workspace_file_versions(file_version_id,rel_path,blob_oid,lang,generation);
         INSERT INTO workspace_file_versions VALUES(1,'src/lib.rs','root','rust',0),(2,'src/outer/child.rs','child','rust',0);
         CREATE VIEW selected_workspace_file_versions AS SELECT * FROM workspace_file_versions;
         CREATE TABLE source_declarations(blob_id,declaration_id,start_byte,end_byte);
         INSERT INTO source_declarations VALUES(1,0,20,90),(1,1,40,60);
         CREATE TABLE source_rust_module_declarations(blob_id,declaration_id,module_name,body_occurrence_id,path_attribute,body_start_byte,body_end_byte,macro_use);
         INSERT INTO source_rust_module_declarations VALUES(1,0,'outer',1,NULL,20,90,0),(1,1,'child',NULL,NULL,NULL,NULL,0);
         CREATE TABLE source_rust_module_scopes(blob_id,ordinal,parent_ordinal,declaration_id);
         INSERT INTO source_rust_module_scopes VALUES(1,1,0,0);
         CREATE TABLE source_rust_declaration_properties(blob_id,declaration_id,cfg_condition,macro_exported,declaration_kind,nearest_declaration_boundary);
         INSERT INTO source_rust_declaration_properties VALUES(1,0,'always',0,4,0),(1,1,'always',0,4,0);
         CREATE TABLE source_rust_module_routes(blob_id,ordinal,scope_ordinal,declaration_id);
         INSERT INTO source_rust_module_routes VALUES(1,0,1,1);
         CREATE TABLE source_rust_module_route_gates(blob_id,route_ordinal,invocation_occurrence_id);
         INSERT INTO source_rust_module_route_gates VALUES(1,0,6),(1,0,7);
         CREATE TABLE source_rust_item_macro_expansions(blob_id,invocation_occurrence_id,invocation_start_byte,invocation_end_byte);
         INSERT INTO source_rust_item_macro_expansions VALUES(1,6,10,100),(1,7,30,70);
         CREATE TABLE rust_include_edges(blob_id,ordinal,relative_path,include_start,invocation_occurrence_id);
         CREATE TABLE source_rust_macro_inputs(blob_id,invocation_occurrence_id,native_gap_site,cfg_condition TEXT DEFAULT 'always');
         CREATE TABLE source_declaration_units(blob_id,declaration_id,unit_key);
         CREATE TABLE code_units(blob_id,unit_key,identifier);",
    ).unwrap();
    conn.execute_batch(derivation::source_declaration_scopes_schema_sql())
        .unwrap();
    conn
}

fn activations(conn: &Connection, admitted: &str) -> Vec<(String, i64)> {
    stage_module_walk_fixture(conn, admitted).unwrap();
    let mut stmt = conn.prepare(&MODULE_WALK_SQL).unwrap();
    let mut rows = stmt.query(params!["src/lib.rs", "[]"]).unwrap();
    let mut result = Vec::new();
    while let Some(row) = rows.next().unwrap() {
        result.push((row.get(0).unwrap(), row.get(7).unwrap()));
    }
    result.sort();
    result
}

#[test]
fn nested_module_decisions_are_replaced_on_each_pass_and_after_error() {
    let conn = fixture();
    let off = "expression [{\"Any\":0}]";
    // Expected values independently describe the two nested gates: outer uses
    // invocation 6, while the child also needs invocation 7.
    for (decisions, outer, child) in [
        (serde_json::json!([]), -1, -1),
        (serde_json::json!([[1, 6, "always", false]]), 1, -1),
        (
            serde_json::json!([[1, 6, "always", false], [1, 7, "always", false]]),
            1,
            1,
        ),
        (
            serde_json::json!([[1, 6, "always", false], [1, 7, off, true]]),
            1,
            0,
        ),
        (
            serde_json::json!([[1, 6, off, true], [1, 7, "always", false]]),
            0,
            0,
        ),
        (
            serde_json::json!([[1, 6, "unknown", false], [1, 7, "always", false]]),
            -1,
            -1,
        ),
        (
            serde_json::json!([[1, 6, "always", false], [1, 7, "unknown", false]]),
            1,
            -1,
        ),
        (
            serde_json::json!([
                [1, 6, "always", false],
                [1, 7, "always", false],
                [1, 7, off, true]
            ]),
            1,
            0,
        ),
        // Decisions for another blob must not satisfy these gates.
        (
            serde_json::json!([[2, 6, "always", false], [2, 7, "always", false]]),
            -1,
            -1,
        ),
        // Duplicate rows and unrelated invocations are harmless.
        (
            serde_json::json!([
                [1, 6, "always", false],
                [1, 6, "always", false],
                [1, 7, "always", false],
                [1, 99, off, true]
            ]),
            1,
            1,
        ),
        (serde_json::json!([]), -1, -1),
    ] {
        assert_eq!(
            activations(&conn, &decisions.to_string()),
            vec![
                ("crate".into(), 1),
                ("crate::outer".into(), outer),
                ("crate::outer::child".into(), child)
            ],
            "decisions: {decisions}"
        );
    }
    // A missing selected child still leaves its route in the walk, but has no blob.
    conn.execute(
        "DELETE FROM workspace_file_versions WHERE file_version_id=2",
        [],
    )
    .unwrap();
    assert_eq!(
        activations(&conn, r#"[[1,6,"always",false],[1,7,"always",false]]"#)[2].1,
        1
    );
    let missing_blob: Option<i64> = conn
        .query_row(
            &format!(
                "SELECT blob_id FROM ({}) WHERE module_path='crate::outer::child'",
                MODULE_WALK_SQL.as_str()
            ),
            params!["src/lib.rs", "[]"],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(missing_blob, None);
    conn.execute(
        "DELETE FROM workspace_file_versions WHERE file_version_id=1",
        [],
    )
    .unwrap();
    assert!(activations(&conn, "[]").is_empty());
    conn.execute_batch("INSERT INTO workspace_file_versions VALUES(1,'src/lib.rs','root','rust',0),(2,'src/outer/child.rs','child','rust',0)").unwrap();
    stage_module_walk_admitted(&conn, [(1, 99, "always")]).unwrap();
    conn.execute_batch("CREATE TEMP TRIGGER fail_second_walk_decision BEFORE INSERT ON rust_module_walk_admitted WHEN NEW.invocation_occurrence_id=64 BEGIN SELECT RAISE(ABORT, 'injected failure'); END;").unwrap();
    let decisions: Vec<_> = (0..65).map(|id| (1, id, "always")).collect();
    assert!(stage_module_walk_admitted(&conn, decisions.iter().copied()).is_err());
    let remaining: i64 = conn
        .query_row(
            "SELECT count(*) FROM temp.rust_module_walk_admitted",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        remaining, 0,
        "a later failed staging batch must not leave partial input"
    );
    conn.execute_batch("DROP TRIGGER fail_second_walk_decision")
        .unwrap();
    assert_eq!(activations(&conn, "[]")[1].1, -1);
}
