use super::*;

#[test]
fn corrupt_provider_gap_fails_summary_derivation() {
    let mut conn = Connection::open_in_memory().unwrap();
    brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
    conn.pragma_update(None, "foreign_keys", false).unwrap();
    conn.execute_batch(r#"
        INSERT INTO go_package_instances(package_id,context_id,tool_import_path,package_name,for_test,provider_directory,provider_digest,complete,gaps,unit_key)
        VALUES(1,1,'example.test/p','p','','.',zeroblob(32),0,jsonb('[{"code":1,"evidence":{}}]'),X'0100000000000000000000000000000000000000000000000000000000000000');
        CREATE TEMP TABLE go_unit_summary_units(unit_id INTEGER, package_id INTEGER, source_role TEXT);
        INSERT INTO go_unit_summary_units VALUES(1,1,'go');
    "#).unwrap();
    let instance = conn
        .query_row(UNIT_INSTANCE_SQL, [1], |row| Ok(UnitInstance::read(row)))
        .unwrap()
        .unwrap();
    let rows = GoWorkerRows {
        instance,
        members_without_bundle: vec![],
        exports: vec![],
        import_targets: vec![],
        imports: vec![],
        alias_exports: vec![],
    };
    let inputs = UnitInputs {
        unit_id: 1,
        unit_key: [0; 32],
        label: String::new(),
        members: vec![],
        input_files: vec![],
        reads: vec![],
        dependencies: vec![],
        dependency_names: vec![],
        containers: vec![],
        placements: vec![],
    };
    let Err(error) = go_outputs(&inputs, &[], &rows) else {
        panic!("corrupt gap fails");
    };
    assert!(error.is_corrupt(), "{error:?}");
}
