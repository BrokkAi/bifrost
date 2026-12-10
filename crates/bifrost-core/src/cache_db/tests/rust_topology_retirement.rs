use super::*;

#[test]
fn rust_topology_retirement_preserves_summary_and_clears_frontier() {
    let mut conn = test_connection_through_migration(596);
    conn.execute_batch("            INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(printf('%064x',1),'rust',0,1);
        INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state)
        VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,zeroblob(32),'complete');
        INSERT INTO rust_crate_topologies(topology_id,topology_digest,crate_key,producer_epoch,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,export_surface_digest,publication_state)
        VALUES(1,zeroblob(32),zeroblob(32),'test','lib','fixture','2021','std',jsonb('[]'),0,zeroblob(32),'complete');
        INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id)
        VALUES(printf('%064x',1),'rust',0,zeroblob(32),1,1);
        INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id,topology_id)
        VALUES(printf('%064x',1),'rust',0,zeroblob(32),1,1,1);
        INSERT INTO rust_resolution_unit_summary_gaps VALUES(1,'fixture','subject',jsonb('{\"nested\":[1,2]}'));
        INSERT INTO rust_content_frontiers(frontier_id,workspace_id,generation,consumer_unit,topology_id,summary_id,raw_input,content_key,derivation_identity,captured_identities_digest,publication_context,provider_count,reader_count,key_count,footprint_count)
        VALUES(1,printf('%064x',1),0,zeroblob(32),1,1,zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),0,0,0,0);
        INSERT INTO rust_frontier_reader_sets VALUES(1,zeroblob(32),1,1,zeroblob(32),jsonb('[]'));
        INSERT INTO rust_frontier_footprints_v3 VALUES(1,'fixture',0,'',0,'name');
        INSERT INTO rust_frontier_providers VALUES(1,1,zeroblob(32),zeroblob(32),'present','endpoint');
        INSERT INTO rust_frontier_readers_v2 VALUES(1,1,'fixture',1,zeroblob(32));
        INSERT INTO rust_crate_reconciliations(workspace_id,generation,revision,derivation_identity,head_parsed_seq,summary_attempted_revision,summary_attempted_derivation_identity,summary_attempted_seq) VALUES(printf('%064x',1),0,1,zeroblob(32),2,1,zeroblob(32),3);
        INSERT INTO rust_feature_discoveries VALUES(printf('%064x',1),0,zeroblob(32),1);
        INSERT INTO rust_unit_manifest_binding_receipts(workspace_id,lang,generation,revision,roster,derivation_identity) VALUES(printf('%064x',1),'rust',0,1,'cargo',zeroblob(32));
        INSERT INTO rust_unit_manifest_binding_receipt_failures VALUES(printf('%064x',1),'rust',0,1,'cargo',zeroblob(32),'fixture','fixture');
        INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,input_kind,valid_from,file_present) VALUES(1,printf('%064x',1),'rust',0,'Cargo.toml',printf('%040x',1),'configuration',1,1);
        INSERT INTO rust_package_route_input_versions(input_set_id,workspace_id,generation,manifest_path,manifest_file_version_id,derivation_identity,valid_from,input_digest) VALUES(1,printf('%064x',1),0,'Cargo.toml',1,zeroblob(32),1,zeroblob(32));
        INSERT INTO rust_package_route_unit_inputs(unit_input_id,input_set_id,workspace_id,generation,unit_key,configuration_digest,topology_id,input_kind) VALUES(1,1,printf('%064x',1),0,zeroblob(32),zeroblob(32),1,'healthy');
        INSERT INTO rust_package_route_input_reads VALUES(1,printf('%064x',1),0,'src/lib.rs','candidate','src/lib.rs','',NULL,0);
        INSERT INTO rust_package_route_source_inputs VALUES(1,'src/lib.rs',printf('%040x',1),'source','Cargo.toml');
        INSERT INTO rust_package_route_versions(route_set_id,workspace_id,generation,manifest_path,manifest_file_version_id,valid_from,derivation_identity,input_digest,output_digest) VALUES(1,printf('%064x',1),0,'Cargo.toml',1,1,zeroblob(32),zeroblob(32),zeroblob(32));
        INSERT INTO rust_package_target_claims VALUES(1,zeroblob(32),'src/lib.rs');
        INSERT INTO rust_package_unavailable_targets VALUES(1,zeroblob(32),'lib','fixture','src/lib.rs',NULL,zeroblob(32),'fixture');
        INSERT INTO rust_package_route_publications VALUES(printf('%064x',1),'rust',0,1,zeroblob(32),1);
        INSERT INTO rust_package_route_active_attempts VALUES(printf('%064x',1),'rust',0,1,1,zeroblob(16));").unwrap();
    let detail: Vec<u8> = conn
        .query_row(
            "SELECT detail FROM rust_resolution_unit_summary_gaps",
            [],
            |row| row.get(0),
        )
        .unwrap();
    migrate(&mut conn).unwrap();
    verify_upgraded_store(&conn, Path::new("rust-topology-retirement")).unwrap();
    validate_foreign_keys(&conn).unwrap();
    let actual: Vec<u8> = conn
        .query_row(
            "SELECT detail FROM rust_resolution_unit_summary_gaps",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(actual, detail);
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM rust_resolution_unit_summary_versions WHERE summary_id=1",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
    assert_eq!(
        conn.query_row("SELECT count(*) FROM rust_content_frontiers", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    for table in [
        "rust_package_route_input_reads",
        "rust_package_route_unit_inputs",
        "rust_package_route_source_inputs",
        "rust_package_route_input_versions",
        "rust_package_route_publications",
        "rust_package_route_active_attempts",
        "rust_package_target_claims",
        "rust_package_unavailable_targets",
        "rust_package_route_versions",
    ] {
        assert_eq!(
            conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            0,
            "{table}"
        );
    }
    for table in [
        "rust_frontier_footprints_v3",
        "rust_frontier_readers_v2",
        "rust_frontier_providers",
        "rust_frontier_reader_sets",
    ] {
        assert_eq!(
            conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
    for table in [
        "rust_crate_reconciliations",
        "rust_feature_discoveries",
        "rust_unit_manifest_binding_receipt_failures",
    ] {
        assert_eq!(
            conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            1
        );
    }
    let epoch = |conn: &Connection| {
        conn.query_row("SELECT epoch FROM workspace_selection_epochs WHERE workspace_id=printf('%064x',1) AND lang='rust' AND generation=0 AND revision=1", [], |row| row.get::<_, i64>(0)).unwrap()
    };
    let before = epoch(&conn);
    conn.execute(
        "UPDATE rust_resolution_unit_summary_versions SET manifest_file_version_id=1",
        [],
    )
    .unwrap();
    assert!(epoch(&conn) > before);
    let before = epoch(&conn);
    conn.execute("DELETE FROM rust_resolution_unit_summary_versions", [])
        .unwrap();
    assert!(epoch(&conn) > before);
    let before = epoch(&conn);
    conn.execute("INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES(printf('%064x',1),'rust',0,zeroblob(32),1,1)", []).unwrap();
    assert!(epoch(&conn) > before);
    conn.execute("INSERT INTO rust_content_frontiers(frontier_id,workspace_id,generation,consumer_unit,summary_id,attested,raw_input,content_key,derivation_identity,captured_identities_digest,publication_context,provider_count,reader_count,key_count,footprint_count) VALUES(2,printf('%064x',1),0,zeroblob(32),1,1,zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),0,0,0,0)", []).unwrap();
    conn.execute_batch("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) VALUES(2,'rust','rust_crate',zeroblob(32),unhex(printf('%064x',2)),'test',zeroblob(32),1,zeroblob(32),'complete');
        INSERT INTO rust_package_route_input_versions(input_set_id,workspace_id,generation,manifest_path,manifest_file_version_id,derivation_identity,valid_from,input_digest) VALUES(2,printf('%064x',1),0,'Cargo.toml',1,zeroblob(32),1,zeroblob(32));
        INSERT INTO rust_package_route_unit_inputs(input_set_id,workspace_id,generation,unit_key,configuration_digest,summary_id) VALUES(2,printf('%064x',1),0,zeroblob(32),zeroblob(32),2);").unwrap();
    conn.execute(crate::cache_gc::DELETE_UNBOUND_SUMMARIES_SQL, [])
        .unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM resolution_unit_summaries WHERE summary_id=2",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
    conn.execute(
        "DELETE FROM rust_package_route_unit_inputs WHERE summary_id=2",
        [],
    )
    .unwrap();
    conn.execute(crate::cache_gc::DELETE_UNBOUND_SUMMARIES_SQL, [])
        .unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM resolution_unit_summaries WHERE summary_id=2",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    assert_eq!(conn.query_row("SELECT count(*) FROM sqlite_schema WHERE sql LIKE '%topology_id%' OR (name LIKE 'rust_crate_%' AND name NOT LIKE 'rust_crate_reconciliations%')", [], |row| row.get::<_,i64>(0)).unwrap(), 0);
    assert_eq!(
        conn.query_row(
            "SELECT wr FROM pragma_table_list WHERE name='rust_resolution_unit_summary_versions'",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
    assert_eq!(
        conn.query_row(
            "SELECT wr FROM pragma_table_list WHERE name='rust_resolution_unit_summary_gaps'",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
}

#[test]
fn pre_retirement_inactive_placement_key_keeps_candidate_paths_and_mount_sites() {
    let conn = test_connection_through_migration(596);
    conn.execute_batch(
        "INSERT INTO rust_crate_topologies(
        topology_id, topology_digest, crate_key, producer_epoch, target_kind,
        crate_name, edition, prelude, cfg_atoms, inventory_complete,
        export_surface_digest, publication_state)
        VALUES(1,zeroblob(32),zeroblob(32),'test','lib','fixture',
               '2021','std',jsonb('[]'),0,zeroblob(32),'complete');",
    )
    .unwrap();
    let insert = "INSERT INTO rust_crate_inactive_placements VALUES
        (1,'crate::foo',?1,'mod_declaration',?2,?3,0,NULL,?4)
        ON CONFLICT(topology_id,module_path,rel_path,placement,mount_blob_id,mount_start_byte,scope_ordinal)
        DO UPDATE SET activation = CASE WHEN activation=-1 OR excluded.activation=-1 THEN -1 ELSE 0 END";
    for (path, mount, start, activation) in [
        ("src/foo.rs", 10, 20, 0),
        ("src/foo/mod.rs", 10, 20, 0),
        ("src/foo.rs", 10, 21, 0),
        ("src/foo.rs", 10, 20, -1),
    ] {
        conn.execute(insert, rusqlite::params![path, mount, start, activation])
            .unwrap();
    }
    let rows: Vec<(String, i64, i64)> = conn
        .prepare(
            "SELECT rel_path,mount_start_byte,activation
         FROM rust_crate_inactive_placements ORDER BY rel_path,mount_start_byte",
        )
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .map(|row| row.unwrap())
        .collect();
    assert_eq!(
        rows,
        vec![
            ("src/foo.rs".into(), 20, -1),
            ("src/foo.rs".into(), 21, 0),
            ("src/foo/mod.rs".into(), 20, 0),
        ]
    );
    let broad_count: i64 = conn
        .query_row(
            "SELECT count(*) FROM rust_crate_broad_placements WHERE topology_id=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(broad_count, 3);
}
