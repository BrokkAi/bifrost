use super::super::planner_statistics::pinned_plans::prepare_pin_context;
use super::queries::rust::RUST_IMPLICIT_PRELUDE_INPUTS_SQL;
use rusqlite::{params, types::Value};

// The old reader is kept as the oracle for ordered rows, including ties.
const BEFORE: &str = include_str!("tests/implicit_prelude_before.sql");

#[test]
fn prelude_placements_match_ordered_rows_across_summary_generations() {
    let store = super::super::AnalyzerStore::open_ephemeral().unwrap();
    let conn = store.conn.lock().unwrap();
    let _fixture = super::super::sealed_families::Fixture::new(&conn);
    prepare_pin_context(&conn);
    // Isolate the placement view's contract from member attachment publication.
    // The selected historical summary and its successor refer to the same declaring
    // file; the selected replacement blob has two transient scopes.
    conn.execute_batch("PRAGMA foreign_keys=OFF;
        DROP VIEW temp.selected_unit_member_blobs;
        CREATE TEMP TABLE selected_unit_member_blobs(summary_id INTEGER, member_ordinal INTEGER, rel_path TEXT, blob_id INTEGER);
        INSERT INTO selected_unit_member_blobs VALUES (1,0,'src/lib.rs',2),(2,0,'src/lib.rs',2);
        INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,persisted_relative_path) VALUES(0,1,'rust','src/lib.rs');
        INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,publication_state)
            VALUES(1,'rust','rust_crate',zeroblob(32),unhex(printf('%064x',1)),'test',zeroblob(32),0,'building'),
                  (2,'rust','rust_crate',zeroblob(32),unhex(printf('%064x',2)),'test',zeroblob(32),0,'building');
        INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,valid_until,summary_id)
            VALUES(printf('%064d',0),'rust',0,zeroblob(32),1,2,1),
                  (printf('%064d',0),'rust',0,zeroblob(32),2,NULL,2);
        INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role)
            VALUES(1,0,2,'src/lib.rs','declared'),(2,0,2,'src/lib.rs','declared');
        INSERT INTO resolution_unit_summary_placements VALUES(1,'',0,7),(2,'',0,7);
        INSERT INTO selected_resolution_transient_placements VALUES(0,1,'',0,0),(0,1,'',0,1),(0,2,'',0,0),(0,2,'',0,1);
        INSERT INTO source_rust_module_scopes(blob_id,ordinal,module_name,imports_macros) VALUES(1,0,'',0),(1,1,'sibling',0);
        INSERT INTO source_rust_module_declarations(blob_id,declaration_id,module_name,macro_use,test_gated,implicit_prelude) VALUES(1,11,'child',0,0,0),(1,12,'child',0,0,1);
        INSERT INTO source_rust_module_inventory(blob_id,ordinal,parent_scope_ordinal,declaration_id,module_name) VALUES(1,0,0,11,'child'),(1,1,1,12,'child');
        INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable,broad_complete) VALUES(1,'lib','test','2021','std',jsonb('[]'),1,0,1),(2,'lib','test','2021','std',jsonb('[]'),1,0,1);
        INSERT INTO rust_resolution_unit_summary_walk_rows(summary_id,walk_ordinal,module_path,rel_path,parent_module_path,placement,activation,frontier,depth_capped,source_oid,attachment,multiplicity)
        VALUES(1,0,'crate','src/lib.rs',NULL,'root',1,0,0,printf('%040d',0),'no_blob',1),
              (1,1,'crate::child','src/lib.rs','crate','mod_declaration',1,0,0,printf('%040d',0),'no_blob',1),
              (2,0,'crate','src/lib.rs',NULL,'root',1,0,0,printf('%040d',0),'no_blob',1),
              (2,1,'crate::child','src/lib.rs','crate','mod_declaration',1,0,0,printf('%040d',0),'no_blob',1);
        INSERT INTO rust_resolution_unit_summary_walk_occurrences VALUES
          (1,0,0,NULL,'src/lib.rs','declared','root',NULL,NULL,NULL,0,1),
          (1,1,1,0,'src/lib.rs','declared','module_declaration','src/lib.rs','declared',7,1,1),
          (2,0,0,NULL,'src/lib.rs','declared','root',NULL,NULL,NULL,0,1),
          (2,1,1,0,'src/lib.rs','declared','module_declaration','src/lib.rs','declared',7,1,1);").unwrap();
    super::super::selected_summary_write(
        super::super::SelectedSummaryWriteTarget::Now(&conn),
        super::super::SelectedSummaryWrite::InsertPlacementFixture,
        None,
        false,
    )
    .unwrap();
    let condition = brokk_bifrost_core::analyzer::rust_facts::encode_rust_cfg_condition(
        &brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition::Always,
    );
    conn.execute("INSERT INTO source_rust_declaration_properties(blob_id,declaration_id,visibility,cfg_condition) VALUES(1,11,'private',?1),(1,12,'private',?1)", [&condition]).unwrap();
    let keys = conn.prepare("SELECT DISTINCT occurrence.summary_id,row.module_path,occurrence.rel_path FROM rust_resolution_unit_summary_walk_occurrences occurrence JOIN rust_resolution_unit_summary_walk_rows row USING(summary_id,walk_ordinal) WHERE occurrence.activation<>0 ORDER BY 1,2,3").unwrap().query_map([], |r| Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
    let mut multi = 0;
    let mut missing = 0;
    let mut row_count = 0;
    for (summary, module, path) in &keys {
        let read = |sql: &str| {
            conn.prepare(sql)
                .unwrap()
                .query_map(params![summary, module, path], |r| {
                    (0..7).map(|i| r.get::<_, Value>(i)).collect()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<Vec<Value>>>>()
                .unwrap()
        };
        let old = read(BEFORE);
        let new = read(RUST_IMPLICIT_PRELUDE_INPUTS_SQL);
        assert_eq!(new, old, "summary={summary} module={module} path={path}");
        assert!(!old.is_empty());
        row_count += old.len();
        let placement_count: i64 = if module == "crate::child" {
            conn.query_row(
                "SELECT count(*) FROM temp.selected_rust_container_placements WHERE summary_id=?1 AND blob_id=1 AND container_path='crate'",
                [summary],
                |row| row.get(0),
            ).unwrap()
        } else {
            0
        };
        if placement_count == 0 {
            missing += 1;
        }
        if placement_count > 1 {
            assert_eq!(old.len(), 3, "two placement rows plus root");
            multi += 1;
        }
    }
    assert_eq!((keys.len(), multi, missing, row_count), (4, 1, 3, 7));
}
