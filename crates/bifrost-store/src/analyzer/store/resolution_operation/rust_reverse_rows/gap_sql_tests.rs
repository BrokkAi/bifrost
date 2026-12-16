//! SQL equivalence and work bounds for target-scoped reverse-gap selection.
use super::GAP_CANDIDATE_SITES_SQL;
use crate::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context;
use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
use rusqlite::{Connection, StatementStatus, params};
use std::collections::HashMap;

fn run(
    connection: &Connection,
    sql: &str,
    admitted: bool,
    names: &str,
    owner_is_type: bool,
) -> (Vec<(i64, i64, i64)>, i32) {
    connection
        .prepare_cached("DELETE FROM temp.selected_rust_reverse_gap_sites")
        .unwrap()
        .execute([])
        .unwrap();
    let mut statement = connection.prepare_cached(sql).unwrap();
    statement.reset_status(StatementStatus::VmStep);
    statement
        .execute(params![
            1,
            names,
            admitted,
            "[1]",
            3,
            owner_is_type,
            2,
            8,
            9,
            10,
            11,
            12,
            123,
            14
        ])
        .unwrap();
    let steps = statement.get_status(StatementStatus::VmStep);
    drop(statement);
    let mut rows = connection.prepare_cached("SELECT host,blob_id,site FROM temp.selected_rust_reverse_gap_sites ORDER BY host,blob_id,site").unwrap();
    let result = rows
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    (result, steps)
}

// The original arm is retained as an independent set-equivalence oracle.
fn old_wildcard_query() -> String {
    let start = GAP_CANDIDATE_SITES_SQL
        .find("  SELECT host.host,candidate.blob_id,candidate.site\n  FROM macro_wildcard_hosts")
        .unwrap();
    let end = start
        + GAP_CANDIDATE_SITES_SQL[start..]
            .find("\n),\ncandidate_sites(")
            .unwrap();
    format!(
        "{}{}{}",
        &GAP_CANDIDATE_SITES_SQL[..start],
        r#"  SELECT names.host,candidate.blob_id,candidate.site
  FROM target_name_closure AS names
  CROSS JOIN target_hosts AS host ON host.host=names.host
  CROSS JOIN main.resolution_rust_reverse_gap_candidates AS candidate
    INDEXED BY resolution_rust_reverse_gap_candidates_name
    ON candidate.blob_id=host.blob_id
   AND candidate.candidate_name='*' AND candidate.namespace='*'
  JOIN main.resolution_gap_reasons AS reason
    INDEXED BY resolution_gap_reasons_site
    ON reason.blob_id=candidate.blob_id
   AND reason.site=candidate.site
  -- The wildcard exception is for an explicit macro invocation whose input
  -- may synthesize a target identifier. Broader binder/scope gaps, such as an
  -- attribute macro on another item, stay scoped by the candidate names above.
  JOIN main.source_rust_macro_inputs AS input
    ON input.blob_id=candidate.blob_id
   AND input.native_gap_site=candidate.site
  WHERE reason.origin IN (?8,?9,?10,?11,?12)
    AND (names.name<>'Self' OR EXISTS (
      SELECT 1
      FROM target_self_scopes AS scope
      WHERE scope.host=names.host
        AND scope.blob_id=candidate.blob_id
        AND (
          EXISTS (
            SELECT 1
            FROM main.resolution_sites AS span
            WHERE span.blob_id=candidate.blob_id
              AND span.site=candidate.site
              AND span.start_byte>=scope.start_byte
              AND span.start_byte<scope.end_byte
          )
          OR EXISTS (
            SELECT 1
            FROM main.source_rust_macro_inputs AS input
            WHERE input.blob_id=candidate.blob_id
              AND input.native_gap_site=candidate.site
              AND input.start_byte>=scope.start_byte
              AND input.start_byte<scope.end_byte
          )
        )
    ))"#,
        &GAP_CANDIDATE_SITES_SQL[end..]
    )
}

#[test]
fn wildcard_selection_preserves_sites_and_ignores_unrelated_blobs() {
    let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
    let connection = store.conn.lock().unwrap();
    store
        .select_writer_workspace_snapshots(&connection, &HashMap::default())
        .unwrap();
    prepare_pin_context(&connection);
    // The test populates sealed fact tables directly instead of using producers.
    let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&connection);
    crate::analyzer::store::insert_reverse_gap_selected_summaries_fixture(&connection).unwrap();
    connection.execute_batch(r#"
        PRAGMA foreign_keys=OFF;
        DROP VIEW temp.selected_rust_container_placements;
        CREATE TEMP TABLE selected_rust_container_placements(
            mount_ordinal INTEGER, blob_id INTEGER, summary_id INTEGER, unit_key BLOB,
            container_path TEXT, member_ordinal INTEGER, scope_ordinal INTEGER, module_declaration INTEGER
        );
        CREATE INDEX temp.test_placement_mount ON selected_rust_container_placements(mount_ordinal);
        CREATE INDEX temp.test_placement_summary ON selected_rust_container_placements(summary_id);
        INSERT INTO temp.selected_rust_container_placements VALUES
            (1,1,1,zeroblob(32),'crate',1,0,NULL),
            (2,2,2,CAST(zeroblob(31)||X'01' AS BLOB),'crate',2,0,NULL);
        INSERT INTO temp.selected_resolution_mounts(mount_ordinal,blob_id,storage_language,persisted_relative_path) VALUES(1,1,'rust','one.rs'),(2,2,'rust','two.rs');
        INSERT INTO main.resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES (1,1,1,'one.rs','source'),(2,2,2,'two.rs','source'),(2,3,1,'one.rs','source');
        INSERT INTO temp.selected_resolution_scope_mounts VALUES(1),(2);
        INSERT INTO main.resolution_rust_reverse_gap_candidates VALUES
            (1,0,'target','callable'),(2,0,'target','callable'),
            (1,5,'target','callable'),(1,6,'target','callable'),
            (1,25,'Self','type'),(1,26,'Self','type'),
            (1,30,'alias','type'),(1,31,'unknown_alias','type'),
            (2,32,'TypeAlias','type'),
            (1,20,'*','*'),(2,20,'*','*'),
            (1,21,'*','*'),(2,21,'*','*'),
            (1,22,'*','*'),(1,23,'*','*'),(1,24,'*','*');
        INSERT INTO main.resolution_gap_reasons(blob_id,reason,site,origin) VALUES
            (1,20,20,14),(2,20,20,14),(1,21,21,8),(2,21,21,8),
            (1,22,22,8),(1,23,23,99),(1,24,24,8);
        INSERT INTO main.rust_identifier_occurrences VALUES(1,'rust','target',1),(2,'rust','target',2);
        INSERT INTO main.source_rust_macro_inputs(blob_id,invocation_occurrence_id,start_byte,source,native_gap_site,native_scope,invocation_start_byte) VALUES
            (1,21,210,'x',21,0,210),(2,21,210,'x',21,0,210),
            (1,23,230,'x',23,0,230),(1,24,240,'x',24,0,240);
        INSERT INTO main.resolution_sites(blob_id,site,role,namespace,site_kind,start_byte,end_byte,unqualified) VALUES
            (1,24,0,0,3,240,241,1),
            (1,5,0,0,2,50,51,1),(1,6,0,0,3,60,61,1),
            (1,25,0,0,1,210,211,1),(1,26,0,0,1,260,261,1);
        INSERT INTO main.source_rust_types(start_byte,end_byte,provenance,blob_id,occurrence_id,path_kind,leading_absolute)
            VALUES(0,6,0,1,1,0,0);
        INSERT INTO main.source_rust_type_segments(start_byte,end_byte,provenance,blob_id,type_occurrence_id,ordinal,occurrence_id,name)
            VALUES(0,6,0,1,1,0,1,'target');
        -- A distinct type-alias declaration points through a dependency
        -- prefix to the target. Its identifier reaches site 32 only through
        -- the structured type-alias closure, not an import binding.
        INSERT INTO main.source_rust_types(start_byte,end_byte,provenance,blob_id,occurrence_id,path_kind,leading_absolute)
            VALUES(0,10,0,2,2,0,0);
        INSERT INTO main.source_rust_type_segments(start_byte,end_byte,provenance,blob_id,type_occurrence_id,ordinal,occurrence_id,name)
            VALUES(0,3,0,2,2,0,2,'dep'),(4,10,0,2,2,1,3,'target');
        INSERT INTO main.source_rust_items(blob_id,item_kind,declaration_id,context_occurrence_id,target_type_occurrence_id)
            VALUES(2,'alias',2,2,2);
        INSERT INTO main.source_declaration_units(blob_id,declaration_id,unit_key) VALUES(2,2,2);
        INSERT INTO main.code_units(blob_id,lang,unit_key,kind,short_name,identifier,content_qualifier,synthetic,is_type_alias,in_declarations,in_definition_lookup)
            VALUES(2,'rust',2,0,'TypeAlias','TypeAlias','',0,1,1,1);
        INSERT INTO main.resolution_unit_summary_dependencies(summary_id,dependency_ordinal,dependency_unit_key,consumed_interface_digest,boundary)
            VALUES(2,0,zeroblob(32),zeroblob(32),'workspace');
        INSERT INTO main.resolution_unit_summary_dependency_names(summary_id,role,name,dependency_ordinal)
            VALUES(2,'direct','dep',0);
        INSERT INTO main.source_rust_items(blob_id,item_kind,declaration_id,context_occurrence_id,target_type_occurrence_id,body_occurrence_id,body_start_byte,body_end_byte)
            VALUES(1,'impl',1,1,1,1,200,230);
        INSERT INTO main.source_imports(blob_id,import_id,statement,is_wildcard,is_global,identifier,declaration_occurrence_id,declaration_start_byte,declaration_end_byte)
            VALUES(1,1,'use target as alias',0,0,'target',1,0,10),
                  (1,2,'use unknown as unknown_alias',0,0,NULL,2,11,20);
        INSERT INTO main.rust_import_targets(blob_id,lang,ordinal,source_import_id,source_context_occurrence_id,module_path,bound_name,is_glob,leading_absolute,is_extern_crate,is_macro_use,cfg_condition)
            VALUES(1,'rust',1,1,1,'crate','alias',NULL,NULL,NULL,NULL,NULL),
                  (1,'rust',2,2,2,'crate','unknown_alias',NULL,NULL,NULL,NULL,NULL);
    "#).unwrap();

    let names = r#"[["target","callable",null,null]]"#;
    for state in PlannerStatisticsState::BOTH {
        state.install(&connection);
        for admitted in [false, true] {
            let (after, _) = run(&connection, GAP_CANDIDATE_SITES_SQL, admitted, names, false);
            assert_eq!(
                after,
                run(&connection, &old_wildcard_query(), admitted, names, false).0
            );
            let expected = if admitted {
                vec![(1, 1, 0), (1, 1, 5), (1, 1, 20), (1, 1, 21)]
            } else {
                vec![
                    (1, 1, 0),
                    (1, 1, 5),
                    (1, 1, 20),
                    (1, 1, 21),
                    (2, 2, 0),
                    (2, 2, 21),
                ]
            };
            assert_eq!(after, expected, "{state:?}, admitted={admitted}");
        }
        for names in [
            r#"[["target","type",null,null],["Self","type",null,null]]"#,
            r#"[["Self","type",null,null]]"#,
            "[]",
        ] {
            assert_eq!(
                run(&connection, GAP_CANDIDATE_SITES_SQL, false, names, false).0,
                run(&connection, &old_wildcard_query(), false, names, false).0
            );
        }
        // The type target's aliases include one resolved-name import and one
        // unresolved import. Self is admitted only in the target impl's span.
        let type_names = r#"[["target","type",null,null],["Self","type",null,null]]"#;
        assert_eq!(
            run(
                &connection,
                GAP_CANDIDATE_SITES_SQL,
                false,
                type_names,
                false
            )
            .0,
            vec![
                (1, 1, 20),
                (1, 1, 21),
                (1, 1, 25),
                (1, 1, 30),
                (1, 1, 31),
                (2, 2, 21),
                (2, 2, 32)
            ],
            "{state:?}: aliases, scoped Self and wildcard frontiers"
        );
        // An unresolved import can widen even a Self-only seed to a normal
        // spelling; the original Self sites themselves remain out of scope.
        let self_names = r#"[["Self","type",null,null]]"#;
        assert_eq!(
            run(
                &connection,
                GAP_CANDIDATE_SITES_SQL,
                false,
                self_names,
                false
            )
            .0,
            vec![(1, 1, 21), (1, 1, 31)],
            "{state:?}: unresolved alias widening with unscoped Self"
        );
        assert_eq!(
            run(&connection, GAP_CANDIDATE_SITES_SQL, false, names, true).0,
            vec![
                (1, 1, 0),
                (1, 1, 6),
                (1, 1, 20),
                (1, 1, 21),
                (1, 1, 24),
                (2, 2, 0),
                (2, 2, 21)
            ],
            "{state:?}: a type owner keeps member and excludes unqualified callable sites"
        );
        // A Self-only host uses the definition scope: one site has duplicate
        // inputs straddling the scope, and another has only a span witness.
        connection.execute_batch(r#"
            DELETE FROM main.rust_import_targets WHERE ordinal=2 AND blob_id=1;
            INSERT INTO main.source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state,native_bridge_count) VALUES(1,1,0,0,0,0,0,0,0,1,0,'building',1);
            INSERT INTO main.resolution_semantic_sites VALUES(1,90,'type','definition',123);
            INSERT INTO main.source_native_declaration_bridges VALUES(1,90,90);
            INSERT INTO main.source_rust_item_contexts(blob_id,occurrence_id,ordinal,owner_declaration_id,context_kind,start_byte,end_byte,provenance)
              VALUES(1,90,90,90,1,200,230,0);
            INSERT INTO main.resolution_rust_reverse_gap_candidates VALUES(1,40,'*','*'),(1,41,'*','*');
            INSERT INTO main.resolution_gap_reasons(blob_id,reason,site,origin) VALUES(1,40,40,8),(1,41,41,8);
            INSERT INTO main.source_rust_macro_inputs(blob_id,invocation_occurrence_id,start_byte,source,native_gap_site,native_scope,invocation_start_byte)
              VALUES(1,40,190,'x',40,0,190),(1,41,210,'x',40,0,210),(1,42,190,'x',41,0,190);
            INSERT INTO main.resolution_sites(blob_id,site,role,namespace,site_kind,start_byte,end_byte,unqualified)
              VALUES(1,41,0,0,1,210,211,1);
            INSERT INTO temp.selected_rust_container_placements VALUES(1,1,2,CAST(zeroblob(31)||X'01' AS BLOB),'crate',3,0,NULL);
        "#).unwrap();
        let (new_self, _) = run(
            &connection,
            GAP_CANDIDATE_SITES_SQL,
            false,
            self_names,
            false,
        );
        assert_eq!(
            new_self,
            run(&connection, &old_wildcard_query(), false, self_names, false).0
        );
        assert!(
            new_self.contains(&(1, 1, 40)) && new_self.contains(&(1, 1, 41)),
            "{state:?}: {new_self:?}"
        );
        connection.execute_batch("DELETE FROM temp.selected_rust_container_placements WHERE mount_ordinal=1 AND summary_id=2; DELETE FROM main.resolution_semantic_sites WHERE source_site=90; DELETE FROM main.source_native_declaration_bridges WHERE source_site=90; DELETE FROM main.source_fact_manifests WHERE blob_id=1; DELETE FROM main.source_rust_item_contexts WHERE occurrence_id=90; DELETE FROM main.resolution_rust_reverse_gap_candidates WHERE site IN (40,41); DELETE FROM main.resolution_gap_reasons WHERE site IN (40,41); DELETE FROM main.source_rust_macro_inputs WHERE invocation_occurrence_id IN (40,41,42); DELETE FROM main.resolution_sites WHERE site=41; INSERT INTO main.rust_import_targets(blob_id,lang,ordinal,source_import_id,source_context_occurrence_id,module_path,bound_name,is_glob,leading_absolute,is_extern_crate,is_macro_use,cfg_condition) VALUES(1,'rust',2,2,2,'crate','unknown_alias',NULL,NULL,NULL,NULL,NULL);").unwrap();
        connection.execute_batch(r#"
            WITH RECURSIVE n(i) AS (VALUES(1000) UNION ALL SELECT i+1 FROM n WHERE i<1199)
            INSERT INTO main.source_rust_macro_inputs(blob_id,invocation_occurrence_id,start_byte,source,native_gap_site,native_scope,invocation_start_byte)
              SELECT 1,i,i,'x',i,0,i FROM n;
        "#).unwrap();
        let (sparse, sparse_steps) = run(&connection, GAP_CANDIDATE_SITES_SQL, false, names, false);
        assert_eq!(
            sparse,
            run(&connection, &old_wildcard_query(), false, names, false).0
        );
        assert!(sparse_steps < 100_000, "{state:?}: sparse={sparse_steps}");
        connection
            .execute_batch(
                "DELETE FROM main.source_rust_macro_inputs WHERE invocation_occurrence_id>=1000;",
            )
            .unwrap();
        connection.execute_batch(r#"
            WITH RECURSIVE n(i) AS (VALUES(1000) UNION ALL SELECT i+1 FROM n WHERE i<1149)
            INSERT INTO main.source_rust_macro_inputs(blob_id,invocation_occurrence_id,start_byte,source,native_gap_site,native_scope,invocation_start_byte)
              SELECT 1,i,i,'x',i,0,i FROM n;
            WITH RECURSIVE n(i) AS (VALUES(1000) UNION ALL SELECT i+1 FROM n WHERE i<1149)
            INSERT INTO main.resolution_rust_reverse_gap_candidates SELECT 1,i,'*','*' FROM n;
            WITH RECURSIVE n(i) AS (VALUES(1000) UNION ALL SELECT i+1 FROM n WHERE i<1149)
            INSERT INTO main.resolution_gap_reasons(blob_id,reason,site,origin) SELECT 1,i,i,8 FROM n;
        "#).unwrap();
        let (new_rows, new_steps) = run(&connection, GAP_CANDIDATE_SITES_SQL, false, names, false);
        let (old_rows, old_steps) = run(&connection, &old_wildcard_query(), false, names, false);
        let materialized = GAP_CANDIDATE_SITES_SQL.replace(
            "macro_wildcard_hosts(host,blob_id,has_non_self) AS (",
            "macro_wildcard_hosts(host,blob_id,has_non_self) AS MATERIALIZED (",
        );
        for (label, sql) in [
            ("plain", GAP_CANDIDATE_SITES_SQL),
            ("materialized", materialized.as_str()),
        ] {
            let mut explain = connection
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap();
            let plan = explain
                .query_map(
                    params![
                        1, names, false, "[1]", 3, false, 2, 8, 9, 10, 11, 12, 123, 14
                    ],
                    |row| row.get::<_, String>(3),
                )
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            let start = plan
                .iter()
                .position(|line| line.contains("macro_wildcard_hosts"))
                .unwrap();
            let end = plan[start..]
                .iter()
                .position(|line| line.contains("USE TEMP B-TREE FOR ORDER BY"))
                .map(|i| start + i)
                .unwrap_or(plan.len());
            println!("{state:?} {label} wildcard EQP: {:?}", &plan[start..end]);
        }
        let (materialized_rows, materialized_steps) =
            run(&connection, &materialized, false, names, false);
        assert_eq!(new_rows, materialized_rows);
        println!(
            "{state:?}: sparse={sparse_steps}, dense old={old_steps}, plain={new_steps}, materialized={materialized_steps}"
        );

        assert_eq!(new_rows, old_rows);
        // The production arm scans macro inputs once per host: about 25,400 VM
        // steps here in both statistics states. The per-name wildcard shape
        // took 607,000 steps without statistics and, once the candidate index
        // led with blob_id, 53,800 with representative statistics, so the old
        // shape is no longer a fixed 10x yardstick. Bound the production arm.
        assert!(
            new_steps < 40_000,
            "{state:?}: new={new_steps} old={old_steps}"
        );
        connection.execute_batch("DELETE FROM main.source_rust_macro_inputs WHERE invocation_occurrence_id>=1000; DELETE FROM main.resolution_rust_reverse_gap_candidates WHERE site>=1000; DELETE FROM main.resolution_gap_reasons WHERE site>=1000;").unwrap();
        let (expected, before_steps) =
            run(&connection, GAP_CANDIDATE_SITES_SQL, false, names, false);
        connection.execute_batch(r#"
            WITH RECURSIVE n(i) AS (VALUES(100) UNION ALL SELECT i+1 FROM n WHERE i<1599)
            INSERT INTO main.resolution_rust_reverse_gap_candidates SELECT i,20,'*','*' FROM n;
            WITH RECURSIVE n(i) AS (VALUES(100) UNION ALL SELECT i+1 FROM n WHERE i<1599)
            INSERT INTO main.resolution_gap_reasons(blob_id,reason,site,origin) SELECT i,20,20,8 FROM n;
        "#).unwrap();
        let (actual, after_steps) = run(&connection, GAP_CANDIDATE_SITES_SQL, false, names, false);
        assert_eq!(actual, expected, "{state:?}");
        // Bundled SQLite 3.53.2 used about 3,520 opcodes on this populated
        // fixture in each statistics state, including 1,500 unrelated blobs.
        assert!(after_steps < 20_000, "{state:?}: {after_steps} VM steps");
        assert!(
            after_steps <= before_steps * 2 + 10_000,
            "{state:?}: unrelated blobs inflated VM work: {before_steps} -> {after_steps}"
        );
        connection.execute_batch("DELETE FROM main.resolution_rust_reverse_gap_candidates WHERE blob_id>=100; DELETE FROM main.resolution_gap_reasons WHERE blob_id>=100;").unwrap();
    }
}

// Keep both former CTE arms independent of the query being tested.
fn legacy_hosts_and_self_query() -> String {
    let sql = GAP_CANDIDATE_SITES_SQL;
    let hosts_start = sql
        .find("  SELECT DISTINCT mount.mount_ordinal,host_owner.summary_id,mount.blob_id\n")
        .unwrap();
    let hosts_end = hosts_start + sql[hosts_start..].find("  UNION\n").unwrap();
    let self_start = sql
        .find("  SELECT DISTINCT names.host,impl.blob_id,impl.body_start_byte,impl.body_end_byte\n")
        .unwrap();
    let self_end = self_start + sql[self_start..].find("  UNION\n").unwrap();
    format!(
        "{}{}{}{}{}",
        &sql[..hosts_start],
        r#"  SELECT DISTINCT placement.mount_ordinal,placement.summary_id,placement.blob_id
  FROM target_scope AS scope
  CROSS JOIN selected_rust_unit_summaries AS host_owner
    INDEXED BY selected_rust_unit_summaries_summary
    ON host_owner.summary_id=scope.summary_id
  CROSS JOIN temp.selected_rust_container_placements AS placement
    ON placement.summary_id=host_owner.summary_id
  CROSS JOIN temp.selected_resolution_scope_mounts AS selected
    ON selected.mount_ordinal=placement.mount_ordinal
  WHERE ?3=0 OR placement.mount_ordinal IN (SELECT value FROM json_each(?4))
"#,
        &sql[hosts_end..self_start],
        r#"  SELECT DISTINCT names.host,impl.blob_id,impl.body_start_byte,impl.body_end_byte
  FROM target_name_closure AS names
  JOIN target_hosts AS host ON host.host=names.host
  JOIN main.source_rust_impl_items AS impl ON impl.blob_id=host.blob_id
  JOIN main.source_rust_types AS typ ON typ.blob_id=impl.blob_id
    AND typ.occurrence_id=impl.target_type_occurrence_id
  JOIN main.source_rust_type_segments AS segment ON segment.blob_id=typ.blob_id
    AND segment.type_occurrence_id=typ.occurrence_id
  WHERE names.namespace='type' AND names.name<>'Self' AND segment.name=names.name
    AND segment.ordinal=(SELECT max(terminal.ordinal) FROM main.source_rust_type_segments AS terminal
      WHERE terminal.blob_id=segment.blob_id AND terminal.type_occurrence_id=segment.type_occurrence_id)
"#,
        &sql[self_end..]
    )
}

fn compare_production_queries(
    conn: &Connection,
    definition: Option<i64>,
    admitted: bool,
    admission: &str,
    names: &str,
) -> (Vec<(i64, i64, i64)>, i32, i32) {
    let execute = |sql: &str| {
        conn.execute_batch("DELETE FROM temp.selected_rust_reverse_gap_sites")
            .unwrap();
        let mut stmt = conn.prepare_cached(sql).unwrap();
        stmt.reset_status(StatementStatus::VmStep);
        stmt.execute(params![
            definition, names, admitted, admission, 3, false, 2, 8, 9, 10, 11, 12, 123, 14
        ])
        .unwrap();
        stmt.get_status(StatementStatus::VmStep)
    };
    let old_steps = execute(&legacy_hosts_and_self_query());
    conn.execute_batch("DROP TABLE IF EXISTS temp.test_old_gap_sites; CREATE TEMP TABLE test_old_gap_sites AS SELECT host,blob_id,site FROM temp.selected_rust_reverse_gap_sites").unwrap();
    let new_steps = execute(GAP_CANDIDATE_SITES_SQL);
    for sql in [
        "SELECT count(*) FROM (SELECT host,blob_id,site FROM temp.test_old_gap_sites EXCEPT SELECT host,blob_id,site FROM temp.selected_rust_reverse_gap_sites)",
        "SELECT count(*) FROM (SELECT host,blob_id,site FROM temp.selected_rust_reverse_gap_sites EXCEPT SELECT host,blob_id,site FROM temp.test_old_gap_sites)",
    ] {
        assert_eq!(
            conn.query_row(sql, [], |row| row.get::<_, i64>(0)).unwrap(),
            0
        );
    }
    let mut stmt = conn.prepare_cached("SELECT host,blob_id,site FROM temp.selected_rust_reverse_gap_sites ORDER BY host,blob_id,site").unwrap();
    let rows = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    (rows, old_steps, new_steps)
}

#[test]
fn production_placement_overlay_preserves_gap_candidates() {
    let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
    let connection = store.conn.lock().unwrap();
    store
        .select_writer_workspace_snapshots(&connection, &HashMap::default())
        .unwrap();
    prepare_pin_context(&connection);
    let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&connection);
    crate::analyzer::store::insert_reverse_gap_selected_summaries_fixture(&connection).unwrap();
    connection.execute_batch(r#"
        PRAGMA foreign_keys=OFF;
        INSERT INTO main.blobs(id,blob_oid,lang,generation) VALUES
          (1,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','rust',0),
          (2,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','rust',0);
        INSERT INTO main.resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state)
          VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,zeroblob(32),'complete');
        INSERT INTO main.workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from)
          VALUES('w','rust',0,'src/lib.rs','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',printf('%064d',1),1);
        INSERT INTO temp.selected_workspace_revisions VALUES('w','rust',0,1);
        INSERT INTO main.resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role)
          VALUES(1,1,1,'src/lib.rs','source');
        INSERT INTO main.resolution_unit_summary_placements(summary_id,container_path,member_ordinal,scope_surface_ordinal)
          VALUES(1,'',1,0);
        INSERT INTO temp.selected_resolution_mounts(mount_ordinal,blob_id,storage_language,persisted_relative_path)
          VALUES(1,2,'rust','src/lib.rs');
        INSERT INTO temp.selected_resolution_scope_mounts VALUES(1);
        INSERT INTO main.source_rust_module_scopes VALUES(2,0,NULL,NULL,'crate',0,0);
        INSERT INTO temp.selected_resolution_transient_placements VALUES(1,1,'',1,0);
        INSERT INTO main.resolution_rust_reverse_gap_candidates VALUES(2,7,'target','callable');
    "#).unwrap();
    let names = r#"[["target","callable",null,null]]"#;
    connection.execute_batch(r#"
      INSERT INTO temp.selected_resolution_mounts(mount_ordinal,blob_id,storage_language,persisted_relative_path)
        VALUES(3,2,'rust','src/other.rs');
      INSERT INTO temp.selected_resolution_scope_mounts VALUES(3);
      INSERT INTO main.source_rust_types(start_byte,end_byte,provenance,blob_id,occurrence_id,path_kind,leading_absolute)
        VALUES(0,6,0,2,10,0,0),(0,10,0,2,11,0,0);
      INSERT INTO main.source_rust_type_segments(start_byte,end_byte,provenance,blob_id,type_occurrence_id,ordinal,occurrence_id,name)
        VALUES(0,6,0,2,10,0,10,'target'),(0,6,0,2,11,0,11,'target'),(7,10,0,2,11,1,12,'Other');
      INSERT INTO main.source_rust_items(blob_id,item_kind,declaration_id,context_occurrence_id,target_type_occurrence_id,body_occurrence_id,body_start_byte,body_end_byte)
        VALUES(2,'impl',10,10,10,10,100,200),(2,'impl',11,11,11,11,200,300);
      INSERT INTO main.resolution_rust_reverse_gap_candidates VALUES(2,8,'Self','type'),(2,9,'Self','type');
      INSERT INTO main.resolution_sites(blob_id,site,role,namespace,site_kind,start_byte,end_byte,unqualified)
        VALUES(2,8,0,0,1,110,111,1),(2,9,0,0,1,210,211,1);
    "#).unwrap();
    for state in PlannerStatisticsState::BOTH {
        state.install(&connection);
        let (rows, old_steps, new_steps) =
            compare_production_queries(&connection, Some(1), false, "[]", names);
        eprintln!("{state:?} overlay: {old_steps} -> {new_steps} VM steps");
        assert_eq!(rows, vec![(1, 2, 7)]);
        assert_eq!(
            compare_production_queries(&connection, Some(1), true, "[1]", names).0,
            vec![(1, 2, 7)]
        );
        assert!(
            compare_production_queries(&connection, Some(1), true, "[]", names)
                .0
                .is_empty()
        );
        assert_eq!(
            compare_production_queries(&connection, None, true, "[1,3]", names).0,
            vec![(1, 2, 7), (3, 2, 7)]
        );
        let self_names = r#"[["target","type",null,null],["Self","type",null,null]]"#;
        assert_eq!(
            compare_production_queries(&connection, Some(1), false, "[]", self_names).0,
            vec![(1, 2, 8)]
        );
        connection.execute_batch("INSERT INTO temp.selected_rust_unplaced_placements VALUES(1,'',1,'crate','src/lib.rs')").unwrap();
        assert!(
            compare_production_queries(&connection, Some(1), false, "[]", names)
                .0
                .is_empty()
        );
        connection
            .execute_batch("DELETE FROM temp.selected_rust_unplaced_placements")
            .unwrap();
        connection.execute_batch(r#"
          WITH RECURSIVE n(i) AS (VALUES(100) UNION ALL SELECT i+1 FROM n WHERE i<399)
          INSERT INTO main.workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from)
            SELECT 'w','rust',0,printf('src/noise%d.rs',i),'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',printf('%064d',i),1 FROM n;
          WITH RECURSIVE n(i) AS (VALUES(100) UNION ALL SELECT i+1 FROM n WHERE i<399)
          INSERT INTO main.resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role)
            SELECT 1,i,1,printf('src/noise%d.rs',i),'source' FROM n;
          WITH RECURSIVE n(i) AS (VALUES(100) UNION ALL SELECT i+1 FROM n WHERE i<399)
          INSERT INTO main.resolution_unit_summary_placements(summary_id,container_path,member_ordinal,scope_surface_ordinal)
            SELECT 1,printf('noise%d',i),i,0 FROM n;
          WITH RECURSIVE n(i) AS (VALUES(100) UNION ALL SELECT i+1 FROM n WHERE i<399)
          INSERT INTO temp.selected_resolution_mounts(mount_ordinal,blob_id,storage_language,persisted_relative_path)
            SELECT i,2,'rust',printf('src/noise%d.rs',i) FROM n;
          WITH RECURSIVE n(i) AS (VALUES(100) UNION ALL SELECT i+1 FROM n WHERE i<399)
          INSERT INTO temp.selected_resolution_scope_mounts SELECT i FROM n;
          WITH RECURSIVE n(i) AS (VALUES(100) UNION ALL SELECT i+1 FROM n WHERE i<399)
          INSERT INTO temp.selected_resolution_transient_placements SELECT i,1,printf('noise%d',i),i,0 FROM n;
          WITH RECURSIVE n(i) AS (VALUES(100) UNION ALL SELECT i+1 FROM n WHERE i<399)
          INSERT INTO main.source_rust_types(start_byte,end_byte,provenance,blob_id,occurrence_id,path_kind,leading_absolute)
            SELECT 0,1,0,2,i,0,0 FROM n;
          WITH RECURSIVE n(i) AS (VALUES(100) UNION ALL SELECT i+1 FROM n WHERE i<399)
          INSERT INTO main.source_rust_type_segments(start_byte,end_byte,provenance,blob_id,type_occurrence_id,ordinal,occurrence_id,name)
            SELECT 0,1,0,2,i,0,i,'Unrelated' FROM n;
          WITH RECURSIVE n(i) AS (VALUES(100) UNION ALL SELECT i+1 FROM n WHERE i<399)
          INSERT INTO main.source_rust_items(blob_id,item_kind,declaration_id,context_occurrence_id,target_type_occurrence_id,body_occurrence_id,body_start_byte,body_end_byte)
            SELECT 2,'impl',i,i,i,i,300,400 FROM n;
        "#).unwrap();
        let (rows, old_steps, new_steps) =
            compare_production_queries(&connection, Some(1), true, "[1]", self_names);
        eprintln!("{state:?} admitted noise: {old_steps} -> {new_steps} VM steps");
        assert_eq!(rows, vec![(1, 2, 8)]);
        assert!(
            new_steps < old_steps,
            "{state:?}: {old_steps} -> {new_steps}"
        );
        connection
            .execute_batch(
                r#"
          DELETE FROM main.source_rust_items WHERE blob_id=2 AND declaration_id>=100;
          DELETE FROM main.source_rust_type_segments WHERE blob_id=2 AND type_occurrence_id>=100;
          DELETE FROM main.source_rust_types WHERE blob_id=2 AND occurrence_id>=100;
          DELETE FROM temp.selected_resolution_transient_placements WHERE mount_ordinal>=100;
          DELETE FROM temp.selected_resolution_scope_mounts WHERE mount_ordinal>=100;
          DELETE FROM temp.selected_resolution_mounts WHERE mount_ordinal>=100;
          DELETE FROM main.resolution_unit_summary_placements WHERE member_ordinal>=100;
          DELETE FROM main.resolution_unit_summary_members WHERE member_ordinal>=100;
          DELETE FROM main.workspace_file_versions WHERE rel_path LIKE 'src/noise%';
        "#,
            )
            .unwrap();
    }
}
