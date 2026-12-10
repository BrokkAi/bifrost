#[cfg(test)]
mod rust_departing_wave2_root_tests {
    use crate::engine_tests::rust_analyzer_store_resolution_operation_tests::rust_departing_root_tests::*;

    use brokk_bifrost_core::cancellation::CancellationToken;

    use brokk_bifrost_test_macros::hardwon;

    use brokk_bifrost_store::analyzer::store::resolution_operation::tests::native_query_plan_tests::shared_support::{
        attach_rust_writer_stage, install_generated_views, registry,
    };
    fn unindexed_main_tables(
        conn: &rusqlite::Connection,
        sql: &str,
        tables: &std::collections::HashMap<i64, String>,
        params: &[rusqlite::types::Value],
    ) -> Vec<String> {
        let mut bytecode = conn.prepare(&format!("EXPLAIN {sql}")).unwrap();
        let ops: Vec<(i64, String, i64, i64, i64)> = bytecode
            .query_map(rusqlite::params_from_iter(params.iter()), |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        let mut cursors = std::collections::HashMap::new();
        let mut scans = Vec::new();
        for (address, op, cursor, root, database) in ops {
            // Trigger subprograms and reopened cursors reuse cursor numbers. A
            // later main-table OpenRead must not relabel an earlier TEMP scan.
            if address == 0 {
                cursors.clear();
            }
            match op.as_str() {
                "OpenRead" | "ReopenIdx" => {
                    cursors.remove(&cursor);
                    if database == 0
                        && let Some(table) = tables.get(&root)
                    {
                        cursors.insert(cursor, table);
                    }
                }
                "OpenDup" => {
                    if let Some(table) = cursors.get(&root).copied() {
                        cursors.insert(cursor, table);
                    } else {
                        cursors.remove(&cursor);
                    }
                }
                "OpenWrite" | "OpenEphemeral" | "OpenAutoindex" | "OpenPseudo" | "SorterOpen"
                | "VOpen" | "Close" => {
                    cursors.remove(&cursor);
                }
                "Rewind" => {
                    if let Some(table) = cursors.get(&cursor) {
                        scans.push((*table).clone());
                    }
                }
                _ => {}
            }
        }
        scans
    }

    #[test]
    #[hardwon("#5638+#5658: unbounded views and macro-hidden scheduler SQL escaped plan coverage")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn native_query_plan_registry() {
        let fixture = RustRootResolutionOperationFixture::new();
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let conn = operation.ready.inventory.connection();
        let registry = registry();
        // This lazy provider comparison is registered by its compiled pin. Plan
        // that exact query against both statistics states, including its two
        // correlated child-count probes, before the general registry walk.
        let obligation_queries: Vec<_> = registry
            .statements
            .iter()
            .filter(|(name, _)| name == "rust_foreign_summary_obligations")
            .collect();
        assert_eq!(
            obligation_queries.len(),
            1,
            "provider obligation query registration"
        );
        let sql = &obligation_queries[0].1;
        for state in brokk_bifrost_core::cache_gc::PlannerStatisticsState::BOTH {
            use brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore;
            let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
            let plan_conn = store.conn.lock().unwrap();
            state.install(&plan_conn);
            let mut statement = plan_conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap();
            assert_eq!(statement.parameter_count(), 2);
            let plan = statement
                .query_map([1_i64, 2], |row| row.get::<_, String>(3))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            for seek in [
                "rust_summary_inventory_seals USING INTEGER PRIMARY KEY",
                "SEARCH gap USING INDEX sqlite_autoindex_rust_resolution_unit_summary_gaps_1 (summary_id=? AND gap_kind=?)",
                "rust_summary_module_owner (summary_id=?)",
                "SEARCH c USING PRIMARY KEY (summary_id=? AND owner_handle=?)",
                "SEARCH container USING PRIMARY KEY (summary_id=?)",
                "SEARCH n USING PRIMARY KEY (summary_id=? AND owner_handle=? AND namespace=? AND name=?)",
                "rust_summary_alternatives_owner (summary_id=? AND owner_handle=? AND namespace=? AND name=?)",
            ] {
                assert_eq!(
                    plan.iter().filter(|step| step.contains(seek)).count(),
                    2,
                    "{state}: expected one seek per publication for {seek}: {plan:#?}"
                );
            }
            let materialized: Vec<_> = plan
                .iter()
                .filter(|step| step.starts_with("MATERIALIZE "))
                .map(String::as_str)
                .collect();
            assert_eq!(
                materialized,
                ["MATERIALIZE old_rows", "MATERIALIZE new_rows"],
                "{state}: unexpected materialization: {plan:#?}"
            );
            assert!(
                plan.iter().all(|step| {
                    !step.contains("AUTOMATIC")
                        && (!step.starts_with("SCAN ")
                            || ["SCAN CONSTANT ROW", "SCAN old_rows", "SCAN new_rows"]
                                .contains(&step.as_str())
                            || step.starts_with("SCAN evidence VIRTUAL TABLE")
                            || step.starts_with("SCAN (subquery"))
                }),
                "{state}: automatic index or unexpected scan: {plan:#?}"
            );
        }
        for sql in [
            brokk_bifrost_store::analyzer::store::resolution_operation::imports::POINT,
            brokk_bifrost_store::analyzer::store::resolution_operation::imports::ENUMERATE,
            brokk_bifrost_store::analyzer::store::resolution_operation::imports::AT_SITE,
            brokk_bifrost_store::analyzer::store::resolution_operation::imports::TOKEN_SITE,
        ] {
            assert!(
                registry
                    .statements
                    .iter()
                    .any(|(_, registered)| registered == sql),
                "shared import statement missing from the plan registry: {sql}"
            );
        }
        assert!(
            registry.statements.iter().any(|(_, sql)| {
                sql == brokk_bifrost_store::analyzer::store::unit_schedule::ORDER_SQL
            }),
            "the component-wave ordering query must be planned"
        );
        // These shared constants must remain in the source registry as well as
        // the named operator pins, so the generic plan sweep covers them.
        for name in [
            "rust_facade_glob_summary_file_current",
            "rust_facade_glob_summary_module_files",
            "rust_facade_glob_carrier_owners",
        ] {
            let pin =
                brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::pinned(
                    name,
                );
            assert_eq!(
                registry
                    .statements
                    .iter()
                    .filter(|(_, sql)| sql == &pin.sql)
                    .count(),
                1,
                "{name} must appear exactly once in the generic SQL registry"
            );
        }
        brokk_bifrost_store::analyzer::store::go_unit_summaries::register_go_summary_sql_functions(
            conn,
        )
        .unwrap();
        // The reader does not register the writer-only seal function, but the
        // source-fact seal UPDATE fires triggers that call it.
        for schema in &registry.schemas {
            conn.execute_batch(schema).unwrap();
        }
        install_generated_views(conn).unwrap();
        let _staging = attach_rust_writer_stage(conn).unwrap();
        let (_, package_members_sql) = registry
            .statements
            .iter()
            .find(|(name, _)| name.ends_with("::JVM_ACTIVE_PACKAGE_MEMBERS_SQL"))
            .expect("active package-member SQL is registered");
        assert!(
            package_members_sql.contains("member INDEXED BY jvm_external_owner_members_by_name")
        );
        assert!(
            package_members_sql
                .contains("CROSS JOIN jvm_external_owners owner USING(provider_id,owner_fqn)")
        );
        assert!(package_members_sql.contains("CROSS JOIN json_each(?1) AS provider"));
        // The selected inventory is read-only. Recreate these exact current
        // schema objects in a writable fixture so the populated plan is real.
        let plan_conn = rusqlite::Connection::open_in_memory().unwrap();
        plan_conn.pragma_update(None, "foreign_keys", true).unwrap();
        for name in [
            "jvm_external_provider_publications",
            "jvm_external_owners",
            "jvm_external_owner_members",
            "jvm_external_owner_members_by_name",
        ] {
            let ddl: String = conn
                .query_row(
                    "SELECT sql FROM main.sqlite_schema WHERE name=?1",
                    [name],
                    |row| row.get(0),
                )
                .unwrap();
            plan_conn.execute_batch(&ddl).unwrap();
        }
        for provider in ["plan-provider", "other-provider"] {
            plan_conn.execute("INSERT INTO jvm_external_provider_publications(provider_id,semantic_sha256,source_identity,projection_identity,publication_state) VALUES(?1,?1,'fixture',zeroblob(32),'uncertified')", [provider]).unwrap();
            for owner in ["plan.package", "plan.other", "plan.third"] {
                plan_conn.execute(
                    "INSERT INTO jvm_external_owners(provider_id,owner_fqn,callables_complete,values_complete,types_complete,supertypes_complete) VALUES(?1,?2,1,1,0,0)",
                    rusqlite::params![provider, owner],
                ).unwrap();
                for ordinal in 0..32 {
                    let name = if ordinal == 0 { "listOf" } else { "other" };
                    plan_conn.execute(
                        "INSERT INTO jvm_external_owner_members(provider_id,owner_fqn,ordinal,member_name,member_kind,visibility,is_static,signature_present,callable_family_complete,parameters_jsonb) VALUES(?1,?2,?3,?4,'function','public',1,1,1,jsonb('[]'))",
                        rusqlite::params![provider, owner, ordinal, name],
                    ).unwrap();
                }
            }
        }
        let params = rusqlite::params!["[\"plan-provider\"]", "[[\"plan.package\",\"listOf\"]]"];
        let matched: i64 = plan_conn
            .query_row(
                &format!("SELECT count(*) FROM ({package_members_sql})"),
                params,
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(matched, 1, "populated package-member plan fixture");
        let plan = plan_conn
            .prepare(&format!("EXPLAIN QUERY PLAN {package_members_sql}"))
            .unwrap()
            .query_map(params, |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        let position = |prefix: &str| {
            plan.iter()
                .position(|detail| detail.starts_with(prefix))
                .unwrap_or_else(|| panic!("missing {prefix} in package-member plan: {plan:?}"))
        };
        let demand = position("SCAN demand VIRTUAL TABLE");
        let provider = position("SCAN provider VIRTUAL TABLE");
        let member = position(
            "SEARCH member USING INDEX jvm_external_owner_members_by_name (provider_id=? AND owner_fqn=? AND member_name=?)",
        );
        let owner = position("SEARCH owner USING PRIMARY KEY");
        assert!(
            demand < provider && provider < member && member < owner,
            "package-member loop order: {plan:?}"
        );
        let (_, package_owners_sql) = registry
            .statements
            .iter()
            .find(|(name, _)| name.ends_with("::JVM_ACTIVE_PACKAGE_OWNERS_SQL"))
            .expect("active package-owner SQL is registered");
        let owner_params =
            rusqlite::params!["[\"plan-provider\"]", "[\"plan.package\",\"plan.other\"]"];
        let matched: i64 = plan_conn
            .query_row(
                &format!("SELECT count(*) FROM ({package_owners_sql})"),
                owner_params,
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(matched, 2, "populated package-owner plan fixture");
        let owner_plan = plan_conn
            .prepare(&format!("EXPLAIN QUERY PLAN {package_owners_sql}"))
            .unwrap()
            .query_map(owner_params, |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(
            owner_plan.iter().any(|detail| detail
                == "SEARCH jvm_external_owners USING PRIMARY KEY (provider_id=? AND owner_fqn=?)"),
            "package-owner read must seek the full primary key: {owner_plan:?}"
        );
        assert!(
            owner_plan
                .iter()
                .filter(|detail| detail.contains("json_each VIRTUAL TABLE"))
                .count()
                == 2,
            "package-owner read must use both bounded input lists: {owner_plan:?}"
        );
        if let Some(path) = std::env::var_os("BIFROST_NATIVE_SQL_REPORT") {
            std::fs::write(
                path,
                serde_json::to_vec_pretty(&registry.statements).unwrap(),
            )
            .unwrap();
        }
        let views: Vec<String> = conn
        .prepare("SELECT name FROM main.sqlite_schema WHERE type='view' UNION SELECT name FROM temp.sqlite_schema WHERE type='view'")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
        let tables: std::collections::HashMap<i64, String> = conn
            .prepare(
                "SELECT rootpage, name FROM main.sqlite_schema WHERE type='table' AND rootpage>0",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(
            unindexed_main_tables(
                conn,
                "SELECT blob_oid FROM blobs NOT INDEXED WHERE blob_oid = ?1",
                &tables,
                &[rusqlite::types::Value::Null],
            )
            .iter()
            .any(|table| table == "blobs"),
            "the injected unindexed blob read escaped the gate"
        );
        let injected: Vec<String> = conn
            .prepare(
                "EXPLAIN QUERY PLAN SELECT blob.id FROM blobs AS blob
         LEFT JOIN main.source_occurrences AS occurrence ON occurrence.blob_id=blob.id
         WHERE blob.id=?1",
            )
            .unwrap()
            .query_map([1], |row| row.get(3))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(
            injected.iter().any(
                |detail| detail.strip_prefix("MATERIALIZE ").is_some_and(|name| views
                    .iter()
                    .any(|view| view == name.strip_prefix("main.").unwrap_or(name)))
            ),
            "the injected unbounded view join escaped the gate: {injected:#?}"
        );
        let mut failures = Vec::new();
        let mut unavailable = Vec::new();
        let mut pending = std::collections::VecDeque::from(registry.statements.clone());
        let mut planned = 0;
        while let Some((name, sql)) = pending.pop_front() {
            let mut statement = match conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")) {
                Ok(statement) => statement,
                Err(rusqlite::Error::MultipleStatement) => {
                    use rusqlite::fallible_iterator::FallibleIterator;
                    let mut batch = rusqlite::Batch::new(conn, &sql);
                    let mut statements = Vec::new();
                    while let Some(statement) = batch.next().unwrap() {
                        // execute_batch has no parameter bindings. With no binds,
                        // SQLite's expanded SQL is the original statement text.
                        assert_eq!(statement.parameter_count(), 0, "bound SQL batch: {name}");
                        statements.push(statement.expanded_sql().unwrap());
                    }
                    assert!(!statements.is_empty(), "empty SQL batch: {name}");
                    for (ordinal, sql) in statements.into_iter().enumerate().rev() {
                        pending.push_front((format!("{name}[{}]", ordinal + 1), sql));
                    }
                    continue;
                }
                Err(error) => {
                    let message = error.to_string();
                    let table = message
                        .strip_prefix("no such table: ")
                        .map(|table| table.strip_prefix("temp.").unwrap_or(table));
                    if table.is_some_and(|table| {
                        table.starts_with("selected_")
                            || matches!(
                                table,
                                "go_unit_summary_units"
                                    | "rust_unit_summary_units"
                                    | "unit_summary_work"
                            )
                    }) {
                        unavailable.push(format!("{name}: request TEMP family not initialized by this selected operation: {error}"));
                    } else {
                        failures.push(format!("{name}: cannot plan production SQL: {error}"));
                    }
                    continue;
                }
            };
            let params = vec![rusqlite::types::Value::Null; statement.parameter_count()];
            let plan: Vec<String> = statement
                .query_map(rusqlite::params_from_iter(params.iter()), |row| row.get(3))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            planned += 1;
            // Bytecode identifies base-table cursors even when EQP renders an SQL
            // alias. CTEs, JSON virtual tables and request TEMP tables have no main
            // schema root page and cannot be mistaken for workspace table scans.
            let compact: String = sql.chars().filter(|ch| !ch.is_ascii_whitespace()).collect();
            if [
                "blob_id=?",
                "blob_oid=?",
                "mount_ordinal=?",
                "blob_idIN(?",
                "mount_ordinalIN(?",
            ]
            .iter()
            .any(|binding| compact.contains(binding))
            {
                for table in unindexed_main_tables(conn, &sql, &tables, &params) {
                    failures.push(format!(
                        "{name}: unindexed main table scan {table}: {plan:#?}"
                    ));
                }
            }
            for detail in &plan {
                if let Some(materialized) = detail.strip_prefix("MATERIALIZE ") {
                    let view = materialized
                        .strip_prefix("main.")
                        .or_else(|| materialized.strip_prefix("temp."))
                        .unwrap_or(materialized);
                    // A scoped CTE may deliberately reuse a view's name.
                    if views.iter().any(|name| name == view)
                        && !sql.contains(&format!("{view} AS MATERIALIZED"))
                    {
                        failures.push(format!("{name}: {plan:#?}"));
                    }
                }
            }
        }
        eprintln!(
            "registered={} planned={planned} dynamic={:#?} unavailable={unavailable:#?}",
            registry.statements.len(),
            registry.dynamic
        );
        assert!(
            failures.is_empty(),
            "native SQL plan regressions: {failures:#?}"
        );
    }

    #[test]
    #[hardwon("#19394: global carried summary admission must remain indexed after source close")]
    fn carried_summary_queries_seek_in_both_statistics_states() {
        use brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore;
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::pinned;
        for state in PlannerStatisticsState::BOTH {
            let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(&conn);
            state.install(&conn);
            let tables: std::collections::HashMap<i64, String> = conn
                .prepare("SELECT rootpage,name FROM main.sqlite_schema WHERE type='table' AND rootpage>0")
                .unwrap().query_map([], |row| Ok((row.get(0)?,row.get(1)?)))
                .unwrap().collect::<rusqlite::Result<_>>().unwrap();
            for name in [
                "rust_unit_summaries::RETAINED_UNIT_SQL_LOCAL",
                "rust_unit_summaries::RETAINED_UNIT_SQL_GLOBAL",
                "rust_unit_summaries::STAGE_EXACT_CARRIED_SQL_LOCAL",
                "rust_unit_summaries::STAGE_EXACT_CARRIED_SQL_GLOBAL",
            ] {
                let query = pinned(name);
                let sql = &query.sql;
                let params = query.params;
                let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
                let plan = stmt
                    .query_map(rusqlite::params_from_iter(params.iter()), |row| {
                        row.get::<_, String>(3)
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                eprintln!("{state} {name}: {plan:#?}");
                let scans = unindexed_main_tables(&conn, sql, &tables, &params);
                assert!(scans.is_empty(), "{state} {name}: {scans:?}: {plan:#?}");
                assert!(
                    plan.iter()
                        .any(|line| line.contains("SEARCH candidate USING INTEGER PRIMARY KEY")),
                    "{state} {name}: {plan:#?}"
                );
                if name.ends_with("GLOBAL") {
                    assert!(
                        plan.iter()
                            .any(|line| line.contains("SEARCH source USING INTEGER PRIMARY KEY")),
                        "{state} {name}: {plan:#?}"
                    );
                } else {
                    assert!(
                        plan.iter()
                            .any(|line| line.contains("SEARCH attachment USING")),
                        "{state} {name}: {plan:#?}"
                    );
                }
            }
        }
    }

    #[test]
    #[hardwon("#16287: facade freshness reads must seek selected member attachments")]
    fn facade_attachment_reads_use_bounded_production_views() {
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        use brokk_bifrost_store::analyzer::store::{
            fill_selected_rust_units,
            planner_statistics::pinned_plans::{pinned, prepare_pin_context},
        };
        use rusqlite::types::Value;

        // The writer can install sqlite_stat1; use real published summaries and
        // production selected views, with unrelated files to expose whole-view work.
        let fixture = RustRootResolutionOperationFixture::new_with_unrelated_crate_source_count(16);
        let conn = fixture.store.conn.lock().unwrap();
        fixture
            .store
            .select_writer_workspace_snapshots(&conn, &fixture.snapshots)
            .unwrap();
        prepare_pin_context(&conn);
        fill_selected_rust_units(&conn).unwrap();

        // Select a real placement with an exact selected attachment. Every
        // statement below must actually return a current row for this member.
        let (summary, path, module): (i64, String, String) = conn.query_row(
            "SELECT member.summary_id, member.rel_path, placement.module_path
             FROM temp.selected_rust_unit_summaries unit
             CROSS JOIN main.resolution_unit_summary_members member USING(summary_id)
             CROSS JOIN temp.rust_unit_summary_placements placement
               ON placement.summary_id=member.summary_id AND placement.member_ordinal=member.member_ordinal
             CROSS JOIN temp.selected_unit_member_blobs attachment
               ON attachment.summary_id=member.summary_id AND attachment.member_ordinal=member.member_ordinal
              AND attachment.blob_id=member.blob_id
             LIMIT 1", [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).expect("populated selected member and module placement");
        let tables: std::collections::HashMap<i64, String> = conn
            .prepare(
                "SELECT rootpage, name FROM main.sqlite_schema WHERE type='table' AND rootpage>0",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        let mut file = pinned("rust_facade_glob_summary_file_current");
        file.params = vec![Value::Integer(summary), Value::Text(path.clone())];
        let mut module_files = pinned("rust_facade_glob_summary_module_files");
        module_files.params = vec![Value::Integer(summary), Value::Text(module)];
        let mut owners = pinned("rust_facade_glob_carrier_owners");
        owners.params = vec![Value::Text(path)];
        let cases = [(file, 0), (module_files, 1), (owners, 1)];
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for (query, current_column) in &cases {
                let name = &query.name;
                let sql = &query.sql;
                let params = &query.params;
                let current: Vec<bool> = conn
                    .prepare(sql)
                    .unwrap()
                    .query_map(rusqlite::params_from_iter(params.iter()), |row| {
                        row.get(*current_column)
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<_>>()
                    .unwrap();
                assert!(
                    current.iter().any(|current| *current),
                    "{state} {name}: fixture must exercise a current attachment: {current:?}"
                );
                let plan: Vec<String> = conn
                    .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                    .unwrap()
                    .query_map(rusqlite::params_from_iter(params.iter()), |row| row.get(3))
                    .unwrap()
                    .collect::<rusqlite::Result<_>>()
                    .unwrap();
                assert!(
                    !plan.iter().any(|step| step.contains("AUTOMATIC")
                        || step.contains("MATERIALIZE selected_unit_member_blobs")),
                    "{state} {name}: {plan:?}"
                );
                assert!(
                    plan.iter()
                        .any(|step| step.starts_with("SEARCH members USING")
                            && step.contains("summary_id=?")
                            && step.contains("member_ordinal=?")),
                    "{state} {name}: attachment must seek the full member key: {plan:?}"
                );
                assert!(
                    plan.iter()
                        .any(|step| step.starts_with("SEARCH versions USING")
                            && (step.contains("rel_path=?")
                                || step.contains("INTEGER PRIMARY KEY"))),
                    "{state} {name}: selected versions must use a keyed lookup: {plan:?}"
                );
                let scans = unindexed_main_tables(&conn, sql, &tables, params);
                assert!(
                    scans.is_empty(),
                    "{state} {name}: unindexed main table scans {scans:?}: {plan:?}"
                );
            }
        }
    }
}
