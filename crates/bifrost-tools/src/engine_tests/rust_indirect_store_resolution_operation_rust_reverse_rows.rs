#[cfg(test)]
mod rust_indirect_table_tests {
    use rusqlite::params;

    use brokk_bifrost_store::analyzer::store::resolution_operation::rust_reverse_rows::OTHER_TARGET_WORKSPACE_DEPENDENCY_SQL;

    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::explain_pin;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
    use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context;
    use brokk_bifrost_test_macros::hardwon;
    use rusqlite::types::Value;

    #[test]
    #[hardwon("4aff4982486e: qualified exported macro paths lost their crate-root route")]
    fn qualified_workspace_macro_path_publishes_a_crate_root_reference() {
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers=['api','client']\nresolver='2'\n",
            )
            .file(
                "api/Cargo.toml",
                "[package]\nname='api'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "client/Cargo.toml",
                "[package]\nname='client'\nversion='0.1.0'\nedition='2021'\n[dependencies]\napi={path='../api'}\n",
            )
            .file(
                "api/src/lib.rs",
                "#[macro_export]\nmacro_rules! exported { () => {} }\n",
            )
            .file("client/src/lib.rs", "api::exported!();\n")
            .build();
        let analyzer = fixture.workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::prepare_rust_resolution(&analyzer);
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        let api_key: Vec<u8> = conn
            .query_row(
                "SELECT v.unit_key FROM resolution_unit_summary_versions v
                 JOIN rust_resolution_unit_summary_contexts c USING(summary_id)
                 WHERE v.lang='rust' AND v.valid_until IS NULL AND c.crate_name='api' AND c.target_kind='lib'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let routes = conn
            .prepare(
                "SELECT route.target_module_path, route.target_name
                 FROM rust_placement_root_routes AS route
                 JOIN rust_resolution_unit_summary_contexts AS owner USING(summary_id)
                 JOIN rust_placement_root_route_selections AS selection
                   ON selection.summary_id=route.summary_id AND selection.rel_path=route.rel_path
                  AND selection.blob_id=route.blob_id AND selection.product_digest=route.authority_digest
                 JOIN rust_placement_root_route_publications AS publication
                   USING(workspace_id,lang,generation)
                 JOIN workspace_heads AS head USING(workspace_id,lang,generation,revision)
                 WHERE selection.valid_from<=head.revision
                   AND (selection.valid_until IS NULL OR head.revision<selection.valid_until)
                   AND owner.crate_name='client' AND owner.target_kind='lib'
                   AND route.target_unit_key=?1
                   AND route.target_module_path='crate' AND route.target_name='exported'
                   AND route.rel_path='client/src/lib.rs'",
            )
            .unwrap()
            .query_map([api_key], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        let coverage_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM rust_placement_root_route_publications",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            coverage_count, 1,
            "expected closed coverage for the macro prefix"
        );
        assert_eq!(routes, [("crate".into(), "exported".into())]);
    }

    #[test]
    fn other_target_workspace_dependency_uses_live_summary_aliases() {
        let _statistics = crate::engine_tests::StatisticsDisabled::new();
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers=['api','app']\nresolver='2'\n",
            )
            .file(
                "api/Cargo.toml",
                "[package]\nname='api'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("api/src/lib.rs", "pub fn target() {}\n")
            .file(
                "app/Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dev-dependencies]\nrenamed_api={package='api',path='../api'}\n",
            )
            .file("app/src/lib.rs", "pub fn app() {}\n")
            .file("app/tests/integration.rs", "#[test] fn test() {}\n")
            .build();
        let analyzer = fixture.workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::prepare_rust_resolution(&analyzer);
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        brokk_bifrost_store::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
        conn.execute("DELETE FROM selected_workspace_revisions", [])
            .unwrap();
        conn.execute("INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'", []).unwrap();
        brokk_bifrost_store::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        prepare_pin_context(&conn);
        conn.execute(
            "INSERT INTO temp.selected_resolution_mounts(
                mount_ordinal,blob_id,storage_language,persisted_relative_path)
             SELECT 0,blob_id,'rust','app/src/lib.rs'
             FROM selected_rust_summary_placements WHERE rel_path='app/src/lib.rs' LIMIT 1",
            [],
        )
        .unwrap();
        conn.execute_batch(brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_FILL_SQL).unwrap();

        let target_kinds = conn.prepare(
            "SELECT DISTINCT context.target_kind FROM resolution_unit_summary_dependency_names dependency
             JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
             JOIN resolution_unit_summary_versions version USING(summary_id)
             JOIN resolution_unit_summary_dependencies common USING(summary_id,dependency_ordinal)
             WHERE version.lang='rust' AND version.valid_until IS NULL
               AND dependency.name='renamed_api' AND common.boundary='workspace' ORDER BY 1",
        ).unwrap().query_map([], |row| row.get::<_, String>(0)).unwrap()
            .collect::<rusqlite::Result<Vec<_>>>().unwrap();
        assert!(
            target_kinds.iter().any(|kind| kind == "test"),
            "{target_kinds:?}"
        );
        let summary: (bool, bool) = conn
            .query_row(
                OTHER_TARGET_WORKSPACE_DEPENDENCY_SQL,
                params![0, "renamed_api"],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert!(
            summary.1,
            "the sibling target sees the dev dependency: {summary:?}"
        );

        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let pin = brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::PinnedQuery {
                name: "other_target_workspace_dependency".to_owned(),
                sql: OTHER_TARGET_WORKSPACE_DEPENDENCY_SQL.to_owned(),
                params: vec![Value::Integer(0), Value::Text("renamed_api".into())],
            };
            let plan = explain_pin(&conn, &pin);
            assert!(
                plan.iter().any(|row| row.contains(
                    "SEARCH resolution_unit_summary_dependency_names USING COVERING INDEX"
                ) && row.contains("name=?")
                    && row.contains("summary_id=?")),
                "{state:?}: dependency aliases must seek both name and owner: {plan:?}"
            );
            assert!(
                plan.iter()
                    .any(|row| row.contains("rust_resolution_unit_summary_versions_manifest")),
                "{state:?}: sibling targets must seek their manifest index: {plan:?}"
            );
            assert!(
                !plan.iter().any(|row| row.contains("AUTOMATIC")),
                "{state:?}: {plan:?}"
            );
        }
    }
}
