#[cfg(test)]
mod tests {
    //! The glob-sources read (`RustReferenceGlobSources`) left-joined the
    //! `source_rust_import_targets` view, so SQLite materialized the view and
    //! scanned every import target in the store on each execution (#15957). The
    //! rewrite seeks each target row by primary key. This test runs the master SQL (kept below as a
    //! value) and the production SQL on the same real stores, with the same
    //! parameters, in both planner-statistics states, and compares the rows.
    //! It also counts SQLite virtual-machine steps and full-scan steps per
    //! statement, on a store with many import targets and on a sparse one.

    use brokk_bifrost_analysis::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    use brokk_bifrost_core::analyzer::model::Language;
    use brokk_bifrost_core::cache_gc::{PlannerStatisticsState, planner_statistics_row_count};
    use brokk_bifrost_store::analyzer::store::WorkspaceId;
    use brokk_bifrost_store::analyzer::store::resolution_selection::{
        SelectedResolutionLanguage, SelectedResolutionMountInventoryOutcome,
    };
    use brokk_bifrost_store::analyzer::store::selected_read::registry;
    use rusqlite::{Connection, StatementStatus, params, types::Value};
    use std::collections::BTreeSet;

    /// `RustReferenceGlobSources` as on master e0b353889e5, before #15957.
    const MASTER_GLOB_SOURCES_SQL: &str = "WITH RECURSIVE ancestor(container_path) AS (
 SELECT attribute.container_path
 FROM main.rust_resolution_unit_summary_container_attributes AS attribute
 WHERE attribute.summary_id = ?1 AND attribute.module_path = ?2
 UNION
 SELECT container.parent_container_path
 FROM ancestor
 JOIN main.resolution_unit_summary_containers AS container
  ON container.summary_id = ?1 AND container.container_path = ancestor.container_path
 WHERE container.parent_container_path IS NOT NULL
),
ref_ctx AS (
 SELECT mount.blob_id, site.start_byte, site.end_byte,
        json(context.cfg_condition) AS cfg_condition
 FROM temp.selected_resolution_mounts AS mount
 JOIN main.resolution_semantic_sites AS semantic_site
  ON semantic_site.blob_id = mount.blob_id
  AND semantic_site.semantic_role = 'reference'
  AND semantic_site.semantic_key = ?5
 JOIN main.resolution_sites AS site
  ON site.blob_id = mount.blob_id AND site.site = semantic_site.source_site AND site.role = 0
 LEFT JOIN main.resolution_rust_reference_contexts AS context
  ON context.blob_id = mount.blob_id AND context.semantic_key = ?5
 WHERE mount.mount_ordinal = ?4
 LIMIT 1
),
globs AS (
 SELECT glob.target_module_path, glob.member_ordinal, glob.route_ordinal,
  member.blob_id, member.rel_path,
  glob.target_unit_key = ?3 AND EXISTS(
   SELECT 1
   FROM ancestor
   JOIN main.rust_resolution_unit_summary_container_attributes AS attribute
    ON attribute.summary_id = ?1 AND attribute.container_path = ancestor.container_path
   WHERE attribute.module_path = glob.target_module_path
  ) AS ancestral,
  EXISTS(
   SELECT 1
   FROM temp.rust_unit_summary_placements AS placement
   JOIN main.source_rust_module_scopes AS scope
    ON scope.blob_id = member.blob_id AND scope.ordinal = placement.scope_ordinal
   WHERE placement.summary_id = glob.summary_id
    AND placement.module_path = glob.module_path
    AND placement.member_ordinal = glob.member_ordinal
    AND placement.scope_ordinal IS NOT NULL
    AND scope.resolution_scope IS NOT NULL
    AND glob.binder_scope <> scope.resolution_scope
  ) AS block_scoped
 FROM main.rust_resolution_unit_summary_glob_imports AS glob
 JOIN main.resolution_unit_summary_members AS member
  ON member.summary_id = glob.summary_id AND member.member_ordinal = glob.member_ordinal
 WHERE glob.summary_id = ?1 AND glob.module_path = ?2
)
-- scope: 0 module-level, 1 block holding the reference, 2 block with no
-- recorded extent (visibility unknown). A block that provably cannot hold the
-- reference (another file, or another span of the same file) is scope 3 and is
-- left out.
SELECT DISTINCT target_module_path, ancestral, scope,
 cfg_condition, cfg_atoms, reference_cfg, target_kind
FROM (
 SELECT globs.target_module_path, globs.ancestral,
  CASE WHEN NOT globs.block_scoped THEN 0
       WHEN import.local_start IS NULL THEN 2
       WHEN globs.rel_path = ?6 AND globs.blob_id = ref_ctx.blob_id
        AND ref_ctx.start_byte >= import.local_start AND ref_ctx.end_byte <= import.local_end
       THEN 1
       ELSE 3 END AS scope,
  import.cfg_condition, json(ctx.cfg_atoms) AS cfg_atoms,
  ref_ctx.cfg_condition AS reference_cfg, ctx.target_kind
 FROM globs
 LEFT JOIN ref_ctx ON 1
 LEFT JOIN main.source_rust_import_targets AS import
  ON import.blob_id = globs.blob_id AND import.ordinal = globs.route_ordinal
 LEFT JOIN main.rust_resolution_unit_summary_contexts AS ctx ON ctx.summary_id = ?1
 WHERE NOT globs.block_scoped OR ref_ctx.blob_id IS NOT NULL
)
WHERE scope <> 3
ORDER BY 1, 2, 3";

    const APP_CARGO: &str = "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[features]\ndefault=['one','two']\none=[]\ntwo=[]\n";
    const WORKSPACE_CARGO: &str = "[workspace]\nmembers=['app']\nresolver='2'\n";

    const APP_LIB: &str = "mod inner;\nmod sibling;\npub struct Local;\n\
fn root_block() {\n    use self::inner::*;\n    let _: missing::Root;\n}\n";

    /// The globs, by scope the reference sees: a module-level glob, a block
    /// that holds a reference, blocks that hold none (one of them cfg-gated),
    /// and a block whose extent the test erases from the store.
    const INNER: &str = "use super::*;\n#[cfg(feature = \"one\")]\nuse super::*;\n#[cfg(feature = \"two\")]\nuse super::*;\n\
pub fn holds_the_reference() {\n    use super::*;\n    let _: Option<missing::Shared> = None;\n}\n\
pub fn unrelated() {\n    use super::*;\n    let _ = missing::Other;\n}\n\
pub fn gated() {\n    #[cfg(feature = \"gate\")]\n    use super::*;\n    let _ = missing::Gated;\n}\n\
pub fn no_extent() {\n    use super::*;\n    let _ = missing::Third;\n}\n\
pub mod deeper {\n    use super::*;\n    pub fn f(_: missing::Shared) {}\n}\n";

    const SIBLING: &str = "use crate::inner::*;\npub fn g(_: missing::Shared) {}\n";

    /// SQLite work of one statement shape, summed over executions.
    #[derive(Clone, Copy, Debug, Default)]
    struct Work {
        executions: u64,
        rows: u64,
        vm_steps: u64,
        fullscan_steps: u64,
    }

    struct Corpus {
        /// `[master, production]` work in one planner-statistics state.
        work: [Work; 2],
        /// Scope values seen in the rows of the master SQL.
        scopes: BTreeSet<i64>,
        rendered: String,
        distinct_module_cfgs: bool,
    }

    fn build(
        files: &[(String, String)],
    ) -> brokk_bifrost_analysis::inline_project::BuiltInlineTestProject {
        let mut project = InlineTestProject::new();
        for (path, content) in files {
            project = project.file(path.clone(), content.clone());
        }
        project.build()
    }

    fn app_files() -> Vec<(String, String)> {
        vec![
            ("Cargo.toml".into(), WORKSPACE_CARGO.into()),
            ("app/Cargo.toml".into(), APP_CARGO.into()),
            ("app/src/lib.rs".into(), APP_LIB.into()),
            ("app/src/inner.rs".into(), INNER.into()),
            ("app/src/sibling.rs".into(), SIBLING.into()),
        ]
    }

    /// Many import targets (`modules` files of `imports` aliases each), a few
    /// block-scoped globs and one reference.
    fn many_targets_files(modules: usize, imports: usize) -> Vec<(String, String)> {
        let mut lib = String::from("mod hub;\n");
        let mut files = vec![
            ("Cargo.toml".to_string(), WORKSPACE_CARGO.to_string()),
            ("app/Cargo.toml".to_string(), APP_CARGO.to_string()),
        ];
        for module in 0..modules {
            lib.push_str(&format!("mod m{module};\n"));
            let mut source = String::new();
            for import in 0..imports {
                source.push_str(&format!(
                    "use std::collections::HashMap as H{module}_{import};\n"
                ));
            }
            source.push_str("pub fn f() {}\n");
            files.push((format!("app/src/m{module}.rs"), source));
        }
        files.push(("app/src/lib.rs".into(), lib));
        files.push((
            "app/src/hub.rs".into(),
            "use super::*;\npub fn holds() {\n    use super::*;\n    let _: missing::Shared;\n}\n\
pub fn elsewhere() {\n    use super::*;\n    let _ = missing::Other;\n}\n"
                .into(),
        ));
        files
    }

    /// A few imports and only module-level globs.
    fn sparse_files() -> Vec<(String, String)> {
        vec![
            ("Cargo.toml".into(), WORKSPACE_CARGO.into()),
            ("app/Cargo.toml".into(), APP_CARGO.into()),
            ("app/src/lib.rs".into(), "mod a;\nmod b;\n".into()),
            (
                "app/src/a.rs".into(),
                "use super::*;\npub fn f(_: missing::Shared) {}\n".into(),
            ),
            (
                "app/src/b.rs".into(),
                "use std::fmt::Debug;\nuse crate::a::*;\npub fn g(_: missing::Shared) {}\n".into(),
            ),
        ]
    }

    /// Run `sql` and return its rows with the statement's work.
    fn run(conn: &Connection, sql: &str, args: &[Value; 6]) -> (Vec<Vec<Value>>, Work) {
        let mut statement = conn.prepare(sql).expect("prepare glob sources");
        let columns = statement.column_count();
        let rows = statement
            .query_map(rusqlite::params_from_iter(args.iter()), |row| {
                (0..columns)
                    .map(|index| row.get::<_, Value>(index))
                    .collect()
            })
            .expect("run glob sources")
            .collect::<rusqlite::Result<Vec<Vec<Value>>>>()
            .expect("collect glob sources");
        let work = Work {
            executions: 1,
            rows: rows.len() as u64,
            vm_steps: statement.get_status(StatementStatus::VmStep) as u64,
            fullscan_steps: statement.get_status(StatementStatus::FullscanStep) as u64,
        };
        (rows, work)
    }

    fn add(total: &mut Work, work: Work) {
        total.executions += work.executions;
        total.rows += work.rows;
        total.vm_steps += work.vm_steps;
        total.fullscan_steps += work.fullscan_steps;
    }

    /// Run both SQL texts on every parameter combination the store offers.
    /// The connection must plan with `state`'s statistics. Only references
    /// written in files for which `reference_file` holds are asked about.
    fn compare(
        conn: &Connection,
        state: PlannerStatisticsState,
        new_sql: &str,
        reference_file: &dyn Fn(&str) -> bool,
    ) -> Corpus {
        assert_eq!(
            planner_statistics_row_count(conn).unwrap() > 0,
            state == PlannerStatisticsState::Representative,
            "the selected connection plans with the statistics state {state}"
        );
        let globs: Vec<(i64, String)> = conn
            .prepare(
                "SELECT DISTINCT summary_id, module_path
                 FROM main.rust_resolution_unit_summary_glob_imports
                 ORDER BY 1, 2",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        let units: Vec<(i64, Vec<u8>)> = conn
            .prepare(
                "SELECT summary_id, unit_key FROM temp.selected_rust_unit_summaries ORDER BY 1",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        let references: Vec<(i64, i64, String)> = conn
            .prepare(
                "SELECT mount.mount_ordinal, site.semantic_key, mount.persisted_relative_path
                 FROM temp.selected_resolution_mounts AS mount
                 JOIN main.resolution_semantic_sites AS site
                  ON site.blob_id = mount.blob_id AND site.semantic_role = 'reference'
                 ORDER BY 1, 2",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        let references: Vec<_> = references
            .into_iter()
            .filter(|(_, _, path)| reference_file(path))
            .collect();
        assert!(
            !globs.is_empty() && !references.is_empty(),
            "{globs:?} {references:?}"
        );

        let mut scopes = BTreeSet::new();
        let mut distinct_module_cfgs = false;
        let mut work = [Work::default(); 2];
        let mut with_reference = 0usize;
        let mut inputs = 0usize;
        for (summary, module) in &globs {
            let owners: Vec<Value> = units
                .iter()
                .filter(|(unit_summary, _)| unit_summary == summary)
                .map(|(_, key)| Value::Blob(key.clone()))
                .chain(std::iter::once(Value::Blob(vec![0; 32])))
                .collect();
            // Without a reference, then every reference with its own file and
            // with a file that is not its own.
            let mut asks: Vec<[Value; 3]> = vec![[Value::Null, Value::Null, Value::Null]];
            for (mount, key, path) in &references {
                for asked_path in [path.as_str(), "elsewhere.rs"] {
                    asks.push([
                        Value::Integer(*mount),
                        Value::Integer(*key),
                        Value::Text(asked_path.to_string()),
                    ]);
                }
            }
            for owner in &owners {
                for ask in &asks {
                    let args = [
                        Value::Integer(*summary),
                        Value::Text(module.clone()),
                        owner.clone(),
                        ask[0].clone(),
                        ask[1].clone(),
                        ask[2].clone(),
                    ];
                    let (old_rows, old_work) = run(conn, MASTER_GLOB_SOURCES_SQL, &args);
                    let (new_rows, new_work) = run(conn, new_sql, &args);
                    assert_eq!(
                        old_rows, new_rows,
                        "{state} ordered rows differ for {args:?}"
                    );
                    if old_rows.iter().enumerate().any(|(i, a)| {
                        a[2] == Value::Integer(0)
                            && old_rows[i + 1..]
                                .iter()
                                .any(|b| a[..3] == b[..3] && a[3] != b[3])
                    }) {
                        distinct_module_cfgs = true;
                    }
                    for row in &old_rows {
                        if let Value::Integer(scope) = row[2] {
                            scopes.insert(scope);
                        }
                    }
                    if matches!(ask[0], Value::Integer(_)) {
                        with_reference += old_rows.len();
                    }
                    add(&mut work[0], old_work);
                    add(&mut work[1], new_work);
                    inputs += 1;
                }
            }
        }
        let rendered = format!(
            "{state}: inputs={inputs} rows with a reference={with_reference} scopes={scopes:?}\n  master     {:?}\n  production {:?}\n",
            work[0], work[1]
        );
        Corpus {
            work,
            scopes,
            rendered,
            distinct_module_cfgs,
        }
    }

    /// Build the store of `files` in `state` and compare on the connection of
    /// its selected Rust inputs. `prepare` may change store rows first. The
    /// store is built again for each state: the selected connection is
    /// read-only and reads the statistics its store carries.
    fn corpus_in(
        files: &[(String, String)],
        prepare: impl FnOnce(&Connection),
        state: PlannerStatisticsState,
        reference_file: &dyn Fn(&str) -> bool,
    ) -> Corpus {
        let project = build(files);
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::prepare_rust_resolution(&analyzer);
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().expect("persisted store").as_ref(),
        );
        let workspace = {
            let conn = store.conn.lock().unwrap();
            prepare(&conn);
            state.install(&conn);
            WorkspaceId(
                conn.query_row(
                    "SELECT workspace_id FROM workspace_heads WHERE lang='rust'",
                    [],
                    |row| row.get(0),
                )
                .unwrap(),
            )
        };
        let snapshots = store
            .workspace_snapshots_for_current_languages(&workspace, &["rust".into()])
            .unwrap();
        let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &[SelectedResolutionLanguage::new("rust", Language::Rust)],
                &[],
                &brokk_bifrost_analysis::CancellationToken::default(),
            )
            .unwrap()
        else {
            panic!("complete selection");
        };
        let new_sql = registry::queries()
            .find(|query| query.name == "RustReferenceGlobSources")
            .expect("RustReferenceGlobSources is registered")
            .sql;
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: compare raw SQL plans and rows on the same selected connection"
        )]
        let conn = selection.connection();
        compare(conn, state, new_sql, reference_file)
    }

    fn corpus(
        files: &[(String, String)],
        prepare: impl Fn(&Connection),
        reference_file: &dyn Fn(&str) -> bool,
    ) -> [Corpus; 2] {
        PlannerStatisticsState::BOTH.map(|state| corpus_in(files, &prepare, state, reference_file))
    }

    #[test]
    fn glob_sources_rows_equal_master_in_both_statistics_states_and_the_view_scan_is_gone() {
        let _statistics = crate::engine_tests::StatisticsDisabled::new();
        // The block with no recorded extent: erase its local scope columns.
        let no_extent = INNER.find("pub fn no_extent() {").unwrap() + "pub fn no_extent() ".len();
        let equivalence = corpus(
            &app_files(),
            |conn| {
                let _fixture =
                    brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(conn);
                let changed = conn
                    .execute(
                        "UPDATE source_rust_import_contexts
                     SET local_scope_occurrence_id = NULL, local_scope_start_byte = NULL,
                         local_scope_end_byte = NULL
                     WHERE local_scope_start_byte = ?1",
                        params![no_extent as i64],
                    )
                    .unwrap();
                assert_eq!(changed, 1, "one import context sits in the no_extent block");
            },
            &|_| true,
        );
        for corpus in &equivalence {
            eprintln!("equivalence corpus {}", corpus.rendered);
            assert!(
                corpus.distinct_module_cfgs,
                "module globs retain distinct cfg conditions"
            );
            assert!(
                [0, 1, 2].iter().all(|scope| corpus.scopes.contains(scope)),
                "the corpus must reach module-level, holding and no-extent globs: {:?}",
                corpus.scopes
            );
        }

        let many = corpus(&many_targets_files(40, 25), |_| {}, &|path| {
            path == "app/src/hub.rs"
        });
        for corpus in &many {
            eprintln!(
                "many import targets (40 files x 25 aliases) {}",
                corpus.rendered
            );
        }
        let sparse = corpus(&sparse_files(), |_| {}, &|_| true);
        for corpus in &sparse {
            eprintln!("sparse store, module-level globs only {}", corpus.rendered);
            assert!(
                corpus.scopes.iter().all(|scope| *scope == 0),
                "{:?}",
                corpus.scopes
            );
        }

        for (name, corpora) in [("many", &many), ("sparse", &sparse)] {
            for corpus in corpora {
                let [old, new] = corpus.work;
                assert_eq!(old.executions, new.executions, "{name}");
                assert!(
                    new.vm_steps <= old.vm_steps && new.fullscan_steps <= old.fullscan_steps,
                    "{name}: production must not do more work than master: {old:?} vs {new:?}"
                );
            }
        }
        for corpus in &many {
            let [old, new] = corpus.work;
            assert!(
                new.vm_steps * 4 < old.vm_steps,
                "a store with many import targets: {old:?} vs {new:?}"
            );
        }
    }
}
